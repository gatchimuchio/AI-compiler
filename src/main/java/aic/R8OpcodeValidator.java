package aic;

import aic.R8SymbolCodec.*;
import aic.R8TypedCore.*;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;

/** Exact D05 operand/result unification and per-row static-domain dispatch. */
final class R8OpcodeValidator {
    private static final String ROWS="DP05_FinalOpcodeValidationRows.jsonl",PREDICATES="DP05_FinalRolePredicateCatalog.jsonl";
    private R8OpcodeValidator(){}
    record DomainRequirement(String opId,String nodeId,String checkId,String phase,List<String> owners,Map<String,Object> source){
        DomainRequirement{owners=List.copyOf(owners);source=Collections.unmodifiableMap(new LinkedHashMap<>(source));}
    }
    record BoundNode(Node node,String validatorId,String transitionId,Map<String,Type> types,Map<String,BigInteger> dimensions,
                     List<DomainRequirement> domainRequirements,Map<String,Object> row){
        BoundNode{types=Map.copyOf(types);dimensions=Map.copyOf(dimensions);domainRequirements=List.copyOf(domainRequirements);row=Collections.unmodifiableMap(new LinkedHashMap<>(row));}
    }
    record BoundFunction(Function function,List<BoundNode> nodes){BoundFunction{nodes=List.copyOf(nodes);}}
    record BoundConstant(ConstantGraph constant,List<BoundNode> nodes){BoundConstant{nodes=List.copyOf(nodes);}}
    record BoundGraph(Graph graph,List<BoundFunction> functions,List<BoundConstant> constants){BoundGraph{functions=List.copyOf(functions);constants=List.copyOf(constants);}}
    private static final class Registry {
        final Map<String,Map<String,Object>> rows=new TreeMap<>(),predicates=new LinkedHashMap<>();
        Registry(){
            R8Product product=R8Product.current();
            for(Map<String,Object> row:product.linesAsset(ROWS))if(rows.putIfAbsent(str(row,"op_id"),row)!=null)throw defect("Duplicate frozen opcode validator");
            if(rows.size()!=349||!rows.keySet().equals(product.opcodeIds()))throw defect("Frozen validator population differs");
            int count=0;for(Map<String,Object> predicate:product.linesAsset(PREDICATES)){
                count++;for(Map<String,Object> use:objects(predicate.get("uses"))){
                    String key=key(str(use,"op_id"),str(use,"role"));
                    if(predicates.putIfAbsent(key,predicate)!=null)throw defect("Duplicate frozen role predicate "+key);
                }
            }
            if(count!=115)throw defect("Frozen role predicate population differs");
        }
    }
    private static final class Holder{static final Registry REGISTRY=new Registry();}
    static Map<String,Object> exactRow(String opcode){Map<String,Object> row=Holder.REGISTRY.rows.get(opcode);if(row==null)throw defect("Unknown exact opcode validator "+opcode);return Collections.unmodifiableMap(row);}
    private static String key(String op,String role){return op+"/"+role;}
    private static AicException defect(String message){return new AicException("E_PROFILE_UNKNOWN",message);}
    private static String str(Map<String,Object> row,String key){return Json.text(row.get(key));}
    private static List<Map<String,Object>> objects(Object value){return Json.array(value).stream().map(Json::object).toList();}
    private static List<String> strings(Object value){return Json.array(value).stream().map(Json::text).toList();}
    static BoundGraph bind(Graph graph,R8SymbolJson.Checkpoint checkpoint){
        Registry registry=Holder.REGISTRY;List<BoundFunction> functions=new ArrayList<>();
        for(Function function:graph.functions().values()){
            List<BoundNode> nodes=new ArrayList<>();
            for(Block block:function.blocks().values()){
                for(Node node:block.phis())nodes.add(new Checker(graph,function,node,registry,checkpoint).bind());
                for(Node node:block.instructions())nodes.add(new Checker(graph,function,node,registry,checkpoint).bind());
                nodes.add(new Checker(graph,function,block.terminator(),registry,checkpoint).bind());
            }
            functions.add(new BoundFunction(function,nodes));
        }
        List<BoundConstant> constants=new ArrayList<>();for(String id:graph.constantOrder()){
            ConstantGraph constant=graph.constantNodes().get(id);if(constant==null)continue;
            List<BoundNode> nodes=new ArrayList<>();for(String node:constant.topological())nodes.add(new Checker(graph,null,constant.values(),constant.nodes().get(node),registry,checkpoint).bind());
            constants.add(new BoundConstant(constant,nodes));
        }
        return new BoundGraph(graph,functions,constants);
    }
    private static final class Checker {
        final Graph graph;final Function function;final Map<String,ValueDef> definitions;final Node node;final Registry registry;final R8SymbolJson.Checkpoint checkpoint;
        final Map<String,Map<String,Object>> roleRows=new LinkedHashMap<>();final Map<String,List<Type>> operands=new LinkedHashMap<>();
        final Map<String,Type> vars=new LinkedHashMap<>(),exactConstructors=new LinkedHashMap<>();
        final Map<String,BigInteger> dimensions=new LinkedHashMap<>();final List<DomainRequirement> requirements=new ArrayList<>();
        final Map<String,Object> row,result;
        Checker(Graph graph,Function function,Node node,Registry registry,R8SymbolJson.Checkpoint checkpoint){
            this(graph,function,function.values(),node,registry,checkpoint);
        }
        Checker(Graph graph,Function function,Map<String,ValueDef> definitions,Node node,Registry registry,R8SymbolJson.Checkpoint checkpoint){
            this.graph=graph;this.function=function;this.definitions=definitions;this.node=node;this.registry=registry;this.checkpoint=checkpoint;
            row=registry.rows.get(node.opId());if(row==null)throw defect("Unregistered opcode validator "+node.opId());
            result=Json.object(row.get("result_binding"));
        }
        BoundNode bind(){
            checkpoint.check();List<Map<String,Object>> roles=objects(row.get("operand_validation"));
            if(roles.size()!=node.operands().size())bad("OPERAND_CARDINALITY",node.syntax(),"Exact frozen ordered operand slots differ");
            for(Map<String,Object> role:roles)roleRows.put(str(role,"role"),role);
            seedResult();int slot=0;
            for(Map<String,Object> role:roles){checkpoint.check();Value value=node.operands().get(slot++);bindRole(role,value);}
            checkResult();
            for(Map<String,Object> predicate:objects(row.get("row_predicates"))){
                String classification=str(predicate,"classification");
                if(!classification.equals("TRANSITION_INVARIANT"))requireDomain("ROW/"+predicate.get("ordinal"),"P06_DOMAIN_STATIC",predicate);
            }
            return new BoundNode(node,str(row,"validator_id"),str(row,"reference_transition_id"),vars,dimensions,requirements,row);
        }
        private void bad(String reason,Value v,String message){throw R8TypedCore.error("E_TYPE",reason,node,v,message);}
        private void check(boolean state,String reason,Value value,String message){if(!state)bad(reason,value,message);}
        private void bindType(String var,Type type,Value source){
            if(type==null)bad("TYPE_REQUIRED",source,"Exact TypeRef required for "+var);
            Type before=vars.putIfAbsent(var,type);check(before==null||before.id().equals(type.id()),"TYPE_UNIFICATION",source,"Type variable "+var+" requires identical declared TypeId");
        }
        private void bindDimension(String name,BigInteger value,Value source){
            BigInteger old=dimensions.putIfAbsent(name,value);check(old==null||old.equals(value),"DIMENSION_UNIFICATION",source,"Dimension "+name+" differs");
        }
        private Type valueType(Value v){
            RecordValue ref=R8TypedCore.record(v);String id=R8TypedCore.text(ref,"id");ValueDef def=definitions.get(id);
            check(def!=null,"UNKNOWN_VALUE",v,"Unresolved exact SSA ValueId "+id);return def.type();
        }
        private String resultOp(){Object op=result.get("op");return op==null?"helper":Json.text(op);}
        private void requireDomain(String id,String phase,Map<String,Object> evidence){requirements.add(new DomainRequirement(node.opId(),node.id(),id,phase,strings(row.get("consumer_domain_owners")),evidence));}
        private boolean kind(Type type,String name){return type!=null&&type.kind().wire().equals(name);}
        private void requireKind(Type type,String name,Value source){check(kind(type,name),"TYPE_DOMAIN",source,"Expected declared "+name+" TypeRef");}
        private Type referent(Type type,Value source){return R8TypedCore.mustType(graph.types(),type.definition().field("referent_type"),false);}
        private Type element(Type type,Value source){return R8TypedCore.mustType(graph.types(),type.definition().field(type.kind()==TypeKind.VECTOR?"lane_type":"element_type"),false);}
        private void domain(String expected,Type type,Value source){
            check(type!=null&&!type.isVoid(),"TYPE_REQUIRED",source,"Nonvoid declared operand type required");
            boolean match=switch(expected){
                case "INT"->type.kind()==TypeKind.INT;case "FP"->type.kind()==TypeKind.FLOAT;
                case "SCALAR"->Set.of(TypeKind.BOOL,TypeKind.INT,TypeKind.FLOAT).contains(type.kind());
                case "bool"->type.kind()==TypeKind.BOOL;
                default->{if(!expected.matches("[iu](8|16|32|64|128)"))throw defect("Unknown exact domain "+expected);
                    yield type.kind()==TypeKind.INT&&type.width()==Integer.parseInt(expected.substring(1))&&type.signed()==expected.startsWith("i");}
            };
            check(match,"TYPE_DOMAIN",source,"Expected exact domain "+expected+", observed "+type.id());
        }
        private void seedResult(){
            Type type=node.resultType();if(type==null)return;
            Value source=node.syntax();
            switch(resultOp()){
                case "existing_bound_type"->bindType(str(result,"type_variable"),type,source);
                case "declared_or_bound_type"->{requireKind(type,str(result,"kind"),source);bindType(str(result,"variable"),type,source);}
                case "existing_kind_type"->{
                    String constructor=str(result,"constructor"),base=constructor.contains("(")?constructor.substring(0,constructor.indexOf('(')):constructor;
                    requireKind(type,base,source);
                    if(base.equals("array")||base.equals("dynamic_array"))bindType("T",element(type,source),source);
                    if(base.equals("array"))bindDimension("N",new BigInteger(type.field("length")),source);
                    if(base.equals("reference")||base.equals("raw_ptr"))bindType("T",referent(type,source),source);
                }
                case "vector_of"->{requireKind(type,"vector",source);bindDimension(str(result,"count_var"),new BigInteger(type.field("lane_count")),source);}
                default->{/* Other result domains are resolved after actual operands. */}
            }
        }
        private void bindRole(Map<String,Object> role,Value value){
            String name=str(role,"role"),source=str(role,"source"),cardinality=str(Json.object(role.get("cardinality")),"kind");
            List<Value> values=switch(cardinality){
                case "LIST"->R8TypedCore.seq(value);
                case "OPTION"->{Value some=R8TypedCore.option(value);yield some==null?List.of():List.of(some);}
                case "ONE"->{if(source.equals("EXPLICIT_VALUE_UNION")){Value some=R8TypedCore.option(value);yield some==null?List.of():List.of(some);}yield List.of(value);}
                default->throw defect("Unknown frozen operand cardinality "+cardinality);
            };
            Map<String,Object> typeRule=Json.object(role.get("exact_type_rule"));
            List<Type> actual=new ArrayList<>();
            if(source.equals("VALUE_REF")||source.equals("EXPLICIT_VALUE_UNION")){
                for(Value item:values){checkpoint.check();Type type=valueType(item);actual.add(type);checkRule(typeRule,type,item,name);}
                if(values.isEmpty()&&(str(typeRule,"tag").equals("DEPENDENT_OPTION")||str(typeRule,"tag").equals("PREDICATE")))requireDomain("OPTION/"+name,"P06_DOMAIN_STATIC",role);
            }else{
                for(Value item:values){checkpoint.check();checkReference(source,typeRule,item,name);}
            }
            operands.put(name,List.copyOf(actual));
        }
        private void checkRule(Map<String,Object> rule,Type type,Value source,String role){
            switch(str(rule,"tag")){
                case "DOMAIN"->domain(str(rule,"domain"),type,source);
                case "DOMAIN_VAR"->{domain(str(rule,"domain"),type,source);bindType(str(rule,"var"),type,source);}
                case "EXISTING_VAR"->bindType(str(rule,"var"),type,source);
                case "DECLARED_KIND_VAR"->{requireKind(type,str(rule,"kind"),source);bindType(str(rule,"var"),type,source);}
                case "PARAMETRIC"->parametric(rule,type,source);
                case "SAME_DECLARED_TYPE"->{Map<String,Object> inner=Json.object(rule.get("pattern"));
                    Type before=str(inner,"tag").equals("PARAMETRIC")?exactConstructors.get(str(inner,"constructor")):null;
                    checkRule(inner,type,source,role);
                    if(str(inner,"tag").equals("PARAMETRIC"))check(before!=null&&before.id().equals(type.id()),"EXACT_DECLARED_TYPE",source,"Exact same aggregate TypeId required");}
                case "VECTOR"->{requireKind(type,"vector",source);bindDimension(str(rule,"count_var"),new BigInteger(type.field("lane_count")),source);
                    checkRule(Json.object(rule.get("lane")),element(type,source),source,role);}
                case "PREDICATE"->predicate(rule,type,source,role);
                case "DEPENDENT_OPTION","DEPENDENT_TYPE"->requireDomain("ROLE/"+role,"P06_DOMAIN_STATIC",roleRows.get(role));
                default->throw defect("Unresolved exact operand TypeRule tag "+rule.get("tag"));
            }
        }
        private void parametric(Map<String,Object> rule,Type type,Value source){
            String constructor=str(rule,"constructor"),parameters=str(rule,"parameters");
            String base=constructor.contains("(")?constructor.substring(0,constructor.indexOf('(')):constructor;
            requireKind(type,base,source);exactConstructors.putIfAbsent(constructor,type);
            if(base.equals("array")||base.equals("dynamic_array")){
                bindType("T",element(type,source),source);
                if(base.equals("array"))bindDimension("N",new BigInteger(type.field("length")),source);
            }else if(base.equals("reference")||base.equals("raw_ptr")){
                Type pointee=referent(type,source);
                if(parameters.equals("byte"))domain("u8",pointee,source);else if(parameters.equals("IntN")){domain("INT",pointee,source);bindType("T",pointee,source);}
                else bindType(parameters,pointee,source);
                if(constructor.equals("reference(ATOMIC)"))check("ATOMIC".equals(type.field("access_mode")),"ATOMIC_REFERENCE",source,"Atomic reference required");
                if(constructor.equals("reference(BORROW_OR_SHARED_SYNC)"))check(Set.of("BORROW_READ","BORROW_WRITE","SHARED_SYNC").contains(type.field("ownership")),"REFERENCE_OWNERSHIP",source,"Borrow or shared synchronization lease required");
            }else throw defect("Unresolved exact parametric type constructor "+constructor);
        }
        private void predicate(Map<String,Object> rule,Type type,Value source,String role){
            Map<String,Object> definition=registry.predicates.get(key(node.opId(),role));
            if(definition==null){
                String leaf=str(rule,"contract_expression");
                if(leaf.equals("bool T")){domain("bool",type,source);bindType("T",type,source);return;}
                if(leaf.equals("Int or FP S")){domainNumeric(type,source);bindType("S",type,source);return;}
                throw defect("No compiled role predicate for "+node.opId()+"/"+role);
            }
            String id=str(definition,"id"),family=str(definition,"family");
            if(rule.containsKey("exact_type_ref"))check(type.id().equals(rule.get("exact_type_ref")),"EXACT_DECLARED_TYPE",source,"Exact registered helper TypeRef required");
            switch(id){
                case "PRED-1428ffa0582c3a83","PRED-bc5a86817093651e","PRED-78051bb3038d2639"->bindType("T",type,source);
                case "PRED-288ac9a08717b03e"->{domain("INT",type,source);bindType("T",type,source);}
                case "PRED-ae454493822440e3"->{domainNumeric(type,source);bindType("S",type,source);}
                case "PRED-277089d91c0bdf4f"->requireKind(type,"bytes",source);
                case "PRED-473287f8298dba71"->requireKind(type,"string",source);
                case "PRED-120f71e5a7545d0c"->domain("u32",type,source);
                case "PRED-055e360bf7870b9c"->domain("u64",type,source);
                case "PRED-09db5330557719f0"->domain("i64",type,source);
                case "PRED-65fff7cc954c7f8b"->{requireKind(type,"dynamic_array",source);bindType("T",element(type,source),source);}
                case "PRED-e2248e64515a2e29"->{check(type.copyable()&&!type.isVoid(),"COPY_TYPE",source,"Copyable nonvoid TypeRef required");bindType("T",type,source);}
                case "PRED-18e002288dd4f66b"->{check(type.movable()&&!type.isVoid(),"MOVE_TYPE",source,"Movable nonvoid TypeRef required");bindType("T",type,source);}
                case "PRED-db5f0843ea4787a8"->{domain("SCALAR",type,source);bindType("T",type,source);}
                case "PRED-8e058360ef5fd327"->{requireKind(type,"union",source);bindType("U",type,source);}
                case "PRED-9c08d74d28163da0"->{requireKind(type,"variant",source);bindType("U",type,source);}
                case "PRED-9667493eaa642140","PRED-52a760c70ae3184a","PRED-dde9ec36bc1055b8","PRED-4d61fb99c0870ad6","PRED-eac72a8ad70d12f5"->requireKind(type,"function_ref",source);
                case "PRED-9d1a17d86f26413a"->{Type expected=function.signature().resultType();check(expected!=null&&expected.id().equals(type.id()),"RETURN_TYPE",source,"Return requires exact signature result TypeRef");}
                case "PRED-e2819d473a0b4602"->check(type.kind()==TypeKind.INT||type.kind()==TypeKind.BOOL,"SWITCH_TYPE",source,"Switch selector requires integral or boolean tag TypeRef");
                case "PRED-5e465cb3cc7071cc","PRED-985e3b7c5c1bc40c","PRED-0f82aca66af91493","PRED-6c35493a2b937829","PRED-85453b277ada12af"->domain("u64",type,source);
                case "PRED-354a6fae7ee4fd25"->domain("i64",type,source);
                case "PRED-363b9aee56393312","PRED-f82b6b542201e365"->requireKind(type,"task",source);
                case "PRED-8e598c5e38470314","PRED-c1c4607895be0c9e","PRED-f43e40a0a1c37546"->requireKind(type,"thread",source);
                default->{
                    if(family.equals("HANDLE")||family.equals("VECTOR_BOUNDARY_CAPABILITY"))requireKind(type,"capability_handle",source);
                    else if(family.equals("EFFECT_TOKEN")||family.equals("VECTOR_BOUNDARY_EFFECT_TOKEN")||id.equals("PRED-f1d7ac221882b3bf"))requireKind(type,"effect_token",source);
                    else if(family.equals("VECTOR_MEMORY")&&id.equals("PRED-1b1d790207fd56fd"))requireKind(type,"vector",source);
                }
            }
            requireDomain(id+"/"+role,"P06_DOMAIN_STATIC",definition);
        }
        private void domainNumeric(Type type,Value source){check(type.kind()==TypeKind.INT||type.kind()==TypeKind.FLOAT,"NUMERIC_TYPE",source,"Exact integer or floating type required");}
        private void checkReference(String source,Map<String,Object> rule,Value value,String role){
            if(source.equals("TYPED_ID_REF")){
                RecordValue reference=R8TypedCore.record(value);String kind=R8TypedCore.text(reference,"kind"),id=R8TypedCore.text(reference,"id");
                switch(kind){
                    case "FUNCTION"->check(graph.functions().containsKey(id)||node.opId().equals("call.direct")&&R8ForeignBinding.internalImport(graph.imports(),graph.dependencies(),id),"UNKNOWN_FUNCTION",value,"Unresolved exact FunctionId "+id);
                    case "IMPORT"->check(graph.imports().containsKey(id),"UNKNOWN_IMPORT",value,"Unresolved exact ImportId "+id);
                    case "CONSTANT"->{Decl declaration=graph.constants().get(id);check(declaration!=null,"UNKNOWN_CONSTANT",value,"Unresolved ConstantId "+id);bindType("T",declaration.type(),value);}
                    case "GLOBAL"->{Decl declaration=graph.globals().get(id);check(declaration!=null,"UNKNOWN_GLOBAL",value,"Unresolved GlobalId "+id);bindType("T",declaration.type(),value);}
                    case "SIGNATURE"->check(graph.signatures().containsKey(id),"UNKNOWN_SIGNATURE",value,"Unresolved SignatureId "+id);
                    case "DEPENDENCY"->check(graph.dependencies().containsKey(id),"UNKNOWN_DEPENDENCY",value,"Unresolved DependencyId "+id);
                    case "MODULE"->check(graph.moduleId().equals(id)||graph.dependencies().containsKey(id),"UNKNOWN_MODULE",value,"Unresolved module identity "+id);
                    case "SERVICE"->R8RequestCapabilities.members("SERVICE_ID",id);
                    case "FIELD","POSITION","TLS"->{/* Exact declaration binding is domain-specific. */}
                    default->throw defect("Unknown typed identity kind "+kind);
                }
            }
            Map<String,Object> predicate=registry.predicates.get(key(node.opId(),role));
            requireDomain(predicate==null?"REFERENCE/"+role:str(predicate,"id")+"/"+role,"P06_DOMAIN_STATIC",predicate==null?roleRows.get(role):predicate);
        }
        private void checkResult(){
            Type type=node.resultType();Value source=node.syntax();String operation=resultOp();
            switch(operation){
                case "no_ssa_result","declaration_no_ssa_result","declaration_or_lifecycle_metadata_no_ssa_result"->check(type==null,"RESULT_ABSENCE",source,"Operation has no SSA result");
                case "exact_builtin_domain"->domain(str(result,"domain"),type,source);
                case "exact_builtin_kind"->requireKind(type,str(result,"kind"),source);
                case "existing_bound_type"->check(type!=null&&!type.isVoid(),"RESULT_TYPE",source,"Exact unified result TypeRef required");
                case "existing_token_type"->{requireKind(type,"effect_token",source);List<Type> tokens=operands.values().stream().flatMap(List::stream).filter(t->t.kind()==TypeKind.EFFECT_TOKEN).toList();
                    check(tokens.size()==1&&tokens.get(0).id().equals(type.id()),"TOKEN_RESULT",source,"Result must preserve exact input token TypeRef");}
                case "existing_kind_type","declared_or_bound_type"->check(type!=null&&!type.isVoid(),"RESULT_TYPE",source,"Explicit parameterized result required");
                case "vector_of"->{requireKind(type,"vector",source);Map<String,Object> lane=Json.object(result.get("lane_type_rule"));
                    if(str(lane,"tag").equals("PREDICATE"))domain("SCALAR",element(type,source),source);
                    else checkRule(lane,element(type,source),source,"RESULT");}
                case "exact_unsigned_int"->domain("u64",type,source);
                case "declared_result_type","exact_fp_binding","exact_reference","exact_declared_type","member","const_expr_relocation"->check(type!=null&&!type.isVoid(),"RESULT_TYPE",source,"Exact declared nonvoid result required");
                case "declared_signature_result_or_absent","member_or_absent","choose_by_attr","boundary_mode_dispatch","helper"->{/* Exact selected result shape is checked by its domain binding. */}
                default->throw defect("Unresolved exact result binding kind "+operation);
            }
            requireDomain("RESULT","P06_DOMAIN_STATIC",result);
        }
    }
}
