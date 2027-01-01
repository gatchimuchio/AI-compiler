package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8NumericValue.*;
import aic.R8TypedCore.*;
import aic.R8SymbolCodec.RecordValue;
import aic.R8SymbolCodec.SequenceValue;
import aic.R8SymbolCodec.ScalarValue;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

/** D06 actual typed static dispatch and numeric reference transition binding. */
final class R8NumericDomain {
    private static final String ROWS="DP06_FinalNumericOpcodeBindings.jsonl",TRAPS="DP04_TrapConditionCrosswalk.jsonl";
    private static final Set<String> MEMORY=Set.of("vector.load","vector.store","vector.masked_load","vector.masked_store");
    record Operand(String role,List<String> valueIds,List<Type> types){Operand{valueIds=List.copyOf(valueIds);types=List.copyOf(types);}}
    static final class Binding {
        private final Graph graph;private final R8OpcodeValidator.BoundNode node;private final String function,constant;
        private final List<Operand> operands;private final Map<String,Object> attributes;private final Type projection;
        private final TypeSpec result;private final boolean flagged,memory,genericSelect;private final List<Map<String,Object>> guards;
        private Binding(Graph graph,R8OpcodeValidator.BoundNode node,String function,String constant,List<Operand> operands,Map<String,Object> attributes,
                        Type projection,TypeSpec result,boolean flagged,boolean memory,boolean genericSelect,List<Map<String,Object>> guards){
            this.graph=graph;this.node=node;this.function=function;this.constant=constant;this.operands=List.copyOf(operands);this.attributes=Map.copyOf(attributes);
            this.projection=projection;this.result=result;this.flagged=flagged;this.memory=memory;this.genericSelect=genericSelect;this.guards=List.copyOf(guards);
        }
        Graph graph(){return graph;}R8OpcodeValidator.BoundNode node(){return node;}String function(){return function;}String constant(){return constant;}
        List<Operand> operands(){return operands;}Map<String,Object> attributes(){return attributes;}Type projectedType(){return projection;}TypeSpec result(){return result;}
        boolean memory(){return memory;}boolean genericSelect(){return genericSelect;}boolean flagged(){return flagged;}List<Map<String,Object>> guards(){return guards;}
    }
    private static final class Registry {
        final Map<String,Map<String,Object>> rows=new TreeMap<>();final List<Map<String,Object>> traps;
        Registry(){R8Product product=R8Product.current();for(Map<String,Object> row:product.linesAsset(ROWS)){
            String op=Json.text(row.get("op_id"));if(rows.putIfAbsent(op,row)!=null)throw defect("Duplicate numeric opcode row");
        }Set<String> actual=new LinkedHashSet<>(R8IntegerMath.opcodes());int integerCount=actual.size();actual.addAll(R8FloatingMath.opcodes());int scalarCount=actual.size();actual.addAll(R8VectorMath.opcodes());
            if(rows.size()!=170||integerCount!=40||scalarCount!=68||actual.size()!=170||!actual.equals(rows.keySet()))throw defect("Frozen numeric population differs from exact implemented dispatch");traps=product.linesAsset(TRAPS);}
    }
    private static final class Holder{static final Registry REGISTRY=new Registry();}
    static boolean supports(String op){return Holder.REGISTRY.rows.containsKey(op);}
    private final R8EvidenceStore store;private final String prefix;
    private final Map<String,ContentRef> contracts=new LinkedHashMap<>();
    R8NumericDomain(R8EvidenceStore store,String prefix){this.store=store;this.prefix=prefix;}
    Binding bind(Graph graph,Function function,R8OpcodeValidator.BoundNode node){return bind(graph,function.id(),null,function.values(),node);}
    Binding bindConstant(Graph graph,ConstantGraph constant,R8OpcodeValidator.BoundNode node){return bind(graph,null,constant.constantId(),constant.values(),node);}
    private Binding bind(Graph graph,String function,String constant,Map<String,ValueDef> defs,R8OpcodeValidator.BoundNode bound){
        store.checkpointGuarded();Binding actual=bindShape(graph,function,constant,defs,bound);
        if(constant!=null||actual.memory())return actual;
        List<Map<String,Object>> retained=guards(graph,function,null,bound,Holder.REGISTRY.rows.get(bound.node().opId()),actual.attributes());
        return new Binding(graph,bound,function,null,actual.operands(),actual.attributes(),actual.projectedType(),actual.result(),actual.flagged(),actual.memory(),actual.genericSelect(),retained);
    }
    /** Independently reconstruct the accepted pure constant transition in the
     * controller. Constant evaluation never publishes executable trap guards. */
    static Binding reconstructConstant(Graph graph,ConstantGraph constant,R8OpcodeValidator.BoundNode bound,R8SymbolJson.Checkpoint check){
        check.check();if(graph.constantNodes().get(constant.constantId())!=constant||constant.nodes().get(bound.node().id())!=bound.node())throw defect("Actual constant reconstruction source differs");
        return bindShape(graph,null,constant.constantId(),constant.values(),bound);
    }
    private static Binding bindShape(Graph graph,String function,String constant,Map<String,ValueDef> defs,R8OpcodeValidator.BoundNode bound){
        Node node=bound.node();String op=node.opId();Map<String,Object> row=Holder.REGISTRY.rows.get(op);
        if(row==null||!bound.transitionId().equals(row.get("reference_transition_id")))throw defect("Actual numeric transition binding differs from frozen row");
        List<Operand> operands=operands(node,row,defs);Map<String,Object> attrs=attrs(node);
        Set<String> required=new LinkedHashSet<>();for(Object raw:Json.array(row.get("required_attrs")))required.add(Json.text(Json.object(raw).get("name")));
        if(!attrs.keySet().equals(required))throw type(node,"Exact numeric attributes differ from adopted row");
        boolean flagged=op.endsWith(".flags"),memory=MEMORY.contains(op),generic=false;Type projection=node.resultType();TypeSpec result=null;
        if(flagged)projection=flagValue(graph,node,op);
        if(memory){projection=validateMemory(graph,node,operands,attrs);result=R8NumericValue.type(graph,projection);}
        else if(op.equals("select")&&(projection==null||!Set.of(TypeKind.BOOL,TypeKind.INT,TypeKind.FLOAT).contains(projection.kind()))){
            validateGenericSelect(node,operands,projection);generic=true;
        }else{
            if(!numeric(projection))throw type(node,"Numeric result lacks exact declared scalar/vector TypeId");result=R8NumericValue.type(graph,projection);
            List<TypeSpec> sourceTypes=new ArrayList<>();for(Operand role:operands)for(Type source:role.types()){
                if(!numeric(source))throw type(node,"Numeric operand lacks declared scalar/vector TypeId");sourceTypes.add(R8NumericValue.type(graph,source));
            }
            validatePure(op,sourceTypes,result,attrs);
        }
        return new Binding(graph,bound,function,constant,operands,attrs,projection,result,flagged,memory,generic,List.of());
    }
    private static List<Operand> operands(Node node,Map<String,Object> row,Map<String,ValueDef> defs){
        List<Object> roles=Json.array(row.get("operand_roles"));if(roles.size()!=node.operands().size())throw type(node,"Numeric ordered operand slots differ");
        List<Operand> resolved=new ArrayList<>();
        for(int i=0;i<roles.size();i++){
            Map<String,Object> role=Json.object(roles.get(i));String name=Json.text(role.get("role")),cardinality=Json.text(Json.object(role.get("cardinality")).get("kind"));
            R8SymbolCodec.Value source=node.operands().get(i);List<R8SymbolCodec.Value> slots=switch(cardinality){
                case "ONE"->List.of(source);case "LIST"->R8TypedCore.seq(source);case "OPTION"->{var some=R8TypedCore.option(source);yield some==null?List.of():List.of(some);}
                default->throw defect("Unknown numeric role cardinality");
            };
            List<String> ids=new ArrayList<>();List<Type> types=new ArrayList<>();
            for(R8SymbolCodec.Value actual:slots){RecordValue ref=R8TypedCore.record(actual);String kind=R8TypedCore.text(ref,"kind"),id=R8TypedCore.text(ref,"id");
                ValueDef definition=defs.get(id);if(!kind.equals("VALUE")||definition==null)throw type(node,"Numeric role lacks exact resolved ValueRef");ids.add(id);types.add(definition.type());}
            resolved.add(new Operand(name,ids,types));
        }return List.copyOf(resolved);
    }
    private static Map<String,Object> attrs(Node node){return node.attributes()==null?Map.of():Json.object(wireValue(node.attributes()));}
    static Object wireValue(R8SymbolCodec.Value value){
        R8SymbolCodec.Value v=R8SymbolCodec.content(value);
        if(v instanceof RecordValue record){Map<String,Object> fields=new LinkedHashMap<>();for(var field:record.fields())fields.put(field.name(),wireValue(field.value()));return java.util.Collections.unmodifiableMap(fields);}
        if(v instanceof SequenceValue sequence)return sequence.values().stream().map(R8NumericDomain::wireValue).toList();
        if(v instanceof ScalarValue scalar)return scalar.kind()==R8SymbolCodec.ScalarKind.BOOLEAN?scalar.bool():scalar.text();
        throw defect("Unknown actual numeric attribute value kind");
    }
    private static void validatePure(String op,List<TypeSpec> operands,TypeSpec result,Map<String,Object> attrs){
        if(op.startsWith("vector.")){R8VectorMath.validate(op,operands,result,attrs);return;}
        if(!(result instanceof ScalarType scalar))throw new AicException("E_TYPE","Exact scalar result required");
        List<ScalarType> sources=new ArrayList<>();for(TypeSpec type:operands){if(!(type instanceof ScalarType s))throw new AicException("E_TYPE","Scalar operation cannot broadcast or implicitly convert a vector");sources.add(s);}
        if(R8IntegerMath.supports(op))R8IntegerMath.validate(op,sources,scalar,attrs);else R8FloatingMath.validate(op,sources,scalar,attrs);
    }
    private static boolean same(Type a,Type b){return a!=null&&b!=null&&a.id().equals(b.id());}
    private static Type one(List<Operand> operands,String role){List<Type> t=role(operands,role).types();return t.size()==1?t.get(0):null;}
    private static Operand role(List<Operand> operands,String role){return operands.stream().filter(x->x.role().equals(role)).findFirst().orElseThrow(()->defect("Missing numeric role "+role));}
    private static void validateGenericSelect(Node node,List<Operand> operands,Type result){
        if(operands.size()!=3||result==null||result.isVoid()||operands.get(0).types().size()!=1||operands.get(0).types().get(0).kind()!=TypeKind.BOOL
                ||operands.get(1).types().size()!=1||operands.get(2).types().size()!=1||!same(result,operands.get(1).types().get(0))||!same(result,operands.get(2).types().get(0)))
            throw type(node,"Select requires a bool and two equal exact nonvoid TypeIds");
    }
    static String helperId(String family,List<String> orderedArguments){
        byte[] canonical=Json.canonicalBytes(List.of("AIC/1.0","DP07.Result",family,orderedArguments),1_048_576);
        // Adopted concrete DP10 identities pin canonical JSON array bytes without final LF.
        return "r8.h."+Archive.sha256(Arrays.copyOf(canonical,canonical.length-1));
    }
    private static Type component(Graph graph,Type owner,String id,Node node){
        Component component=owner.components().stream().filter(x->x.id().equals(id)).findFirst().orElseThrow(()->type(node,"Missing exact helper component "+id));
        Type result=graph.types().get(component.typeId());if(result==null)throw type(node,"Unresolved exact helper component TypeId "+component.typeId());return result;
    }
    private static void helperLayout(Type type,Node node){
        RecordValue layout=R8TypedCore.record(type.definition().field("layout"));
        if(!"logical".equals(R8TypedCore.text(layout,"mode"))||R8TypedCore.option(layout.field("pack"))!=null||R8TypedCore.option(layout.field("align_override"))!=null)
            throw type(node,"Nominal numeric helper requires exact default logical layout");
    }
    private static Type flagValue(Graph graph,Node node,String op){
        Type helper=node.resultType();if(helper==null||helper.kind()!=TypeKind.TUPLE||!helper.components().stream().map(Component::id).toList().equals(List.of("value","flags")))throw type(node,"FP flagged result requires exact ordered value/flags tuple");
        helperLayout(helper,node);Type value=component(graph,helper,"value",node),flags=component(graph,helper,"flags",node);
        boolean vector=op.startsWith("vector.")&&!op.startsWith("vector.reduce.");
        List<String> flagFields=Arrays.stream(Flag.values()).map(Flag::wire).toList();
        if(flags.kind()!=TypeKind.RECORD||!flags.components().stream().map(Component::id).toList().equals(flagFields))throw type(node,"FP flag record requires all five exact ordered fields");helperLayout(flags,node);
        if(vector){
            if(value.kind()!=TypeKind.VECTOR)throw type(node,"Flagged lane operation requires value vector");String count=value.field("lane_count");
            if(!helper.id().equals(helperId("VectorFPFlagResult",List.of(value.elementTypeId(),count)))||!flags.id().equals(helperId("VectorFPFlags",List.of(count))))throw type(node,"Vector flagged result nominal helper TypeId differs");
            Type field=component(graph,flags,flagFields.get(0),node);
            if(field.kind()!=TypeKind.VECTOR||!field.elementTypeId().equals("bool")||!field.field("lane_count").equals(count))throw type(node,"FP lane flags require exact bool vector and lane count");
            for(Component c:flags.components())if(!c.typeId().equals(field.id()))throw type(node,"FP lane flags require identical bool vector TypeId");
        }else{
            if(!Set.of(TypeKind.BOOL,TypeKind.INT,TypeKind.FLOAT).contains(value.kind())||!helper.id().equals(helperId("FPFlagResult",List.of(value.id())))||!flags.id().equals(helperId("FPFlags",List.of())))
                throw type(node,"Scalar/reduction flagged result nominal helper TypeId differs");
            for(Component c:flags.components())if(!c.typeId().equals("bool"))throw type(node,"Scalar FP flags require exact bool fields");
        }return value;
    }
    private static Type validateMemory(Graph graph,Node node,List<Operand> operands,Map<String,Object> attrs){
        boolean load=node.opId().endsWith("load"),masked=node.opId().startsWith("vector.masked_");
        String mode=R8NumericValue.attr(attrs,"boundary_mode");Map<String,Object> boundary=Json.object(attrs.get("boundary_ref"));
        Type cap=one(operands,"cap"),effect=one(operands,"effect"),base=one(operands,"base");
        if(base==null||base.kind()!=TypeKind.REFERENCE||!Set.of("ORDINARY","MUTEX_PROTECTED").contains(base.field("access_mode")))throw type(node,"Vector memory requires admitted non-atomic typed reference");
        if(!load&&!"RW".equals(base.field("rights")))throw type(node,"Vector store requires typed write right");
        Object volatileAccess=attrs.get("volatile");if(!(volatileAccess instanceof Boolean))throw type(node,"Exact volatile flag required");
        boolean external=mode.equals("EXTERNAL");
        if(mode.equals("MANAGED")){
            if(Boolean.TRUE.equals(volatileAccess)||!"NONE".equals(boundary.get("kind"))||cap!=null||effect!=null)throw type(node,"Managed vector memory has exact NONE cap/effect/boundary and volatile=false");
        }else if(external){
            if(!"SOME".equals(boundary.get("kind"))||!(boundary.get("value") instanceof String id)||id.isEmpty()||cap==null||cap.kind()!=TypeKind.CAPABILITY_HANDLE||effect==null||effect.kind()!=TypeKind.EFFECT_TOKEN)
                throw type(node,"External vector memory requires exact registered boundary/capability/effect-token branches");
        }else throw type(node,"Unknown exact vector boundary mode");
        BigInteger alignment=new BigInteger(R8NumericValue.attr(attrs,"alignment"));if(alignment.signum()<=0||alignment.bitCount()!=1)throw type(node,"Vector base alignment must be a positive power of two");
        Type vector;
        if(load){
            if(external){Type carrier=node.resultType();if(carrier==null||carrier.kind()!=TypeKind.TUPLE)throw type(node,"External load requires exact outcome carrier");
                Type outcome=component(graph,carrier,"outcome",node);if(outcome.kind()!=TypeKind.VARIANT)throw type(node,"External load requires outcome variant");vector=component(graph,outcome,"COMPLETED",node);
            }else vector=node.resultType();
        }else{
            vector=one(operands,"value");if(!external&&node.resultType()!=null)throw type(node,"Managed vector store has no result");
            if(external&&(node.resultType()==null||node.resultType().kind()!=TypeKind.TUPLE))throw type(node,"External store requires exact outcome carrier");
        }
        if(vector==null||vector.kind()!=TypeKind.VECTOR)throw type(node,"Vector memory value requires declared exact vector TypeId");
        VectorType spec=(VectorType)R8NumericValue.type(graph,vector);
        if(!base.referentTypeId().equals(vector.id())&&!base.referentTypeId().equals(spec.laneType().id()))throw type(node,"Vector base referent must be exact vector or its scalar lane type");
        if(masked){Type mask=one(operands,"mask");if(mask==null||mask.kind()!=TypeKind.VECTOR||!mask.elementTypeId().equals("bool")||Integer.parseInt(mask.field("lane_count"))!=spec.laneCount())throw type(node,"Masked vector memory requires exact bool vector and lane count");}
        if(masked&&load){Type merge=one(operands,"merge");String policy=R8NumericValue.attr(attrs,"inactive_policy");
            if(policy.equals("merge")?!same(vector,merge):!policy.equals("zero")||merge!=null)throw type(node,"Masked load requires exact merge vector iff merge policy, NONE iff zero");}
        return vector;
    }
    private List<Map<String,Object>> guards(Graph graph,String function,String constant,R8OpcodeValidator.BoundNode bound,
                                             Map<String,Object> row,Map<String,Object> attrs){
        if(constant!=null)return List.of(); // Constant DAG is evaluated in the static declaration domain before acceptance.
        List<Map<String,Object>> result=new ArrayList<>();Node node=bound.node();
        for(Object raw:Json.array(row.get("trap_conditions"))){
            store.checkpointGuarded();String condition=Json.text(raw);if(!active(condition,attrs)||condition.equals("BAD_SHUFFLE_INDEX (static reject)"))continue;
            Map<String,Object> cross=Holder.REGISTRY.traps.stream().filter(t->condition.equals(t.get("source_condition"))&&Json.array(t.get("op_ids")).contains(node.opId())).findFirst().orElseThrow(()->defect("Numeric trap lacks frozen crosswalk"));
            List<Object> kinds=Json.array(cross.get("candidate_trap_kinds"));if(kinds.size()!=1)throw defect("Numeric trap condition has ambiguous adopted kind");String kind=Json.text(kinds.get(0));
            ContentRef source=contracts.get(condition);
            if(source==null){source=store.putBytes(prefix+"-numeric-guard-"+contracts.size(),"application/json",R8Product.current().exactRowAsset(TRAPS,"source_condition",condition));contracts.put(condition,source);}
            String domain=kind.equals("INDEX_RANGE")?"BOUNDS":node.opId().contains("float")||node.opId().contains("fp.")?"FP":"ARITHMETIC";
            result.add(Json.obj("node",R8SemanticValidation.entity(graph.moduleId(),function,node.blockId(),node.phi()?"PHI":node.terminator()?"TERMINATOR":"INSTRUCTION",node.id()),
                    "validator_id",bound.validatorId(),"transition_id",bound.transitionId(),"guard_id","G.numeric."+kind,"contract_ref",source.wire(),
                    "domain",domain,"precedes","BEFORE_SEMANTIC_OPERATION","failure_class","TYPED_TRAP"));
        }return result;
    }
    private static boolean active(String condition,Map<String,Object> attrs){
        return switch(condition){
            case "INTEGER_OVERFLOW when checked","CHECKED_QUOTIENT_OVERFLOW","CONVERSION_OUT_OF_RANGE if checked invalid"->"checked".equals(attrs.get("mode"));
            case "SHIFT_COUNT_OUT_OF_RANGE in trap mode"->"trap".equals(attrs.get("count_mode"));default->true;
        };
    }
    /** Runtime consumer supplies the exact accepted binding and has already debited one original semantic step. */
    static Result evaluate(Binding binding,List<Value> operands,R8SymbolJson.Checkpoint checkpoint){
        if(binding.memory()||binding.genericSelect())throw new AicException("E_TYPE","Numeric pure evaluator requires actual pure numeric binding");
        List<Type> types=binding.operands().stream().flatMap(r->r.types().stream()).toList();
        if(types.size()!=operands.size())throw new AicException("E_TYPE","Actual numeric operand population differs from accepted binding");
        for(int i=0;i<types.size();i++){
            checkpoint.check();if(!R8NumericValue.type(binding.graph(),types.get(i)).equals(operands.get(i).type()))throw new AicException("E_TYPE","Actual numeric operand TypeId differs from accepted binding");
        }
        String op=binding.node().node().opId();Result result;
        if(op.startsWith("vector."))result=R8VectorMath.evaluate(op,operands,binding.result(),binding.attributes(),checkpoint);
        else{
            List<Scalar> scalar=operands.stream().map(v->(Scalar)v).toList();ScalarType type=(ScalarType)binding.result();
            result=R8IntegerMath.supports(op)?R8IntegerMath.evaluate(op,scalar,type,binding.attributes()):R8FloatingMath.evaluate(op,scalar,type,binding.attributes());
        }
        checkpoint.check();if(!result.value().type().equals(binding.result())||result.flagged()!=binding.flagged())throw defect("Actual numeric transition differs from accepted result contract");
        return result;
    }
    private static AicException defect(String text){return new AicException("E_PROFILE_UNKNOWN",text);}
    private static R8TypedCore.Fault type(Node node,String text){return R8TypedCore.error("E_TYPE","NUMERIC_DOMAIN",node,node.syntax(),text);}
    private static boolean numeric(Type t){return t!=null&&Set.of(TypeKind.INT,TypeKind.FLOAT,TypeKind.BOOL,TypeKind.VECTOR).contains(t.kind());}
}
