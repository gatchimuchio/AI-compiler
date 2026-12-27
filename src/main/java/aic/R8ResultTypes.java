package aic;

import aic.R8TypedCore.*;
import aic.R8SymbolCodec.*;
import java.math.BigInteger;
import java.util.*;
import static aic.R8TypedCore.*;

/** D07 exact nominal result-family resolution on the existing D05 typed graph. */
final class R8ResultTypes {
    private static final String TYPE_TABLE="DP07_ResultTypeRegistry.jsonl",BINDINGS="DP07_ResultBindingIntegration.jsonl";
    private record Family(String id,List<String> parameters,String kind,Map<String,Object> template){}
    private record Concrete(String family,List<String> arguments,Map<String,Object> declaration){}
    private record SourceRow(Map<String,Object> row,String sha256){}
    private record Expr(String name,List<Expr> arguments){
        Expr{arguments=List.copyOf(arguments);}
    }
    /** Actual domain proof supplies unresolved selected types/parameters. No default result is inferred from a candidate. */
    record Context(Graph graph,Function function,ConstantGraph constant,R8OpcodeValidator.BoundNode node,
                   Map<String,Object> attributes,Map<String,List<Type>> operandTypes){
        Context{attributes=Map.copyOf(attributes);operandTypes=Collections.unmodifiableMap(new LinkedHashMap<>(operandTypes));}
    }
    record BoundaryBinding(String typeId,Map<String,String> parameters,String authorityId){
        BoundaryBinding{
            parameters=Map.copyOf(parameters);
            if(authorityId==null||authorityId.isBlank())throw blocked("Actual domain proof identity unavailable");
        }
    }
    interface BoundaryResolver {
        BoundaryBinding resolve(Context actual,String bindingKind,Map<String,Object> frozenRule);
    }
    private static final class Registry {
        final Map<String,Family> families=new LinkedHashMap<>();
        final Map<String,Map<String,Object>> opcodes=new LinkedHashMap<>(),services=new LinkedHashMap<>();
        final Map<String,Concrete> concretes=new LinkedHashMap<>();
        final Map<String,Set<String>> rightsByType=new LinkedHashMap<>();
        final List<Map<String,Object>> openedModes;
        Registry(){
            R8Product p=R8Product.current();List<Map<String,Object>> types=p.linesAsset(TYPE_TABLE);
            if(types.size()!=61)throw blocked("Frozen result-family table population differs");
            for(Map<String,Object> row:types)if(row.containsKey("definition_template")){
                String id=string(row,"id");Family f=new Family(id,strings(row.get("parameters")),string(row,"existing_type_kind"),Json.object(row.get("definition_template")));
                TypeKind.from(f.kind());if(families.putIfAbsent(id,f)!=null)throw blocked("Duplicate nominal helper family "+id);
            }
            if(families.size()!=58)throw blocked("Frozen result-family template population differs");
            Map<String,SourceRow> normalizedRows=index(p.asset("OpcodeSchema.normalized.jsonl"));
            Map<String,SourceRow> resultRows=index(p.asset("DP07_ResultOpcodeBindings.jsonl"));
            for(Map<String,Object> row:p.linesAsset(BINDINGS)){
                String op=string(row,"op_id");
                if(opcodes.putIfAbsent(op,row)!=null)throw blocked("Duplicate result binding "+op);
                SourceRow normalized=normalizedRows.get(op),result=resultRows.get(op);
                if(normalized==null||result==null||!normalized.sha256().equals(row.get("canonical_sha256_no_lf"))||!result.sha256().equals(row.get("result_rule_sha256_no_lf")))
                    throw blocked("Actual result binding source digest differs "+op);
                if(!op.equals("os.process.info")&&!Objects.equals(row.get("result_binding"),result.row().get("result_binding")))throw blocked("Actual frozen result rules differ "+op);
            }
            if(opcodes.size()!=349||!opcodes.keySet().equals(p.opcodeIds())||!opcodes.keySet().equals(normalizedRows.keySet())||!opcodes.keySet().equals(resultRows.keySet()))
                throw blocked("Frozen result binding population differs");
            for(Map<String,Object> row:p.linesAsset("DP07_ResultServiceRegistry.jsonl")){
                String id=row.get("service_id") instanceof String item?item:string(row,"op_id");
                if(services.putIfAbsent(id,row)!=null)throw blocked("Duplicate service result binding "+id);
            }
            if(services.size()!=49)throw blocked("Frozen service result population differs");
            Map<String,Object> process=Json.object(opcodes.get("os.process.info").get("result_binding"));
            if(!"EffectOutcome".equals(process.get("family"))||!Objects.equals(process.get("parameters"),services.get("os.process.info").get("parameters")))
                throw blocked("Concrete ProcessInfo adopted result override differs");
            for(String asset:List.of("DP10_ServiceInputConcreteTypeDecls.jsonl","DP10_ProcessInfoConcreteTypeDecls.jsonl"))
                for(Map<String,Object> row:p.linesAsset(asset)){
                    Concrete c=new Concrete(string(row,"family_id"),strings(row.get("ordered_arguments")),Json.object(row.get("type_decl")));
                    if(!canonicalIdentity(c.family(),c.arguments()).equals(row.get("type_id_input_canonical_json")))throw blocked("Exact DP10 identity preimage differs");
                    addConcrete(c);
                }
            for(Map<String,Object> row:p.linesAsset("DP10_FinalCapabilityRegistry.jsonl"))for(Object item:Json.array(row.get("rights_classes"))){
                Map<String,Object> cls=Json.object(item);List<Object> id=Json.array(cls.get("type_id_input"));
                if(id.size()!=4||!"AIC/1.0".equals(id.get(0))||!"DP07.Result".equals(id.get(1)))throw blocked("Capability helper identity prefix differs");
                Concrete c=new Concrete(Json.text(id.get(2)),strings(id.get(3)),Json.object(cls.get("type_decl")));addConcrete(c);
                rightsByType.put(string(c.declaration(),"id"),Set.copyOf(strings(cls.get("rights"))));
            }
            Map<String,Object> open=p.linesAsset("DP10_FinalOpenedFileResult.jsonl").get(0);openedModes=objects(open.get("modes"));
            Map<String,Object> ex=Json.object(open.get("concrete_full_mode_policy_example"));
            Map<String,Object> decl=Json.object(ex.get("type_decl"));
            List<String> args=objects(Json.object(decl.get("definition")).get("alternatives")).stream().map(a->string(Json.object(a.get("payload_type")),"value")).toList();
            addConcrete(new Concrete("OpenedFile",args,decl));
        }
        private static Map<String,SourceRow> index(byte[] source){
            Map<String,SourceRow> out=new LinkedHashMap<>();int from=0;
            for(int end=0;end<=source.length;end++){
                if(end<source.length&&source[end]!='\n')continue;
                if(end>from){
                    byte[] exact=Arrays.copyOfRange(source,from,end);
                    Map<String,Object> row=Json.object(Json.parse(exact));
                    if(out.putIfAbsent(string(row,"op_id"),new SourceRow(row,Archive.sha256(exact)))!=null)
                        throw blocked("Duplicate exact source result row");
                }
                from=end+1;
            }
            return out;
        }
        private void addConcrete(Concrete c){
            String id=string(c.declaration(),"id");
            if(!helperId(c.family(),c.arguments()).equals(id))throw blocked("Concrete nominal TypeId identity differs "+id);
            Concrete prior=concretes.putIfAbsent(id,c);
            if(prior!=null&&!prior.equals(c))throw blocked("Concrete helper definition collision "+id);
        }
    }
    private static final class Holder{static final Registry REGISTRY=new Registry();}
    private final Graph graph;private final BoundaryResolver boundary;private final R8SymbolJson.Checkpoint checkpoint;
    private final Map<String,List<String>> proved=new LinkedHashMap<>();
    private final Set<String> inspecting=new LinkedHashSet<>();
    R8ResultTypes(Graph graph,BoundaryResolver boundary,R8SymbolJson.Checkpoint checkpoint){
        this.graph=Objects.requireNonNull(graph);this.boundary=boundary;this.checkpoint=Objects.requireNonNull(checkpoint);
    }
    private static AicException blocked(String detail){return new AicException("E_PROFILE_UNKNOWN",detail);}
    private static AicException missing(String detail){return new AicException("E_TYPE",detail);}
    private static String string(Map<String,Object> m,String key){return Json.text(m.get(key));}
    private static List<String> strings(Object o){return Json.array(o).stream().map(Json::text).toList();}
    private static List<Map<String,Object>> objects(Object o){return Json.array(o).stream().map(Json::object).toList();}
    private static Object wire(Value raw){
        Value v=R8SymbolCodec.content(raw);
        if(v instanceof ScalarValue s)return s.kind()==ScalarKind.BOOLEAN?s.bool():s.text();
        if(v instanceof SequenceValue s)return s.values().stream().map(R8ResultTypes::wire).toList();
        if(v instanceof RecordValue r){
            Map<String,Object> out=new LinkedHashMap<>();for(FieldValue f:r.fields())out.put(f.name(),wire(f.value()));return out;
        }
        throw missing("Unresolved descriptor value");
    }
    private static String canonicalIdentity(String family,List<String> args){
        byte[] exact=Json.canonicalBytes(List.of("AIC/1.0","DP07.Result",family,args),1_048_576);
        return new String(exact,0,exact.length-1,java.nio.charset.StandardCharsets.UTF_8);
    }
    static String helperId(String family,List<String> args){return R8NumericDomain.helperId(family,args);}
    private Type type(String id){
        Type t=graph.type(id);if(t==null)throw missing("Absent exact TypeDecl "+id);return t;
    }
    private Type nonvoid(String id){Type t=type(id);if(t.isVoid())throw missing("Void cannot be a helper payload");return t;}
    private static Map<String,Object> layout(){return Json.obj("mode","logical","pack",Json.obj("kind","NONE"),"align_override",Json.obj("kind","NONE"));}
    private static Map<String,Object> absent(){return Json.obj("kind","NONE");}
    private static Map<String,Object> payload(String id){return Json.obj("kind","SOME","value",id);}
    private static Expr expression(String text){
        int start=text.indexOf('<');
        if(start<0)return new Expr(text,List.of());
        if(!text.endsWith(">")||start==0)throw blocked("Malformed frozen result template "+text);
        String body=text.substring(start+1,text.length()-1);List<Expr> arguments=new ArrayList<>();
        int depth=0,from=0;
        for(int i=0;i<body.length();i++){
            char c=body.charAt(i);if(c=='<')depth++;else if(c=='>')depth--;else if(c==','&&depth==0){arguments.add(expression(body.substring(from,i)));from=i+1;}
            if(depth<0)throw blocked("Malformed frozen result expression "+text);
        }
        if(depth!=0||from==body.length())throw blocked("Malformed frozen result expression "+text);
        arguments.add(expression(body.substring(from)));return new Expr(text.substring(0,start),arguments);
    }

    /** Materializes the frozen helper declaration against the actual declared type graph. */
    Type instantiate(String family,List<String> orderedArguments){
        return instantiate(family,List.copyOf(orderedArguments),null);
    }
    private Type instantiate(String family,List<String> arguments,String hint){
        checkpoint.check();String id=helperId(family,arguments);
        if(hint!=null&&!hint.equals(id))throw missing("Nominal helper TypeId differs from exact "+family+" identity");
        Type actual=type(id);ArrayList<String> proof=new ArrayList<>();proof.add(family);proof.addAll(arguments);
        List<String> prior=proved.get(id);if(prior!=null){if(!prior.equals(proof))throw missing("Nominal helper identity collision");return actual;}
        if(!inspecting.add(id))throw missing("Recursive nominal helper dependency "+id);
        try{
            Registry registry=Holder.REGISTRY;Family row=registry.families.get(family);Concrete concrete=registry.concretes.get(id);
            if(concrete!=null&&(!concrete.family().equals(family)||!concrete.arguments().equals(arguments)))throw missing("Concrete helper identity collision "+id);
            if(row==null){
                if(concrete==null)throw missing("Unregistered nominal helper family "+family);
                sameDeclaration(actual,concrete.declaration());verifyConcreteChildren(actual);
            }else {
                if(row.parameters().size()!=arguments.size())throw missing("Wrong ordered argument arity for "+family);
                Map<String,String> variables=new LinkedHashMap<>();
                for(int i=0;i<arguments.size();i++){
                    String param=row.parameters().get(i),arg=arguments.get(i);verifyArgument(family,param,arg);variables.put(param,arg);
                }
                Map<String,Object> expected=Json.obj("id",id,"kind",row.kind(),"definition",expand(row,variables,actual));
                sameDeclaration(actual,expected);
                if(concrete!=null)sameDeclaration(actual,concrete.declaration());
                if(family.equals("CapabilityHandle")||family.equals("CleanupEntryHandle")){
                    if(concrete==null||!registry.rightsByType.containsKey(id))throw missing("Unregistered exact capability kind/rights TypeId");
                }
                if(family.equals("OpenedFile"))validateOpenClasses(arguments);
            }
            proved.put(id,List.copyOf(proof));return actual;
        }finally{inspecting.remove(id);}
    }
    private void sameDeclaration(Type actual,Map<String,Object> expected){
        if(!expected.equals(wire(actual.syntax())))throw missing("Exact nominal helper declaration differs for "+actual.id());
    }
    private void verifyConcreteChildren(Type t){
        for(Component c:t.components())if(c.typeId()!=null){Type child=nonvoid(c.typeId());verifyAny(child);}
        if(t.kind()==TypeKind.VARIANT)verifyAny(type(t.field("tag_type")));
        if(t.kind()==TypeKind.ARRAY||t.kind()==TypeKind.VECTOR||t.kind()==TypeKind.DYNAMIC_ARRAY)verifyAny(type(t.elementTypeId()));
    }
    private void verifyArgument(String family,String parameter,String arg){
        if(arg==null||arg.isBlank())throw missing("Unbound helper argument "+family+"/"+parameter);
        if(parameter.equals("L")){
            if(!Set.of("2","4","8","16").contains(arg))throw missing("Unadmitted lane count");
            return;
        }
        if(Set.of("D","kind_id","rights_class").contains(parameter))return;
        if(arg.equals("NONE")){
            if((family.equals("CleanupOutcomeTyped")&&Set.of("E","X").contains(parameter))
                    ||Set.of("EffectOutcome","EffectValue").contains(family)&&parameter.equals("P"))return;
            throw missing("Absent type argument is not permitted "+family+"/"+parameter);
        }
        if(arg.equals("void")){
            if(parameter.equals("T")&&Set.of("ErrorResult","EffectOutcome","EffectValue").contains(family)
                    ||parameter.equals("R")&&Set.of("ActorTerminalValue","JoinOutcome","AwaitOutcome").contains(family))return;
            throw missing("Void is not permitted for "+family+"/"+parameter);
        }
        Type t=nonvoid(arg);verifyAny(t);
        if(Set.of("FPFlagResult","VectorFPFlagResult","VectorLoadPartial").contains(family)&&parameter.equals("T")
                &&!Set.of(TypeKind.BOOL,TypeKind.INT,TypeKind.FLOAT).contains(t.kind()))throw missing("Exact numeric scalar result family argument required");
    }

    private Map<String,Object> expand(Family family,Map<String,String> vars,Type actual){
        Map<String,Object> template=family.template();Map<String,Object> definition=new LinkedHashMap<>();
        for(var entry:template.entrySet()){
            String field=entry.getKey();Object value=entry.getValue();
            switch(field){
                case "layout"->{
                    if(!"HELPER_LOGICAL_DEFAULT".equals(value))throw blocked("Unknown frozen helper layout");
                    definition.put(field,layout());
                }
                case "fields","elements"->{
                    List<Map<String,Object>> members=new ArrayList<>();
                    for(Map<String,Object> item:objects(value)){
                        String key=field.equals("elements")?"position_id":"id",member=string(item,key);
                        String hint=componentId(actual,member,false);
                        String ref=resolve(expression(string(item,"type")),vars,hint);
                        members.add(Json.obj(key,member,"type",ref));
                    }
                    definition.put(field,members);
                }
                case "alternatives"->{
                    List<Map<String,Object>> alternatives=new ArrayList<>();
                    for(Map<String,Object> alt:objects(value)){
                        String member=string(alt,"id"),tag=string(alt,"tag_value");Map<String,Object> p=Json.object(alt.get("payload_type"));
                        if(family.id().equals("CleanupOutcomeTyped")&&(member.equals("RETURN_ERROR")&&"NONE".equals(vars.get("E"))
                                ||member.equals("EXCEPTION")&&"NONE".equals(vars.get("X"))))continue;
                        if(family.id().equals("EffectValue")&&member.equals("PARTIAL")&&"NONE".equals(vars.get("P")))continue;
                        Object payload=absent();
                        if("SOME".equals(p.get("kind"))){
                            String text=string(p,"value");
                            if(text.endsWith("_OR_NO_PAYLOAD_IF_VOID")){
                                String param=text.substring(0,text.indexOf('_'));String arg=vars.get(param);
                                if(!"void".equals(arg))payload=payload(resolve(expression(param),vars,componentId(actual,member,false)));
                            }else payload=payload(resolve(expression(text),vars,componentId(actual,member,false)));
                        }
                        alternatives.add(Json.obj("id",member,"tag_value",tag,"payload_type",payload));
                    }
                    definition.put(field,alternatives);
                }
                case "tag_type"->definition.put(field,resolve(expression(Json.text(value)),vars,actual.field("tag_type")));
                case "kind_id"->definition.put(field,vars.getOrDefault("kind_id",Json.text(value)));
                case "rights_class"->definition.put(field,vars.getOrDefault("rights_class",Json.text(value)));
                default->throw blocked("Unimplemented frozen helper template field "+field);
            }
        }
        return definition;
    }
    private String componentId(Type owner,String member,boolean allowAbsent){
        Component c=owner.components().stream().filter(x->x.id().equals(member)).findFirst().orElseThrow(()->missing("Missing exact helper member "+member+" of "+owner.id()));
        if(c.typeId()==null&&!allowAbsent)throw missing("Helper member has no declared payload "+member);return c.typeId();
    }
    private String resolve(Expr expr,Map<String,String> vars,String hint){
        String name=expr.name();
        if(expr.arguments().isEmpty()){
            String id;
            if(vars.containsKey(name))id=vars.get(name);
            else if(Holder.REGISTRY.families.containsKey(name)||Holder.REGISTRY.concretes.values().stream().anyMatch(c->c.family().equals(name)&&c.arguments().isEmpty()))
                id=instantiate(name,List.of(),hint).id();
            else id=name;
            Type target=nonvoid(id);verifyAny(target);if(hint!=null&&!hint.equals(id))throw missing("Exact helper payload TypeId differs");return id;
        }
        if(Set.of("vector","array","dynamic_array","effect_token").contains(name))return construct(expr,vars,hint);
        List<String> args=new ArrayList<>();
        for(Expr arg:expr.arguments())args.add(argument(arg,vars));
        return instantiate(name,args,hint).id();
    }
    private String argument(Expr arg,Map<String,String> vars){
        if(arg.arguments().isEmpty()){
            if(vars.containsKey(arg.name()))return vars.get(arg.name());
            if(arg.name().equals("void")||arg.name().equals("NONE")||arg.name().matches("[0-9]+"))return arg.name();
        }
        return resolve(arg,vars,null);
    }
    private String construct(Expr expr,Map<String,String> vars,String hint){
        String kind=expr.name();List<Expr> args=expr.arguments();
        int arity=Set.of("vector","array").contains(kind)?2:1;
        if(args.size()!=arity)throw blocked("Invalid frozen type constructor "+kind);
        String elementField=kind.equals("vector")?"lane_type":"element_type";
        Type selected=hint==null?null:type(hint);
        String elemHint=selected==null||!selected.kind().wire().equals(kind)||kind.equals("effect_token")?null:selected.field(elementField);
        Map<String,Object> definition;
        if(kind.equals("effect_token"))definition=Json.obj("effect_domain",vars.getOrDefault(args.get(0).name(),args.get(0).name()));
        else {
            String element=resolve(args.get(0),vars,elemHint);
            if(kind.equals("vector")||kind.equals("array")){
                String count=argument(args.get(1),vars);
                if(kind.equals("vector")&&!Set.of("2","4","8","16").contains(count))throw missing("Unadmitted vector lane count");
                if(kind.equals("array")&&!count.matches("0|[1-9][0-9]*"))throw missing("Invalid exact array count");
                definition=Json.obj(elementField,element,kind.equals("vector")?"lane_count":"length",count);
            }else definition=Json.obj(elementField,element);
        }
        if(selected==null){
            List<Type> candidates=graph.types().values().stream().filter(t->kind.equals(t.kind().wire())&&definition.equals(wire(t.definition()))).toList();
            if(candidates.size()!=1)throw blocked("Exact declared constructor occurrence ambiguous or unavailable "+kind);
            selected=candidates.get(0);
        }
        if(!selected.kind().wire().equals(kind)||!definition.equals(wire(selected.definition())))throw missing("Exact constructor definition differs "+kind);
        verifyAny(selected);return selected.id();
    }
    private void validateOpenClasses(List<String> arguments){
        List<Map<String,Object>> modes=Holder.REGISTRY.openedModes;
        if(arguments.size()!=modes.size())throw blocked("OpenedFile mode population differs");
        for(int i=0;i<modes.size();i++){
            Type type=type(arguments.get(i));Map<String,Object> mode=modes.get(i);Set<String> rights=Holder.REGISTRY.rightsByType.get(type.id());
            if(type.kind()!=TypeKind.CAPABILITY_HANDLE||!type.field("kind_id").equals("FILE")||rights==null
                    ||!rights.containsAll(strings(mode.get("minimum_file_rights")))||!strings(mode.get("maximum_file_rights")).containsAll(rights))
                throw missing("OpenedFile mode has wrong exact FILE rights class");
        }
    }

    private String member(Type t,String id){return componentId(t,id,false);}
    private String optionalMember(Type t,String id,String otherwise){
        return t.components().stream().filter(c->c.id().equals(id)).map(c->c.typeId()==null?otherwise:c.typeId()).findFirst().orElse(otherwise);
    }
    private Type vectorMember(Type t,String member){Type v=type(member(t,member));if(v.kind()!=TypeKind.VECTOR)throw missing("Expected vector helper member");return v;}
    private Type arrayMember(Type t,String member){Type a=type(member(t,member));if(a.kind()!=TypeKind.ARRAY)throw missing("Expected array helper member");return a;}
    private List<String> infer(Family f,Type t){
        if(f.parameters().isEmpty())return List.of();
        return switch(f.id()){
            case "Value"->List.of(member(t,"SOME"));
            case "FPFlagResult"->List.of(member(t,"value"));
            case "VectorFPFlags"->List.of(vectorMember(t,"invalid").field("lane_count"));
            case "VectorFPFlagResult"->{Type value=vectorMember(t,"value");yield List.of(value.elementTypeId(),value.field("lane_count"));}
            case "DynamicPopResult"->List.of(member(t,"value"));
            case "ErrorResult"->List.of(optionalMember(t,"OK","void"),member(t,"ERROR"));
            case "AtomicCASResult"->List.of(member(t,"old"));
            case "Continuation"->{Type token=type(member(t,"AVAILABLE"));if(token.kind()!=TypeKind.EFFECT_TOKEN)throw missing("Expected exact effect token");yield List.of(token.field("effect_domain"));}
            case "KnownEffectError"->List.of(member(t,"error"));
            case "PartialEffect"->List.of(member(t,"observed"),member(type(member(t,"error")),"SOME"));
            case "EffectValue"->{
                String result=optionalMember(t,"COMPLETED","void"),e=member(type(member(t,"KNOWN_ERROR")),"error");
                String partial=optionalMember(t,"PARTIAL","NONE");
                yield List.of(result,e,partial.equals("NONE")?"NONE":member(type(partial),"observed"));
            }
            case "EffectOutcome"->{
                Type value=type(member(t,"outcome")),continuation=type(member(t,"continuation"));
                List<String> args=new ArrayList<>(infer(Holder.REGISTRY.families.get("EffectValue"),value));
                args.addAll(infer(Holder.REGISTRY.families.get("Continuation"),continuation));yield args;
            }
            case "ActorTerminalValue"->List.of(optionalMember(t,"RETURNED","void"));
            case "JoinOutcome","AwaitOutcome"->List.of(optionalMember(type(member(t,f.id().equals("JoinOutcome")?"JOINED":"READY")),"RETURNED","void"));
            case "CleanupOutcomeTyped"->List.of(optionalMember(t,"RETURN_ERROR","NONE"),optionalMember(t,"EXCEPTION","NONE"));
            case "VectorLoadPartial"->{
                Type active=vectorMember(t,"active"),observed=arrayMember(t,"observed_values");
                yield List.of(member(type(observed.elementTypeId()),"SOME"),active.field("lane_count"));
            }
            case "VectorStorePartial"->List.of(vectorMember(t,"active").field("lane_count"));
            case "CapabilityHandle"->List.of(t.field("kind_id"),t.field("rights_class"));
            case "OpenedFile"->List.of(member(t,"OPEN_EXISTING_R"),member(t,"OPEN_EXISTING_W"),member(t,"OPEN_EXISTING_RW"),member(t,"CREATE_NEW_RW"),member(t,"APPEND_EXISTING"),member(t,"TRUNCATE_EXISTING_W"));
            default->throw blocked("No exact inverse nominal helper family "+f.id());
        };
    }
    private void verifyAny(Type type){
        checkpoint.check();
        if(!type.id().startsWith("r8.h.")||proved.containsKey(type.id()))return;
        Concrete concrete=Holder.REGISTRY.concretes.get(type.id());
        if(concrete!=null){instantiate(concrete.family(),concrete.arguments(),type.id());return;}
        Family selected=null;List<String> args=null;
        for(Family family:Holder.REGISTRY.families.values()){
            if(!type.kind().wire().equals(family.kind()))continue;
            List<String> possible;
            try{possible=infer(family,type);}catch(AicException absentPattern){if(!"E_TYPE".equals(absentPattern.code()))throw absentPattern;continue;}
            if(!helperId(family.id(),possible).equals(type.id()))continue;
            if(selected!=null)throw missing("Ambiguous nominal helper identity "+type.id());
            selected=family;args=possible;
        }
        if(selected==null)throw missing("Reserved helper TypeId lacks exact adopted family proof "+type.id());
        instantiate(selected.id(),args,type.id());
    }

    /** All declared reserved helper aliases must be independently established, including unused declarations. */
    void finish(){
        for(Type t:graph.types().values()){checkpoint.check();verifyAny(t);}
        for(Type t:graph.pendingHelperTypes())if(!proved.containsKey(t.id()))throw missing("Unproved nominal helper declaration "+t.id());
    }
    Map<String,List<String>> provenHelpers(){return Map.copyOf(proved);}

    private static String baseKind(String name){int paren=name.indexOf('(');return paren<0?name:name.substring(0,paren);}
    private Type requireKind(Type t,String kind){
        if(t==null||!t.kind().wire().equals(kind))throw missing("Selected result requires "+kind+" TypeDecl");return t;
    }
    private static Type match(Type declared,Type expected){
        if(declared==null&&expected==null)return null;
        if(declared==null||expected==null||!declared.id().equals(expected.id()))throw missing("Exact opcode result TypeId/absence differs");
        return expected;
    }
    private static Map<String,List<Type>> operandTypes(R8OpcodeValidator.BoundNode bound,Map<String,ValueDef> defs){
        Map<String,List<Type>> result=new LinkedHashMap<>();
        List<Map<String,Object>> roles=objects(bound.row().get("operand_validation"));
        Node node=bound.node();
        for(int i=0;i<roles.size();i++){
            Map<String,Object> role=roles.get(i);String name=string(role,"role"),source=string(role,"source");
            // Some structural roles refer to declarations, not Values.
            Value v=node.operands().get(i);List<Value> slots;
            Map<String,Object> cardinality=Json.object(role.get("cardinality"));
            slots=switch(string(cardinality,"kind")){
                case "ONE"->{if(source.equals("EXPLICIT_VALUE_UNION")){Value chosen=option(v);yield chosen==null?List.of():List.of(chosen);}yield List.of(v);}case "LIST"->seq(v);case "OPTION"->{Value chosen=option(v);yield chosen==null?List.of():List.of(chosen);}
                default->throw blocked("Unknown normalized operand cardinality");
            };
            List<Type> resolved=new ArrayList<>();
            for(Value raw:slots){
                Value actual=R8SymbolCodec.content(raw);
                if(!(actual instanceof RecordValue ref)||ref.field("kind")==null||ref.field("id")==null||!"VALUE".equals(text(ref,"kind")))continue;
                ValueDef def=defs.get(text(ref,"id"));if(def==null)throw missing("Unresolved actual operand type");resolved.add(def.type());
            }
            result.put(name,List.copyOf(resolved));
        }
        return result;
    }
    private Context context(Function function,ConstantGraph constant,R8OpcodeValidator.BoundNode bound){
        return context(graph,function,constant,bound);
    }
    static Context context(Graph graph,Function function,ConstantGraph constant,R8OpcodeValidator.BoundNode bound){
        Node node=bound.node();Map<String,ValueDef> defs=function!=null?function.values():constant!=null?constant.values():Map.of();
        Map<String,Object> attrs=node.attributes()==null?Map.of():Json.object(wire(node.attributes()));
        return new Context(graph,function,constant,bound,attrs,operandTypes(bound,defs));
    }
    private static Type one(Context c,String role){
        List<Type> types=c.operandTypes().get(role);if(types==null||types.size()!=1)throw missing("Unresolved singular operand type "+role);return types.get(0);
    }
    private static Type first(Context c){
        return c.operandTypes().values().stream().flatMap(List::stream).findFirst().orElseThrow(()->missing("No exact value operand type"));
    }
    private Type element(Type container){return type(container.elementTypeId());}
    private static Type boundType(Context c,String variable){
        Type type=c.node().types().get(variable);if(type==null)throw missing("Unresolved exact type variable "+variable);return type;
    }
    private static String identity(Object v){
        if(v instanceof String str)return str;
        Map<String,Object> actual=Json.object(v);Object id=actual.get("id");if(id instanceof String s)return s;
        if("SOME".equals(actual.get("kind")))return identity(actual.get("value"));
        if(actual.get("value") instanceof String s)return s;
        throw missing("Unresolved exact selected declaration identity");
    }
    private static String attrId(Context c,String attr){return identity(c.attributes().get(attr));}
    private Value role(Context c,String role){
        List<Map<String,Object>> roles=objects(c.node().row().get("operand_validation"));
        for(int i=0;i<roles.size();i++)if(role.equals(roles.get(i).get("role")))return c.node().node().operands().get(i);
        throw missing("Missing actual declaration operand "+role);
    }
    private String roleId(Context c,String role){return identity(wire(role(c,role)));}
    private Type resultOrAbsent(String id){return id==null||id.equals("void")?null:type(id);}
    private Type memberResult(Context c){
        Node n=c.node().node();Type container=one(c,"value");
        return switch(n.opId()){
            case "array.extract"->element(container);
            case "record.extract"->type(member(container,roleId(c,"field")));
            case "tuple.extract"->type(member(container,roleId(c,"position")));
            case "union.extract"->type(member(container,attrId(c,"member")));
            case "variant.extract"->{
                Map<String,Object> selected=Json.object(c.attributes().get("tag"));
                if(!container.field("tag_type").equals(selected.get("type")))throw missing("Variant selected tag TypeRef differs");
                String tag=string(selected,"value");Component alternative=container.components().stream()
                        .filter(a->a.tag()!=null&&a.tag().toString().equals(tag)).findFirst()
                        .orElseThrow(()->missing("Unknown variant alternative"));
                yield resultOrAbsent(alternative.typeId());
            }
            default->throw blocked("Unrecognized exact member binding "+n.opId());
        };
    }

    Type verify(Function function,R8OpcodeValidator.BoundNode node,R8NumericDomain.Binding numeric){
        return verify(context(function,null,node),numeric);
    }
    Type verify(ConstantGraph constant,R8OpcodeValidator.BoundNode node,R8NumericDomain.Binding numeric){
        return verify(context(null,constant,node),numeric);
    }
    void verifyDeclaration(String op){
        Map<String,Object> row=rule(op);String kind=string(row,"op");
        if(!Set.of("declaration_no_ssa_result","declaration_or_lifecycle_metadata_no_ssa_result").contains(kind))throw blocked("Actual declaration result rule differs "+op);
    }
    private static Map<String,Object> rule(String op){
        Map<String,Object> row=Holder.REGISTRY.opcodes.get(op);if(row==null)throw blocked("Unknown adopted result opcode "+op);
        return Json.object(row.get("result_binding"));
    }
    private Type verify(Context c,R8NumericDomain.Binding numeric){
        checkpoint.check();Node n=c.node().node();String op=n.opId();Type declared=n.resultType();
        Map<String,Object> binding=rule(op);
        if(!Objects.equals(binding,c.node().row().get("result_binding")))throw blocked("Actual D05 and D07 result binding differ "+op);
        if(numeric!=null&&(numeric.graph()!=graph||numeric.node()!=c.node()))throw missing("Numeric binding belongs to another operation");
        if(numeric!=null&&!numeric.memory()){
            if(numeric.flagged()){
                Type v=numeric.projectedType();boolean vector=op.startsWith("vector.")&&!op.startsWith("vector.reduce.");
                Type expected=vector?instantiate("VectorFPFlagResult",List.of(v.elementTypeId(),v.field("lane_count"))):instantiate("FPFlagResult",List.of(v.id()));
                if(vector&&!member(expected,"value").equals(v.id()))throw missing("FP vector projection has another nominal vector TypeId");
                return match(declared,expected);
            }
            return match(declared,numeric.projectedType());
        }
        String operation=binding.get("op") instanceof String text?text:"helper";Type expected=switch(operation){
            case "no_ssa_result","declaration_no_ssa_result","declaration_or_lifecycle_metadata_no_ssa_result"->null;
            case "exact_builtin_domain"->type(string(binding,"domain"));
            case "exact_builtin_kind"->requireKind(declared,string(binding,"kind"));
            case "existing_bound_type"->boundType(c,string(binding,"type_variable"));
            case "existing_token_type"->token(c);
            case "member","member_or_absent"->memberResult(c);
            case "declared_signature_result_or_absent"->signatureResult(c,binding);
            case "exact_declared_type"->declaredType(c);
            case "existing_kind_type"->existingKind(c,binding);
            case "declared_or_bound_type"->declaredAggregate(c,binding);
            case "exact_reference"->exactReference(c,binding);
            case "exact_unsigned_int"->unsignedPointer(c);
            case "const_expr_relocation"->boundaryResult(c,"const_expr_relocation",binding);
            case "declared_result_type"->boundaryResult(c,"declared_result_type",binding);
            case "vector_of","exact_fp_binding"->throw blocked("Actual DP06 typed numeric binding is required "+op);
            case "choose_by_attr"->allocation(c,binding);
            case "helper"->helper(c,binding);
            case "boundary_mode_dispatch"->vectorBoundary(c,binding,numeric);
            default->throw blocked("Unimplemented exact result dispatch "+operation);
        };
        Type accepted=match(declared,expected);if(accepted!=null)verifyAny(accepted);return accepted;
    }
    private Type token(Context c){
        return requireKind(one(c,"effect"),"effect_token");
    }
    private Type signatureResult(Context c,Map<String,Object> binding){
        String selector=string(binding,"source");String id=attrId(c,selector);Signature signature=graph.signatures().get(id);
        if(signature==null)throw missing("Exact operation signature absent");
        if(c.node().node().opId().equals("call.direct")){
            Signature target=R8ForeignBinding.internalSignature(graph,roleId(c,"function"));
            if(target==null||!target.id().equals(signature.id()))throw missing("Direct call signature differs from actual AIC declaration or import");
        }else{
            Type target=requireKind(one(c,"callee"),"function_ref");
            if(!target.field("signature").equals(signature.id())||!target.field("abi").equals(signature.abi()))throw missing("Indirect call signature/ABI differs");
        }
        return signature.resultType()==null||signature.resultType().isVoid()?null:signature.resultType();
    }
    private Type declaredType(Context c){
        Node n=c.node().node();
        return switch(n.opId()){
            case "param.bind"->{
                if(c.function()==null)throw missing("Parameter binding requires exact function");
                String id=attrId(c,"parameter_id");
                yield c.function().signature().parameters().stream().filter(p->p.id().equals(id)).map(ParamSpec::type).findFirst()
                        .orElseThrow(()->missing("Unknown exact signature parameter"));
            }
            case "variant.active"->type(one(c,"value").field("tag_type"));
            case "exception.landing_pad"->{
                Type expected=nonvoid(attrId(c,"handler_type"));
                yield match(expected,boundaryResult(c,"exception_payload",rule(n.opId())));
            }
            default->throw blocked("Unknown exact declared result source "+n.opId());
        };
    }
    private Type existingKind(Context c,Map<String,Object> binding){
        Node n=c.node().node();String kind=baseKind(string(binding,"constructor"));
        Type result=requireKind(n.resultType(),kind);
        switch(kind){
            case "array","dynamic_array"->{
                if(!result.elementTypeId().equals(boundType(c,"T").id()))throw missing("Exact container element result differs");
                if(kind.equals("array")){
                    BigInteger count=c.node().dimensions().get("N");
                    if(count==null||!new BigInteger(result.field("length")).equals(count))throw missing("Exact array length result differs");
                }
                if(n.opId().endsWith(".insert")||n.opId().endsWith(".push")||n.opId().endsWith(".set")||n.opId().endsWith(".resize"))
                    match(result,first(c));
                return result;
            }
            case "function_ref"->{
                String sig=attrId(c,"signature");Signature signature=graph.signatures().get(sig);
                String target=attrId(c,"function_id");Function function=graph.functions().get(target);Decl imported=graph.imports().get(target);
                Signature declared=function==null?(imported==null?null:imported.signature()):function.signature();
                if(signature==null||declared==null||!declared.id().equals(sig)||!result.field("signature").equals(sig)||!result.field("abi").equals(signature.abi())
                        ||!attrId(c,"abi").equals(signature.abi()))throw missing("Exact function-address result signature differs");
                return result;
            }
            case "reference","raw_ptr"->{return boundaryResult(c,"qualified_reference",binding);}
            default->throw blocked("Unknown explicit existing kind "+kind);
        }
    }
    private Type declaredAggregate(Context c,Map<String,Object> binding){
        Type t=requireKind(c.node().node().resultType(),string(binding,"kind"));
        Type exact=boundType(c,string(binding,"variable"));match(t,exact);
        if(c.node().node().opId().endsWith(".insert"))match(t,one(c,"value"));
        return t;
    }
    private Type exactReference(Context c,Map<String,Object> binding){
        if(c.node().node().opId().equals("ref.null")){
            Type t=requireKind(type(attrId(c,"type")),"reference");
            if(!bool(t.definition(),"nullable"))throw missing("ref.null requires exact nullable reference declaration");return t;
        }
        return boundaryResult(c,"borrowed_reference",binding);
    }
    private Type unsignedPointer(Context c){
        Map<String,Object> profile=Json.object(Json.parse(R8Product.current().exactRowAsset("DP13_FinalTargetProfileBindings.jsonl","target",graph.target().id)));
        String width=String.valueOf(Json.object(profile.get("data_model")).get("pointer_bits"));
        if(!Set.of("32","64").contains(width)||!width.equals(String.valueOf(c.attributes().get("width"))))throw missing("Exact target pointer width differs");
        return type("u"+width);
    }
    private BoundaryBinding boundary(Context c,String kind,Map<String,Object> rule){
        if(boundary==null)throw blocked("Actual "+kind+" result authority not established");
        BoundaryBinding resolved=boundary.resolve(c,kind,Collections.unmodifiableMap(new LinkedHashMap<>(rule)));
        if(resolved==null)throw blocked("Actual "+kind+" result proof unavailable");
        return resolved;
    }
    private Type boundaryResult(Context c,String kind,Map<String,Object> rule){
        BoundaryBinding binding=boundary(c,kind,rule);if(!binding.parameters().isEmpty())throw blocked("Unexpected result proof argument set");
        return resultOrAbsent(binding.typeId());
    }
    private Type allocation(Context c,Map<String,Object> rule){
        BoundaryBinding resolved=boundary(c,"allocation_reference",rule);
        if(!resolved.parameters().keySet().equals(Set.of("REFERENCE")))throw blocked("Allocation result proof does not bind exact reference");
        Type reference=requireKind(nonvoid(resolved.parameters().get("REFERENCE")),"reference");
        if(!reference.referentTypeId().equals(attrId(c,"type")))throw missing("Allocation result referent differs from actual requested TypeRef");
        String failure=Json.text(c.attributes().get("failure_mode"));
        Type expected=switch(failure){
            case "TRAP"->reference;
            case "RETURN_ERROR"->instantiate("ErrorResult",List.of(reference.id(),instantiate("AllocError",List.of()).id()));
            default->throw missing("Unknown allocation result mode");
        };
        return match(expected,resultOrAbsent(resolved.typeId()));
    }

    private Type helper(Context c,Map<String,Object> binding){
        String family=string(binding,"family");Node n=c.node().node();
        return switch(family){
            case "FPFlagResult","VectorFPFlagResult"->throw blocked("Actual DP06 flagged numeric binding required");
            case "DynamicPopResult"->{
                Type array=requireKind(one(c,"array"),"dynamic_array");
                Type result=instantiate(family,List.of(array.elementTypeId()));
                if(!member(result,"array").equals(array.id()))throw missing("Pop result must preserve exact nominal array TypeRef");
                yield result;
            }
            case "AtomicCASResult"->{
                Type ref=requireKind(one(c,"reference"),"reference");
                Type t=nonvoid(ref.referentTypeId());match(t,one(c,"expected"));match(t,one(c,"desired"));
                if(!attrId(c,"type").equals(t.id()))throw missing("CAS value differs from exact selected memory type");
                yield instantiate(family,List.of(t.id()));
            }
            case "CleanupEntryHandle"->instantiate(family,List.of());
            case "CleanupOutcomeTyped"->{
                BoundaryBinding r=boundary(c,family,binding);
                if(!r.parameters().keySet().equals(Set.of("E","X")))throw blocked("Exact cleanup signature payload binding incomplete");
                Type actual=instantiate(family,List.of(r.parameters().get("E"),r.parameters().get("X")));
                yield match(actual,resultOrAbsent(r.typeId()));
            }
            case "EffectOutcome"->effectOutcome(c,binding);
            default->throw blocked("Unknown exact opcode helper family "+family+" for "+n.opId());
        };
    }
    private Map<String,Object> serviceRule(Context c){
        String op=c.node().node().opId();String selected=op.equals("service.call")?roleId(c,"service_id"):op;
        List<Map<String,Object>> matches=R8Product.current().linesAsset("DP10_FinalServiceRegistry.jsonl").stream()
                .filter(row->op.equals(row.get("op_id"))&&(!op.equals("service.call")||selected.equals(row.get("service_id")))).toList();
        if(matches.size()!=1)throw blocked("Actual selected service registration unavailable "+selected);
        Map<String,Object> result=Holder.REGISTRY.services.get(selected);
        if(result==null&&op.equals("service.call"))result=Holder.REGISTRY.services.get("service.call");
        if(result==null)throw blocked("No adopted service result binding "+selected);
        Map<String,Object> exact=new LinkedHashMap<>(result);exact.put("actual_registered_service",matches.get(0));
        return Collections.unmodifiableMap(exact);
    }
    private Type effectOutcome(Context c,Map<String,Object> binding){
        String op=c.node().node().opId();Map<String,Object> rule=binding;
        if(binding.containsKey("binding_ref")||op.equals("os.process.info"))rule=serviceRule(c);
        Map<String,Object> declared=Json.object(rule.get("parameters"));
        BoundaryBinding r=boundary(c,"EffectOutcome",rule);
        if(!r.parameters().keySet().equals(Set.of("T","E","P","D")))throw blocked("EffectOutcome actual ordered argument proof incomplete");
        String domain=token(c).field("effect_domain");
        if(!domain.equals(r.parameters().get("D")))throw missing("Result continuation domain differs from exact input token");
        for(String parameter:List.of("T","E","P")){
            String expression=Json.text(declared.get(parameter)),actual=r.parameters().get(parameter);
            verifyServiceArgument(c,expression,actual);
        }
        Type result=instantiate("EffectOutcome",List.of(r.parameters().get("T"),r.parameters().get("E"),r.parameters().get("P"),domain));
        verifyContinuation(c,result);
        return match(result,resultOrAbsent(r.typeId()));
    }
    private void verifyContinuation(Context c,Type result){
        Type continuation=type(member(result,"continuation"));
        if(!member(continuation,"AVAILABLE").equals(token(c).id()))
            throw missing("Continuation must retain the exact input effect token TypeRef");
    }
    private void verifyServiceArgument(Context c,String expr,String actual){
        if(expr.equals("void")){if(!expr.equals(actual))throw missing("Service result must have exact absent value");return;}
        if(expr.startsWith("r8.h.")||Holder.REGISTRY.families.containsKey(expr)||Set.of("bool","bytes","string","u64","u8","i32","i64","u32").contains(expr)){
            String expected=resolve(expression(expr),Map.of(),null);if(!expected.equals(actual))throw missing("Registered service result payload TypeId differs");return;
        }
        if(expr.equals("T")){
            Type exact=c.node().types().get("T");if(exact==null&&c.attributes().containsKey("type"))exact=nonvoid(attrId(c,"type"));
            if(exact==null)throw blocked("Exact memory result TypeRef unresolved");
            if(!exact.id().equals(actual))throw missing("Memory effect value TypeRef differs");return;
        }
        if(expr.endsWith("<R>")&&Set.of("JoinOutcome<R>","AwaitOutcome<R>","ActorTerminalValue<R>").contains(expr)){
            List<Type> handles=c.operandTypes().values().stream().flatMap(List::stream).filter(t->t.kind()==TypeKind.TASK||t.kind()==TypeKind.THREAD).toList();
            if(handles.size()!=1)throw missing("Actual actor result handle unavailable");
            String r=handles.get(0).field("result_type");
            String expected=instantiate(expr.substring(0,expr.indexOf('<')),List.of(r)).id();
            if(!expected.equals(actual))throw missing("Exact actor result payload differs");return;
        }
        if(expr.startsWith("capability_handle<")){
            Type handle=requireKind(nonvoid(actual),"capability_handle");
            String kind=expr.substring("capability_handle<".length(),expr.indexOf(','));
            if(!kind.equals(handle.field("kind_id"))||!Holder.REGISTRY.rightsByType.containsKey(handle.id()))throw missing("Actual service handle nominal kind/rights differs");
            verifyAny(handle);return;
        }
        if(expr.startsWith("OpenedFile<")){
            Type open=nonvoid(actual);verifyAny(open);List<String> proof=proved.get(open.id());
            if(proof==null||!proof.get(0).equals("OpenedFile"))throw missing("File-open result lacks exact six-mode nominal family proof");return;
        }
        if(expr.startsWith("reference<")){requireKind(nonvoid(actual),"reference");return;}
        if(expr.equals("task<SIGNATURE_RESULT>")||expr.equals("thread<SIGNATURE_RESULT>")){
            Type handle=requireKind(nonvoid(actual),expr.substring(0,expr.indexOf('<')));
            if(c.attributes().containsKey("signature")&&!(c.attributes().get("signature") instanceof Map<?,?> m&&"NONE".equals(m.get("kind")))){
                Signature sig=graph.signatures().get(attrId(c,"signature"));
                if(sig!=null){
                    String expected=sig.resultType()==null?"void":sig.resultType().id();
                    if(!expected.equals(handle.field("result_type")))throw missing("Actor handle result signature differs");
                }
            }
            if(c.attributes().containsKey("handle_type")&&!(c.attributes().get("handle_type") instanceof Map<?,?> m&&"NONE".equals(m.get("kind")))
                    &&!handle.id().equals(attrId(c,"handle_type")))throw missing("Actual actor result differs from declared handle_type");
            return;
        }
        if(expr.equals("EXACT_TLS_SLOT_TYPE")){verifyAny(nonvoid(actual));return;}
        if(expr.startsWith("SIGNATURE_RESULT_OR_VOID")||expr.equals("SERVICE_SIGNATURE_RESULT_OR_VOID")){
            if(c.attributes().containsKey("signature")){
                Signature sig=graph.signatures().get(attrId(c,"signature"));
                if(sig!=null){String expected=sig.resultType()==null?"void":sig.resultType().id();if(!expected.equals(actual))throw missing("Declared service/foreign result signature differs");}
            }
            if(!actual.equals("void"))verifyAny(nonvoid(actual));return;
        }
        if(Set.of("DECLARED_PARTIAL_TYPE","SERVICE_PARTIAL_TYPE").contains(expr)){
            if(!actual.equals("NONE"))verifyAny(nonvoid(actual));return;
        }
        throw blocked("Unresolved exact service result expression "+expr);
    }
    private Type vectorBoundary(Context c,Map<String,Object> binding,R8NumericDomain.Binding numeric){
        if(numeric==null||!numeric.memory())throw blocked("Actual DP06 vector memory type binding required");
        String mode=Json.text(c.attributes().get("boundary_mode"));boolean load=c.node().node().opId().endsWith("load");
        Type v=requireKind(numeric.projectedType(),"vector");
        if(mode.equals("MANAGED"))return load?v:null;
        if(!mode.equals("EXTERNAL"))throw missing("Unadmitted vector memory boundary mode");
        Map<String,Object> selected=Json.object(binding.get("EXTERNAL"));BoundaryBinding r=boundary(c,"EffectOutcome",selected);
        if(!r.parameters().keySet().equals(Set.of("T","E","P","D")))throw blocked("Actual vector boundary result authority lacks full result tuple");
        String t=load?v.id():"void",e=instantiate("ForeignError",List.of()).id(),d=token(c).field("effect_domain");
        String p=load?instantiate("VectorLoadPartial",List.of(v.elementTypeId(),v.field("lane_count"))).id():instantiate("VectorStorePartial",List.of(v.field("lane_count"))).id();
        if(!r.parameters().equals(Map.of("T",t,"E",e,"P",p,"D",d)))throw missing("Vector boundary result exact payload or effect domain differs");
        Type expected=instantiate("EffectOutcome",List.of(t,e,p,d));verifyContinuation(c,expected);return match(expected,resultOrAbsent(r.typeId()));
    }
}
