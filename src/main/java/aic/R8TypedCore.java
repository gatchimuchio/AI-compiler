package aic;

import aic.R8SymbolCodec.*;
import aic.R8SymbolJson.Span;
import aic.R8SymbolJson.Checkpoint;
import java.math.BigInteger;
import java.util.Collections;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/** D05 resolved declaration/control graph. A complete validator issues the accepted receipt. */
final class R8TypedCore {
    private R8TypedCore(){}
    enum TypeKind {VOID,BOOL,INT,FLOAT,VECTOR,ARRAY,RECORD,TUPLE,UNION,VARIANT,BYTES,STRING,DYNAMIC_ARRAY,REFERENCE,RAW_PTR,FUNCTION_REF,TASK,THREAD,CAPABILITY_HANDLE,EFFECT_TOKEN;
        String wire(){return name().toLowerCase(java.util.Locale.ROOT);}
        static TypeKind from(String x){return valueOf(x.toUpperCase(java.util.Locale.ROOT));}
    }
    record Component(String id,String typeId,BigInteger tag){}
    enum NominalState {ORDINARY,EXACT_CONCRETE_HELPER,REQUIRES_FAMILY_BINDING}
    record Type(String id,TypeKind kind,RecordValue syntax,RecordValue definition,List<Component> components,boolean copyable,boolean movable,boolean comparable,boolean linear,NominalState nominalState){
        Type{components=List.copyOf(components);}
        String field(String name){return text(definition,name);}
        int width(){return Integer.parseInt(field(kind==TypeKind.FLOAT?"bits":"width"));}
        boolean signed(){return bool(definition,"signed");}
        boolean isVoid(){return kind==TypeKind.VOID;}
        String elementTypeId(){return field(kind==TypeKind.VECTOR?"lane_type":"element_type");}
        String referentTypeId(){return field("referent_type");}
    }
    record ParamSpec(String id,Type type,String passMode,RecordValue borrowPolicy,RecordValue syntax){}
    record Signature(String id,List<ParamSpec> parameters,Type resultType,String abi,String callingConvention,Set<String> effects,RecordValue syntax){
        Signature{parameters=List.copyOf(parameters);effects=Set.copyOf(effects);}
        List<Type> paramTypes(){return parameters.stream().map(ParamSpec::type).toList();}
    }
    enum DeclarationKind {CONSTANT,GLOBAL,IMPORT,EXPORT,DEPENDENCY}
    record Decl(String id,DeclarationKind kind,Type type,Signature signature,RecordValue syntax){}
    enum ValueKind {PARAMETER,PHI,INSTRUCTION}
    record ValueDef(String id,Type type,ValueKind kind,String blockId,int ordinal,RecordValue syntax){Span span(){return syntax.field("id").span();}}
    record Node(String id,String opId,Type resultType,RecordValue syntax,List<Value> operands,RecordValue attributes,String blockId,int ordinal,boolean terminator){
        Node{operands=List.copyOf(operands);}
        Span span(){return syntax.span();}boolean phi(){return opId.equals("phi");}
    }
    enum PayloadKind {NONE,NORMAL,EXCEPTION,RETURN_ERROR,ERROR_OUTCOME}
    record Edge(String id,String sourceBlock,String targetBlock,String role,PayloadKind payloadKind,Type payloadType,RecordValue syntax){}
    record Block(String id,List<Node> phis,List<Node> instructions,Node terminator,RecordValue syntax){Block{phis=List.copyOf(phis);instructions=List.copyOf(instructions);}}
    record Function(String id,Signature signature,String entry,Set<String> effects,Map<String,ValueDef> values,Map<String,Node> nodes,Map<String,Block> blocks,
                    Map<String,Edge> edges,Map<String,List<String>> predecessors,Map<String,List<String>> successors,R8CoreControl.Dominance dominance,RecordValue syntax){
        Function{effects=Set.copyOf(effects);values=ordered(values);nodes=ordered(nodes);blocks=ordered(blocks);edges=ordered(edges);predecessors=lists(predecessors);successors=lists(successors);}
        ValueDef value(String id){return values.get(id);}Node node(String id){return nodes.get(id);}
    }
    record ConstantGraph(String constantId,Map<String,Node> nodes,Map<String,ValueDef> values,List<String> topological,String resultNode){
        ConstantGraph{nodes=ordered(nodes);values=ordered(values);topological=List.copyOf(topological);}
    }
    record Graph(Decoded decoded,R8Product.Target target,RecordValue module,Map<String,Type> types,Map<String,Signature> signatures,Map<String,Function> functions,
                 Map<String,Decl> constants,Map<String,Decl> globals,Map<String,Decl> imports,Map<String,Decl> dependencies,Map<String,Decl> exports,Set<String> capabilities,
                 Map<String,ConstantGraph> constantNodes,List<String> constantOrder,List<String> initializerOrder){
        Graph{types=ordered(types);signatures=ordered(signatures);functions=ordered(functions);constants=ordered(constants);globals=ordered(globals);imports=ordered(imports);dependencies=ordered(dependencies);exports=ordered(exports);capabilities=Set.copyOf(capabilities);constantNodes=ordered(constantNodes);constantOrder=List.copyOf(constantOrder);initializerOrder=List.copyOf(initializerOrder);}
        String moduleId(){return text(module,"id");}Type type(String id){return types.get(id);}
        List<Type> pendingHelperTypes(){return types.values().stream().filter(t->t.nominalState()==NominalState.REQUIRES_FAMILY_BINDING).toList();}
    }
    static final class Fault extends RuntimeException {
        private final String code,reason,nodeId;private final Span span,prior;
        Fault(String code,String reason,String message,Span span,Span prior,String nodeId){super(message);this.code=code;this.reason=reason;this.span=span;this.prior=prior;this.nodeId=nodeId;}
        String code(){return code;}String reason(){return reason;}Span span(){return span;}Span prior(){return prior;}String nodeId(){return nodeId;}
    }
    static Fault error(String code,String reason,Value where,String message){return new Fault(code,reason,message,where.span(),null,null);}
    static Fault error(String code,String reason,Node node,Value where,String message){return new Fault(code,reason,message,where.span(),null,node.id());}
    static <T> Map<String,T> ordered(Map<String,T> m){return Collections.unmodifiableMap(new LinkedHashMap<>(m));}
    private static Map<String,List<String>> lists(Map<String,List<String>> m){Map<String,List<String>> out=new LinkedHashMap<>();m.forEach((k,v)->out.put(k,List.copyOf(v)));return ordered(out);}
    static RecordValue record(Value v){return (RecordValue)R8SymbolCodec.content(Objects.requireNonNull(v));}
    static List<Value> seq(Value v){return ((SequenceValue)R8SymbolCodec.content(Objects.requireNonNull(v))).values();}
    static String text(RecordValue v,String field){return R8SymbolCodec.string(Objects.requireNonNull(v.field(field)));}
    static String text(Value v){return R8SymbolCodec.string(v);}
    static boolean bool(RecordValue v,String field){return ((ScalarValue)R8SymbolCodec.content(v.field(field))).bool();}
    static List<RecordValue> records(RecordValue v,String field){return seq(v.field(field)).stream().map(R8TypedCore::record).toList();}
    static Set<String> set(RecordValue v,String field){return Set.copyOf(seq(v.field(field)).stream().map(R8TypedCore::text).toList());}
    static Value option(Value v){RecordValue o=record(v);return text(o,"kind").equals("NONE")?null:o.field("value");}
    static Type mustType(Map<String,Type> types,Value ref,boolean allowVoid){Type t=types.get(text(ref));if(t==null||!allowVoid&&t.isVoid())throw error("E_TYPE","UNKNOWN_OR_VOID_TYPE",ref,"Absent or inappropriate exact TypeId "+text(ref));return t;}
    static Graph build(Decoded decoded,R8Product.Target target,Checkpoint checkpoint){
        Objects.requireNonNull(decoded);Objects.requireNonNull(target);Objects.requireNonNull(checkpoint);checkpoint.check();
        RecordValue root=record(decoded.root()),module=record(root.field("module"));Map<String,Type> types=R8CoreTypes.build(module,checkpoint);
        Map<String,Signature> signatures=new LinkedHashMap<>(),functionSignatures=new LinkedHashMap<>();Map<String,RecordValue> functionSyntax=index(module,"functions","E_TYPE");
        Map<String,Decl> constants=declarations(module,"constants",DeclarationKind.CONSTANT,types),globals=declarations(module,"globals",DeclarationKind.GLOBAL,types);
        Map<String,Decl> dependencies=declarations(module,"dependencies",DeclarationKind.DEPENDENCY,types),exports=declarations(module,"exports",DeclarationKind.EXPORT,types);
        Map<String,Decl> imports=new LinkedHashMap<>();
        for(RecordValue f:functionSyntax.values()){
            checkpoint.check();Signature signature=signature(record(f.field("signature")),types,target,false);addSignature(signatures,signature);
            if(!text(f,"abi").equals(signature.abi()))throw error("E_ABI","FUNCTION_SIGNATURE_ABI",f.field("abi"),"Function ABI differs from exact signature ABI");
            functionSignatures.put(text(f,"id"),signature);
        }
        for(RecordValue i:index(module,"imports","E_TYPE").values()){
            checkpoint.check();String id=text(i,"id"),kind=text(i,"kind");RecordValue shape=record(i.field("signature"));
            if(!kind.equals(text(shape,"kind")))throw error("E_ABI","IMPORT_SIGNATURE_KIND",i,"Import kind differs from exact signature branch");
            Type type=kind.equals("DATA")?mustType(types,shape.field("type"),false):null;Signature signature=null;
            if(type==null){signature=signature(record(shape.field("signature")),types,target,kind.equals("SERVICE"));addSignature(signatures,signature);
                if(!text(i,"abi").equals(signature.abi()))throw error("E_ABI","IMPORT_SIGNATURE_ABI",i.field("abi"),"Import ABI differs from signature");}
            else if(!text(i,"abi").equals("DP09-ABI-"+target.id)&&!text(i,"abi").equals("DP09-PRIVATE-CALL"))throw error("E_ABI","IMPORT_ABI",i.field("abi"),"Data import ABI is not admitted for actual target");
            if(!dependencies.containsKey(text(i,"dependency_id")))throw error("E_TYPE","UNKNOWN_DEPENDENCY",i.field("dependency_id"),"Import dependency is absent");
            imports.put(id,new Decl(id,DeclarationKind.IMPORT,type,signature,i));
        }
        for(Type t:types.values())if(t.kind()==TypeKind.FUNCTION_REF){Signature s=signatures.get(t.field("signature"));if(s==null||!s.abi().equals(t.field("abi")))throw error("E_ABI","FUNCTION_REF_SIGNATURE",t.definition(),"Function reference lacks exact declared signature/ABI");}
        Set<String> caps=set(module,"capabilities");if(!R8Product.current().capabilities().keySet().containsAll(caps))throw error("E_CAPABILITY_UNSUPPORTED","UNKNOWN_CAPABILITY",module.field("capabilities"),"Unknown declared capability ID");
        Map<String,Function> functions=new LinkedHashMap<>();for(RecordValue f:functionSyntax.values()){
            checkpoint.check();Function built=R8CoreControl.build(f,text(module,"id"),functionSignatures.get(text(f,"id")),types,signatures,functionSignatures,imports,constants,globals,dependencies,checkpoint);functions.put(built.id(),built);
        }
        R8CoreControl.ConstantPopulation expressionGraph=R8CoreControl.buildConstants(constants,types,checkpoint);
        List<String> initOrder=lifecycleOrder(module,functions,dependencies,checkpoint);
        Graph graph=new Graph(decoded,target,module,types,signatures,functions,constants,globals,imports,dependencies,exports,caps,expressionGraph.graphs(),expressionGraph.order(),initOrder);
        validateDeclarations(graph,checkpoint);return graph;
    }
    static R8CoreFlow.FlowResult validateFlow(Graph graph,R8OpcodeValidator.BoundGraph bindings,Checkpoint checkpoint){return R8CoreFlow.validate(graph,bindings,checkpoint);}
    static Map<String,RecordValue> index(RecordValue parent,String field,String code){Map<String,RecordValue> out=new LinkedHashMap<>();for(RecordValue r:records(parent,field)){
        String id=text(r,"id");RecordValue prior=out.putIfAbsent(id,r);if(prior!=null)throw new Fault(code,"DUPLICATE_ID","Duplicate declared identity "+id,r.field("id").span(),prior.field("id").span(),null);
    }return out;}
    private static Map<String,Decl> declarations(RecordValue module,String field,DeclarationKind kind,Map<String,Type> types){
        Map<String,Decl> out=new LinkedHashMap<>();for(var e:index(module,field,"E_TYPE").entrySet()){
            RecordValue syntax=e.getValue();Type t=kind==DeclarationKind.CONSTANT||kind==DeclarationKind.GLOBAL?mustType(types,syntax.field("type"),false):null;
            out.put(e.getKey(),new Decl(e.getKey(),kind,t,null,syntax));
        }return out;
    }
    private static Signature signature(RecordValue s,Map<String,Type> types,R8Product.Target target,boolean service){
        String abi=text(s,"abi"),convention=text(s,"calling_convention");boolean legal=service?abi.equals("AIC.service.logical.1")&&convention.equals("SERVICE_DISPATCH"):
                (abi.equals("DP09-PRIVATE-CALL")||abi.equals("DP09-ABI-"+target.id))&&abi.equals(convention);
        if(!legal)throw error("E_ABI","DECLARED_ABI",s.field("abi"),"Exact signature ABI/calling convention is incompatible with target or declaration role");
        List<ParamSpec> params=new ArrayList<>();for(RecordValue p:index(s,"params","E_TYPE").values()){
            Type t=mustType(types,p.field("type"),false);String mode=text(p,"pass_mode");RecordValue borrow=record(p.field("borrow_policy"));String policy=text(borrow,"kind");
            if(mode.equals("COPY")&&!t.copyable()||mode.equals("MOVE")&&!t.movable())throw error("E_MEMORY","PARAMETER_TRANSFER",p,"Declared pass mode violates type lifecycle");
            if(Set.of("COPY","MOVE").contains(mode)&&!policy.equals("NONE")||mode.equals("BORROW")&&!Set.of("READ","WRITE").contains(policy)||mode.equals("SHARE_SYNC")&&!policy.equals("SYNC"))throw error("E_ABI","BORROW_POLICY",borrow,"Declared borrow policy differs from pass mode");
            params.add(new ParamSpec(text(p,"id"),t,mode,borrow,p));
        }
        Value result=option(s.field("result_type"));Type resultType=result==null?null:mustType(types,result,false);
        RecordValue unwind=record(s.field("unwind_policy"));RecordValue delivery=record(unwind.field("invoke_error_payload"));String kind=text(delivery,"kind");
        if(kind.equals("RETURN_ERROR")||kind.equals("TYPED_EXCEPTION"))mustType(types,delivery.field("payload_type"),false);
        if(kind.equals("TAGGED_OUTCOME")){Type carrier=mustType(types,delivery.field("carrier_variant_type"),false);if(carrier.kind()!=TypeKind.VARIANT)throw error("E_TYPE","UNWIND_CARRIER_TYPE",delivery,"Unwind error carrier must be exact variant");for(RecordValue c:records(delivery,"cases"))mustType(types,c.field("payload_type"),false);}
        for(Value type:seq(unwind.field("escaping_exception_types")))mustType(types,type,false);
        RecordValue retError=record(unwind.field("return_error"));if(!text(retError,"kind").equals("NONE")){
            Type variant=mustType(types,retError.field("result_variant_type"),false),payload=mustType(types,retError.field("payload_type"),false);
            if(variant.kind()!=TypeKind.VARIANT||resultType==null||!resultType.id().equals(variant.id()))throw error("E_TYPE","RETURN_ERROR_VARIANT",retError,"Typed return error must use the exact declared result variant");
            Type tag=types.get(variant.field("tag_type"));BigInteger errorTag=R8CoreTypes.integerFor(retError.field("error_tag"),tag.width(),tag.signed());
            if(variant.components().stream().noneMatch(c->errorTag.equals(c.tag())&&payload.id().equals(c.typeId())))throw error("E_TYPE","RETURN_ERROR_PAYLOAD",retError,"Declared error tag and payload do not resolve to an exact alternative");
        }
        RecordValue variadic=record(s.field("variadic_policy"));if(!text(variadic,"kind").equals("FIXED")){
            if(variadic.field("extra_types")!=null)for(Value ref:seq(variadic.field("extra_types")))mustType(types,ref,false);
            RecordValue binding=record(variadic.field("callee_binding"));if(!text(binding,"kind").equals("IMPORT_ONLY")){
                mustType(types,binding.field("pack_type"),false);Type elem=mustType(types,binding.field("element_variant_type"),false);if(elem.kind()!=TypeKind.VARIANT)throw error("E_TYPE","VARIADIC_PACK",binding,"Variadic element carrier must be a declared variant");
            }
        }
        return new Signature(text(s,"id"),params,resultType,abi,convention,set(s,"effects"),s);
    }
    private static void addSignature(Map<String,Signature> signatures,Signature s){Signature prior=signatures.putIfAbsent(s.id(),s);if(prior!=null)throw new Fault("E_TYPE","DUPLICATE_SIGNATURE_ID","Duplicate exact SignatureId "+s.id(),s.syntax().field("id").span(),prior.syntax().field("id").span(),null);}
    private static void validateDeclarations(Graph graph,Checkpoint checkpoint){
        for(Decl c:graph.constants().values()){
            checkpoint.check();RecordValue value=record(c.syntax().field("value"));String kind=text(value,"kind");
            if(kind.equals("LITERAL"))R8CoreTypes.validateLiteral(c.type(),record(value.field("literal")),graph.types(),checkpoint);
            else if(kind.equals("SYMBOL_ADDRESS"))validateRelocation(graph,c.type(),record(value.field("relocation")));
        }
        for(Decl g:graph.globals().values()){
            checkpoint.check();RecordValue syntax=g.syntax(),init=record(syntax.field("initializer"));String storage=text(syntax,"storage"),kind=text(init,"kind");R8CoreTypes.alignment(syntax.field("alignment"));
            if(storage.equals("RODATA")&&!text(syntax,"mutability").equals("immutable")||storage.equals("BSS")&&!kind.equals("ZERO"))throw error("E_TYPE","GLOBAL_STORAGE_INITIALIZER",syntax,"Global storage, mutability, or initializer conflicts");
            switch(kind){
                case "CONSTANT"->{Decl c=graph.constants().get(text(init,"constant_id"));if(c==null||!c.type().id().equals(g.type().id()))throw error("E_TYPE","GLOBAL_INITIALIZER_TYPE",init,"Global constant initializer has absent or different TypeId");}
                case "SYMBOL_ADDRESS"->validateRelocation(graph,g.type(),record(init.field("relocation")));
                case "RUNTIME_INITIALIZER"->{if(!graph.functions().containsKey(text(init,"function_id")))throw error("E_TYPE","UNKNOWN_INITIALIZER_FUNCTION",init,"Global initializer function is absent");}
                default->{ }
            }
        }
        Set<String> names=new HashSet<>();for(Decl export:graph.exports().values()){
            checkpoint.check();RecordValue syntax=export.syntax();resolveSymbol(graph,record(syntax.field("symbol")));if(!names.add(text(syntax,"name")))throw error("E_ABI","DUPLICATE_EXPORT_NAME",syntax.field("name"),"Duplicate exact external export name");
        }
        Set<String> entrypoints=new HashSet<>();for(Value raw:seq(graph.module().field("entrypoints"))){RecordValue ref=record(raw);String id=text(ref,"id");if(!graph.functions().containsKey(id)||!entrypoints.add(id))throw error("E_TYPE","INVALID_ENTRYPOINT",ref,"Entrypoint is absent or duplicated");}
        RecordValue metadata=record(graph.module().field("metadata"));Set<String> globalBindings=new HashSet<>();for(RecordValue binding:records(metadata,"global_bindings")){
            String id=text(binding,"global_id");if(!graph.globals().containsKey(id)||!globalBindings.add(id))throw error("E_TYPE","GLOBAL_BINDING_ID",binding,"Global binding is absent or duplicated");
        }
        for(RecordValue annotation:index(metadata,"annotations","E_TYPE").values()){checkpoint.check();validateAnnotation(graph,record(annotation.field("subject")));}
    }
    private static void validateRelocation(Graph graph,Type type,RecordValue relocation){
        Type declared=mustType(graph.types(),relocation.field("type"),false);if(!declared.id().equals(type.id()))throw error("E_TYPE","RELOCATION_TYPE",relocation,"Symbol address relocation TypeId differs from declaration");
        resolveSymbol(graph,record(relocation.field("symbol")));R8CoreTypes.integerFor(relocation.field("addend"),64,true);
    }
    private static void resolveSymbol(Graph graph,RecordValue ref){String kind=text(ref,"kind"),id=text(ref,"id");boolean exists=switch(kind){case "GLOBAL"->graph.globals().containsKey(id);case "FUNCTION"->graph.functions().containsKey(id);case "IMPORT"->graph.imports().containsKey(id);default->false;};if(!exists)throw error("E_TYPE","UNRESOLVED_SYMBOL",ref,"Unresolved exact "+kind+" symbol "+id);}
    private static List<String> lifecycleOrder(RecordValue module,Map<String,Function> functions,Map<String,Decl> dependencies,Checkpoint checkpoint){
        RecordValue metadata=record(module.field("metadata"));Map<String,RecordValue> init=index(metadata,"initializers","E_TYPE"),fini=index(metadata,"finalizers","E_TYPE");Map<String,Set<String>> ordering=new LinkedHashMap<>();
        for(var item:init.entrySet()){
            checkpoint.check();RecordValue r=item.getValue();validateLifecycleEntry(r,functions);Set<String> after=new LinkedHashSet<>();
            for(RecordValue relation:records(r,"after")){String kind=text(relation,"kind"),id=text(relation,"id");if(kind.equals("INITIALIZER")){if(!init.containsKey(id))throw error("E_TYPE","UNKNOWN_INITIALIZER",relation,"Initializer dependency is absent");after.add(id);}
                else if(!dependencies.containsKey(id))throw error("E_TYPE","UNKNOWN_DEPENDENCY",relation,"Initializer dependency is absent");}
            ordering.put(item.getKey(),after);
        }
        for(RecordValue r:fini.values()){checkpoint.check();validateLifecycleEntry(r,functions);if(!init.containsKey(text(r,"initializer_id")))throw error("E_TYPE","UNKNOWN_INITIALIZER",r.field("initializer_id"),"Finalizer has no exact initializer relation");}
        return R8CoreControl.topological(ordering,metadata,"INITIALIZER_CYCLE",checkpoint);
    }
    private static void validateLifecycleEntry(RecordValue syntax,Map<String,Function> functions){
        Function function=functions.get(text(syntax,"function_id"));if(function==null)throw error("E_TYPE","UNKNOWN_LIFECYCLE_FUNCTION",syntax,"Lifecycle function is absent");
        RecordValue signature=record(syntax.field("signature_ref")),effects=record(syntax.field("effect_plan"));
        if(!text(signature,"id").equals(function.signature().id())||!text(record(effects.field("signature_ref")),"id").equals(function.signature().id())||!text(record(effects.field("initializer_or_finalizer_ref")),"id").equals(text(syntax,"id")))throw error("E_ABI","LIFECYCLE_SIGNATURE_ID",syntax,"Lifecycle entry, signature and effect plan identities differ");
        Set<String> declared=set(record(effects.field("effect_set")),"effect_kinds");if(!declared.containsAll(function.effects()))throw error("E_TYPE","LIFECYCLE_EFFECT_SET",effects,"Lifecycle declared effect plan omits actual function effect upper bound");
    }
    private static void validateAnnotation(Graph graph,RecordValue ref){
        String kind=text(ref,"entity_kind"),id=text(ref,"id");Value functionRef=option(ref.field("function_id")),blockRef=option(ref.field("block_id"));String functionId=functionRef==null?null:text(functionRef),blockId=blockRef==null?null:text(blockRef);
        Function function=functionId==null?null:graph.functions().get(functionId);boolean top=functionId==null&&blockId==null,exists;
        switch(kind){
            case "MODULE"->exists=top&&id.equals(graph.moduleId());case "TYPE"->exists=top&&graph.types().containsKey(id);case "CONSTANT"->exists=top&&graph.constants().containsKey(id);
            case "GLOBAL"->exists=top&&graph.globals().containsKey(id);case "IMPORT"->exists=top&&graph.imports().containsKey(id);case "EXPORT"->exists=top&&graph.exports().containsKey(id);case "DEPENDENCY"->exists=top&&graph.dependencies().containsKey(id);
            case "FUNCTION"->exists=graph.functions().containsKey(id)&&blockId==null&&(functionId==null||functionId.equals(id));
            case "PARAMETER"->exists=function!=null&&blockId==null&&function.values().containsKey(id)&&function.values().get(id).kind()==ValueKind.PARAMETER;
            case "BLOCK"->exists=function!=null&&function.blocks().containsKey(id)&&(blockId==null||blockId.equals(id));
            case "PHI","INSTRUCTION","TERMINATOR"->{Node node=function==null?null:function.nodes().get(id);exists=node!=null&&node.blockId().equals(blockId)&&(kind.equals("PHI")?node.phi():kind.equals("TERMINATOR")?node.terminator():!node.phi()&&!node.terminator());}
            case "EDGE"->{Edge edge=function==null?null:function.edges().get(id);exists=edge!=null&&(blockId==null||blockId.equals(edge.sourceBlock()));}
            default->exists=false;
        }if(!exists)throw error("E_TYPE","ANNOTATION_ENTITY",ref,"Metadata annotation does not resolve exact scoped entity identity");
    }
}
