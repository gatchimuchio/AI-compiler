package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8OpcodeValidator.BoundConstant;
import aic.R8OpcodeValidator.BoundGraph;
import aic.R8OpcodeValidator.BoundNode;
import aic.R8SymbolCodec.*;
import aic.R8SymbolJson.Checkpoint;
import aic.R8SymbolJson.Span;
import aic.R8TypedCore.*;
import static aic.R8TypedCore.*;
import java.math.BigInteger;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/** Actual pure constant evaluation and typed initial storage/relocation plans. */
final class R8ConstantData {
    private R8ConstantData(){}
    private static final String SCHEMA="DP07_FinalLayoutArtifacts.r2.schema.json";
    enum Status {PASS,REJECTED,FAIL,TIMEOUT,BLOCKED,UNKNOWN}
    record Observation(String nodeId,String opcode,Type type,R8LogicalValue.Value value){
        Observation{if((type==null)!=(value==null))throw new IllegalArgumentException("Actual constant-node result shape differs");}
    }
    record Failure(String code,String reason,String message,String nodeId,Span span,String trapKind,int lane){}
    record Evaluation(Decl declaration,List<String> dependencies,List<Observation> nodes,Status status,R8LogicalValue.Value value,Failure failure){
        Evaluation{dependencies=List.copyOf(dependencies);nodes=List.copyOf(nodes);if((status==Status.PASS)!=(value!=null)||status==Status.PASS&&failure!=null||status!=Status.PASS&&failure==null)throw new IllegalArgumentException("Invalid actual constant evaluation outcome");}
    }
    static final class ConstantPool {
        private final Graph graph;private final Map<String,Evaluation> attempted;private final Status status;
        private ConstantPool(Graph graph,Map<String,Evaluation> attempted,Status status){this.graph=graph;this.attempted=ordered(attempted);this.status=status;}
        Graph graph(){return graph;}Map<String,Evaluation> attempted(){return attempted;}Status status(){return status;}
        R8LogicalValue.Value value(String id){Evaluation e=attempted.get(id);if(e==null||e.status()!=Status.PASS)throw new AicException("E_TYPE","Constant is absent or its evaluation did not succeed: "+id);return e.value();}
        void requireComplete(){
            if(status==Status.PASS){if(!attempted.keySet().equals(graph.constants().keySet()))throw new IllegalStateException("Pure constant ledger population differs");return;}
            Failure f=attempted.values().stream().filter(e->e.status()!=Status.PASS).findFirst().orElseThrow().failure();
            throw new R8TypedCore.Fault(f.code(),f.reason(),f.message(),f.span(),null,f.nodeId());
        }
    }
    private record Site(String constantId,String nodeId){}
    static ConstantPool evaluate(Graph graph,BoundGraph bound,List<R8NumericDomain.Binding> numericBindings,R8LogicalLayout.Layouts layouts,R8Budget budget,Checkpoint checkpoint){
        Objects.requireNonNull(graph);Objects.requireNonNull(bound);Objects.requireNonNull(layouts);Objects.requireNonNull(budget);Objects.requireNonNull(checkpoint);
        if(bound.graph()!=graph)throw new AicException("E_ARTIFACT_CONFLICT","Constant evaluation graph differs from actual bound graph");
        Map<String,BoundConstant> expressions=new LinkedHashMap<>();for(BoundConstant c:bound.constants())if(expressions.putIfAbsent(c.constant().constantId(),c)!=null||graph.constantNodes().get(c.constant().constantId())!=c.constant())throw new AicException("E_ARTIFACT_CONFLICT","Constant binding aliases actual expression identity");
        if(!expressions.keySet().equals(graph.constantNodes().keySet()))throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Missing actual constant expression bindings");
        Map<Site,R8NumericDomain.Binding> numeric=new LinkedHashMap<>();for(R8NumericDomain.Binding binding:numericBindings){
            if(binding.constant()==null)continue;Site site=new Site(binding.constant(),binding.node().node().id());ConstantGraph c=graph.constantNodes().get(site.constantId());
            if(c==null||c.nodes().get(site.nodeId())!=binding.node().node()||binding.graph()!=graph||numeric.putIfAbsent(site,binding)!=null)throw new AicException("E_ARTIFACT_CONFLICT","Numeric binding aliases actual constant node");
        }
        Set<String> pure=pureOps();Map<String,Evaluation> attempted=new LinkedHashMap<>();long maximumValueBytes=Math.min(budget.profile().cap("compile_peak_memory"),budget.profile().cap("artifact_bytes"));
        for(String id:graph.constantOrder()){
            Decl c=graph.constants().get(id);BoundConstant expression=expressions.get(id);Evaluation evaluation=evaluateConstant(graph,c,expression,numeric,layouts,attempted,pure,maximumValueBytes,checkpoint);
            attempted.put(id,evaluation);if(evaluation.status()!=Status.PASS)return new ConstantPool(graph,attempted,evaluation.status());
        }return new ConstantPool(graph,attempted,Status.PASS);
    }
    private static Set<String> pureOps(){
        R8CodecRegistry registry=R8CodecRegistry.current();R8CodecRegistry.Union pure=(R8CodecRegistry.Union)registry.definition("PureConstantNode");Set<String> ids=new LinkedHashSet<>();
        for(R8CodecRegistry.Descriptor alt:pure.alternatives()){String id=registry.resolve(alt).id();if(!id.startsWith("Op_"))throw new AicException("E_PROFILE_UNKNOWN","Pure expression row lacks exact opcode descriptor");ids.add(id.substring(3));}
        if(ids.size()!=220)throw new AicException("E_PROFILE_UNKNOWN","Frozen pure expression population differs");return Set.copyOf(ids);
    }
    private static Evaluation evaluateConstant(Graph graph,Decl declaration,BoundConstant expression,Map<Site,R8NumericDomain.Binding> numeric,R8LogicalLayout.Layouts layouts,
                                               Map<String,Evaluation> attempted,Set<String> pure,long maxBytes,Checkpoint checkpoint){
        List<Observation> observations=new ArrayList<>();Set<String> dependencies=new LinkedHashSet<>();Node current=null;R8LogicalValue.Value value;
        try{
            checkpoint.check();preAdmit(declaration.type(),layouts,maxBytes,declaration.syntax());RecordValue body=record(declaration.syntax().field("value"));String kind=text(body,"kind");
            if(kind.equals("LITERAL"))value=literal(graph,declaration.type(),record(body.field("literal")),maxBytes,checkpoint);
            else if(kind.equals("SYMBOL_ADDRESS"))value=symbolic(graph,declaration.type(),record(body.field("relocation")));
            else{
                if(expression==null)throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual pure constant graph is unavailable");
                ConstantGraph cg=expression.constant();Map<String,BoundNode> bindings=new LinkedHashMap<>();for(BoundNode b:expression.nodes()){
                    Node node=b.node();if(cg.nodes().get(node.id())!=node||bindings.putIfAbsent(node.id(),b)!=null)throw new AicException("E_ARTIFACT_CONFLICT","Constant node binding identity differs");
                }if(!bindings.keySet().equals(cg.nodes().keySet()))throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Missing actual constant node bindings");
                for(Node node:cg.nodes().values())collectConstantRefs(node,dependencies);
                Map<String,R8LogicalValue.Value> values=new LinkedHashMap<>();for(String nodeId:cg.topological()){
                    checkpoint.check();current=cg.nodes().get(nodeId);if(!pure.contains(current.opId()))throw error("E_TYPE","IMPURE_CONSTANT_NODE",current,current.syntax(),"Operation is outside exact pure constant expression population");
                    preAdmit(current.resultType(),layouts,maxBytes,current.syntax());R8LogicalValue.Value result=evaluateNode(graph,cg,current,numeric.get(new Site(declaration.id(),nodeId)),layouts,attempted,values,maxBytes,checkpoint);
                    if((result==null)!=(current.resultType()==null)||result!=null&&!result.type().id().equals(current.resultType().id()))throw error("E_TYPE","CONSTANT_NODE_RESULT",current,current.syntax(),"Actual constant operation result TypeId/presence differs");
                    if(result!=null)values.put(nodeId,result);observations.add(new Observation(nodeId,current.opId(),current.resultType(),result));
                }value=values.get(cg.resultNode());
            }
            if(value==null||!value.type().id().equals(declaration.type().id()))throw error("E_TYPE","CONSTANT_RESULT_TYPE",declaration.syntax(),"Exact constant declaration result is missing or differs");
            return new Evaluation(declaration,List.copyOf(dependencies),observations,Status.PASS,value,null);
        }catch(R8NumericValue.Trap trap){Failure f=failure(declaration,current,"E_TYPE","STATIC_CONSTANT_TRAP",trap.getMessage(),trap.kind(),trap.lane());return new Evaluation(declaration,List.copyOf(dependencies),observations,Status.REJECTED,null,f);}
        catch(R8TypedCore.Fault fault){Failure fallback=failure(declaration,current,fault.code(),fault.reason(),fault.getMessage(),null,-1);Failure f=new Failure(fault.code(),fault.reason(),fault.getMessage(),fault.nodeId()==null?fallback.nodeId():fault.nodeId(),fault.span()==null?fallback.span():fault.span(),null,-1);return new Evaluation(declaration,List.copyOf(dependencies),observations,status(fault.code()),null,f);}
        catch(AicException fault){Failure f=failure(declaration,current,fault.code(),"CONSTANT_EVALUATION",fault.getMessage(),null,-1);return new Evaluation(declaration,List.copyOf(dependencies),observations,status(fault.code()),null,f);}
    }
    private static Failure failure(Decl declaration,Node node,String code,String reason,String message,String trap,int lane){
        return new Failure(code,reason,trap==null?message:"Static constant trap "+trap+(lane>=0?" at lane "+lane:"")+": "+message,node==null?declaration.id():node.id(),node==null?declaration.syntax().span():node.span(),trap,lane);
    }
    private static Status status(String code){return switch(code){case "E_DEADLINE","E_TIMEOUT"->Status.TIMEOUT;case "E_ENFORCEMENT_UNAVAILABLE","E_PROFILE_UNKNOWN","E_ARTIFACT_MISSING"->Status.BLOCKED;case "E_TYPE","E_SCHEMA","E_DOMINANCE","E_MEMORY","E_ABI","E_CAPABILITY_UNSUPPORTED","E_PERMISSION"->Status.REJECTED;case "E_LIMIT"->Status.FAIL;default->Status.UNKNOWN;};}
    private static void collectConstantRefs(Node n,Set<String> dependencies){if(n.opId().equals("const.value"))dependencies.add(text(record(n.operands().get(0)),"id"));}
    private static void preAdmit(Type type,R8LogicalLayout.Layouts layouts,long maxBytes,Value source){
        if(type==null)return;R8LogicalLayout.Layout layout=layouts.get(type.id());if(layout.storage()==R8LogicalLayout.Storage.UNSIZED||layout.storage()==R8LogicalLayout.Storage.SSA_ONLY)throw error("E_TYPE","PURE_CONSTANT_STORAGE",source,"Pure constant cannot create an unsized or protected SSA-only runtime value");
        if(layout.size().compareTo(BigInteger.valueOf(maxBytes))>0)throw error("E_LIMIT","CONSTANT_VALUE_BYTES",source,"Actual constant declared logical extent exceeds admitted compile/artifact bounds");
    }
    private static R8LogicalValue.Value prior(Map<String,R8LogicalValue.Value> values,String id,Node node){R8LogicalValue.Value value=values.get(id);if(value==null)throw error("E_DOMINANCE","CONSTANT_VALUE_NOT_AVAILABLE",node,node.syntax(),"Pure expression value is absent from actual preceding observations: "+id);return value;}
    private static R8LogicalValue.Value selectConstant(List<R8LogicalValue.Value> values,Node node){
        if(values.size()!=3||!(values.get(0) instanceof R8LogicalValue.Numeric condition)||!(condition.value() instanceof R8NumericValue.Scalar scalar)||!scalar.type().id().equals("bool"))throw error("E_TYPE","CONSTANT_SELECT_CONDITION",node,node.syntax(),"Generic constant select requires exact bool and two existing typed values");
        if(!values.get(1).type().id().equals(node.resultType().id())||!values.get(2).type().id().equals(node.resultType().id())||!node.resultType().copyable())throw error("E_TYPE","CONSTANT_SELECT_TYPE",node,node.syntax(),"Constant select requires exact copyable TypeId");return scalar.booleanValue()?values.get(1):values.get(2);
    }
    private static R8LogicalValue.Value evaluateNode(Graph graph,ConstantGraph constant,Node node,R8NumericDomain.Binding binding,R8LogicalLayout.Layouts layouts,
                                                    Map<String,Evaluation> attempted,Map<String,R8LogicalValue.Value> values,long maxBytes,Checkpoint checkpoint){
        String op=node.opId();if(op.equals("const.value")){
            String id=text(record(node.operands().get(0)),"id");Evaluation actual=attempted.get(id);if(actual==null||actual.status()!=Status.PASS)throw error("E_TYPE","CONSTANT_DEPENDENCY_UNAVAILABLE",node,node.syntax(),"Declared constant dependency is absent or not actually evaluated");return actual.value();
        }
        if(op.startsWith("layout."))return queryLayout(graph,node,layouts);
        if(R8NumericDomain.supports(op)){
            if(binding==null||binding.graph()!=graph||!constant.constantId().equals(binding.constant())||binding.node().node()!=node)throw error("E_ENFORCEMENT_UNAVAILABLE","NUMERIC_CONSTANT_BINDING",node,node.syntax(),"Actual numeric constant binding unavailable");
            List<R8LogicalValue.Value> actual=new ArrayList<>();for(R8NumericDomain.Operand operand:binding.operands())for(String id:operand.valueIds())actual.add(prior(values,id,node));
            if(binding.memory())throw error("E_TYPE","IMPURE_CONSTANT_MEMORY",node,node.syntax(),"Memory operation in pure constant expression");
            if(binding.genericSelect())return selectConstant(actual,node);
            List<R8NumericValue.Value> numbers=new ArrayList<>();for(R8LogicalValue.Value operand:actual){if(!(operand instanceof R8LogicalValue.Numeric number))throw error("E_TYPE","NONNUMERIC_CONSTANT_OPERAND",node,node.syntax(),"Numeric operation received nonnumeric logical value");numbers.add(number.value());}
            return R8LogicalValue.fromNumericResult(graph,node.resultType(),R8NumericDomain.evaluate(binding,numbers,checkpoint),checkpoint);
        }
        if(binding!=null)throw error("E_TYPE","UNRELATED_NUMERIC_BINDING",node,node.syntax(),"Nonnumeric pure operation carries unrelated binding");
        if(node.attributes().field("transfer")!=null&&!text(node.attributes(),"transfer").equals("COPY"))throw error("E_TYPE","PURE_CONSTANT_TRANSFER",node,node.syntax(),"Pure constant extraction permits COPY only");
        List<Object> operands=new ArrayList<>();for(Value raw:node.operands())flattenOperand(raw,node,values,operands);
        return R8AggregateMath.evaluate(graph,op,operands,node.resultType(),Json.object(named(node.attributes())),maxBytes,checkpoint);
    }
    private static void flattenOperand(Value raw,Node node,Map<String,R8LogicalValue.Value> values,List<Object> out){
        Value v=R8SymbolCodec.content(raw);if(v instanceof SequenceValue list){for(Value item:list.values())flattenOperand(item,node,values,out);return;}
        if(v instanceof RecordValue ref){
            switch(ref.definition()){
                case "Ref_VALUE"->{out.add(prior(values,text(ref,"id"),node));return;}
                case "Ref_FIELD"->{out.add(new R8AggregateMath.Selector(R8AggregateMath.SelectorKind.FIELD,text(ref,"id")));return;}
                case "Ref_POSITION"->{out.add(new R8AggregateMath.Selector(R8AggregateMath.SelectorKind.POSITION,text(ref,"id")));return;}
                default->{if(ref.field("kind")!=null){String kind=text(ref,"kind");if(kind.equals("NONE")){out.add(R8AggregateMath.Absent.INSTANCE);return;}if(kind.equals("SOME")){flattenOperand(ref.field("value"),node,values,out);return;}}}
            }
        }throw error("E_TYPE","CONSTANT_OPERAND_ROLE",node,raw,"Pure aggregate operand is outside exact typed value/selector/option roles");
    }
    private static Object named(Value raw){Value v=R8SymbolCodec.content(raw);if(v instanceof ScalarValue s)return s.kind()==ScalarKind.BOOLEAN?s.bool():s.text();if(v instanceof SequenceValue seq)return seq.values().stream().map(R8ConstantData::named).toList();
        if(v instanceof RecordValue r){Map<String,Object> out=new LinkedHashMap<>();for(FieldValue f:r.fields())out.put(f.name(),named(f.value()));return out;}throw new IllegalStateException("Unreachable syntax value");}
    static R8LogicalValue.Value queryLayout(Graph graph,Node node,R8LogicalLayout.Layouts layouts){
        BigInteger result=R8LogicalLayout.query(layouts,node.opId(),node.attributes());
        if(node.resultType()==null||!node.resultType().id().equals("u64")||result.signum()<0||result.bitLength()>64)throw error("E_TYPE","LAYOUT_QUERY_RESULT",node,node.syntax(),"Layout query result must be exact u64");
        return R8LogicalValue.numeric(graph,node.resultType(),R8NumericValue.Scalar.fromInteger(R8NumericValue.ScalarType.of("u64"),result));
    }
    static R8LogicalValue.Value literal(Graph graph,Type type,RecordValue literal,long maxBytes,Checkpoint checkpoint){
        checkpoint.check();String kind=text(literal,"kind");Value raw=literal.field("value");
        return switch(type.kind()){
            case BOOL,INT,FLOAT->R8LogicalValue.numeric(graph,type,literalScalar(type,literal));
            case VECTOR->{
                if(!kind.equals("VECTOR"))throw error("E_TYPE","CONSTANT_LITERAL_KIND",literal,"Expected vector literal for exact TypeId");Type lane=graph.types().get(type.elementTypeId());List<R8NumericValue.Scalar> lanes=new ArrayList<>();
                for(Value item:seq(raw)){checkpoint.check();lanes.add(literalScalar(lane,record(item)));}
                R8NumericValue.VectorType spec=(R8NumericValue.VectorType)R8NumericValue.type(graph,type);yield R8LogicalValue.numeric(graph,type,new R8NumericValue.Vector(spec,lanes));
            }
            case ARRAY,RECORD,TUPLE->{
                if(!kind.equals(type.kind().name()))throw error("E_TYPE","CONSTANT_LITERAL_KIND",literal,"Aggregate literal differs from exact ordered TypeId");List<R8LogicalValue.Value> values=new ArrayList<>();List<Value> items=seq(raw);
                if(type.kind()!=TypeKind.ARRAY&&items.size()!=type.components().size())throw error("E_TYPE","CONSTANT_LITERAL_SHAPE",literal,"Aggregate literal component count differs");
                for(int i=0;i<items.size();i++){checkpoint.check();Type child=graph.types().get(type.kind()==TypeKind.ARRAY?type.elementTypeId():type.components().get(i).typeId());values.add(literal(graph,child,record(items.get(i)),maxBytes,checkpoint));}
                yield R8LogicalValue.sequence(graph,type,values);
            }
            case UNION,VARIANT->literalTagged(graph,type,literal,maxBytes,checkpoint);
            case BYTES,STRING->literalBytes(type,literal,maxBytes,checkpoint);
            default->throw error("E_TYPE","CONSTANT_LITERAL_KIND",literal,"Type does not admit a pure literal value");
        };
    }
    private static R8NumericValue.Scalar literalScalar(Type type,RecordValue literal){
        R8NumericValue.ScalarType spec=R8NumericValue.ScalarType.of(type.id());String kind=text(literal,"kind");Value value=literal.field("value");
        if(type.kind()==TypeKind.BOOL&&kind.equals("BOOL"))return R8NumericValue.Scalar.bool(((ScalarValue)R8SymbolCodec.content(value)).bool());
        if(type.kind()==TypeKind.INT&&kind.equals("INT"))return R8NumericValue.Scalar.fromInteger(spec,R8CoreTypes.integerFor(value,type.width(),type.signed()));
        if(type.kind()==TypeKind.FLOAT&&kind.equals("F"+type.width()))return R8NumericValue.Scalar.bits(spec,new BigInteger(text(value),16));
        throw error("E_TYPE","CONSTANT_SCALAR_LITERAL",literal,"Scalar literal kind differs from exact TypeId");
    }
    private static R8LogicalValue.Value literalTagged(Graph graph,Type type,RecordValue literal,long maxBytes,Checkpoint checkpoint){
        if(!text(literal,"kind").equals(type.kind().name()))throw error("E_TYPE","CONSTANT_LITERAL_KIND",literal,"Tagged literal differs from exact declared TypeId");RecordValue active=record(literal.field("value"));
        if(type.kind()==TypeKind.UNION){String id=text(active,"member");Component component=type.components().stream().filter(c->c.id().equals(id)).findFirst().orElseThrow(()->error("E_TYPE","CONSTANT_UNION_MEMBER",active,"Unknown exact active member"));
            return R8LogicalValue.union(graph,type,id,literal(graph,graph.types().get(component.typeId()),record(active.field("payload")),maxBytes,checkpoint));}
        Type tagType=graph.types().get(type.field("tag_type"));BigInteger tag=R8CoreTypes.integerFor(active.field("tag"),tagType.width(),tagType.signed());
        Component component=type.components().stream().filter(c->tag.equals(c.tag())).findFirst().orElseThrow(()->error("E_TYPE","CONSTANT_VARIANT_TAG",active,"Unknown exact active tag"));Value payload=option(active.field("payload"));
        if((component.typeId()==null)!=(payload==null))throw error("E_TYPE","CONSTANT_VARIANT_PAYLOAD",active,"Variant payload presence differs from declaration");
        return R8LogicalValue.variant(graph,type,tag,payload==null?null:literal(graph,graph.types().get(component.typeId()),record(payload),maxBytes,checkpoint));
    }
    private static R8LogicalValue.Value literalBytes(Type type,RecordValue literal,long maxBytes,Checkpoint checkpoint){
        boolean string=type.kind()==TypeKind.STRING;if(!text(literal,"kind").equals(type.kind().name()))throw error("E_TYPE","CONSTANT_LITERAL_KIND",literal,"Byte/string literal TypeId differs");
        RecordValue blob=record(literal.field("value"));String extent=string?"byte_length":"length",encoded=string?"utf8_base64":"base64";BigInteger length=R8CoreTypes.unsigned(blob.field(extent),64);
        if(length.compareTo(BigInteger.valueOf(maxBytes))>0||length.compareTo(BigInteger.valueOf(Integer.MAX_VALUE))>0)throw error("E_LIMIT","CONSTANT_LITERAL_BYTES",blob,"Constant byte backing exceeds admitted bounds");checkpoint.check();
        byte[] decoded=Base64.getDecoder().decode(text(blob,encoded));if(!length.equals(BigInteger.valueOf(decoded.length)))throw error("E_TYPE","CONSTANT_LITERAL_BYTES",blob,"Actual decoded bytes differ from explicit length");
        return string?R8LogicalValue.text(type,decoded,checkpoint):R8LogicalValue.bytes(type,decoded);
    }
    private static R8LogicalValue.SymbolicAddress symbolic(Graph graph,Type type,RecordValue address){
        if(!type.id().equals(text(address,"type"))||!Set.of(TypeKind.REFERENCE,TypeKind.FUNCTION_REF,TypeKind.RAW_PTR).contains(type.kind()))throw error("E_TYPE","SYMBOL_ADDRESS_TYPE",address,"SymbolAddress requires exact declared address-bearing TypeId");
        RecordValue ref=record(address.field("symbol"));String kind=text(ref,"kind"),id=text(ref,"id");BigInteger addend=R8CoreTypes.integerFor(address.field("addend"),64,true);
        Decl imported=kind.equals("IMPORT")?graph.imports().get(id):null;Function function=kind.equals("FUNCTION")?graph.functions().get(id):null;Decl global=kind.equals("GLOBAL")?graph.globals().get(id):null;
        if(imported==null&&function==null&&global==null||imported!=null&&text(imported.syntax(),"kind").equals("SERVICE"))throw error("E_TYPE","SYMBOL_ADDRESS_TARGET",address,"SymbolAddress target is absent or has no ordinary native symbol");
        Signature signature=function!=null?function.signature():imported==null?null:imported.signature();
        if(type.kind()==TypeKind.FUNCTION_REF&&(signature==null||!signature.id().equals(type.field("signature"))||!signature.abi().equals(type.field("abi"))||addend.signum()!=0))throw error("E_ABI","TYPED_FUNCTION_ADDRESS",address,"Typed function address must resolve exact code signature and zero addend");
        if(type.kind()==TypeKind.REFERENCE&&(signature!=null||!type.field("ownership").equals("NONOWNING")))throw error("E_TYPE","REGISTERED_SYMBOL_REFERENCE",address,"Symbolic data reference cannot mint a code reference or ownership lease");
        return new R8LogicalValue.SymbolicAddress(type,graph.moduleId(),R8LogicalValue.SymbolKind.valueOf(kind),id,addend);
    }
    static Map<String,ContentRef> retainEvaluations(ConstantPool pool,R8EvidenceStore store,ContentRef sourceRef,Map<String,Object> semanticProfile,
                                                    Map<String,Object> targetProfile,ContentRef resourceLedger,R8Budget.Profile profile,String prefix,Checkpoint checkpoint){
        store.verifyPresent(sourceRef);store.verifyPresent(resourceLedger);Map<String,ContentRef> refs=new LinkedHashMap<>();int ordinal=0;
        for(Evaluation e:pool.attempted().values()){
            checkpoint.check();WireBudget wireBudget=new WireBudget(profile.cap("per_file_bytes"),Math.toIntExact(profile.cap("parse_depth")));List<Map<String,Object>> nodes=new ArrayList<>();for(Observation n:e.nodes()){
                checkpoint.check();nodes.add(n.value()==null?Json.obj("node_id",n.nodeId(),"op_id",n.opcode(),"result_state","NO_RESULT"):
                        Json.obj("node_id",n.nodeId(),"type_id",n.type().id(),"op_id",n.opcode(),"value",constantWire(n.value(),wireBudget,checkpoint)));
            }
            List<Object> dependencies=new ArrayList<>();for(String id:e.dependencies()){
                ContentRef ref=refs.get(id);if(ref==null)throw new AicException("E_ARTIFACT_CONFLICT","Actual constant dependency evaluation artifact unavailable: "+id);store.verifyPresent(ref);dependencies.add(ref.wire());
            }
            List<Map<String,Object>> diagnostics=e.failure()==null?List.of():List.of(diagnostic(e.failure(),sourceRef,semanticProfile).wire());
            Map<String,Object> body=Json.obj("schema","AIC.R8.ConstantEvaluation/2","constant_id",e.declaration().id(),"type_id",e.declaration().type().id(),"source_ref",sourceRef.wire(),
                    "semantic_profile",semanticProfile,"target_profile",targetProfile,"dependency_refs",dependencies,"resource_ledger",resourceLedger.wire(),"nodes",nodes,"status",e.status().name(),
                    "result",optionWire(e.value()==null?null:constantWire(e.value(),wireBudget,checkpoint)),"diagnostics",diagnostics);
            ContentRef ref=store.putJson(prefix+"-constant-"+ordinal++,SCHEMA,"ConstantEvaluation",body);refs.put(e.declaration().id(),ref);
        }return ordered(refs);
    }
    private static R8StageJournal.Diagnostic diagnostic(Failure f,ContentRef source,Map<String,Object> profile){
        Map<String,Object> sourceSpan=R8StageJournal.known(Json.obj("source_ref",source.wire(),"start_byte",Integer.toString(f.span().startByte()),"end_byte",Integer.toString(f.span().endByte())));
        return new R8StageJournal.Diagnostic(f.code(),f.reason(),R8Product.Stage.PARSE_VALIDATE,R8StageJournal.Severity.ERROR,sourceSpan,
                R8StageJournal.known(f.nodeId()),R8StageJournal.known(Json.text(profile.get("id"))),R8StageJournal.unknown("Constant declaration must complete its exact pure transition"),
                f.trapKind()==null?R8StageJournal.unknown("Actual typed trap not observed"):R8StageJournal.known(f.trapKind()+(f.lane()>=0?" lane="+f.lane():"")),
                R8StageJournal.na("No native operation"),f.message(),source,R8StageJournal.Effects.NO_EFFECT,R8StageJournal.unknown("Actual constant declaration correction or separate admission required"));
    }
    private static Map<String,Object> optionWire(Object value){return value==null?Json.obj("kind","NONE"):Json.obj("kind","SOME","value",value);}
    private static Map<String,Object> addressWire(R8LogicalValue.SymbolicAddress value){return Json.obj("symbol",Json.obj("kind",value.symbolKind().name(),"id",value.symbolId()),"addend",value.addend().toString(),"type",value.type().id());}
    private static final class WireBudget {
        private long remaining;final int maximumDepth;WireBudget(long maximum,int maximumDepth){remaining=maximum;this.maximumDepth=maximumDepth;}
        void reserveBase64(int bytes){long encoded=Math.multiplyExact((bytes+2L)/3,4);if(encoded>remaining)throw new AicException("E_LIMIT","Constant evidence base64 alone exceeds admitted file bytes");remaining-=encoded;}
    }
    private static Map<String,Object> constantWire(R8LogicalValue.Value value,WireBudget budget,Checkpoint checkpoint){
        return constantWire(value,budget,checkpoint,1);
    }
    private static Map<String,Object> constantWire(R8LogicalValue.Value value,WireBudget budget,Checkpoint checkpoint,int depth){
        if(depth>budget.maximumDepth)throw new AicException("E_LIMIT","Constant evidence value nesting exceeds admitted parse depth");
        checkpoint.check();if(value instanceof R8LogicalValue.SymbolicAddress address)return Json.obj("kind","SYMBOL_ADDRESS","value",addressWire(address));
        if(value instanceof R8LogicalValue.Numeric number)return Json.obj("kind","LITERAL","value",numericLiteral(number.value(),checkpoint));
        if(value instanceof R8LogicalValue.Bytes bytes){budget.reserveBase64(bytes.byteLength());return Json.obj("kind","LITERAL","value",Json.obj("kind","BYTES","value",Json.obj("length",Integer.toString(bytes.byteLength()),"base64",Base64.getEncoder().encodeToString(bytes.bytes()))));}
        if(value instanceof R8LogicalValue.Text text){budget.reserveBase64(text.byteLength());return Json.obj("kind","LITERAL","value",Json.obj("kind","STRING","value",Json.obj("byte_length",Integer.toString(text.byteLength()),"utf8_base64",Base64.getEncoder().encodeToString(text.bytes()))));}
        if(value instanceof R8LogicalValue.Sequence sequence){List<Object> children=new ArrayList<>();for(R8LogicalValue.Value child:sequence.values())children.add(constantWire(child,budget,checkpoint,depth+1));return Json.obj("kind","SEQUENCE","values",children);}
        if(value instanceof R8LogicalValue.Union union)return Json.obj("kind","UNION","member_id",union.member(),"value",constantWire(union.payload(),budget,checkpoint,depth+1));
        if(value instanceof R8LogicalValue.Variant variant)return Json.obj("kind","VARIANT","tag",Json.obj("type",variant.type().field("tag_type"),"value",variant.tag().toString()),"payload",optionWire(variant.payload()==null?null:constantWire(variant.payload(),budget,checkpoint,depth+1)));
        throw new AicException("E_TYPE","Pure constant evidence cannot contain actual runtime protected identity or arbitrary pointer bits");
    }
    private static Map<String,Object> numericLiteral(R8NumericValue.Value number,Checkpoint checkpoint){
        if(number instanceof R8NumericValue.Vector vector){List<Object> lanes=new ArrayList<>();for(R8NumericValue.Scalar scalar:vector.lanes()){checkpoint.check();lanes.add(numericLiteral(scalar,checkpoint));}return Json.obj("kind","VECTOR","value",lanes);}
        R8NumericValue.Scalar scalar=(R8NumericValue.Scalar)number;return switch(scalar.type().kind()){
            case BOOL->Json.obj("kind","BOOL","value",scalar.booleanValue());case INT->Json.obj("kind","INT","value",scalar.integerValue().toString());
            case FLOAT->{String bits=scalar.unsigned().toString(16);yield Json.obj("kind","F"+scalar.type().width(),"value","0".repeat(scalar.type().width()/4-bits.length())+bits);}
        };
    }
    enum Initialization {TYPED_ZERO,CONSTANT_BYTES,PHYSICAL_RELOCATION,PROTECTED_DESCRIPTOR_FIXUP,RUNTIME_INITIALIZER}
    enum PathKind {FIELD,POSITION,INDEX,MEMBER,ALTERNATIVE}
    record PathStep(PathKind kind,String id,BigInteger index){
        PathStep{if((kind==PathKind.INDEX)!=(index!=null))throw new IllegalArgumentException("Static storage path shape differs");if(index!=null&&(index.signum()<0||index.bitLength()>64)||index==null&&(id==null||id.isBlank()))throw new IllegalArgumentException("Invalid storage path component");}
        Map<String,Object> wire(){return switch(kind){case FIELD->Json.obj("kind","FIELD","field_id",id);case POSITION->Json.obj("kind","POSITION","position_id",id);case INDEX->Json.obj("kind","INDEX","index",index.toString());case MEMBER->Json.obj("kind","MEMBER","member_id",id);case ALTERNATIVE->Json.obj("kind","ALTERNATIVE","alternative_id",id);};}
    }
    record Relocation(BigInteger offset,int width,R8LogicalValue.SymbolicAddress address){}
    enum FixupKind {IMMUTABLE_BYTES_VIEW,IMMUTABLE_STRING_VIEW,REGISTERED_REGION_REFERENCE,TYPED_FUNCTION_ID,NULL_OR_EMPTY}
    record Fixup(BigInteger offset,List<PathStep> path,Type type,FixupKind kind,R8LogicalValue.Value backing,R8LogicalValue.SymbolicAddress address){Fixup{path=List.copyOf(path);}}
    record ActiveMember(BigInteger offset,List<PathStep> path,Type type,String memberId){ActiveMember{path=List.copyOf(path);}}
    static final class GlobalImage {
        private final Decl global;private final R8LogicalLayout.Layout layout;private final BigInteger alignment;
        private final String storage,mutability,runtimeInitializer;private final Initialization initialization;private final byte[] backing;
        private final List<Relocation> relocations;private final List<Fixup> fixups;private final List<ActiveMember> activeMembers;
        private GlobalImage(Decl global,R8LogicalLayout.Layout layout,BigInteger alignment,String storage,String mutability,String runtimeInitializer,Initialization initialization,
                            byte[] backing,List<Relocation> relocations,List<Fixup> fixups,List<ActiveMember> activeMembers){
            this.global=global;this.layout=layout;this.alignment=alignment;this.storage=storage;this.mutability=mutability;this.runtimeInitializer=runtimeInitializer;this.initialization=initialization;this.backing=backing;
            this.relocations=List.copyOf(relocations);this.fixups=List.copyOf(fixups);this.activeMembers=List.copyOf(activeMembers);
        }
        Decl global(){return global;}R8LogicalLayout.Layout layout(){return layout;}BigInteger alignment(){return alignment;}String storage(){return storage;}String mutability(){return mutability;}
        String runtimeInitializer(){return runtimeInitializer;}Initialization initialization(){return initialization;}byte[] backing(){return backing==null?null:backing.clone();}boolean hasBacking(){return backing!=null;}
        List<Relocation> relocations(){return relocations;}List<Fixup> fixups(){return fixups;}List<ActiveMember> activeMembers(){return activeMembers;}
        boolean needsTrustedInitialization(){return runtimeInitializer!=null||!fixups.isEmpty()||!activeMembers.isEmpty()||!relocations.isEmpty();}
    }
    static final class StaticPlan {
        private final Graph graph;private final List<GlobalImage> globals;private final long physicalBytes;
        private StaticPlan(Graph graph,List<GlobalImage> globals,long physicalBytes){this.graph=graph;this.globals=List.copyOf(globals);this.physicalBytes=physicalBytes;}
        Graph graph(){return graph;}List<GlobalImage> globals(){return globals;}long physicalBytes(){return physicalBytes;}
    }
    private static final class PlannedBytes {
        final long perArtifact,compileMemory;long remaining,physical,imageBytes,metadataLowerBound;
        final long metadataCap;
        PlannedBytes(R8Budget budget){perArtifact=budget.profile().cap("artifact_bytes");compileMemory=budget.profile().cap("compile_peak_memory");remaining=budget.remaining("total_artifact_bytes");metadataCap=budget.profile().cap("per_file_bytes");}
        int reserve(BigInteger bytes,boolean materializeImage){
            if(bytes.signum()<0||bytes.compareTo(BigInteger.valueOf(Math.min(Math.min(perArtifact,remaining),Integer.MAX_VALUE)))>0)throw new AicException("E_LIMIT","Static physical backing exceeds remaining admitted artifact bytes");
            long amount=bytes.longValueExact();if(amount>compileMemory-imageBytes)throw new AicException("E_LIMIT","Static backing template exceeds admitted compiler memory extent");
            if(materializeImage)imageBytes=Math.addExact(imageBytes,amount);
            physical=Math.addExact(physical,amount);remaining-=amount;return Math.toIntExact(amount);
        }
        void metadataMinimum(BigInteger bytes){if(bytes.signum()<0||bytes.compareTo(BigInteger.valueOf(metadataCap-metadataLowerBound))>0)throw new AicException("E_LIMIT","Required static initialization evidence exceeds admitted metadata bytes");metadataLowerBound=Math.addExact(metadataLowerBound,bytes.longValueExact());}
    }
    static StaticPlan planStatic(Graph graph,ConstantPool pool,R8LogicalLayout.Layouts layouts,R8Budget budget,Checkpoint checkpoint){
        Objects.requireNonNull(pool);if(pool.graph()!=graph||layouts.graph()!=graph)throw new AicException("E_ARTIFACT_CONFLICT","Static data sources differ from actual typed graph");pool.requireComplete();
        PlannedBytes admitted=new PlannedBytes(budget);List<GlobalImage> globals=new ArrayList<>();Map<String,ZeroInfo> zeros=new LinkedHashMap<>();
        for(Decl global:graph.globals().values()){
            checkpoint.check();Type type=global.type();R8LogicalLayout.Layout layout=layouts.get(type.id());
            if(layout.storage()==R8LogicalLayout.Storage.UNSIZED||layout.storage()==R8LogicalLayout.Storage.SSA_ONLY)throw error("E_TYPE","GLOBAL_STORAGE_TYPE",global.syntax(),"Global requires actual storable exact TypeId");
            RecordValue syntax=global.syntax(),init=record(syntax.field("initializer"));String storage=text(syntax,"storage"),mutability=text(syntax,"mutability"),kind=text(init,"kind");
            BigInteger alignment=R8CoreTypes.unsigned(syntax.field("alignment"),64);if(alignment.signum()==0||alignment.bitCount()!=1||alignment.compareTo(layout.alignment())<0)throw error("E_TYPE","GLOBAL_ALIGNMENT",syntax.field("alignment"),"Global alignment is below or incompatible with exact logical alignment");
            if(storage.equals("RODATA")&&!mutability.equals("immutable")||storage.equals("BSS")&&!kind.equals("ZERO"))throw error("E_TYPE","GLOBAL_STORAGE_INITIALIZER",syntax,"Global storage/mutability/initializer conflict");
            boolean runtime=kind.equals("RUNTIME_INITIALIZER"),materialized=!storage.equals("BSS")&&!runtime;byte[] image=null;
            if(materialized){int size=admitted.reserve(layout.size(),true);checkpoint.check();image=new byte[size];}
            ImageBuilder writer=new ImageBuilder(graph,layouts,admitted,checkpoint,image);String initializer=null;Initialization initialization;
            switch(kind){
                case "ZERO"->{ZeroInfo zero=zeroInfo(graph,type,zeros,checkpoint);if(!zero.safe())throw error("E_TYPE","GLOBAL_TYPED_ZERO",init,"Type cannot be initialized as an exact typed zero");if(zero.fixups())writer.zero(type,zeros);initialization=Initialization.TYPED_ZERO;}
                case "CONSTANT"->{R8LogicalValue.Value value=pool.value(text(init,"constant_id"));if(!value.type().id().equals(type.id()))throw error("E_TYPE","GLOBAL_INITIALIZER_TYPE",init,"Constant initializer exact TypeId differs");writer.encode(value);initialization=writer.initialization();}
                case "SYMBOL_ADDRESS"->{writer.encode(symbolic(graph,type,record(init.field("relocation"))));initialization=writer.initialization();}
                case "RUNTIME_INITIALIZER"->{initializer=text(init,"function_id");if(!graph.functions().containsKey(initializer))throw error("E_TYPE","GLOBAL_INITIALIZER_FUNCTION",init,"Runtime initializer lacks actual function declaration");initialization=Initialization.RUNTIME_INITIALIZER;}
                default->throw error("E_TYPE","GLOBAL_INITIALIZER_KIND",init,"Unknown exact static initializer kind");
            }
            globals.add(new GlobalImage(global,layout,alignment,storage,mutability,initializer,initialization,image,writer.relocations,writer.fixups,writer.active));
        }return new StaticPlan(graph,globals,admitted.physical);
    }
    /** Controller-side pure reconstruction of the retained typed initializer
     * source. The local calculation is bounded by the admitted profile; actual
     * native mapped storage and metadata still require their own reservation. */
    static StaticPlan reconstructStatic(Graph graph,R8LogicalLayout.Layouts layouts,R8Budget.Profile profile,Checkpoint check){
        R8Budget budget=new R8Budget(profile);return planStatic(graph,reconstructConstants(graph,layouts,budget,check),layouts,budget,check);
    }
    /** Re-evaluate admitted constant declarations independently of the code generator. */
    static ConstantPool reconstructConstants(Graph graph,R8LogicalLayout.Layouts layouts,R8Budget.Profile profile,Checkpoint check){
        return reconstructConstants(graph,layouts,new R8Budget(profile),check);
    }
    private static ConstantPool reconstructConstants(Graph graph,R8LogicalLayout.Layouts layouts,R8Budget budget,Checkpoint check){
        BoundGraph bound=R8OpcodeValidator.bind(graph,check);List<R8NumericDomain.Binding> numeric=new ArrayList<>();
        for(BoundConstant constant:bound.constants())for(var node:constant.nodes()){
            check.check();if(R8NumericDomain.supports(node.node().opId()))numeric.add(R8NumericDomain.reconstructConstant(graph,constant.constant(),node,check));
        }
        ConstantPool result=evaluate(graph,bound,numeric,layouts,budget,check);result.requireComplete();return result;
    }
    private record ZeroInfo(boolean safe,boolean fixups){}
    private record ZeroFrame(Type type,List<Type> children,int next){}
    private static ZeroInfo zeroInfo(Graph graph,Type root,Map<String,ZeroInfo> memo,Checkpoint checkpoint){
        ArrayDeque<ZeroFrame> stack=new ArrayDeque<>();if(!memo.containsKey(root.id()))stack.push(new ZeroFrame(root,zeroChildren(graph,root),0));
        while(!stack.isEmpty()){
            checkpoint.check();ZeroFrame frame=stack.pop();if(memo.containsKey(frame.type().id()))continue;
            if(frame.next()<frame.children().size()){
                Type child=frame.children().get(frame.next());stack.push(new ZeroFrame(frame.type(),frame.children(),frame.next()+1));if(!memo.containsKey(child.id()))stack.push(new ZeroFrame(child,zeroChildren(graph,child),0));continue;
            }
            boolean safe,fixups=false;Type type=frame.type();switch(type.kind()){
                case BOOL,INT,FLOAT,VECTOR,RAW_PTR->safe=true;
                case BYTES,STRING->{safe=true;fixups=true;}
                case REFERENCE->{safe=bool(type.definition(),"nullable");fixups=safe;}
                case ARRAY,RECORD,TUPLE,VARIANT->{safe=type.kind()!=TypeKind.VARIANT||type.components().stream().anyMatch(c->BigInteger.ZERO.equals(c.tag()));for(Type child:frame.children()){ZeroInfo info=memo.get(child.id());safe&=info.safe();fixups|=info.fixups();}}
                default->safe=false;
            }memo.put(type.id(),new ZeroInfo(safe,safe&&fixups));
        }return memo.get(root.id());
    }
    private static List<Type> zeroChildren(Graph graph,Type type){
        if(type.kind()==TypeKind.ARRAY)return new BigInteger(type.field("length")).signum()==0?List.of():List.of(graph.types().get(type.elementTypeId()));
        if(type.kind()==TypeKind.RECORD||type.kind()==TypeKind.TUPLE)return type.components().stream().map(c->graph.types().get(c.typeId())).toList();
        if(type.kind()==TypeKind.VARIANT)return type.components().stream().filter(c->BigInteger.ZERO.equals(c.tag())&&c.typeId()!=null).map(c->graph.types().get(c.typeId())).toList();
        return List.of();
    }
    private record Path(Path parent,PathStep step){
        List<PathStep> steps(){ArrayDeque<PathStep> out=new ArrayDeque<>();for(Path p=this;p!=null;p=p.parent())out.addFirst(p.step());return List.copyOf(out);}
    }
    private static Path child(Path parent,PathKind kind,String id){return new Path(parent,new PathStep(kind,id,null));}
    private static Path element(Path parent,BigInteger index){return new Path(parent,new PathStep(PathKind.INDEX,null,index));}
    private static List<PathStep> steps(Path path){return path==null?List.of():path.steps();}
    private record EncodeTask(R8LogicalValue.Value value,BigInteger offset,Path path){}
    private sealed interface ZeroWork permits ZeroTask,ZeroRepeat{}
    private record ZeroTask(Type type,BigInteger offset,Path path) implements ZeroWork{}
    private record ZeroRepeat(Type type,BigInteger offset,Path path,BigInteger count,BigInteger stride,BigInteger index) implements ZeroWork{}
    private static final class ImageBuilder {
        final Graph graph;final R8LogicalLayout.Layouts layouts;final PlannedBytes admitted;final Checkpoint checkpoint;final byte[] image;
        final List<Relocation> relocations=new ArrayList<>();final List<Fixup> fixups=new ArrayList<>();final List<ActiveMember> active=new ArrayList<>();
        ImageBuilder(Graph graph,R8LogicalLayout.Layouts layouts,PlannedBytes admitted,Checkpoint checkpoint,byte[] image){this.graph=graph;this.layouts=layouts;this.admitted=admitted;this.checkpoint=checkpoint;this.image=image;}
        Initialization initialization(){return !fixups.isEmpty()||!active.isEmpty()?Initialization.PROTECTED_DESCRIPTOR_FIXUP:!relocations.isEmpty()?Initialization.PHYSICAL_RELOCATION:Initialization.CONSTANT_BYTES;}
        void encode(R8LogicalValue.Value root){
            ArrayDeque<EncodeTask> pending=new ArrayDeque<>();pending.push(new EncodeTask(root,BigInteger.ZERO,null));
            while(!pending.isEmpty()){
                checkpoint.check();EncodeTask task=pending.pop();R8LogicalValue.Value value=task.value();Type type=value.type();R8LogicalLayout.Layout layout=layouts.get(type.id());BigInteger offset=task.offset();Path path=task.path();
                if(value instanceof R8LogicalValue.Numeric number){encodeNumeric(number.value(),layout,offset);continue;}
                if(value instanceof R8LogicalValue.Sequence sequence){sequenceTasks(sequence,layout,offset,path,pending);continue;}
                if(value instanceof R8LogicalValue.Union union){R8LogicalLayout.Slot slot=slot(layout,union.member());activeMember(offset,path,type,union.member());pending.push(new EncodeTask(union.payload(),offset.add(slot.offset()),child(path,PathKind.MEMBER,union.member())));continue;}
                if(value instanceof R8LogicalValue.Variant variant){variantTask(variant,layout,offset,path,pending);continue;}
                if(value instanceof R8LogicalValue.Bytes bytes){backingValue(offset,path,type,bytes,bytes.byteLength(),FixupKind.IMMUTABLE_BYTES_VIEW);continue;}
                if(value instanceof R8LogicalValue.Text string){backingValue(offset,path,type,string,string.byteLength(),FixupKind.IMMUTABLE_STRING_VIEW);continue;}
                if(value instanceof R8LogicalValue.NullReference){fixup(offset,path,type,FixupKind.NULL_OR_EMPTY,null,null);continue;}
                if(value instanceof R8LogicalValue.RawPointer raw){little(offset,8,raw.bits());continue;}
                if(value instanceof R8LogicalValue.SymbolicAddress address){
                    if(type.kind()==TypeKind.RAW_PTR){relocation(offset,address);continue;}
                    FixupKind kind=type.kind()==TypeKind.FUNCTION_REF?FixupKind.TYPED_FUNCTION_ID:FixupKind.REGISTERED_REGION_REFERENCE;fixup(offset,path,type,kind,null,address);continue;
                }throw new AicException("E_TYPE","Static data cannot serialize an actual protected runtime descriptor");
            }
        }
        private void encodeNumeric(R8NumericValue.Value value,R8LogicalLayout.Layout layout,BigInteger offset){
            if(value instanceof R8NumericValue.Scalar scalar){little(offset,scalar.type().kind()==R8NumericValue.Kind.BOOL?1:scalar.type().width()/8,scalar.unsigned());return;}
            R8NumericValue.Vector vector=(R8NumericValue.Vector)value;R8LogicalLayout.Repeat repeat=layout.repeat();if(repeat==null||!repeat.count().equals(BigInteger.valueOf(vector.lanes().size())))throw new AicException("E_TYPE","Actual vector layout/shape mismatch");
            for(int i=0;i<vector.lanes().size();i++){checkpoint.check();R8NumericValue.Scalar lane=vector.lanes().get(i);little(offset.add(repeat.stride().multiply(BigInteger.valueOf(i))),lane.type().kind()==R8NumericValue.Kind.BOOL?1:lane.type().width()/8,lane.unsigned());}
        }
        private void little(BigInteger offset,int width,BigInteger bits){
            if(image==null||offset.signum()<0||bits.signum()<0||bits.bitLength()>8*width||offset.add(BigInteger.valueOf(width)).compareTo(BigInteger.valueOf(image.length))>0)throw new AicException("E_TYPE","Actual static numeric field exceeds exact physical template extent");
            int start=offset.intValueExact();for(int i=0;i<width;i++)image[start+i]=bits.shiftRight(i*8).byteValue();
        }
        private static R8LogicalLayout.Slot slot(R8LogicalLayout.Layout layout,String id){return layout.slots().stream().filter(s->s.id().equals(id)).findFirst().orElseThrow(()->new AicException("E_TYPE","Actual declared component has no exact layout slot: "+id));}
        private void sequenceTasks(R8LogicalValue.Sequence sequence,R8LogicalLayout.Layout layout,BigInteger offset,Path path,ArrayDeque<EncodeTask> pending){
            List<R8LogicalValue.Value> values=sequence.values();Type type=sequence.type();
            if(type.kind()==TypeKind.ARRAY){R8LogicalLayout.Repeat repeat=layout.repeat();if(repeat==null||!repeat.count().equals(BigInteger.valueOf(values.size())))throw new AicException("E_TYPE","Actual array layout/shape differs");
                for(int i=values.size()-1;i>=0;i--){checkpoint.check();BigInteger index=BigInteger.valueOf(i);pending.push(new EncodeTask(values.get(i),offset.add(repeat.stride().multiply(index)),element(path,index)));}return;}
            for(int i=values.size()-1;i>=0;i--){checkpoint.check();Component component=type.components().get(i);R8LogicalLayout.Slot slot=slot(layout,component.id());
                pending.push(new EncodeTask(values.get(i),offset.add(slot.offset()),child(path,type.kind()==TypeKind.RECORD?PathKind.FIELD:PathKind.POSITION,component.id())));}
        }
        private void variantTask(R8LogicalValue.Variant variant,R8LogicalLayout.Layout layout,BigInteger offset,Path path,ArrayDeque<EncodeTask> pending){
            R8LogicalLayout.VariantLayout shape=layout.variant();if(shape==null)throw new AicException("E_TYPE","Actual variant layout unavailable");Type tag=graph.types().get(shape.tagType());
            BigInteger bits=variant.tag().and(BigInteger.ONE.shiftLeft(tag.width()).subtract(BigInteger.ONE));little(offset.add(shape.tagOffset()),tag.width()/8,bits);
            if(variant.payload()!=null){Component selected=variant.type().components().stream().filter(c->variant.tag().equals(c.tag())).findFirst().orElseThrow();
                R8LogicalLayout.Slot slot=slot(layout,selected.id());pending.push(new EncodeTask(variant.payload(),offset.add(slot.offset()),child(path,PathKind.ALTERNATIVE,selected.id())));}
        }
        private void backingValue(BigInteger offset,Path path,Type type,R8LogicalValue.Value value,int length,FixupKind kind){
            if(length==0){fixup(offset,path,type,FixupKind.NULL_OR_EMPTY,null,null);return;}admitted.reserve(BigInteger.valueOf(length),false);
            little(offset.add(BigInteger.valueOf(8)),8,BigInteger.valueOf(length));fixup(offset,path,type,kind,value,null);
        }
        private void fixup(BigInteger offset,Path path,Type type,FixupKind kind,R8LogicalValue.Value backing,R8LogicalValue.SymbolicAddress address){
            List<PathStep> location=steps(path);metadata(Json.obj("field_path",pathWire(location),"type_id",type.id(),"offset_bytes",offset.toString(),"kind",kind.name()));
            fixups.add(new Fixup(offset,location,type,kind,backing,address));
        }
        private void activeMember(BigInteger offset,Path path,Type type,String member){List<PathStep> location=steps(path);metadata(Json.obj("field_path",pathWire(location),"type_id",type.id(),"offset_bytes",offset.toString(),"member_id",member));active.add(new ActiveMember(offset,location,type,member));}
        private void relocation(BigInteger offset,R8LogicalValue.SymbolicAddress address){little(offset,8,BigInteger.ZERO);metadata(Json.obj("offset_bytes",offset.toString(),"width_bytes","8","address",addressWire(address)));relocations.add(new Relocation(offset,8,address));}
        private void metadata(Map<String,Object> lowerBound){byte[] bytes=Json.canonicalBytes(lowerBound,admitted.metadataCap);admitted.metadataMinimum(BigInteger.valueOf(bytes.length-1L));}
        void zero(Type root,Map<String,ZeroInfo> zeros){
            ArrayDeque<ZeroWork> work=new ArrayDeque<>();work.push(new ZeroTask(root,BigInteger.ZERO,null));
            while(!work.isEmpty()){
                checkpoint.check();ZeroWork next=work.pop();if(next instanceof ZeroRepeat repeat){
                    if(repeat.index().compareTo(repeat.count())<0){work.push(new ZeroRepeat(repeat.type(),repeat.offset(),repeat.path(),repeat.count(),repeat.stride(),repeat.index().add(BigInteger.ONE)));
                        work.push(new ZeroTask(repeat.type(),repeat.offset().add(repeat.stride().multiply(repeat.index())),element(repeat.path(),repeat.index())));}continue;
                }
                ZeroTask task=(ZeroTask)next;Type type=task.type();ZeroInfo info=zeros.get(type.id());if(info==null||!info.safe())throw new AicException("E_TYPE","Zero initialization traversal lacks exact type proof");if(!info.fixups())continue;
                R8LogicalLayout.Layout layout=layouts.get(type.id());BigInteger offset=task.offset();Path path=task.path();switch(type.kind()){
                    case BYTES,STRING,REFERENCE->fixup(offset,path,type,FixupKind.NULL_OR_EMPTY,null,null);
                    case ARRAY->{R8LogicalLayout.Repeat repeat=layout.repeat();Type inner=graph.types().get(type.elementTypeId());
                        // Each selected zero descriptor needs at least one byte of eventual evidence; avoid unbounded enumeration before it.
                        if(repeat.count().compareTo(BigInteger.valueOf(admitted.metadataCap-admitted.metadataLowerBound))>0)throw new AicException("E_LIMIT","Array descriptor fixup population exceeds admitted evidence bytes");
                        work.push(new ZeroRepeat(inner,offset,path,repeat.count(),repeat.stride(),BigInteger.ZERO));}
                    case RECORD,TUPLE->{for(int i=type.components().size()-1;i>=0;i--){Component c=type.components().get(i);Type inner=graph.types().get(c.typeId());if(zeros.get(inner.id()).fixups())work.push(new ZeroTask(inner,offset.add(slot(layout,c.id()).offset()),child(path,type.kind()==TypeKind.RECORD?PathKind.FIELD:PathKind.POSITION,c.id())));}}
                    case VARIANT->{Component c=type.components().stream().filter(a->BigInteger.ZERO.equals(a.tag())).findFirst().orElseThrow();if(c.typeId()!=null)work.push(new ZeroTask(graph.types().get(c.typeId()),offset.add(slot(layout,c.id()).offset()),child(path,PathKind.ALTERNATIVE,c.id())));}
                    default->throw new IllegalStateException("Unexpected protected typed-zero branch");
                }
            }
        }
    }
    private static List<Map<String,Object>> pathWire(List<PathStep> path){return path.stream().map(PathStep::wire).toList();}
    record NativeRelocationBinding(Map<String,Object> profile,ContentRef evidence){NativeRelocationBinding{profile=Map.copyOf(profile);Objects.requireNonNull(evidence);}}
    interface RelocationResolver {NativeRelocationBinding resolve(Graph graph,GlobalImage global,Relocation relocation,Checkpoint checkpoint);}
    private record RelocationSite(String globalId,Relocation relocation){}
    static ContentRef retainStatic(StaticPlan plan,R8LogicalLayout.Layouts layouts,R8SemanticValidation.Accepted accepted,R8EvidenceStore store,
                                  ContentRef moduleLifecyclePlan,ContentRef resourceLedger,RelocationResolver resolver,String prefix,Checkpoint checkpoint){
        if(plan.graph()!=accepted.graph()||layouts.graph()!=plan.graph())throw new AicException("E_ARTIFACT_CONFLICT","Static data plan differs from actual accepted typed IR");
        ContentRef typed=accepted.typedRef();store.verifyPresent(typed);store.verifyPresent(moduleLifecyclePlan);store.verifyPresent(resourceLedger);
        Map<String,Object> document=store.readJson(typed);R8Schema.ofAsset("DP05_FinalValidationArtifacts.schema.json").validate("TypedIR",document);
        if(!plan.graph().moduleId().equals(Json.object(document.get("module")).get("id"))||!accepted.semanticHash().equals(document.get("semantic_hash")))throw new AicException("E_ARTIFACT_CONFLICT","Retained typed IR occurrence differs from static declaration graph");
        Map<RelocationSite,NativeRelocationBinding> nativeRows=new LinkedHashMap<>();boolean needsContract=false;
        for(GlobalImage global:plan.globals()){
            checkpoint.check();store.verifyPresent(layouts.reference(global.global().type().id()));needsContract|=!global.fixups().isEmpty();
            for(Fixup fixup:global.fixups())store.verifyPresent(layouts.reference(fixup.type().id()));
            for(Relocation relocation:global.relocations()){
                if(resolver==null)throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual native relocation profile binding is unavailable");
                NativeRelocationBinding binding=resolver.resolve(plan.graph(),global,relocation,checkpoint);if(binding==null)throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Native relocation profile binding is absent");
                R8Schema.ofAsset(SCHEMA).validate("ProfileRef",binding.profile());store.verifyPresent(binding.evidence());if(!binding.evidence().sha256().equals(binding.profile().get("sha256")))throw new AicException("E_ARTIFACT_CONFLICT","Native relocation profile proof digest differs");
                nativeRows.put(new RelocationSite(global.global().id(),relocation),binding);
            }
        }
        ContentRef contract=needsContract?store.putBytes(prefix+"-registration-contract","application/json",R8Product.current().exactRowAsset("DP07_FinalAggregateContract.jsonl","id","DP07-FINAL-DESCRIPTOR")):null;
        List<Map<String,Object>> globals=new ArrayList<>();int ordinal=0;for(GlobalImage global:plan.globals()){
            checkpoint.check();globals.add(retainGlobal(global,layouts,store,nativeRows,contract,prefix+"-global-"+ordinal++,checkpoint));
        }
        Map<String,Object> body=Json.obj("schema","AIC.R8.StaticDataPlan/2","module_id",plan.graph().moduleId(),"semantic_profile",document.get("semantic_profile"),"target_profile",document.get("target_profile"),
                "validated_ir",typed.wire(),"globals",globals,"module_lifecycle_plan",moduleLifecyclePlan.wire(),"resource_ledger",resourceLedger.wire());
        return store.putJson(prefix+"-static-data",SCHEMA,"StaticDataPlan",body);
    }
    private static Map<String,Object> retainGlobal(GlobalImage global,R8LogicalLayout.Layouts layouts,R8EvidenceStore store,Map<RelocationSite,NativeRelocationBinding> nativeRows,ContentRef contract,String prefix,Checkpoint checkpoint){
        ContentRef backing=global.backing==null?ContentRef.notCreated(global.initialization()==Initialization.RUNTIME_INITIALIZER?"Actual runtime initializer has not run":"BSS has logical extent and no physical backing bytes"):
                store.putBytes(prefix+"-image","application/octet-stream",global.backing);
        List<Map<String,Object>> relocations=new ArrayList<>(),fixups=new ArrayList<>(),active=new ArrayList<>();int ordinal=0;
        for(Relocation relocation:global.relocations()){
            checkpoint.check();NativeRelocationBinding binding=nativeRows.get(new RelocationSite(global.global().id(),relocation));if(binding==null)throw new AicException("E_ARTIFACT_CONFLICT","Actual native relocation binding vanished");
            relocations.add(Json.obj("offset_bytes",relocation.offset().toString(),"width_bytes",Integer.toString(relocation.width()),"address",addressWire(relocation.address()),"native_relocation_profile",binding.profile()));
        }
        for(Fixup fixup:global.fixups()){
            checkpoint.check();ContentRef data=null;if(fixup.backing() instanceof R8LogicalValue.Bytes bytes)data=store.putBytes(prefix+"-descriptor-"+ordinal++,"application/octet-stream",bytes.bytes());
            else if(fixup.backing() instanceof R8LogicalValue.Text text)data=store.putBytes(prefix+"-descriptor-"+ordinal++,"application/octet-stream",text.bytes());
            if(contract==null)throw new AicException("E_ARTIFACT_CONFLICT","Actual protected registration contract ref unavailable");
            fixups.add(Json.obj("global_id",global.global().id(),"field_path",pathWire(fixup.path()),"type_id",fixup.type().id(),"kind",fixup.kind().name(),
                    "backing_or_symbol",optionWire(data==null?null:data.wire()),"symbol_address",optionWire(fixup.address()==null?null:addressWire(fixup.address())),
                    "layout_ref",layouts.reference(fixup.type().id()).wire(),"trusted_registration_contract",contract.wire()));
        }
        for(ActiveMember member:global.activeMembers())active.add(Json.obj("offset_bytes",member.offset().toString(),"field_path",pathWire(member.path()),"type_id",member.type().id(),"member_id",member.memberId()));
        return Json.obj("global_id",global.global().id(),"type_id",global.global().type().id(),"layout_ref",layouts.reference(global.global().type().id()).wire(),"storage",global.storage(),"mutability",global.mutability(),"alignment_bytes",global.alignment().toString(),"logical_size_bytes",global.layout().size().toString(),
                "physical_backing_ref",backing.wire(),"initialization",global.initialization().name(),"runtime_initializer",optionWire(global.runtimeInitializer()),"relocations",relocations,"protected_fixups",fixups,"active_members",active);
    }
}
