package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8SymbolCodec.RecordValue;
import aic.R8SymbolCodec.SequenceValue;
import aic.R8SymbolCodec.Value;
import aic.R8TypedCore.*;
import aic.R8SemanticValidation.Check;
import aic.R8SemanticValidation.DomainArtifact;
import java.util.ArrayList;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/** Logical placement, aggregate validation and exact constant-boundary evidence. */
final class R8AggregateDomain implements R8SemanticValidation.DomainVerifier {
    private static final Set<String> OWNERS=Set.of("DP05","DP06","DP07","DP08");
    private final R8EvidenceStore store;
    private final String prefix;
    private final R8LogicalLayout.ExternalResolver external;
    private final R8ResultTypes.BoundaryResolver boundary;
    private final R8SemanticValidation.DomainVerifier remaining;
    private final R8MemoryDomain memory;
    private final Map<String,ContentRef> contracts=new LinkedHashMap<>();
    private Graph actualGraph;
    private R8LogicalLayout.Layouts actualLayouts;
    private R8ConstantData.ConstantPool actualConstants;
    private R8ResultTypes actualResults;

    R8AggregateDomain(R8EvidenceStore store,String prefix,R8LogicalLayout.ExternalResolver external,
                      R8ResultTypes.BoundaryResolver boundary,R8SemanticValidation.DomainVerifier remaining){
        this.store=Objects.requireNonNull(store);this.prefix=Objects.requireNonNull(prefix);
        this.external=external;this.boundary=boundary;this.remaining=remaining;
        this.memory=new R8MemoryDomain(store,prefix);
    }
    private R8LogicalLayout.Layouts layouts(Graph graph,R8SymbolJson.Checkpoint checkpoint){
        if(actualGraph==null){actualGraph=graph;actualLayouts=R8LogicalLayout.compute(graph,external,checkpoint);}
        if(actualGraph!=graph)throw new AicException("E_ARTIFACT_CONFLICT","Aggregate domain cannot be reused for another typed graph");
        return actualLayouts;
    }
    R8LogicalLayout.Layouts layouts(R8SemanticValidation.Accepted accepted){
        if(accepted.graph()!=actualGraph||actualConstants==null)throw new AicException("E_ARTIFACT_CONFLICT","Actual accepted aggregate graph unavailable");
        return actualLayouts;
    }
    R8ConstantData.ConstantPool constants(R8SemanticValidation.Accepted accepted){layouts(accepted);return actualConstants;}
    R8ResultTypes results(R8SemanticValidation.Accepted accepted){layouts(accepted);return actualResults;}
    record StaticData(R8ConstantData.StaticPlan plan,ContentRef evidence){}
    StaticData retainStatic(R8SemanticValidation.Accepted accepted,R8StageJournal journal,R8StageJournal.Operation operation,
                            R8Budget budget,ContentRef lifecycle,ContentRef resource,List<ContentRef> profiles,
                            R8ConstantData.RelocationResolver relocations,R8SymbolJson.Checkpoint checkpoint){
        if(operation.stage()!=R8Product.Stage.LOWER||journal.view(operation).status()!=R8StageJournal.Status.RUNNING)
            throw new AicException("E_ARTIFACT_CONFLICT","Actual running LOWER occurrence required");
        R8LogicalLayout.Layouts acceptedLayouts=layouts(accepted);
        R8ConstantData.StaticPlan plan=R8ConstantData.planStatic(accepted.graph(),constants(accepted),acceptedLayouts,budget,checkpoint);
        ContentRef ref=R8ConstantData.retainStatic(plan,acceptedLayouts,accepted,store,lifecycle,resource,relocations,prefix,checkpoint);
        journal.bind(operation,R8StageJournal.Role.IR,"STATIC_DATA_PLAN",ref,List.of(accepted.typedRef(),lifecycle,resource),profiles);
        return new StaticData(plan,ref);
    }

    @Override public Check verify(Graph graph,Function function,R8OpcodeValidator.BoundNode node,
                                  R8OpcodeValidator.DomainRequirement requirement,R8SymbolJson.Checkpoint checkpoint){
        checkpoint.check();List<Map<String,Object>> guards=new ArrayList<>();
        if(requirement.owners().contains("DP07")){
            validateNode(graph,function.values(),node,checkpoint);
            guards.addAll(guards(graph,function,node));
        }
        if(requirement.owners().contains("DP08")){
            Check observed=memory.verify(graph,function,node,requirement,checkpoint);
            if(observed==null||!observed.artifacts().isEmpty())throw new AicException("E_ARTIFACT_CONFLICT","Actual D08 domain guard binding unavailable");
            guards.addAll(observed.guards());if(observed.failure()!=null)return new Check(guards,List.of(),observed.failure());
        }
        if(requirement.owners().stream().anyMatch(owner->!OWNERS.contains(owner))){
            if(remaining==null)throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual remaining domain validator unavailable for "+node.node().opId());
            Check other=remaining.verify(graph,function,node,requirement,checkpoint);
            if(other==null||!other.artifacts().isEmpty())throw new AicException("E_ARTIFACT_CONFLICT","Domain guard check returned invalid occurrence");
            guards.addAll(other.guards());return new Check(guards,List.of(),other.failure());
        }
        return new Check(guards);
    }
    @Override public Check verifyConstant(Graph graph,ConstantGraph constant,R8OpcodeValidator.BoundNode node,
                                          R8OpcodeValidator.DomainRequirement requirement,R8SymbolJson.Checkpoint checkpoint){
        checkpoint.check();if(requirement.owners().contains("DP07"))validateNode(graph,constant.values(),node,checkpoint);
        if(requirement.owners().contains("DP08")||requirement.owners().stream().anyMatch(owner->!OWNERS.contains(owner))){
            if(requirement.owners().equals(List.of("DP07","DP08"))&&R8AggregateMath.supports(node.node().opId())){
                RecordValue attrs=node.node().attributes();
                if(attrs.field("transfer")!=null&&!R8TypedCore.text(attrs,"transfer").equals("COPY"))
                    throw R8TypedCore.error("E_TYPE","PURE_CONSTANT_TRANSFER",node.node(),attrs,"Pure constant extraction requires COPY");
                if(node.node().opId().startsWith("dynamic_array.")||node.node().opId().equals("value.move"))
                    throw R8TypedCore.error("E_TYPE","IMPURE_CONSTANT",node.node(),attrs,"Ownership or allocation changes are forbidden in pure constants");
                return new Check(List.of());
            }
            if(remaining==null)throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual remaining constant domain verifier unavailable");
            return remaining.verifyConstant(graph,constant,node,requirement,checkpoint);
        }
        return new Check(List.of());
    }
    private static Type refType(Map<String,ValueDef> defs,Value source){
        String id=R8TypedCore.text(R8TypedCore.record(source),"id");ValueDef def=defs.get(id);
        if(def==null)throw new AicException("E_TYPE","Exact aggregate SSA operand unavailable: "+id);return def.type();
    }
    private static void operand(Map<String,ValueDef> definitions,Value raw,List<Object> result){
        Value value=R8SymbolCodec.content(raw);
        if(value instanceof SequenceValue sequence){for(Value child:sequence.values())operand(definitions,child,result);return;}
        RecordValue ref=R8TypedCore.record(value);
        switch(ref.definition()){
            case "Ref_VALUE"->result.add(refType(definitions,ref));
            case "Ref_FIELD"->result.add(new R8AggregateMath.Selector(R8AggregateMath.SelectorKind.FIELD,R8TypedCore.text(ref,"id")));
            case "Ref_POSITION"->result.add(new R8AggregateMath.Selector(R8AggregateMath.SelectorKind.POSITION,R8TypedCore.text(ref,"id")));
            default->{
                String kind=R8TypedCore.text(ref,"kind");
                if(kind.equals("NONE"))result.add(R8AggregateMath.Absent.INSTANCE);
                else if(kind.equals("SOME"))operand(definitions,ref.field("value"),result);
                else throw new AicException("E_TYPE","Unexpected aggregate static operand role "+ref.definition());
            }
        }
    }
    private void validateNode(Graph graph,Map<String,ValueDef> defs,R8OpcodeValidator.BoundNode bound,R8SymbolJson.Checkpoint checkpoint){
        Node node=bound.node();String op=node.opId();
        try{
            if(R8AggregateMath.supports(op)){
                List<Object> inputs=new ArrayList<>();for(Value source:node.operands())operand(defs,source,inputs);
                R8AggregateMath.validate(graph,op,inputs,node.resultType(),node.attributes()==null?Map.of():Json.object(R8NumericDomain.wireValue(node.attributes())));
                return;
            }
            if(op.startsWith("layout.")){R8ConstantData.queryLayout(graph,node,layouts(graph,checkpoint));return;}
            if(op.equals("global.read")||op.equals("global.write")){
                Decl global=graph.globals().get(R8TypedCore.text(R8TypedCore.record(node.operands().get(0)),"id"));
                if(global==null)throw new AicException("E_TYPE","Exact declared GlobalId unavailable");
                if(op.equals("global.read")){
                    if(!global.type().equals(node.resultType())||!global.type().copyable())throw new AicException("E_TYPE","Global read needs exact copyable declared TypeId");
                }else if(!R8TypedCore.text(global.syntax(),"mutability").equals("mutable")||!global.type().equals(refType(defs,node.operands().get(1))))
                    throw new AicException("E_TYPE","Global write requires exact mutable declared GlobalId and TypeId");
                return;
            }
            throw new AicException("E_PROFILE_UNKNOWN","Unbound aggregate domain row "+op);
        }catch(AicException invalid){throw R8TypedCore.error(invalid.code(),"AGGREGATE_STATIC",node,node.syntax(),invalid.getMessage());}
    }
    private List<Map<String,Object>> guards(Graph graph,Function function,R8OpcodeValidator.BoundNode bound){
        Node node=bound.node();String op=node.opId();List<Map<String,Object>> guards=new ArrayList<>();
        for(Object raw:Json.array(bound.row().get("traps"))){
            Map<String,Object> trap=Json.object(raw);String condition=Json.text(trap.get("condition"));
            String domain=switch(condition){
                case "INDEX_RANGE","BYTE_RANGE_OR_SIZE_LIMIT","INDEX_OR_SIZE_LIMIT","INACTIVE_MEMBER_OR_INVALID_TAG","INVALID_UTF8_OR_SCALAR","EMBEDDED_OR_MISSING_NUL as applicable"->"BOUNDS";
                default->null;
            };
            if(domain==null||op.startsWith("layout.")||op.startsWith("dynamic_array."))continue;
            ContentRef source=contracts.get(condition);
            if(source==null){
                source=store.putBytes(prefix+"-aggregate-contract-"+contracts.size(),"application/json",R8Product.current().exactRowAsset("DP04_TrapConditionCrosswalk.jsonl","source_condition",condition));
                contracts.put(condition,source);
            }
            String guardId="G.aggregate."+Archive.sha256((op+"/"+condition).getBytes(java.nio.charset.StandardCharsets.UTF_8));
            guards.add(Json.obj("node",R8SemanticValidation.entity(graph.moduleId(),function.id(),node.blockId(),"INSTRUCTION",node.id()),"validator_id",bound.validatorId(),
                    "transition_id",bound.transitionId(),"guard_id",guardId,"contract_ref",source.wire(),"domain",domain,"precedes","BEFORE_SEMANTIC_OPERATION","failure_class","TYPED_TRAP"));
        }
        return guards;
    }
    @Override public Check verifyDeclarations(Graph graph,R8OpcodeValidator.BoundGraph bound,List<R8NumericDomain.Binding> numeric,
                                               R8FormatCodec.Structural candidate,Map<String,Object> target,ContentRef resource,R8Budget budget,R8SymbolJson.Checkpoint checkpoint){
        if(bound.graph()!=graph)throw new AicException("E_ARTIFACT_CONFLICT","Bound graph differs from declared aggregate graph");
        R8LogicalLayout.Layouts layouts=layouts(graph,checkpoint);
        actualResults=new R8ResultTypes(graph,this::resolveBoundary,checkpoint);
        Map<R8OpcodeValidator.BoundNode,R8NumericDomain.Binding> numbers=new IdentityHashMap<>();
        for(R8NumericDomain.Binding number:numeric)if(numbers.put(number.node(),number)!=null)throw new AicException("E_ARTIFACT_CONFLICT","Duplicate numeric binding");
        for(var function:bound.functions())for(var node:function.nodes()){
            checkpoint.check();actualResults.verify(function.function(),node,numbers.get(node));
            if(node.node().opId().equals("const.value"))validateConstantRef(graph,node.node());
        }
        for(var constant:bound.constants())for(var node:constant.nodes()){
            checkpoint.check();actualResults.verify(constant.constant(),node,numbers.get(node));
            if(node.node().opId().equals("const.value"))validateConstantRef(graph,node.node());
        }
        for(var entry:graph.constants().values())actualResults.verifyDeclaration("constant.declare");
        for(var entry:graph.globals().values())actualResults.verifyDeclaration("global.declare");
        for(var entry:graph.imports().values())actualResults.verifyDeclaration("module.import");
        for(var entry:graph.exports().values())actualResults.verifyDeclaration("module.export");
        for(var entry:graph.functions().values())actualResults.verifyDeclaration("function.declare");
        RecordValue metadata=R8TypedCore.record(graph.module().field("metadata"));
        if(!R8TypedCore.seq(metadata.field("initializers")).isEmpty())actualResults.verifyDeclaration("module.init");
        if(!R8TypedCore.seq(metadata.field("finalizers")).isEmpty())actualResults.verifyDeclaration("module.fini");
        actualResults.finish();
        Check other=remaining==null?new Check(List.of()):remaining.verifyDeclarations(graph,bound,numeric,candidate,target,resource,budget,checkpoint);
        if(other==null)throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual remaining declaration check unavailable");
        if(other.failure()!=null)return other;
        List<DomainArtifact> artifacts=new ArrayList<>(other.artifacts());
        for(ContentRef ref:layouts.retainAll(store,candidate.input().semanticProfile,target,budget.profile(),prefix)){
            Map<String,Object> body=store.readJson(ref);artifacts.add(new DomainArtifact("LAYOUT_RECORD",Json.text(body.get("type_id"))+"/"+Json.text(body.get("layout_mode")),ref));
        }
        R8ConstantData.ConstantPool pool=R8ConstantData.evaluate(graph,bound,numeric,layouts,budget,checkpoint);
        R8ConstantData.retainEvaluations(pool,store,candidate.raw(),candidate.input().semanticProfile,target,resource,budget.profile(),prefix,checkpoint)
                .forEach((id,ref)->artifacts.add(new DomainArtifact("CONSTANT_EVALUATION",id,ref)));
        try{pool.requireComplete();actualConstants=pool;}
        catch(R8TypedCore.Fault failure){return new Check(other.guards(),artifacts,failure);}
        return new Check(other.guards(),artifacts);
    }
    private static void validateConstantRef(Graph graph,Node node){
        Decl constant=graph.constants().get(R8TypedCore.text(R8TypedCore.record(node.operands().get(0)),"id"));
        if(constant==null||node.resultType()==null||!constant.type().equals(node.resultType()))
            throw R8TypedCore.error("E_TYPE","CONSTANT_REF_TYPE",node,node.syntax(),"Exact nonvoid declared constant required");
    }
    private R8ResultTypes.BoundaryBinding resolveBoundary(R8ResultTypes.Context actual,String kind,Map<String,Object> rule){
        if(kind.equals("EffectOutcome")&&R8ServiceRegistry.selected(actual.node().node())!=null){
            if(boundary==null)throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual registered service result authority unavailable");
            return boundary.resolve(actual,kind,rule);
        }
        if(R8MemoryDomain.supports(actual.node().node().opId())&&Set.of("allocation_reference","EffectOutcome","qualified_reference","borrowed_reference").contains(kind))
            return memory.resolve(actual,kind,rule);
        if(boundary==null)throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual remaining result boundary authority unavailable");
        return boundary.resolve(actual,kind,rule);
    }
    @Override public Check verifyFlow(Graph graph,R8OpcodeValidator.BoundGraph bound,R8SymbolJson.Checkpoint checkpoint){
        if(actualGraph!=graph||actualConstants==null||actualResults==null)throw new AicException("E_ARTIFACT_CONFLICT","Aggregate flow requires actual declaration and constant acceptance");
        if(remaining==null)throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual ownership and effect flow consumer unavailable");
        return remaining.verifyFlow(graph,bound,checkpoint);
    }
    @Override public Set<String> effectClosure(Graph graph,Function function,R8OpcodeValidator.BoundNode node,R8SymbolJson.Checkpoint checkpoint){
        if(remaining==null)throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual service effect closure verifier unavailable");
        return remaining.effectClosure(graph,function,node,checkpoint);
    }
}
