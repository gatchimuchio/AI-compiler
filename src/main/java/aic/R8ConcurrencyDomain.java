package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8ResultTypes.Context;
import aic.R8SemanticValidation.Check;
import aic.R8SemanticValidation.DomainArtifact;
import aic.R8SymbolCodec.Value;
import aic.R8TypedCore.*;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/** D11 static admission and runtime obligation producer for the actual accepted graph. */
final class R8ConcurrencyDomain implements R8SemanticValidation.DomainVerifier {
    private static final String CONTRACT="DP11_FinalConcurrencyContract.jsonl",OPERATIONS="DP11_FinalOperationBindings.jsonl";
    private static final Set<String> DELTA=Set.of("ref.share.sync","ref.borrow.release","ref.subobject");
    private static final Set<String> REGISTERED=Set.of("sync.once.create","sync.once.destroy","sync.condition.destroy","sync.semaphore.destroy","thread.current","owner.recipient");
    private final R8EvidenceStore store;
    private final String prefix;
    private final R8AtomicDomain atomic;
    private final Map<String,Map<String,Object>> operations=new LinkedHashMap<>();
    private final Map<String,ContentRef> contracts=new LinkedHashMap<>();
    private final Set<List<String>> actual=new LinkedHashSet<>();

    R8ConcurrencyDomain(R8EvidenceStore store,String prefix,R8AtomicDomain atomic){
        this.store=Objects.requireNonNull(store);this.prefix=Objects.requireNonNull(prefix);this.atomic=Objects.requireNonNull(atomic);
        for(Map<String,Object> row:R8Product.current().linesAsset(OPERATIONS)){
            String op=Json.text(row.get("op_id"));
            if(operations.putIfAbsent(op,row)!=null)throw fault("E_PROFILE_UNKNOWN","Duplicate D11 operation contract");
        }
        if(operations.size()!=21)throw fault("E_PROFILE_UNKNOWN","Adopted D11 concurrent opcode population differs");
    }
    private static AicException fault(String code,String reason){return new AicException(code,reason);}
    private static void require(boolean allowed,String reason){if(!allowed)throw fault("E_TYPE",reason);}
    private static Type one(Context c,String role){
        List<Type> values=c.operandTypes().getOrDefault(role,List.of());require(values.size()==1,"Actual exact D11 role differs: "+role);return values.get(0);
    }
    private static Type argument(Context c,String direct,int genericIndex){
        if(!c.node().node().opId().equals("service.call"))return one(c,direct);
        List<Type> values=c.operandTypes().getOrDefault("args",List.of());require(genericIndex<values.size(),"Actual generic D11 argument unavailable: "+direct);return values.get(genericIndex);
    }
    private static boolean shared(Type type){return type.kind()==TypeKind.REFERENCE&&"SHARED_SYNC".equals(type.field("ownership"));}
    private static boolean reference(Type type){return type.kind()==TypeKind.REFERENCE;}
    private static boolean fixed(Signature signature){return "FIXED".equals(R8TypedCore.text(R8TypedCore.record(signature.syntax().field("variadic_policy")),"kind"));}
    private static Signature entry(Context c,Type type){
        require(type.kind()==TypeKind.FUNCTION_REF&&"DP09-PRIVATE-CALL".equals(type.field("abi")),"D11 callable requires exact private function reference");
        Signature sig=c.graph().signatures().get(type.field("signature"));
        require(sig!=null&&"DP09-PRIVATE-CALL".equals(sig.abi())&&sig.abi().equals(sig.callingConvention()),"Actual D11 private signature unavailable");return sig;
    }
    private static void actorEntry(Context c){
        Signature signature=entry(c,argument(c,"entry",0));Node node=c.node().node();
        List<Value> supplied=R8TypedCore.seq(node.operands().get(1));
        if(node.opId().equals("service.call")){require(!supplied.isEmpty(),"Generic actor entry unavailable");supplied=supplied.subList(1,supplied.size());}
        R8CoreControl.validateArguments(signature,supplied,c.function().values(),node);
    }
    private static void validateSync(Context c,String service){
        switch(service){
            case "thread.spawn","task.spawn"->actorEntry(c);
            case "thread.join","thread.detach"->require(argument(c,"thread",0).kind()==TypeKind.THREAD,"Exact current typed thread owner required");
            case "task.await","task.cancel"->require(argument(c,"task",0).kind()==TypeKind.TASK,"Exact current typed task owner required");
            case "once.run"->{Signature sig=entry(c,argument(c,"initializer",0));require(sig.parameters().isEmpty()&&(sig.resultType()==null||sig.resultType().isVoid())&&fixed(sig),"Once initializer requires exact fixed () -> void signature");}
            case "tls.address"->{String global=R8TypedCore.text(R8TypedCore.record(c.node().node().operands().get(0)),"id");Decl decl=c.graph().globals().get(global);require(decl!=null&&"TLS".equals(R8TypedCore.text(decl.syntax(),"storage")),"Exact TLS declaration and module generation required");}
            case "tls.load","tls.store"->{Type ref=argument(c,"reference",0);require(reference(ref)&&!shared(ref)&&"ORDINARY".equals(ref.field("access_mode")),"TLS service needs actual private ordinary reference");Type value=c.graph().type(ref.referentTypeId());require(value!=null&&!value.isVoid(),"TLS slot must have exact finite value type");
                if(service.equals("tls.load"))require(value.copyable(),"TLS load COPY must not duplicate a linear owner");
                else{require("RW".equals(ref.field("rights"))&&value.equals(argument(c,"value",1))&&(value.copyable()||value.movable()),"TLS store requires writable exact typed slot and permitted transfer");}}
            case "condition.wait"->{R8ServiceRegistry.Capability mutex=R8ServiceRegistry.capability(argument(c,"mutex",0));require(mutex.kind().equals("MUTEX")&&mutex.rights().containsAll(Set.of("LOCK","UNLOCK")),"Condition wait requires actual exact mutex authority");}
            case "semaphore.create"->require("u64".equals(argument(c,"initial_count",0).id()),"Semaphore initial count exact u64");
            case "semaphore.acquire","semaphore.release"->require("u64".equals(argument(c,"count",0).id()),"Semaphore count exact u64");
            case "mutex.create","mutex.lock","mutex.unlock","mutex.destroy","condition.create","condition.notify_one","condition.notify_all",
                    "sync.once.create","sync.once.destroy","sync.condition.destroy","sync.semaphore.destroy","thread.current","owner.recipient"->{/* D10 verifies the exact nominal service signature, scope, rights and token. */}
            default->throw fault("E_PROFILE_UNKNOWN","Unbound concurrency service: "+service);
        }
    }
    private static boolean shareTransition(Context c){
        String op=c.node().node().opId();if(op.equals("ref.share.sync")){
            Type base=one(c,"base"),result=c.node().node().resultType();String mode=Json.text(c.attributes().get("mode"));
            R8ServiceRegistry.Capability authorization=R8ServiceRegistry.capability(one(c,"sync"));
            require(reference(base)&&"OWNER".equals(base.field("ownership"))&&result!=null&&shared(result)&&result.referentTypeId().equals(base.referentTypeId()),"Shared lease must suspend exact owner and preserve its referent");
            require(mode.equals("ATOMIC_ONLY")?authorization.kind().equals("SYNC")&&authorization.rights().contains("SHARE_ATOMIC_ONLY")&&result.field("access_mode").equals("ATOMIC"):
                    mode.equals("MUTEX_PROTECTED")&&authorization.kind().equals("MUTEX")&&authorization.rights().contains("SHARE_PROTECTED")&&result.field("access_mode").equals("MUTEX_PROTECTED"),"Exact shared lease mode/capability differs");return true;
        }
        Type base=one(c,op.equals("ref.borrow.release")?"borrow":"base");if(!shared(base))return false;
        if(op.equals("ref.subobject")){Type derived=c.node().node().resultType();require(derived!=null&&reference(derived)&&"NONOWNING".equals(derived.field("ownership"))&&base.referentTypeId().equals(derived.referentTypeId())&&base.field("access_mode").equals(derived.field("access_mode"))&&!R8TypedCore.bool(derived.definition(),"nullable")&&(!"RW".equals(derived.field("rights"))||"RW".equals(base.field("rights"))),"Shared control may yield only a bounded nonowning view with same or narrowed rights");}
        return true;
    }
    private ContentRef contract(String id){
        return contracts.computeIfAbsent(id,k->store.putBytes(prefix+"-concurrency-contract-"+contracts.size(),"application/json",R8Product.current().exactRowAsset(CONTRACT,"id",k)));
    }
    private Map<String,Object> guard(Context c,String id,String domain,String moment,String failure){
        Node node=c.node().node();return Json.obj("node",R8SemanticValidation.entity(c.graph().moduleId(),c.function().id(),node.blockId(),node.phi()?"PHI":node.terminator()?"TERMINATOR":"INSTRUCTION",node.id()),
                "validator_id",c.node().validatorId(),"transition_id",c.node().transitionId(),"guard_id","G.concurrency."+id,"contract_ref",contract(id).wire(),"domain",domain,"precedes",moment,"failure_class",failure);
    }
    private List<Map<String,Object>> validate(Graph graph,Function function,R8OpcodeValidator.BoundNode node,R8SymbolJson.Checkpoint checkpoint){
        checkpoint.check();Context c=R8ResultTypes.context(graph,function,null,node);String op=node.node().opId();String service=R8ServiceRegistry.selected(node.node());
        List<Map<String,Object>> guards=new ArrayList<>();
        if(DELTA.contains(op)){if(shareTransition(c))guards.add(guard(c,"DP11-FINAL-SHARE-RETIRE","CONCURRENCY","BEFORE_OWNERSHIP_COMMIT","TYPED_TRAP"));return guards;}
        if(service==null||!operations.containsKey(service)&&!REGISTERED.contains(service))throw fault("E_PROFILE_UNKNOWN","Actual D11 service contract unavailable: "+op);
        validateSync(c,service);
        String rule=service.startsWith("thread.")||service.startsWith("task.")||service.equals("owner.recipient")?"DP11-FINAL-ACTORS":service.startsWith("tls.")?"DP11-FINAL-TLS":"DP11-FINAL-SYNC";
        guards.add(guard(c,rule,"CONCURRENCY","BEFORE_EXTERNAL_START","BLOCKED_OR_DENIED"));
        guards.add(guard(c,"DP11-FINAL-DEADLINES","RESOURCE","BEFORE_EXTERNAL_START","LIMIT_OR_TIMEOUT"));
        return guards;
    }
    @Override public Check verify(Graph graph,Function function,R8OpcodeValidator.BoundNode node,R8OpcodeValidator.DomainRequirement requirement,R8SymbolJson.Checkpoint checkpoint){
        if(!requirement.owners().contains("DP11"))return new Check(List.of());
        List<String> id=List.of(function.id(),node.node().id());if(!actual.add(id))return new Check(List.of());
        if(R8AtomicDomain.supports(node.node().opId()))return atomic.verify(graph,function,node,requirement,checkpoint);
        try{return new Check(validate(graph,function,node,checkpoint));}
        catch(AicException e){throw R8TypedCore.error(e.code(),"CONCURRENCY_DOMAIN",node.node(),node.node().syntax(),e.getMessage());}
    }
    @Override public Check verifyConstant(Graph graph,ConstantGraph constant,R8OpcodeValidator.BoundNode node,R8OpcodeValidator.DomainRequirement requirement,R8SymbolJson.Checkpoint checkpoint){
        checkpoint.check();if(requirement.owners().contains("DP11"))throw R8TypedCore.error("E_TYPE","IMPURE_CONCURRENCY_CONSTANT",node.node(),node.node().syntax(),"Concurrent runtime operations cannot execute inside a constant DAG");return new Check(List.of());
    }
    @Override public Check verifyDeclarations(Graph graph,R8OpcodeValidator.BoundGraph bound,List<R8NumericDomain.Binding> numeric,
                                               R8FormatCodec.Structural source,Map<String,Object> target,ContentRef resource,R8Budget budget,R8SymbolJson.Checkpoint checkpoint){
        require(bound.graph()==graph,"D11 bound declarations differ from actual graph");List<Map<String,Object>> guards=new ArrayList<>();List<DomainArtifact> artifacts=new ArrayList<>();
        for(var function:bound.functions())for(var node:function.nodes()){
            checkpoint.check();List<String> id=List.of(function.function().id(),node.node().id());String op=node.node().opId();String service=R8ServiceRegistry.selected(node.node());
            if(Json.array(node.row().get("consumer_domain_owners")).contains("DP11"))require(actual.contains(id),"Exact D11 static validation occurrence absent: "+op);
            if(op.equals("service.call")&&service!=null&&(operations.containsKey(service)||REGISTERED.contains(service))&&actual.add(id))guards.addAll(validate(graph,function.function(),node,checkpoint));
            if(R8AtomicDomain.supports(op)){
                R8AtomicDomain.Binding binding=atomic.binding(graph,function.function(),node.node());
                require(target.equals(binding.request().targetProfile()),"Atomic selection uses different admitted target profile");
                artifacts.add(new DomainArtifact("ATOMIC_BINDING",R8ConcurrencyEvidence.atomicIdentity(graph.moduleId(),function.function().id(),node.node().id(),op),binding.selectionRef(),binding.parents()));
            }
        }
        artifacts.sort(java.util.Comparator.comparing(DomainArtifact::identity));
        return new Check(guards,artifacts);
    }
    @Override public Check verifyFlow(Graph graph,R8OpcodeValidator.BoundGraph bound,R8SymbolJson.Checkpoint checkpoint){
        require(graph==bound.graph(),"D11 flow uses foreign graph");
        for(var function:bound.functions())for(var node:function.nodes()){
            checkpoint.check();if(Json.array(node.row().get("consumer_domain_owners")).contains("DP11"))require(actual.contains(List.of(function.function().id(),node.node().id())),"D11 flow cannot omit actual static obligation");
        }
        return new Check(List.of());
    }
}
