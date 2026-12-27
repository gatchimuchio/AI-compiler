package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8LogicalValue.Value;
import aic.R8LogicalValue.Protected;
import aic.R8LogicalValue.ProtectedIdentity;
import aic.R8ManagedMeter.Step;
import aic.R8TypedCore.*;
import aic.R8SymbolCodec.RecordValue;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/** Actual D09 registered cleanup obligation, once-only start and typed terminal observation. */
final class R8CleanupRuntime implements R8LogicalValue.IdentityAuthority {
    enum State { REGISTERED,RUNNING,DISARMED,COMPLETED,FAILED,UNKNOWN }
    enum ResourceDisposition { RETAINED,RETIRED,UNKNOWN }
    record ResourceSettlement(ResourceDisposition disposition,ContentRef evidence){}
    interface Authority {
        ContentRef register(Step step,R8CallRuntime.Frame frame,Value resource,R8CallRuntime.Target cleanup,Set<R8CallRuntime.Cause> causes,String policyId);
        ContentRef start(Step step,R8CallRuntime.Frame frame,Entry entry);
        ContentRef disarm(Step step,R8CallRuntime.Frame frame,Entry entry,String reason);
        ResourceSettlement settle(Step step,R8CallRuntime.Frame frame,Entry entry,R8CallRuntime.Completion completion);
        Value actualTrapPayload(R8CallRuntime.Completion completion,Type expected);
        Value actualUnknownPayload(R8CallRuntime.Completion completion,Type expected);
        ContentRef automaticResult(Entry entry,Value result,ContentRef observation);
        ContentRef independentAfterFailure(Entry prior,Entry next);
    }
    static final class Entry {
        private final R8CleanupRuntime owner;private final long id,sequence;private final R8CallRuntime.Frame frame;private final String policyId;
        private final Set<R8CallRuntime.Cause> conditions;private final R8CallRuntime.Target cleanup;private final R8MemoryOwnership.CleanupReservation reservation;
        private final Value resource;private final R8MemoryOwnership.BoundaryMode mode;private final ProtectedIdentity identity;private final Type type;private final ContentRef registration;
        private Protected token;private State state=State.REGISTERED;private ContentRef started,terminal;private R8CallRuntime.Frame called;
        private Entry(R8CleanupRuntime owner,long id,long sequence,R8CallRuntime.Frame frame,String policyId,Set<R8CallRuntime.Cause> conditions,R8CallRuntime.Target cleanup,R8MemoryOwnership.CleanupReservation reservation,Value resource,R8MemoryOwnership.BoundaryMode mode,ProtectedIdentity identity,Type type,ContentRef registration){this.owner=owner;this.id=id;this.sequence=sequence;this.frame=frame;this.policyId=policyId;this.conditions=Set.copyOf(conditions);this.cleanup=cleanup;this.reservation=reservation;this.resource=resource;this.mode=mode;this.identity=identity;this.type=type;this.registration=registration;}
        long id(){return id;}String policyId(){return policyId;}State state(){return state;}Set<R8CallRuntime.Cause> causes(){return conditions;}ContentRef registration(){return registration;}ContentRef terminal(){return terminal;}R8CallRuntime.Target target(){return cleanup;}Protected token(){return token;}
    }
    record Outcome(Entry entry,Value value,State state,ContentRef evidence){}
    private final R8EvidenceStore store;private final R8MemoryState memory;private final R8CallRuntime calls;private final Authority authority;private final R8SymbolJson.Checkpoint checkpoint;private final String prefix;
    private final Map<Long,Entry> entries=new LinkedHashMap<>();private long sequence=1,observations=1;
    R8CleanupRuntime(R8EvidenceStore store,R8MemoryState memory,R8CallRuntime calls,Authority authority,R8SymbolJson.Checkpoint checkpoint,String prefix){this.store=Objects.requireNonNull(store);this.memory=Objects.requireNonNull(memory);this.calls=Objects.requireNonNull(calls);this.authority=Objects.requireNonNull(authority);this.checkpoint=Objects.requireNonNull(checkpoint);this.prefix=Objects.requireNonNull(prefix);}
    private static AicException fault(String message){return new AicException("E_MEMORY",message);}
    private ContentRef proof(ContentRef ref){if(ref==null||!ref.present())throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual cleanup authority evidence unavailable");store.verifyPresent(ref);return ref;}
    private ContentRef retain(String name,Map<String,Object> data){checkpoint.check();long ordinal=observations++;if(ordinal<=0)throw new AicException("E_LIMIT","Cleanup observation sequence exhausted");return proof(store.putBytes(prefix+"-cleanup-"+ordinal,"application/json",Json.canonicalBytes(Json.obj("schema","AIC.R8.ReferenceCleanupObservation/1","identity",store.identity().wire(),"kind",name,"observation",data),1_048_576)));}
    private void scope(Step step,R8CallRuntime.Frame frame){if(step==null||frame==null||!frame.scope().actor().equals(step.actor)||!frame.graph().moduleId().equals(step.site.module())||!frame.function().id().equals(step.site.function())||(frame.state()!=R8CallRuntime.FrameState.ACTIVE&&frame.state()!=R8CallRuntime.FrameState.EXIT_PENDING)||step.observation()!=R8ManagedMeter.Observation.ADMITTED)throw fault("Exact actual cleanup frame/step required");checkpoint.check();}
    private static R8MemoryOwnership.BoundaryMode mode(String pass){return switch(pass){case "COPY"->R8MemoryOwnership.BoundaryMode.COPY;case "MOVE"->R8MemoryOwnership.BoundaryMode.MOVE;case "BORROW","SHARE_SYNC"->R8MemoryOwnership.BoundaryMode.LOAN;default->throw fault("Unknown cleanup transfer policy");};}
    private static String parent(RecordValue scope){var p=R8TypedCore.option(scope.field("parent_scope_id"));return p==null?null:R8TypedCore.text(p);}
    private String selectPolicy(R8CallRuntime.Frame frame,String block){
        RecordValue attrs=R8TypedCore.record(frame.function().syntax().field("attributes"));Map<String,RecordValue> scopes=R8TypedCore.index(attrs,"handler_scopes","E_TYPE");String selected=null;int depth=-1;
        for(var e:scopes.entrySet())if(R8TypedCore.set(e.getValue(),"protected_block_ids").contains(block)){int n=0;for(String id=e.getKey();id!=null;id=parent(scopes.get(id)))n++;if(n>depth){depth=n;selected=e.getKey();}}
        if(selected!=null)return R8TypedCore.text(scopes.get(selected),"cleanup_policy_id");String found=null;
        for(RecordValue policy:R8TypedCore.records(attrs,"cleanup_policies"))if(R8TypedCore.text(policy,"scope_kind").equals("FUNCTION_FRAME")){if(found!=null)throw fault("Ambiguous frame cleanup policy identity");found=R8TypedCore.text(policy,"id");}
        if(found==null)throw fault("Exact enclosing cleanup policy unavailable");return found;
    }
    synchronized Entry register(Step step,R8CallRuntime.Frame frame,R8MemoryOwnership.Slot source,Protected callee,Type tokenType){
        scope(step,frame);Node node=frame.function().nodes().get(step.site.node());if(node==null||!node.opId().equals("cleanup.register")||!node.resultType().equals(tokenType)||!tokenType.equals(new R8ResultTypes(frame.graph(),null,checkpoint).instantiate("CleanupEntryHandle",List.of())))throw fault("Exact cleanup.register result TypeId required");
        Value resource=frame.ownership().inspect(step,source,List.of());Signature signature=frame.graph().signatures().get(R8TypedCore.text(node.attributes(),"signature"));if(signature==null)throw fault("Exact cleanup signature unavailable");R8CallRuntime.Target cleanup=calls.indirect(callee,signature);
        if(signature.parameters().size()!=1||!signature.parameters().get(0).type().equals(resource.type())||!frame.function().effects().containsAll(signature.effects()))throw fault("Cleanup signature/resource/effects differ");
        var mode=mode(signature.parameters().get(0).passMode());if(mode==R8MemoryOwnership.BoundaryMode.COPY&&!resource.type().copyable()||mode==R8MemoryOwnership.BoundaryMode.MOVE&&!resource.type().movable())throw fault("Cleanup resource ownership incompatible");
        RecordValue unwind=R8TypedCore.record(signature.syntax().field("unwind_policy"));RecordValue returnError=R8TypedCore.record(unwind.field("return_error"));if(signature.resultType()!=null&&!signature.resultType().copyable()&&(R8TypedCore.text(returnError,"kind").equals("NONE")||!signature.resultType().id().equals(R8TypedCore.text(returnError,"result_variant_type"))))throw fault("Cleanup normal result has no explicit discard/typed error contract");
        Set<R8CallRuntime.Cause> causes=new LinkedHashSet<>();for(var item:R8TypedCore.seq(R8TypedCore.record(node.attributes().field("condition")).field("on_exit")))causes.add(R8CallRuntime.Cause.valueOf(R8TypedCore.text(item)));
        if(causes.isEmpty()||causes.contains(R8CallRuntime.Cause.UNKNOWN)||causes.contains(R8CallRuntime.Cause.BLOCKED))throw fault("Cleanup needs exact nonempty semantic exit cause set");String policy=selectPolicy(frame,node.blockId());
        ContentRef qualified=proof(authority.register(step,frame,resource,cleanup,causes,policy));R8MemoryState.ProtectedIssue issue=memory.reserveProtectedIdentity(step,frame.scope(),tokenType,true);R8MemoryOwnership.CleanupReservation reservation=null;
        try{ContentRef observed=retain("REGISTERED",Json.obj("frame",frame.scope().identity(),"entry_id",Long.toString(issue.id()),"policy_id",policy,"signature_hash",cleanup.signatureHash(),"resource_type",resource.type().id(),"causes",causes.stream().map(Enum::name).sorted().toList(),"authority_ref",qualified.wire()));
            reservation=frame.ownership().reserveCleanup(step,source,List.of(),observed);ProtectedIdentity identity=new ProtectedIdentity(store.identity().runId(),BigInteger.valueOf(issue.id()),"cleanup-"+issue.id(),BigInteger.valueOf(frame.scope().lifetimeId()),null,null,Long.toString(step.actor.actorId()),null,null,observed);
            Entry entry=new Entry(this,issue.id(),sequence++,frame,policy,causes,cleanup,reservation,resource,mode,identity,tokenType,observed);entries.put(entry.id,entry);entry.token=memory.publishProtectedIdentity(issue,identity,this,observed);return entry;
        }catch(RuntimeException failure){if(reservation!=null)try{frame.ownership().disarm(step,reservation);}catch(RuntimeException lost){failure.addSuppressed(lost);}try{memory.unknownProtectedIssue(issue,"cleanup_registration_unresolved");}catch(RuntimeException ignored){}throw failure;}
    }
    @Override public synchronized void verifyCurrent(Type type,ProtectedIdentity identity){Entry entry=entries.get(identity.descriptorId().longValueExact());if(entry==null||entry.state!=State.REGISTERED||!entry.type.equals(type)||!entry.identity.equals(identity)||entry.frame.state()==R8CallRuntime.FrameState.CLOSED)throw fault("Stale, unknown or consumed cleanup entry token");}
    private Entry exact(R8CallRuntime.Frame frame,Protected token){verifyCurrent(token.type(),token.identity());Entry entry=entries.get(token.identity().descriptorId().longValueExact());if(entry.frame!=frame||entry.token!=token)throw fault("Cleanup token belongs to another frame or generation");return entry;}
    synchronized void disarm(Step step,R8CallRuntime.Frame frame,Protected token,String reason){
        scope(step,frame);Entry entry=exact(frame,token);if(reason==null||reason.isBlank())throw fault("Exact disarm reason required");ContentRef admitted=proof(authority.disarm(step,frame,entry,reason));
        ContentRef observed=retain("DISARMED",Json.obj("entry_id",Long.toString(entry.id),"reason",reason,"registration_ref",entry.registration.wire(),"authority_ref",admitted.wire()));
        frame.ownership().consumeProtectedControl(step,frame.scope(),token,observed);frame.ownership().disarm(step,entry.reservation);entry.state=State.DISARMED;entry.terminal=observed;memory.retireDelegatedIdentity(token,this,observed);
    }
    synchronized R8CallRuntime.Frame start(Step step,R8CallRuntime.Frame frame,Protected token){
        scope(step,frame);Entry entry=exact(frame,token);ContentRef admitted=proof(authority.start(step,frame,entry));
        try{R8CallRuntime.Frame child=calls.beginCleanup(step,frame,entry.cleanup,entry.reservation,entry.resource,entry.mode,admitted,started->{
                entry.started=started;ContentRef actual=retain("RUNNING",Json.obj("entry_id",Long.toString(entry.id),"registration_ref",entry.registration.wire(),"actual_frame_start",started.wire()));
                frame.ownership().consumeProtectedControl(step,frame.scope(),token,actual);entry.started=actual;entry.state=State.RUNNING;memory.retireDelegatedIdentity(token,this,actual);
            });entry.called=child;return child;
        }catch(RuntimeException failure){if(entry.state==State.RUNNING||entry.started!=null){entry.state=State.UNKNOWN;entry.terminal=entry.started;}throw failure;}
    }
    synchronized Outcome settle(Step step,R8CallRuntime.Frame parent,Entry entry,R8CallRuntime.Completion completion,Type outcomeType,boolean automatic){
        scope(step,parent);if(entry==null||entry.owner!=this||entry.frame!=parent||entry.state!=State.RUNNING||entry.called==null||completion.frame()!=entry.called)throw fault("Actual once-started cleanup call completion differs");
        String member;Value payload=null;R8CallRuntime.Cause cause=completion.cause();int tag;
        switch(cause){
            case NORMAL_RETURN -> {member="COMPLETED";tag=0;if(completion.value()!=null&&!completion.value().type().copyable())throw fault("Normal cleanup result contains live non-discardable owner");}
            case RETURN_ERROR -> {member="RETURN_ERROR";tag=2;if(!(completion.value() instanceof R8LogicalValue.Variant variant)||variant.payload()==null)throw fault("Actual cleanup typed ReturnError payload missing");payload=variant.payload();}
            case TYPED_UNWIND -> {member="EXCEPTION";tag=3;payload=completion.value();if(payload==null)throw fault("Actual cleanup exception payload missing");}
            case TRAP_EXIT -> {member="TRAP";tag=4;}
            case UNKNOWN -> {member="UNKNOWN";tag=5;}
            case BLOCKED -> throw fault("Started cleanup cannot fabricate a pre-start result");
            default -> throw fault("Unknown cleanup completion disposition");
        }
        RecordValue unwind=R8TypedCore.record(entry.cleanup.signature().syntax().field("unwind_policy"));RecordValue returns=R8TypedCore.record(unwind.field("return_error"));String e=R8TypedCore.text(returns,"kind").equals("NONE")?"NONE":R8TypedCore.text(returns,"payload_type");Set<String> exceptions=R8TypedCore.set(unwind,"escaping_exception_types");String x="NONE";
        if(exceptions.size()==1)x=exceptions.iterator().next();else if(exceptions.size()>1){Component c=R8LogicalValue.member(outcomeType,"EXCEPTION");Type carrier=parent.graph().type(c.typeId());Set<String> declared=new LinkedHashSet<>();if(carrier.kind()!=TypeKind.VARIANT)throw fault("Multiple escaping cleanup types require exact typed variant");for(Component alternative:carrier.components()){if(alternative.typeId()==null||!declared.add(alternative.typeId()))throw fault("Ambiguous cleanup exception variant");}if(!declared.equals(exceptions))throw fault("Cleanup exception carrier population differs");x=carrier.id();if(cause==R8CallRuntime.Cause.TYPED_UNWIND){String id=payload.type().id();Component chosen=carrier.components().stream().filter(a->id.equals(a.typeId())).findFirst().orElseThrow(()->fault("Undeclared cleanup exception"));payload=R8LogicalValue.variant(parent.graph(),carrier,chosen.tag(),payload);}}
        Type expected=new R8ResultTypes(parent.graph(),null,checkpoint).instantiate("CleanupOutcomeTyped",List.of(e,x));if(!expected.equals(outcomeType))throw fault("Exact nominal cleanup outcome TypeId differs");Component component=R8LogicalValue.member(outcomeType,member);if(!component.tag().equals(BigInteger.valueOf(tag)))throw fault("Cleanup outcome tag differs from adopted registry");
        if(cause==R8CallRuntime.Cause.TRAP_EXIT)payload=authority.actualTrapPayload(completion,parent.graph().type(component.typeId()));else if(cause==R8CallRuntime.Cause.UNKNOWN)payload=authority.actualUnknownPayload(completion,parent.graph().type(component.typeId()));
        Value result=R8LogicalValue.variant(parent.graph(),outcomeType,BigInteger.valueOf(tag),payload);ResourceSettlement actual=authority.settle(step,parent,entry,completion);if(actual==null)throw fault("Actual cleanup resource disposition missing");proof(actual.evidence());
        State state=cause==R8CallRuntime.Cause.UNKNOWN||actual.disposition()==ResourceDisposition.UNKNOWN?State.UNKNOWN:cause==R8CallRuntime.Cause.NORMAL_RETURN?State.COMPLETED:State.FAILED;
        ContentRef observed=retain(state.name(),Json.obj("entry_id",Long.toString(entry.id),"cause",cause.name(),"start_ref",entry.started.wire(),"call_closure_ref",completion.closure().wire(),"resource_disposition",actual.disposition().name(),"resource_ref",actual.evidence().wire(),"result_type",outcomeType.id(),"result_tag",Integer.toString(tag)));
        if(entry.mode!=R8MemoryOwnership.BoundaryMode.MOVE){if(actual.disposition()==ResourceDisposition.RETAINED)parent.ownership().disarm(step,entry.reservation);else parent.ownership().cleanupObserved(step,entry.reservation,actual.evidence(),actual.disposition()==ResourceDisposition.RETIRED);}
        entry.state=state;entry.terminal=observed;if(automatic){ContentRef automaticEvidence=proof(authority.automaticResult(entry,result,observed));calls.acceptAutomaticCleanup(parent,completion,result,automaticEvidence);}return new Outcome(entry,result,state,observed);
    }
    synchronized R8MemoryOwnership.Slot bindExplicitOutcome(Step step,R8CallRuntime.Frame parent,Outcome outcome,R8CallRuntime.Completion completion,String resultId){
        scope(step,parent);if(outcome.entry().frame!=parent||outcome.entry().terminal!=outcome.evidence()||outcome.entry().called!=completion.frame())throw fault("Exact explicit cleanup result observation required");return calls.bindCleanupResult(step,parent,completion,outcome.value(),resultId,outcome.evidence());
    }
    /** LIFO within each exact exited scope. Caller supplies already validated inner-to-outer scope order. */
    synchronized Entry next(Step step,R8CallRuntime.Frame frame,String policy,R8CallRuntime.Cause cause){
        scope(step,frame);List<Entry> same=entries.values().stream().filter(e->e.frame==frame&&e.policyId.equals(policy)).sorted(Comparator.comparingLong((Entry e)->e.sequence).reversed()).toList();Entry priorFailure=null;
        for(Entry entry:same){checkpoint.check();switch(entry.state){
            case RUNNING,UNKNOWN -> throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Unresolved cleanup entry blocks further dependent effects");
            case FAILED -> priorFailure=entry;
            case REGISTERED -> {if(priorFailure!=null)proof(authority.independentAfterFailure(priorFailure,entry));if(entry.conditions.contains(cause))return entry;disarm(step,frame,entry.token,"exit-condition-not-selected/"+cause.name());}
            case COMPLETED,DISARMED -> { }
        }}return null;
    }
    synchronized ContentRef closure(R8CallRuntime.Frame frame,List<String> policies,R8CallRuntime.Cause primary){
        List<Entry> matching=entries.values().stream().filter(e->e.frame==frame&&policies.contains(e.policyId)).toList();for(Entry entry:matching)if(entry.state==State.REGISTERED||entry.state==State.RUNNING||entry.state==State.UNKNOWN)throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Cleanup scope not conclusively settled");
        return retain("SCOPE_SETTLED",Json.obj("frame",frame.scope().identity(),"primary_cause",primary.name(),"policies",List.copyOf(policies),"entries",matching.stream().map(e->Json.obj("entry_id",Long.toString(e.id),"state",e.state.name(),"terminal_ref",e.terminal.wire())).toList()));
    }
}
