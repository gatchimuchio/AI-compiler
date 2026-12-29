package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8LogicalValue.Value;
import aic.R8LogicalValue.Protected;
import aic.R8LogicalValue.ProtectedIdentity;
import aic.R8ManagedMeter.Actor;
import aic.R8ManagedMeter.Step;
import aic.R8ManagedMeter.WorkerKey;
import aic.R8MemoryState.Scope;
import aic.R8TypedCore.Type;
import aic.R8TypedCore.Graph;
import aic.R8TypedCore.TypeKind;
import java.math.BigInteger;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/** D11 protected actor/worker/handle lifecycle with gated actual birth and terminal observation. */
final class R8ActorRuntime implements R8LogicalValue.IdentityAuthority {
    enum Kind { THREAD,TASK }
    enum State { RESERVED,STARTED,RUNNING,TERMINAL,UNKNOWN }
    enum JoinState { JOINABLE,DETACHED,RETIRED,UNKNOWN }
    enum BirthState { STARTED,PROVED_UNSTARTED,UNKNOWN }
    enum WaitState { TERMINAL,TIMEOUT,UNKNOWN }
    enum CancelState { REQUESTED,CANCELLED,ALREADY_TERMINAL,UNKNOWN }
    enum TerminalState { RETURNED,FAILED,CANCELLED,TRAPPED,TIMEOUT,LIMIT,UNKNOWN }
    record WorkerChoice(boolean newWorker,WorkerKey existing,ContentRef evidence){}
    record Birth(BirthState state,String nativeIdentity,long nativeGeneration,ContentRef actual,ContentRef startIntent){Birth{Objects.requireNonNull(state);Objects.requireNonNull(actual);if(state==BirthState.STARTED&&(nativeIdentity==null||nativeIdentity.isBlank()||nativeGeneration<=0))throw invalid("Actual worker birth identity missing");}}
    record Handoff(List<Value> received,ContentRef evidence){Handoff{received=List.copyOf(received);}}
    record WaitObservation(WaitState state,ContentRef actual,boolean workerQuiescent){WaitObservation{Objects.requireNonNull(state);Objects.requireNonNull(actual);}}
    record TerminalDiagnostic(String serviceId,String code,String category,String publicNativeCode,String visibleAlternative,ContentRef observation){
        TerminalDiagnostic{Objects.requireNonNull(serviceId);Objects.requireNonNull(code);Objects.requireNonNull(category);Objects.requireNonNull(visibleAlternative);Objects.requireNonNull(observation);}
    }
    record TerminalValue(Value value,ContentRef evidence,boolean publicVariant,TerminalState kind,ContentRef cancellationProof,TerminalDiagnostic diagnostic){
        TerminalValue{Objects.requireNonNull(kind);Objects.requireNonNull(evidence);}
        TerminalValue(Value value,ContentRef evidence,boolean publicVariant,TerminalState kind,ContentRef cancellationProof){this(value,evidence,publicVariant,kind,cancellationProof,null);}
    }
    record FailureCustody(Scope supervisor,Value retained,ContentRef registration,ContentRef evidence){}
    record EscrowPlan(long backingBytes,ContentRef evidence){EscrowPlan{if(backingBytes<=0)throw invalid("Actual bounded actor result backing required");}}
    record ResultEscrow(Scope scope,long backingBytes,ContentRef registration){}
    record ResultTransfer(Value value,Value receivedPayload,ContentRef evidence,ContentRef escrowClosure){ResultTransfer(Value value,ContentRef evidence,ContentRef escrowClosure){this(value,value,evidence,escrowClosure);}}
    record DetachedDisposition(Scope supervisor,Value retained,ContentRef evidence,ContentRef escrowClosure){}
    record SpawnOutcome(BirthState state,Protected handle,ContentRef evidence){}
    record JoinOutcome(WaitState state,Value value,R8MemoryOwnership.CallParcel parcel,ContentRef evidence){}
    record Cancellation(CancelState state,ContentRef actual){}
    record SpawnRequest(R8ServiceRuntime.Invocation invocation,R8CallRuntime.Frame caller,R8CallRuntime.Target target,List<R8MemoryOwnership.BoundaryInput> args,Type childTokenType,Type resultType,Kind kind){SpawnRequest{args=List.copyOf(args);}}
    interface Authority {
        ContentRef current(Step step,Scope scope);
        WorkerChoice choose(SpawnRequest request);
        ContentRef admit(SpawnRequest request,Scope child,WorkerChoice choice);
        ContentRef handoffPlan(SpawnRequest request,Scope child,ContentRef admission);
        EscrowPlan planResultEscrow(SpawnRequest request,Scope child,ContentRef admission);
        ResultEscrow reserveResultEscrow(SpawnRequest request,Scope child,ContentRef admission,EscrowPlan plan,R8ManagedMeter.Reservation reservation);
        ContentRef abandonSpawnPreparation(SpawnRequest request,Scope child,ContentRef admission,ContentRef handoffPlan,ResultEscrow escrow,ContentRef provedUnstarted);
        ContentRef holdSpawnPreparation(SpawnRequest request,Scope child,ContentRef admission,ContentRef handoffPlan,ResultEscrow escrow,ContentRef latestActual);
        Birth createGated(SpawnRequest request,Entry entry,ContentRef admission);
        Handoff transferArguments(SpawnRequest request,Entry entry,ContentRef plan,Birth birth,R8ConcurrencyLedger.Event parentStart);
        ContentRef releaseGate(Entry entry,Protected childToken,List<R8MemoryOwnership.CallParcel> actualArguments,Birth birth);
        ContentRef verifyEntry(Entry entry,ContentRef actualSchedulerStart);
        TerminalValue terminalValue(Entry entry,R8CallRuntime.Completion completion,ContentRef actualExit);
        ContentRef verifyTerminalDiagnostic(Entry entry,R8CallRuntime.Completion completion,TerminalDiagnostic diagnostic,ContentRef actualExit);
        FailureCustody preserveFailurePayload(Entry entry,R8CallRuntime.Completion completion,Value source,R8MemoryOwnership.CallParcel parcel,ContentRef actualExit);
        ContentRef verifyTerminalEscrow(Entry entry,TerminalValue terminal,R8MemoryOwnership.CallParcel parcel,ContentRef actualExit);
        ContentRef verifyTerminal(Entry entry,ContentRef actualExit);
        WaitObservation observeWait(Step step,Scope scope,Entry entry,R8SyncRuntime.Deadline deadline);
        ContentRef verifyJoin(Step step,Scope scope,Entry entry,WaitObservation actual);
        ResultTransfer transferResult(Step step,Scope scope,Entry entry,R8ConcurrencyLedger.Event terminalJoin,Graph recipientGraph,Type terminalType,ContentRef actual);
        ContentRef detach(Step step,Scope scope,Entry entry);
        Cancellation cancel(Step step,Scope scope,Entry entry);
        ContentRef verifyHandle(Entry entry,Scope holder);
        ContentRef authorizeHandleTransfer(Step operation,Entry entry,Scope source,Scope recipient,Protected original,ContentRef actualPlan);
        ContentRef confirmHandleTransfer(Entry entry,Scope source,Scope recipient,Protected original,long successor,ContentRef admission,ContentRef actualHandoff);
        ContentRef proveHandleTransferUnused(Entry entry,Scope source,Scope recipient,Protected original,long successor,ContentRef admission,ContentRef actualUnused);
        ContentRef authorizeSupervisorHandleTransfer(Entry producer,Entry handle,Scope source,Scope recipient,Protected original,ContentRef terminalObservation,ContentRef actualPlan);
        ContentRef confirmSupervisorHandleTransfer(Entry producer,Entry handle,Scope source,Scope recipient,Protected original,long successor,ContentRef admission,ContentRef actualHandoff);
        ContentRef proveSupervisorHandleUnused(Entry producer,Entry handle,Scope source,Scope recipient,Protected original,long successor,ContentRef admission,ContentRef actualUnused);
        R8MemoryOwnership ownership(Scope actualScope);
        DetachedDisposition preserveDetached(Entry entry,TerminalValue terminal,ContentRef actualExit);
    }
    static final class Entry {
        private final R8ActorRuntime owner;private final Kind kind;private final long id;private final Scope child;private Scope holder;private final WorkerChoice choice;private final R8CallRuntime.Target target;
        private final R8ManagedMeter.Reservation held;private final R8MemoryState.ProtectedIssue issue;private final R8EffectRuntime.ChildIssue tokenIssue;
        private final R8MemoryOwnership.BoundaryBatch transfer;private final ContentRef admission,plan;private final ResultEscrow escrow;
        private State state=State.RESERVED;private JoinState join=JoinState.JOINABLE;private Birth birth;private Protected handle,childToken;private ProtectedIdentity identity;private PendingHandleTransfer handleTransfer;
        private List<R8MemoryOwnership.CallParcel> args=List.of();private R8CallRuntime.Frame frame;private R8ConcurrencyLedger.Event startEvent,terminalEvent;private TerminalValue terminal;private R8CallRuntime.Completion completion;private R8MemoryOwnership.CallParcel resultParcel;private Value escrowValue;private FailureCustody failureCustody;private ContentRef diagnosticRegistration;private SupervisorCustody supervisorCustody;
        private ContentRef started,closed,finalWorker,resultRegistration;private long lifecycleSequence;private String terminalState;private R8ManagedMeter.Charge metadata;private boolean workerSettled,waiting,cancellationRequested,enterReady;
        private Entry(R8ActorRuntime owner,Kind kind,long id,Scope child,Scope holder,WorkerChoice choice,R8CallRuntime.Target target,R8ManagedMeter.Reservation held,R8MemoryState.ProtectedIssue issue,R8EffectRuntime.ChildIssue tokenIssue,R8MemoryOwnership.BoundaryBatch transfer,ContentRef admission,ContentRef plan,ResultEscrow escrow){this.owner=owner;this.kind=kind;this.id=id;this.child=child;this.holder=holder;this.choice=choice;this.target=target;this.held=held;this.issue=issue;this.tokenIssue=tokenIssue;this.transfer=transfer;this.admission=admission;this.plan=plan;this.escrow=Objects.requireNonNull(escrow);}
        long id(){return id;}Kind kind(){return kind;}Scope child(){return child;}Scope holder(){return holder;}State state(){return state;}JoinState joinState(){return join;}R8CallRuntime.Target target(){return target;}Protected childToken(){return childToken;}Birth birth(){return birth;}ContentRef started(){return started;}ContentRef closed(){return closed;}
        ResultEscrow escrow(){return escrow;}
        Value escrowValue(){return escrowValue;} FailureCustody failureCustody(){return failureCustody;} ContentRef diagnosticRegistration(){return diagnosticRegistration;}
    }
    static final class SupervisorCapabilityAdmission {
        private final Scope source,recipient;private final Protected original;private final R8ManagedMeter.Site origin;private final ContentRef observation,plan;
        private SupervisorCapabilityAdmission(Scope source,Scope recipient,Protected original,R8ManagedMeter.Site origin,ContentRef observation,ContentRef plan){this.source=source;this.recipient=recipient;this.original=original;this.origin=origin;this.observation=observation;this.plan=plan;}
        Scope source(){return source;} Scope recipient(){return recipient;} Protected original(){return original;}
        R8ManagedMeter.Site origin(){return origin;} ContentRef observation(){return observation;} ContentRef plan(){return plan;}
    }
    private record SupervisorCapability(R8CapabilityRuntime runtime,R8CapabilityRuntime.PendingTransfer transfer,Scope recipient){}
    private static final class SupervisorCustody {
        private final Entry producer;private final Value source;private final R8ManagedMeter.Site site;private final ContentRef observation;
        private final List<PendingHandleTransfer> transfers=new ArrayList<>();
        private final List<SupervisorCapability> capabilities=new ArrayList<>();
        private SupervisorCustody(Entry producer,Value source,R8ManagedMeter.Site site,ContentRef observation){this.producer=producer;this.source=source;this.site=site;this.observation=observation;}
    }
    static final class PendingHandleTransfer {
        private final R8ActorRuntime owner;private final Step operation;private final SupervisorCustody custody;private final Entry entry;private final Scope source,recipient;private final Protected original;private final R8MemoryState.ProtectedIssue issue;private final ContentRef admission;private boolean settled;private Protected published;
        private PendingHandleTransfer(R8ActorRuntime owner,Step operation,SupervisorCustody custody,Entry entry,Scope source,Scope recipient,Protected original,R8MemoryState.ProtectedIssue issue,ContentRef admission){this.owner=owner;this.operation=operation;this.custody=custody;this.entry=entry;this.source=source;this.recipient=recipient;this.original=original;this.issue=issue;this.admission=admission;}
    }
    private final R8EvidenceStore store;private final R8ManagedMeter meter;private final R8MemoryState memory;private final R8EffectRuntime effects;private final R8CallRuntime calls;private final R8ConcurrencyLedger ledger;private final Authority authority;private final R8SymbolJson.Checkpoint checkpoint;private final String prefix;
    private final Object lock=new Object();private final Map<Long,Entry> entries=new LinkedHashMap<>(),handles=new LinkedHashMap<>();private long actorIds,ordinal=1,mainSequence;private Actor mainActor;private Scope mainScope;private boolean mainRunning,mainTerminal;private final List<Map<String,Object>> lifecycleRows=new ArrayList<>();private final List<ContentRef> lifecycleRefs=new ArrayList<>();
    R8ActorRuntime(R8EvidenceStore store,R8ManagedMeter meter,R8MemoryState memory,R8EffectRuntime effects,R8CallRuntime calls,R8ConcurrencyLedger ledger,Authority authority,R8SymbolJson.Checkpoint checkpoint,String prefix){this.store=Objects.requireNonNull(store);this.meter=Objects.requireNonNull(meter);this.memory=Objects.requireNonNull(memory);this.effects=Objects.requireNonNull(effects);this.calls=Objects.requireNonNull(calls);this.ledger=Objects.requireNonNull(ledger);this.authority=Objects.requireNonNull(authority);this.checkpoint=Objects.requireNonNull(checkpoint);this.prefix=Objects.requireNonNull(prefix);}
    private static AicException invalid(String why){return new AicException("E_MEMORY",why);}
    private static AicException blocked(String why){return new AicException("E_ENFORCEMENT_UNAVAILABLE",why);}
    private ContentRef proof(ContentRef actual){if(actual==null||!actual.present())throw blocked("Actual actor/worker observation unavailable");store.verifyPresent(actual);return actual;}
    private void current(Step step,Scope scope){if(step==null||scope==null||!step.actor.equals(scope.actor())||step.observation()!=R8ManagedMeter.Observation.ADMITTED)throw invalid("Actual original semantic actor occurrence required");checkpoint.check();proof(authority.current(step,scope));}
    synchronized void registerMain(Actor actor,Scope scope,ContentRef actualBirth,R8ManagedMeter.Site site){if(actorIds!=0||!actor.equals(scope.actor())||actor.worker()!=meter.mainWorker())throw invalid("Actual run main actor already registered or mismatched");proof(actualBirth);ledger.registerActor(actor,R8ConcurrencyLedger.ActorKind.NATIVE_THREAD,scope,actualBirth,null,site);actorIds=actor.actorId();mainActor=actor;mainScope=scope;mainEvent(site.node(),"STARTED",none("Main actor result pending"),actualBirth,List.of());}
    private synchronized long actorId(){if(actorIds<=0||actorIds==Long.MAX_VALUE)throw new AicException("E_LIMIT","Logical actor identity exhausted or main unregistered");return ++actorIds;}
    private ContentRef retain(String kind,Entry entry,Map<String,Object> data){return retain(kind,entry.child,entry.kind,data);}
    private ContentRef retain(String kind,Scope child,Kind actorKind,Map<String,Object> data){
        long n;synchronized(lock){n=ordinal++;}if(n<=0)throw new AicException("E_LIMIT","Actor observation sequence exhausted");
        return proof(store.putBytes(prefix+"-actor-"+n,"application/json",Json.canonicalBytes(Json.obj("kind","ActorLifecycleObservation","run",store.identity().wire(),"transition",kind,"actor_id",Long.toString(child.actor().actorId()),"actor_generation",Long.toString(child.actor().generation()),"actor_kind",actorKind.name(),"worker_id",Long.toString(child.actor().worker().id),"worker_generation",Long.toString(child.actor().worker().generation),"scope",child.identity(),"observed",data),1_048_576)));
    }
    private void actorEvent(Entry entry,String site,String actorState,String handleState,ContentRef result,ContentRef guard,ContentRef effect,List<R8ConcurrencyLedger.Event> relations){
        long seq=++entry.lifecycleSequence;String eventId=prefix+"-actor-lifecycle-"+entry.id+"-"+seq;proof(guard);if(effect.present())proof(effect);if(result.present())proof(result);
        Map<String,Object> actorWire;if(entry.startEvent!=null)actorWire=Json.object(entry.startEvent.wire(store.identity()).get("actor"));else{
            Map<String,Object> identity=entry.birth!=null&&entry.birth.state()==BirthState.STARTED?Json.obj("kind","KNOWN","value",entry.birth.nativeIdentity()):Json.obj("kind","UNKNOWN","reason","actual-worker-birth-not-established");Map<String,Object> generation=entry.birth!=null&&entry.birth.state()==BirthState.STARTED?Json.obj("kind","KNOWN","value",Long.toString(entry.birth.nativeGeneration())):Json.obj("kind","UNKNOWN","reason","actual-worker-generation-not-established");
            actorWire=Json.obj("actor_id",Long.toString(entry.id),"generation",Long.toString(entry.child.actor().generation()),"actual_worker_id",identity,"actual_worker_generation",generation,"actor_kind",entry.kind==Kind.THREAD?"NATIVE_THREAD":"LOGICAL_TASK","creation_scope",Json.obj("actor_id",Long.toString(entry.child.actor().actorId()),"scope_kind",entry.child.kind().name(),"scope_identity",entry.child.identity(),"lifetime_id",Long.toString(entry.child.lifetimeId())));}
        Map<String,Object> row=Json.obj("kind","ActorEvent","run",store.identity().wire(),"event_id",eventId,"actor",actorWire,"site",site,"sequence",Long.toString(seq),"actor_state",actorState,"handle_state",handleState,"result",result.wire(),"guard_evidence",guard.wire(),"effect_evidence",effect.wire(),"edge_refs",relations.stream().map(R8ConcurrencyLedger.Event::id).distinct().toList());
        ContentRef retained=store.putJson(eventId,"DP11_FinalConcurrencyArtifacts.schema.json","ActorEvent",row);proof(retained);synchronized(lock){lifecycleRows.add(Map.copyOf(row));lifecycleRefs.add(retained);}
    }
    List<Map<String,Object>> actorRows(){synchronized(lock){return List.copyOf(lifecycleRows);}}
    List<ContentRef> actorEventRefs(){synchronized(lock){return List.copyOf(lifecycleRefs);}}
    private static ContentRef none(String reason){return ContentRef.notCreated(reason);}
    private void mainEvent(String site,String state,ContentRef result,ContentRef actual,List<R8ConcurrencyLedger.Event> relations){
        proof(actual);if(result.present())proof(result);long seq=++mainSequence;String eventId=prefix+"-main-actor-lifecycle-"+seq;Map<String,Object> row=Json.obj("kind","ActorEvent","run",store.identity().wire(),"event_id",eventId,"actor",ledger.actorIdentity(mainActor),"site",site,"sequence",Long.toString(seq),"actor_state",state,"handle_state","NONE","result",result.wire(),"guard_evidence",actual.wire(),"effect_evidence",none("Mechanical main actor lifecycle").wire(),"edge_refs",relations.stream().map(R8ConcurrencyLedger.Event::id).distinct().toList());ContentRef ref=store.putJson(eventId,"DP11_FinalConcurrencyArtifacts.schema.json","ActorEvent",row);proof(ref);synchronized(lock){lifecycleRows.add(Map.copyOf(row));lifecycleRefs.add(ref);}
    }
    synchronized void observeMainRunning(R8CallRuntime.Frame frame,ContentRef actual){if(mainRunning||mainTerminal||mainActor==null||!frame.scope().actor().equals(mainActor)||frame.parent()!=null)throw invalid("Exact actual main actor root frame required");proof(frame.start());mainEvent(frame.function().entry(),"RUNNING",none("Main actor result pending"),proof(actual),List.of());mainRunning=true;}
    synchronized void observeMainTerminal(R8CallRuntime.Completion completion,ContentRef actual){if(!mainRunning||mainTerminal||completion==null||!completion.frame().scope().actor().equals(mainActor)||completion.frame().parent()!=null)throw invalid("Exact actual main actor terminal required");proof(completion.closure());String state=switch(completion.cause()){case NORMAL_RETURN,RETURN_ERROR->"RETURNED";case TRAP_EXIT->"TRAPPED";case TYPED_UNWIND,BLOCKED->"FAILED";case UNKNOWN->"UNKNOWN";};mainEvent(completion.terminalStep().site.node(),state,completion.closure(),proof(actual),List.of());mainTerminal=true;}
    private long actorMetadata(){long result=0;for(Map<String,Object> row:R8Product.current().linesAsset("DP08_FinalNativeSidecarLayout.jsonl")){String id=String.valueOf(row.get("id"));if(List.of("IdentityRecord","OwnerScopeRecord","ActorHandlePayload","TaggedEventSlot").contains(id)){long bytes=Long.parseLong(String.valueOf(row.get("stride_bytes")));result=Math.addExact(result,List.of("IdentityRecord","OwnerScopeRecord").contains(id)?Math.multiplyExact(bytes,2):bytes);}}if(result<=0)throw blocked("Frozen actor metadata geometry unavailable");return result;}
    SpawnOutcome spawn(SpawnRequest request,R8ServiceRuntime.StartReporter reporter){
        var invocation=request.invocation();Step step=invocation.step();Scope scope=invocation.scope();current(step,scope);
        if(!scope.equals(request.caller().scope())||request.kind()==Kind.THREAD&&request.resultType().kind()!=TypeKind.THREAD||request.kind()==Kind.TASK&&request.resultType().kind()!=TypeKind.TASK)throw invalid("Actual actor spawn signature/result differs");
        WorkerChoice choice=authority.choose(request);
        if(choice==null||request.kind()==Kind.THREAD&&!choice.newWorker()||choice.newWorker()!=(choice.existing()==null))throw invalid("Exact actual actor worker selection required");
        proof(choice.evidence());WorkerKey worker=choice.newWorker()?meter.planWorker(scope.actor().worker().process):choice.existing();
        long id=actorId();Actor actor=new Actor(worker,id,1);Scope child=new Scope(actor,R8MemoryState.ScopeKind.FUNCTION_FRAME,request.target().graph().moduleId()+"/"+request.target().function().id()+"/actor-"+id,id);
        ContentRef admission=proof(authority.admit(request,child,choice));var geometry=calls.actorGeometry(request.target());
        EscrowPlan escrowPlan=Objects.requireNonNull(authority.planResultEscrow(request,child,admission));proof(escrowPlan.evidence());
        long metadata=Math.addExact(actorMetadata(),escrowPlan.backingBytes()),combined=Math.addExact(metadata,geometry.accountedBytes());
        Map<R8ManagedMeter.CounterKey,Long> counters=new LinkedHashMap<>();counters.put(meter.runKey(R8ManagedMeter.Metric.NATIVE_HEAP),combined);
        if(choice.newWorker())counters.put(meter.runKey(R8ManagedMeter.Metric.NATIVE_THREADS),1L);
        var held=meter.reserve(step,new R8ManagedMeter.Demand(counters,Map.of(worker,1L),List.of(),choice.newWorker()?List.of(worker):List.of()));
        ContentRef plan=null,latest=admission;ResultEscrow escrow=null;R8MemoryState.ProtectedIssue issue=null;R8EffectRuntime.ChildIssue childIssue=null;
        Entry entry=null;R8ConcurrencyLedger.Permit spawnPermit=null,childPermit=null;boolean birthAttempted=false,preparationSettled=false;
        try{
            plan=proof(authority.handoffPlan(request,child,admission));latest=plan;
            var transfer=request.caller().ownership().prepareActorBoundary(step,scope,child,request.args(),plan);
            issue=memory.reserveProtectedIdentity(step,scope,request.resultType(),false);
            childIssue=effects.reserveChild(invocation.effect(),child,request.childTokenType(),plan);
            escrow=Objects.requireNonNull(authority.reserveResultEscrow(request,child,admission,escrowPlan,held));latest=proof(escrow.registration());
            if(escrow.backingBytes()!=escrowPlan.backingBytes()||!escrow.scope().actor().equals(child.actor())||escrow.scope().equals(child)||escrow.scope().kind()!=R8MemoryState.ScopeKind.HEAP_OWNER)throw invalid("Actual distinct child-owned result escrow required");
            entry=new Entry(this,request.kind(),id,child,scope,choice,request.target(),held,issue,childIssue,transfer,admission,plan,escrow);
            synchronized(lock){entries.put(id,entry);}
            actorEvent(entry,step.site.node(),"RESERVED","NONE",none("No actor result"),admission,invocation.effect().authorization(),List.of());
            spawnPermit=ledger.reserve(step,scope,"actor.spawn",R8ConcurrencyLedger.SemanticEvent.ACTOR,null,null,admission);
            birthAttempted=true;Birth birth=authority.createGated(request,entry,admission);
            if(birth==null)throw blocked("Actual gated actor birth unavailable");latest=proof(birth.actual());entry.birth=birth;
            if(birth.state()==BirthState.PROVED_UNSTARTED){
                ContentRef unused=retain("PROVED_UNSTARTED",entry,Json.obj("actual",birth.actual().wire()));
                latest=proof(authority.abandonSpawnPreparation(request,child,admission,plan,escrow,unused));preparationSettled=true;
                ledger.abandon(spawnPermit,latest);spawnPermit=null;effects.cancelChild(childIssue,latest);memory.cancelProtectedIssue(issue,latest);meter.finishKnownUnused(held,latest.artifactId());
                entry.join=JoinState.RETIRED;entry.closed=latest;actorEvent(entry,step.site.node(),"RESERVED","RETIRED",none("Actor proved unstarted"),latest,invocation.effect().authorization(),List.of());
                return new SpawnOutcome(birth.state(),null,latest);
            }
            if(birth.state()==BirthState.UNKNOWN)throw blocked("Actual gated actor start unresolved");
            reporter.observed(birth.actual());if(choice.newWorker())meter.observeWorkerStarted(held,worker,birth.actual().artifactId());entry.state=State.STARTED;
            entry.metadata=meter.observeCommitted(held,Map.of(meter.runKey(R8ManagedMeter.Metric.NATIVE_HEAP),metadata),Map.of(),birth.actual().artifactId());
            ledger.registerActor(actor,request.kind()==Kind.THREAD?R8ConcurrencyLedger.ActorKind.NATIVE_THREAD:R8ConcurrencyLedger.ActorKind.LOGICAL_TASK,child,birth.actual(),step,null);
            var parentEvent=ledger.observe(spawnPermit,null,null,List.of(),List.of(),birth.actual());spawnPermit=null;
            Handoff actual=Objects.requireNonNull(authority.transferArguments(request,entry,plan,birth,parentEvent));latest=proof(actual.evidence());
            entry.args=request.caller().ownership().startActorBoundary(transfer,actual.received(),latest);
            entry.childToken=effects.publishChild(childIssue,birth.actual());ContentRef gate=proof(authority.releaseGate(entry,entry.childToken,entry.args,birth));latest=gate;
            childPermit=ledger.reserve(step,child,"actor.start",R8ConcurrencyLedger.SemanticEvent.ACTOR,null,null,gate);
            entry.startEvent=ledger.observe(childPermit,null,null,List.of(new R8ConcurrencyLedger.SyncSource(parentEvent,R8ConcurrencyLedger.SyncKind.SPAWN_START,gate)),List.of(),gate);childPermit=null;
            entry.started=retain("STARTED",entry,Json.obj("birth_ref",birth.actual().wire(),"gate_ref",gate.wire(),"argument_handoff_ref",actual.evidence().wire(),"start_event",entry.startEvent.id()));latest=entry.started;
            ProtectedIdentity identity=new ProtectedIdentity(store.identity().runId(),BigInteger.valueOf(issue.id()),"actor-handle-"+id,BigInteger.valueOf(actor.generation()),null,null,Long.toString(scope.actor().actorId()),null,null,entry.started);
            entry.identity=identity;synchronized(lock){handles.put(issue.id(),entry);}
            entry.handle=memory.publishProtectedIdentity(issue,identity,this,entry.started);
            actorEvent(entry,step.site.node(),"STARTED","JOINABLE",none("Actor result pending"),entry.started,invocation.effect().authorization(),List.of(parentEvent,entry.startEvent));
            synchronized(lock){entry.enterReady=true;lock.notifyAll();}
            return new SpawnOutcome(BirthState.STARTED,entry.handle,entry.started);
        }catch(RuntimeException|OutOfMemoryError failure){
            if(!birthAttempted){
                boolean settled=false;
                try{
                    ContentRef noBirth=retain("PROVED_NO_BIRTH_ATTEMPT",child,request.kind(),Json.obj("admission_ref",admission.wire(),"last_actual",latest.wire()));
                    latest=proof(authority.abandonSpawnPreparation(request,child,admission,plan,escrow,noBirth));preparationSettled=true;
                    if(spawnPermit!=null){ledger.abandon(spawnPermit,latest);spawnPermit=null;}
                    if(childIssue!=null)effects.cancelChild(childIssue,latest);
                    if(issue!=null)memory.cancelProtectedIssue(issue,latest);
                    meter.finishKnownUnused(held,latest.artifactId());
                    if(entry!=null){entry.join=JoinState.RETIRED;entry.closed=latest;actorEvent(entry,step.site.node(),"RESERVED","RETIRED",none("No actor birth attempted"),latest,invocation.effect().authorization(),List.of());}
                    settled=true;
                }catch(RuntimeException uncertainty){failure.addSuppressed(uncertainty);}
                if(settled)throw failure;
            }
            if(!preparationSettled)try{latest=proof(authority.holdSpawnPreparation(request,child,admission,plan,escrow,latest));}catch(RuntimeException uncertainty){failure.addSuppressed(uncertainty);}
            if(spawnPermit!=null)try{ledger.holdUnknown(spawnPermit,latest);}catch(RuntimeException uncertainty){failure.addSuppressed(uncertainty);}
            if(childPermit!=null)try{ledger.holdUnknown(childPermit,latest);}catch(RuntimeException uncertainty){failure.addSuppressed(uncertainty);}
            if(entry!=null){
                entry.state=State.UNKNOWN;entry.join=JoinState.UNKNOWN;entry.closed=latest;
                if(entry.metadata!=null)try{meter.holdReleaseUnknown(entry.metadata,latest.artifactId());}catch(RuntimeException uncertainty){failure.addSuppressed(uncertainty);}
                try{ContentRef unknown=retain("START_UNKNOWN",entry,Json.obj("last_actual",latest.wire()));actorEvent(entry,step.site.node(),"UNKNOWN","UNKNOWN",none("Unresolved actor start"),unknown,invocation.effect().authorization(),entry.startEvent==null?List.of():List.of(entry.startEvent));}catch(RuntimeException uncertainty){failure.addSuppressed(uncertainty);}
                synchronized(lock){lock.notifyAll();}
            }
            try{meter.holdUnknown(held,latest.artifactId());}catch(RuntimeException uncertainty){failure.addSuppressed(uncertainty);}
            if(childIssue!=null)try{effects.unknownChild(childIssue,latest);}catch(RuntimeException uncertainty){failure.addSuppressed(uncertainty);}
            if(issue!=null&&!issue.settled())try{memory.unknownProtectedIssue(issue,latest.artifactId());}catch(RuntimeException uncertainty){failure.addSuppressed(uncertainty);}
            throw failure;
        }
    }
    R8CallRuntime.Frame enter(Entry entry,ContentRef actualSchedulerStart){own(entry);proof(actualSchedulerStart);synchronized(lock){while(!entry.enterReady&&entry.state==State.STARTED){checkpoint.check();try{lock.wait(10);}catch(InterruptedException e){Thread.currentThread().interrupt();throw blocked("Actual child protected start interrupted");}}if(entry.state!=State.STARTED||!entry.enterReady||entry.frame!=null||entry.startEvent==null)throw invalid("Actual actor start gate already consumed or unresolved");ContentRef verified=proof(authority.verifyEntry(entry,actualSchedulerStart));entry.frame=calls.beginActorRoot(entry.target,entry.child,entry.holder,entry.escrow.scope(),entry.escrow.registration(),entry.args,entry.held,verified);entry.state=State.RUNNING;actorEvent(entry,entry.target.function().entry(),"RUNNING",entry.join.name(),none("Actor result pending"),verified,entry.started,List.of(entry.startEvent));return entry.frame;}}
    private void own(Entry entry){if(entry==null||entry.owner!=this||entries.get(entry.id)!=entry)throw invalid("Actual protected actor record required");}
    @Override public void verifyCurrent(Type type,ProtectedIdentity identity){synchronized(lock){Entry entry=handles.get(identity.descriptorId().longValueExact());if(entry==null||entry.identity==null||!entry.identity.equals(identity)||!entry.issue.type().equals(type)||entry.join!=JoinState.JOINABLE||entry.state==State.UNKNOWN||entry.handleTransfer!=null)throw invalid("Stale/consumed or unresolved actual actor handle");proof(authority.verifyHandle(entry,entry.holder));}}
    private Entry handle(Step step,Scope scope,Protected value,Kind kind){current(step,scope);verifyCurrent(value.type(),value.identity());synchronized(lock){Entry entry=handles.get(value.identity().descriptorId().longValueExact());if(entry==null||entry.kind!=kind||entry.handle!=value||!entry.holder.equals(scope))throw invalid("Exact current scoped actor owner handle required");return entry;}}
    PendingHandleTransfer reserveHandleTransfer(Step operation,Scope source,Scope recipient,Protected original,ContentRef actualPlan){
        if(source.equals(recipient)||!operation.actor.equals(source.actor())&&!operation.actor.equals(recipient.actor()))throw invalid("Exact actor handle ownership boundary required");
        Scope executing=operation.actor.equals(source.actor())?source:recipient;current(operation,executing);proof(actualPlan);
        synchronized(lock){
            verifyCurrent(original.type(),original.identity());Entry entry=handles.get(original.identity().descriptorId().longValueExact());if(entry.handle!=original||!entry.holder.equals(source)||entry.waiting)throw invalid("Actor handle transfer requires its exact live unclaimed owner");
            ContentRef admitted=proof(authority.authorizeHandleTransfer(operation,entry,source,recipient,original,actualPlan));
            var issue=memory.reserveHandoffProtectedIdentity(operation,recipient,original.type(),admitted);
            PendingHandleTransfer pending=new PendingHandleTransfer(this,operation,null,entry,source,recipient,original,issue,admitted);entry.handleTransfer=pending;return pending;
        }
    }
    private boolean containsProtected(Value value,Protected selected){
        if(value==null)return false;var work=new ArrayDeque<Iterator<Value>>();work.push(List.of(value).iterator());
        while(!work.isEmpty()){
            checkpoint.check();Iterator<Value> children=work.peek();if(!children.hasNext()){work.pop();continue;}
            Value current=children.next();if(current==selected)return true;
            if(current instanceof R8LogicalValue.Sequence sequence)work.push(sequence.values().iterator());
            else if(current instanceof R8LogicalValue.Union union&&union.payload()!=null)work.push(List.of(union.payload()).iterator());
            else if(current instanceof R8LogicalValue.Variant variant&&variant.payload()!=null)work.push(List.of(variant.payload()).iterator());
        }
        return false;
    }
    private SupervisorCustody beginSupervisorCustody(Entry producer,Value original,R8ManagedMeter.Site site,ContentRef actual){
        if(producer.supervisorCustody!=null)throw invalid("Actor supervisor custody is already being settled");
        SupervisorCustody custody=new SupervisorCustody(producer,original,site,proof(actual));producer.supervisorCustody=custody;return custody;
    }
    PendingHandleTransfer reserveSupervisorHandleTransfer(Entry producer,Scope recipient,Protected original,ContentRef actualPlan){
        own(producer);proof(actualPlan);synchronized(lock){
            SupervisorCustody custody=producer.supervisorCustody;Scope source=producer.escrow.scope();
            if(custody==null||recipient==null||recipient.kind()!=R8MemoryState.ScopeKind.HEAP_OWNER||recipient.actor().equals(source.actor())||!containsProtected(custody.source,original))throw invalid("Actual active typed supervisor payload custody required");
            verifyCurrent(original.type(),original.identity());Entry handle=handles.get(original.identity().descriptorId().longValueExact());
            if(handle.handle!=original||!handle.holder.equals(source)||handle.waiting)throw invalid("Exact current supervisor source actor handle required");
            ContentRef admitted=proof(authority.authorizeSupervisorHandleTransfer(producer,handle,source,recipient,original,custody.observation,actualPlan));
            var issue=memory.reserveSupervisorProtectedIdentity(recipient,original.type(),custody.site,custody.observation,admitted);
            PendingHandleTransfer pending=new PendingHandleTransfer(this,null,custody,handle,source,recipient,original,issue,admitted);handle.handleTransfer=pending;custody.transfers.add(pending);return pending;
        }
    }
    R8CapabilityRuntime.PendingTransfer reserveSupervisorCapabilityTransfer(Entry producer,R8CapabilityRuntime capabilities,Scope recipient,Protected original,ContentRef actualPlan){
        own(producer);proof(actualPlan);Objects.requireNonNull(capabilities);synchronized(lock){
            SupervisorCustody custody=producer.supervisorCustody;Scope source=producer.escrow.scope();
            if(custody==null||recipient==null||recipient.kind()!=R8MemoryState.ScopeKind.HEAP_OWNER||recipient.actor().equals(source.actor())||original==null||original.type().kind()!=TypeKind.CAPABILITY_HANDLE||!containsProtected(custody.source,original))throw invalid("Actual active typed supervisor capability custody required");
            R8CapabilityRuntime.PendingTransfer pending=capabilities.reserveSupervisorTransfer(new SupervisorCapabilityAdmission(source,recipient,original,custody.site,custody.observation,actualPlan));
            custody.capabilities.add(new SupervisorCapability(capabilities,pending,recipient));return pending;
        }
    }
    private void requireHandleTransfer(PendingHandleTransfer pending){
        if(pending==null||pending.owner!=this||pending.settled||pending.entry.handleTransfer!=pending||pending.entry.handle!=pending.original||!pending.entry.holder.equals(pending.source)||pending.entry.join!=JoinState.JOINABLE||pending.entry.waiting||pending.custody!=null&&pending.custody.producer.supervisorCustody!=pending.custody)throw invalid("Exact pending actor handle transfer required");
    }
    private Protected publishKnownHandleTransfer(PendingHandleTransfer pending,ContentRef observed,String site,List<R8ConcurrencyLedger.Event> relations){
        Entry entry=pending.entry;ProtectedIdentity old=pending.original.identity();
        ProtectedIdentity successor=new ProtectedIdentity(old.runId(),BigInteger.valueOf(pending.issue.id()),old.objectIdentity(),old.generation(),old.allocationIdentity(),old.byteOffset(),Long.toString(pending.recipient.actor().actorId()),old.length(),old.capacity(),observed);
        entry.holder=pending.recipient;entry.identity=successor;entry.handleTransfer=null;
        if(handles.putIfAbsent(pending.issue.id(),entry)!=null)throw invalid("Actor handle successor identity already registered");
        Protected received=memory.publishProtectedIdentity(pending.issue,successor,this,observed);pending.published=received;entry.handle=received;handles.remove(old.descriptorId().longValueExact());
        memory.retireDelegatedIdentity(pending.original,this,observed);pending.settled=true;
        actorEvent(entry,site,entry.state==State.TERMINAL?entry.terminalState:entry.state.name(),entry.join.name(),entry.terminal==null?none("Actor result pending"):entry.terminal.evidence(),pending.admission,observed,relations);
        return received;
    }
    private void holdHandleTransfer(PendingHandleTransfer pending,ContentRef observed){
        pending.entry.join=JoinState.UNKNOWN;pending.entry.closed=observed;pending.entry.handleTransfer=null;
        try{if(!pending.issue.settled())memory.unknownProtectedIssue(pending.issue,observed.artifactId());}finally{pending.settled=true;}
    }
    Protected publishHandleTransfer(PendingHandleTransfer pending,ContentRef actualHandoff,R8ConcurrencyLedger.Event boundaryEvent){
        proof(actualHandoff);synchronized(lock){
            requireHandleTransfer(pending);if(pending.custody!=null)throw invalid("Supervisor transfer requires its actual custody receipt");ContentRef observed=actualHandoff;
            try{
                boolean interactor=!pending.source.actor().equals(pending.recipient.actor());if(interactor)ledger.verifyActorTransferEvent(boundaryEvent,pending.operation);
                observed=proof(authority.confirmHandleTransfer(pending.entry,pending.source,pending.recipient,pending.original,pending.issue.id(),pending.admission,actualHandoff));
                return publishKnownHandleTransfer(pending,observed,pending.operation.site.node(),interactor?List.of(boundaryEvent):List.of());
            }catch(RuntimeException|OutOfMemoryError failure){try{holdHandleTransfer(pending,observed);}catch(RuntimeException uncertainty){failure.addSuppressed(uncertainty);}throw failure;}
        }
    }
    Protected publishSupervisorHandleTransfer(PendingHandleTransfer pending,ContentRef actualHandoff){
        proof(actualHandoff);synchronized(lock){
            requireHandleTransfer(pending);SupervisorCustody custody=pending.custody;if(custody==null)throw invalid("Actual supervisor custody context required");ContentRef observed=actualHandoff;
            try{
                observed=proof(authority.confirmSupervisorHandleTransfer(custody.producer,pending.entry,pending.source,pending.recipient,pending.original,pending.issue.id(),pending.admission,actualHandoff));
                R8ConcurrencyLedger.Event terminal=custody.producer.terminalEvent;
                return publishKnownHandleTransfer(pending,observed,custody.site.node(),terminal==null?List.of():List.of(terminal));
            }catch(RuntimeException|OutOfMemoryError failure){try{holdHandleTransfer(pending,observed);}catch(RuntimeException uncertainty){failure.addSuppressed(uncertainty);}throw failure;}
        }
    }
    void cancelHandleTransfer(PendingHandleTransfer pending,ContentRef actualUnused){
        proof(actualUnused);synchronized(lock){requireHandleTransfer(pending);
            try{
                ContentRef confirmed=proof(pending.custody==null?authority.proveHandleTransferUnused(pending.entry,pending.source,pending.recipient,pending.original,pending.issue.id(),pending.admission,actualUnused):authority.proveSupervisorHandleUnused(pending.custody.producer,pending.entry,pending.source,pending.recipient,pending.original,pending.issue.id(),pending.admission,actualUnused));
                memory.cancelProtectedIssue(pending.issue,confirmed);pending.entry.handleTransfer=null;pending.settled=true;
            }catch(RuntimeException|OutOfMemoryError failure){try{holdHandleTransfer(pending,actualUnused);}catch(RuntimeException uncertainty){failure.addSuppressed(uncertainty);}throw failure;}
        }
    }
    void unknownHandleTransfer(PendingHandleTransfer pending,ContentRef actualUnknown){
        proof(actualUnknown);synchronized(lock){requireHandleTransfer(pending);holdHandleTransfer(pending,actualUnknown);}
    }
    private void confirmSupervisorTransfers(SupervisorCustody custody,Scope supervisor,Value retained){
        for(PendingHandleTransfer pending:custody.transfers){
            if(!pending.settled||pending.entry.join==JoinState.UNKNOWN||pending.entry.state==State.UNKNOWN)throw blocked("Actual supervisor actor handle transfer remains unresolved");
            if(pending.published!=null&&(!pending.recipient.equals(supervisor)||!containsProtected(retained,pending.published)))throw invalid("Actual retained supervisor value differs from published actor handle");
        }
        for(SupervisorCapability capability:custody.capabilities){
            if(!capability.runtime().supervisorTransferSettled(capability.transfer()))throw blocked("Actual supervisor capability transfer remains unresolved");
            Protected published=capability.runtime().supervisorTransferPublished(capability.transfer());
            if(published!=null&&(!capability.recipient().equals(supervisor)||!containsProtected(retained,published)))throw invalid("Actual retained supervisor value differs from published capability");
        }
    }
    private void holdSupervisorTransfers(SupervisorCustody custody,ContentRef actual,Throwable failure){
        for(PendingHandleTransfer pending:custody.transfers)if(!pending.settled||pending.published!=null){
            try{holdHandleTransfer(pending,actual);}catch(RuntimeException uncertainty){failure.addSuppressed(uncertainty);}
        }
        for(SupervisorCapability capability:custody.capabilities)try{capability.runtime().holdSupervisorTransfer(capability.transfer(),actual);}catch(RuntimeException uncertainty){failure.addSuppressed(uncertainty);}
    }
    private static boolean failureTerminal(TerminalState kind){
        return Set.of(TerminalState.FAILED,TerminalState.TRAPPED,TerminalState.TIMEOUT,TerminalState.LIMIT).contains(kind);
    }
    private Value diagnosticVariant(Graph graph,Type terminalType,TerminalValue terminal){
        TerminalDiagnostic diagnostic=Objects.requireNonNull(terminal.diagnostic(),"Actual terminal diagnosis required");
        if(!failureTerminal(terminal.kind())||!(diagnostic.visibleAlternative().equals("FAILED")||terminal.kind()==TerminalState.FAILED&&diagnostic.visibleAlternative().equals("RETURN_ERROR")))throw invalid("Actual selected diagnostic alternative differs from terminal cause");
        Type errorType=R8ServiceValues.variantPayload(graph,terminalType,diagnostic.visibleAlternative());
        Value error=R8ServiceValues.error(graph,diagnostic.serviceId(),errorType,diagnostic.code(),diagnostic.publicNativeCode(),checkpoint);
        if(!R8ServiceValues.active(R8ServiceValues.field(error,"category")).equals(diagnostic.category()))throw invalid("Actual registered diagnostic category differs");
        return R8ServiceValues.alternative(graph,terminalType,diagnostic.visibleAlternative(),error);
    }
    private ContentRef registerDiagnostic(Entry entry,R8CallRuntime.Completion completion,TerminalValue terminal,ContentRef actual){
        TerminalDiagnostic diagnosis=terminal.diagnostic();
        if(diagnosis==null){if(terminal.publicVariant()&&failureTerminal(terminal.kind()))throw invalid("Actual canonical failure requires observed registered ServiceError");return null;}
        if(!failureTerminal(terminal.kind()))throw invalid("Nonfailure terminal cannot carry a failure diagnostic");
        proof(diagnosis.observation());
        Map<String,Object> selected=null;
        for(Map<String,Object> row:R8Product.current().linesAsset("DP10_FinalServiceErrorRegistry.jsonl")){
            checkpoint.check();if(diagnosis.code().equals(row.get("code"))&&Json.array(row.get("permitted_service_ids")).contains(diagnosis.serviceId())){if(selected!=null)throw invalid("Duplicate registered diagnostic");selected=row;}
        }
        if(selected==null||!diagnosis.category().equals(selected.get("category")))throw invalid("Actual registered diagnostic service, code or category differs");
        if(!(diagnosis.visibleAlternative().equals("FAILED")||terminal.kind()==TerminalState.FAILED&&diagnosis.visibleAlternative().equals("RETURN_ERROR")))throw invalid("Actual diagnostic alternative differs from terminal");
        return proof(authority.verifyTerminalDiagnostic(entry,completion,diagnosis,actual));
    }
    private void preserveFailureValue(Entry entry,R8CallRuntime.Completion completion,ContentRef actual){
        Value original=completion.value();var parcel=entry.resultParcel;
        if(original==null){if(parcel!=null)throw invalid("Unaccounted failure payload parcel");return;}
        SupervisorCustody transition=beginSupervisorCustody(entry,original,completion.terminalStep().site,actual);
        ContentRef latest=actual;
        try{
            FailureCustody custody=Objects.requireNonNull(authority.preserveFailurePayload(entry,completion,original,parcel,actual),"Actual separate typed failure custody required");
            proof(custody.registration());latest=proof(custody.evidence());
            if(custody.supervisor()==null||custody.supervisor().kind()!=R8MemoryState.ScopeKind.HEAP_OWNER||custody.supervisor().actor().equals(entry.child.actor())||custody.retained()==null)throw invalid("Distinct actual typed failure supervisor custody required");
            confirmSupervisorTransfers(transition,custody.supervisor(),custody.retained());
            R8MemoryOwnership owner=parcel==null?authority.ownership(entry.escrow.scope()):parcel.producer();
            if(owner==null||parcel==null&&owner.hasOwnedLeaves(original))throw invalid("Actual failure payload ownership unavailable");
            owner.settleDetachedResult(parcel,entry.escrow.scope(),custody.supervisor(),original,custody.retained(),latest);entry.failureCustody=custody;entry.resultParcel=null;
        }catch(RuntimeException|OutOfMemoryError failure){holdSupervisorTransfers(transition,latest,failure);throw failure;}
        finally{entry.supervisorCustody=null;}
    }
    void terminal(Entry entry,R8CallRuntime.Completion completion,ContentRef actualExit){
        own(entry);if(completion==null||completion.frame()!=entry.frame)throw invalid("Actual child terminal completion differs");proof(completion.closure());ContentRef verified=proof(authority.verifyTerminal(entry,actualExit));Step step=completion.terminalStep();current(step,entry.child);
        synchronized(lock){
            if(entry.state!=State.RUNNING||entry.terminal!=null)throw invalid("Actor terminal already observed or unresolved");
            TerminalValue terminal=Objects.requireNonNull(authority.terminalValue(entry,completion,verified),"Actual typed actor terminal required");proof(terminal.evidence());
            if(completion.cause()==R8CallRuntime.Cause.UNKNOWN){if(terminal.kind()!=TerminalState.UNKNOWN)throw invalid("Unresolved child completion cannot establish a known terminal cause");entry.state=State.UNKNOWN;entry.closed=terminal.evidence();actorEvent(entry,step.site.node(),"UNKNOWN","UNKNOWN",none("Unresolved actor terminal"),verified,terminal.evidence(),List.of(entry.startEvent));return;}
            try{
                boolean compatible=switch(completion.cause()){
                    case NORMAL_RETURN,RETURN_ERROR->terminal.kind()==TerminalState.RETURNED;
                    case TYPED_UNWIND->terminal.kind()==TerminalState.FAILED;
                    case TRAP_EXIT,BLOCKED->Set.of(TerminalState.FAILED,TerminalState.TRAPPED,TerminalState.TIMEOUT,TerminalState.LIMIT,TerminalState.CANCELLED).contains(terminal.kind());
                    case UNKNOWN->false;
                };if(!compatible)throw invalid("Actual terminal cause differs from private completion");
                if(terminal.kind()==TerminalState.CANCELLED){if(entry.kind!=Kind.TASK)throw invalid("Only actual cooperative task cancellation may produce CANCELLED");proof(terminal.cancellationProof());}
                Type result=entry.target.signature().resultType();String resultId=result==null?"void":result.id();Type publicType=entry.target.graph().types().get(R8ResultTypes.helperId("ActorTerminalValue",List.of(resultId)));
                if(publicType!=null){
                    if(!terminal.publicVariant()||terminal.value()==null||!terminal.value().type().equals(publicType))throw invalid("Declared actor terminal variant differs");
                    String tag=R8ServiceValues.active(terminal.value());boolean tagMatches=switch(terminal.kind()){case RETURNED->tag.equals("RETURNED");case CANCELLED->tag.equals("CANCELLED");case FAILED->Set.of("RETURN_ERROR","FAILED").contains(tag);case TRAPPED,TIMEOUT,LIMIT->tag.equals("FAILED");case UNKNOWN->false;};if(!tagMatches||terminal.kind()==TerminalState.RETURNED&&!Objects.equals(R8ServiceValues.selected(terminal.value()),completion.value()))throw invalid("Typed actor return differs from actual child value or cause");
                }else if(terminal.publicVariant()||completion.value()!=null&&!Objects.equals(terminal.value(),completion.value())||completion.cause()==R8CallRuntime.Cause.NORMAL_RETURN&&!Objects.equals(terminal.value(),completion.value()))throw invalid("Internal-only terminal value differs from actual private completion");
                entry.diagnosticRegistration=registerDiagnostic(entry,completion,terminal,verified);
                if(terminal.publicVariant()&&failureTerminal(terminal.kind())&&!diagnosticVariant(entry.target.graph(),publicType,terminal).equals(terminal.value()))throw invalid("Canonical actor failure differs from actual registered diagnostic");
                R8MemoryOwnership.CallParcel parcel=completion.parcel();entry.resultParcel=parcel;
                if(failureTerminal(terminal.kind())){preserveFailureValue(entry,completion,verified);parcel=null;entry.escrowValue=terminal.publicVariant()?terminal.value():null;}
                else entry.escrowValue=terminal.value();
                if(parcel!=null){
                    if(!parcel.recipient().equals(entry.escrow.scope()))throw invalid("Actor result parcel must be in its registered child escrow before terminal");
                    if(parcel.value()!=terminal.value())parcel=parcel.producer().reshapeParcel(parcel,Objects.requireNonNull(terminal.value()),terminal.evidence());
                }else if(entry.escrowValue!=null){R8MemoryOwnership ownership=authority.ownership(entry.escrow.scope());if(ownership==null||ownership.hasOwnedLeaves(entry.escrowValue))throw invalid("Actual terminal value has unaccounted owner custody");}
                entry.resultParcel=parcel;entry.resultRegistration=proof(authority.verifyTerminalEscrow(entry,terminal,parcel,verified));
                var permit=ledger.reserve(step,entry.child,"actor.terminal",R8ConcurrencyLedger.SemanticEvent.ACTOR,null,null,entry.resultRegistration);entry.terminalEvent=ledger.observe(permit,null,null,List.of(),List.of(),entry.resultRegistration);
                entry.completion=completion;entry.terminal=terminal;entry.state=State.TERMINAL;entry.terminalState=terminal.kind().name();
                entry.closed=retain("TERMINAL",entry,Json.obj("completion_ref",completion.closure().wire(),"terminal_ref",terminal.evidence().wire(),"escrow_registration_ref",entry.escrow.registration().wire(),"result_registration_ref",entry.resultRegistration.wire(),"event",entry.terminalEvent.id()));
                actorEvent(entry,step.site.node(),entry.terminalState,entry.join.name(),terminal.evidence(),verified,entry.resultRegistration,List.of(entry.startEvent,entry.terminalEvent));lock.notifyAll();
            }catch(RuntimeException|OutOfMemoryError failure){if(entry.terminalEvent==null)entry.state=State.UNKNOWN;entry.join=JoinState.UNKNOWN;entry.closed=terminal.evidence();if(entry.resultParcel!=null)entry.resultParcel.producer().holdActorResultUnknown(entry.resultParcel,terminal.evidence());lock.notifyAll();throw failure;}
        }
    }
    void observePhysicalTermination(Entry entry,ContentRef actualQuiescence){own(entry);proof(actualQuiescence);synchronized(lock){if(entry.state!=State.TERMINAL||entry.workerSettled)throw invalid("Actual known actor terminal/quiescence required");entry.finalWorker=proof(authority.verifyTerminal(entry,actualQuiescence));if(entry.choice.newWorker())meter.observeWorkerTerminated(entry.child.actor().worker(),entry.finalWorker.artifactId());entry.workerSettled=true;
            if(entry.join==JoinState.DETACHED)settleDetached(entry);lock.notifyAll();}}
    private void settleDetached(Entry entry){
        if(entry.metadata==null||!entry.workerSettled||entry.terminal==null||entry.join!=JoinState.DETACHED)return;
        SupervisorCustody transition=beginSupervisorCustody(entry,entry.escrowValue,entry.completion.terminalStep().site,entry.finalWorker);
        ContentRef latest=entry.finalWorker;
        try{
            DetachedDisposition actual=Objects.requireNonNull(authority.preserveDetached(entry,entry.terminal,entry.finalWorker),"Actual detached typed settlement required");
            latest=proof(actual.evidence());proof(actual.escrowClosure());if(actual.supervisor()==null||actual.supervisor().kind()!=R8MemoryState.ScopeKind.HEAP_OWNER||actual.supervisor().actor().equals(entry.child.actor()))throw invalid("Actual distinct detached supervisor custody required");
            confirmSupervisorTransfers(transition,actual.supervisor(),actual.retained());
            R8MemoryOwnership ownership=entry.resultParcel==null?authority.ownership(entry.escrow.scope()):entry.resultParcel.producer();if(ownership==null)throw blocked("Actual detached escrow ownership table unavailable");
            ownership.settleDetachedResult(entry.resultParcel,entry.escrow.scope(),actual.supervisor(),entry.escrowValue,actual.retained(),latest);
            meter.releaseConfirmed(entry.metadata,actual.escrowClosure().artifactId());entry.metadata=null;entry.resultParcel=null;entry.join=JoinState.RETIRED;
            actorEvent(entry,entry.completion.terminalStep().site.node(),entry.terminalState,"RETIRED",entry.terminal.evidence(),entry.finalWorker,latest,List.of(entry.terminalEvent));
        }catch(RuntimeException|OutOfMemoryError failure){holdSupervisorTransfers(transition,latest,failure);entry.join=JoinState.UNKNOWN;entry.closed=latest;if(entry.resultParcel!=null)entry.resultParcel.producer().holdActorResultUnknown(entry.resultParcel,latest);throw failure;}
        finally{entry.supervisorCustody=null;}
    }
    JoinOutcome join(Step step,Scope scope,Protected value,Kind kind,R8SyncRuntime.Deadline deadline,Graph recipientGraph,Type terminalType){
        R8LogicalValue.actual(recipientGraph,terminalType);if(!R8ResultTypes.helperId("ActorTerminalValue",List.of(value.type().field("result_type"))).equals(terminalType.id()))throw invalid("Actual join result nominal type differs from handle");
        Entry entry=handle(step,scope,value,kind);synchronized(lock){if(entry.child.actor().equals(scope.actor()))throw invalid("Actor cannot join itself");if(entry.waiting)throw invalid("Actor join/await already has one active consumer");entry.waiting=true;}
        try{
            WaitObservation actual=authority.observeWait(step,scope,entry,deadline);if(actual==null)throw blocked("Actual actor wait observation unavailable");proof(actual.actual());
            synchronized(lock){
                if(actual.state()==WaitState.TIMEOUT){if(actual.workerQuiescent())throw invalid("Timeout cannot claim actual terminal quiescence");return new JoinOutcome(WaitState.TIMEOUT,null,null,actual.actual());}
                if(actual.state()==WaitState.UNKNOWN){
                    actorEvent(entry,step.site.node(),entry.terminal==null?"UNKNOWN":entry.terminalState,"UNKNOWN",entry.terminal==null?none("Unresolved await result"):entry.terminal.evidence(),actual.actual(),actual.actual(),entry.terminalEvent==null?List.of(entry.startEvent):List.of(entry.terminalEvent));
                    if(entry.terminal==null)entry.state=State.UNKNOWN;entry.join=JoinState.UNKNOWN;if(entry.resultParcel!=null)entry.resultParcel.producer().holdActorResultUnknown(entry.resultParcel,actual.actual());return new JoinOutcome(WaitState.UNKNOWN,null,null,actual.actual());
                }
                if(entry.state!=State.TERMINAL||entry.terminalEvent==null||entry.terminal==null||entry.resultRegistration==null||entry.join!=JoinState.JOINABLE||!actual.workerQuiescent())throw blocked("Join requires exact known quiescent actor terminal and result escrow");
                boolean failedTerminal=failureTerminal(entry.terminal.kind());Value projectedFailure=null;
                if(failedTerminal){
                    if(entry.diagnosticRegistration==null)throw blocked("Actual visible registered actor diagnostic unavailable");
                    projectedFailure=diagnosticVariant(recipientGraph,terminalType,entry.terminal);
                }
                ContentRef verified=proof(authority.verifyJoin(step,scope,entry,actual));R8MemoryOwnership source=authority.ownership(scope);if(source==null)throw blocked("Actual actor handle ownership state unavailable");
                if(failedTerminal){ContentRef registration=registerDiagnostic(entry,entry.completion,entry.terminal,verified);if(!entry.diagnosticRegistration.equals(registration))throw invalid("Actual terminal diagnostic registration changed before join");}
                source.preflightProtectedControl(step,scope,value,verified);
                if(!entry.workerSettled){if(entry.choice.newWorker())meter.observeWorkerTerminated(entry.child.actor().worker(),verified.artifactId());entry.workerSettled=true;entry.finalWorker=verified;}
                var permit=ledger.reserve(step,scope,"actor.join",R8ConcurrencyLedger.SemanticEvent.ACTOR,null,null,verified);var observed=ledger.observe(permit,null,null,List.of(new R8ConcurrencyLedger.SyncSource(entry.terminalEvent,R8ConcurrencyLedger.SyncKind.TERMINAL_JOIN,verified)),List.of(),verified);
                ContentRef latest=observed.evidence();
                try{
                    ResultTransfer transferred=Objects.requireNonNull(authority.transferResult(step,scope,entry,observed,recipientGraph,terminalType,verified),"Actual actor escrow result transfer required");latest=proof(transferred.evidence());proof(transferred.escrowClosure());Value received=Objects.requireNonNull(transferred.value(),"Actual terminal variant required");R8LogicalValue.actual(recipientGraph,received.type());if(!received.type().equals(terminalType))throw invalid("Actual projected actor result TypeId differs");
                    Value receivedPayload=transferred.receivedPayload();if(failedTerminal){
                        if(!projectedFailure.equals(received)||!Objects.equals(entry.escrowValue,receivedPayload))throw invalid("Visible failure differs from registered diagnosis or actual source escrow");
                        if(!entry.diagnosticRegistration.equals(registerDiagnostic(entry,entry.completion,entry.terminal,latest)))throw invalid("Actual terminal diagnostic registration changed during join");
                    }else if(entry.terminal.publicVariant()){if(!received.equals(receivedPayload))throw invalid("Actor result projection changed the actual transferred variant");}
                    else if(entry.terminal.kind()==TerminalState.RETURNED){if(!R8ServiceValues.active(received).equals("RETURNED")||!Objects.equals(R8ServiceValues.selected(received),receivedPayload))throw invalid("Actual private completion projection changed the returned payload");}
                    else if(!R8ServiceValues.active(received).equals("CANCELLED")||receivedPayload!=null||R8ServiceValues.selected(received)!=null)throw invalid("Actual cancellation projection contains an unobserved payload");
                    R8MemoryOwnership.CallParcel parcel=entry.resultParcel;
                    if(parcel!=null){parcel=parcel.producer().forwardActorResult(step,parcel,scope,receivedPayload,latest);entry.resultParcel=parcel;parcel=parcel.producer().projectReceivedActorResult(parcel,source,received,latest);entry.resultParcel=parcel;}
                    else source.confirmActorResultValue(step,entry.escrow.scope(),scope,entry.escrowValue,receivedPayload,latest);
                    source.consumeProtectedControl(step,scope,value,latest);memory.retireDelegatedIdentity(value,this,latest);
                    entry.join=JoinState.RETIRED;actorEvent(entry,step.site.node(),entry.terminalState,"RETIRED",entry.terminal.evidence(),verified,latest,List.of(entry.terminalEvent,observed));
                    if(entry.metadata!=null){meter.releaseConfirmed(entry.metadata,transferred.escrowClosure().artifactId());entry.metadata=null;}entry.resultParcel=null;
                    return new JoinOutcome(WaitState.TERMINAL,received,parcel,latest);
                }catch(RuntimeException failure){entry.join=JoinState.UNKNOWN;entry.closed=latest;if(entry.resultParcel!=null)entry.resultParcel.producer().holdActorResultUnknown(entry.resultParcel,latest);actorEvent(entry,step.site.node(),entry.terminalState,"UNKNOWN",entry.terminal.evidence(),verified,latest,List.of(entry.terminalEvent,observed));return new JoinOutcome(WaitState.UNKNOWN,null,null,latest);}
            }
        }finally{synchronized(lock){entry.waiting=false;}}
    }
    ContentRef detach(Step step,Scope scope,Protected value){
        Entry entry=handle(step,scope,value,Kind.THREAD);synchronized(lock){
            if(entry.waiting)throw invalid("Detach cannot race actual active join");R8MemoryOwnership own=authority.ownership(scope);if(own==null)throw blocked("Actual actor handle ownership table unavailable");
            own.preflightProtectedControl(step,scope,value,proof(authority.verifyHandle(entry,scope)));ContentRef detached=proof(authority.detach(step,scope,entry));
            try{own.consumeProtectedControl(step,scope,value,detached);memory.retireDelegatedIdentity(value,this,detached);entry.join=JoinState.DETACHED;actorEvent(entry,step.site.node(),entry.state==State.TERMINAL?entry.terminalState:entry.state.name(),"DETACHED",entry.terminal==null?none("Actor result pending"):entry.terminal.evidence(),detached,detached,entry.startEvent==null?List.of():List.of(entry.startEvent));if(entry.state==State.TERMINAL&&entry.workerSettled)settleDetached(entry);return detached;}
            catch(RuntimeException failure){entry.join=JoinState.UNKNOWN;entry.closed=detached;throw failure;}
        }
    }
    Cancellation cancel(Step step,Scope scope,Protected value){Entry entry=handle(step,scope,value,Kind.TASK);synchronized(lock){if(entry.state==State.UNKNOWN)throw blocked("Unknown actor cannot accept a guessed cancellation");Cancellation actual=authority.cancel(step,scope,entry);if(actual==null)throw blocked("Actual cooperative cancellation observation unavailable");proof(actual.actual());if(actual.state()==CancelState.ALREADY_TERMINAL&&entry.state!=State.TERMINAL||actual.state()==CancelState.CANCELLED&&(entry.state!=State.TERMINAL||!"CANCELLED".equals(entry.terminalState)))throw invalid("Cancellation terminal classification requires actual observed actor terminal");if(actual.state()==CancelState.REQUESTED)entry.cancellationRequested=true;else if(actual.state()==CancelState.UNKNOWN)entry.state=State.UNKNOWN;return actual;}}
}
