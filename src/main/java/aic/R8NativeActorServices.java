package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeGuardLowering.NativeContext;
import aic.R8NativeManagedLowering.Environment;
import aic.R8NativeManagedLowering.ValueShape;
import aic.R8TypedCore.TypeKind;
import java.util.*;
import static aic.R8NativeGuardLowering.*;

/** Actual protected actor/handle lifecycle and common-monitor scheduler/reaper transitions. */
final class R8NativeActorServices {
    static final String ASSET="DP12_NativeActorTerminalLayoutRegistrySupplement.json";
    private static final String ROOT="NativeActorServiceRegistry",ACTOR="NativeActorServiceRecord",QUEUE="NativeActorQueueEntry";
    private static final class Geometry{static final Map<String,Object> VALUE=Json.object(Json.object(Json.parse(R8Product.current().asset(ASSET))).get("correction"));}
    private static Map<String,Object> layout(String kind){return Json.object(Json.object(Geometry.VALUE.get("records")).get(kind));}
    private static long stride(String kind){return Long.parseLong(layout(kind).get("stride_bytes").toString());}
    private static long offset(String kind,String name){return Long.parseLong(Json.object(layout(kind).get("fields")).get(name).toString());}
    private static long code(String kind,String member){return Long.parseLong(Json.object(Json.object(Geometry.VALUE.get("enums")).get(kind)).get(member).toString());}
    private static Reg get(R8WordBuilder b,Reg row,String kind,String name){return loadWord(b,row,offset(kind,name));}
    private static void set(R8WordBuilder b,Reg row,String kind,String name,Reg value){b.storeWord(row,offset(kind,name),value);}
    private static Reg actor(R8WordBuilder b,Reg row,String name){return get(b,row,ACTOR,name);}
    private static void actor(R8WordBuilder b,Reg row,String name,Reg value){set(b,row,ACTOR,name,value);}
    private static Reg is(R8WordBuilder b,Reg actual,String kind,String value){return eq(b,actual,b.literal(code(kind,value)));}
    private static void expect(R8WordBuilder b,Reg actual,String kind,String value,Label unknown){constant(b,actual,code(kind,value),unknown);}
    private static Reg or(R8WordBuilder b,Reg a,Reg c){return binary(b,"OR",a,c);}
    private static void same(Object actual,Object expected,String label){if(!Objects.equals(actual,expected))throw invalid(label+" differs");}
    private R8NativeActorServices(){}
    enum Kind {THREAD,TASK}
    enum Outcome {SPAWNED,JOINED,READY,TIMEOUT,DETACHED,REQUESTED,CANCELLED,ALREADY_TERMINAL}
    static long outcomeCode(Outcome outcome){return code("OUTCOME",outcome.name());}
    enum Failure {STALE_HANDLE,ACTIVE_JOIN,DETACHED_OR_RETIRED,RECURSIVE_JOIN,INVALID_ACTOR_STATE,START_PROVED_UNSTARTED}
    static boolean supportsService(String id){return id!=null&&Set.of("thread.spawn","thread.join","thread.detach","task.spawn","task.await","task.cancel").contains(id);}
    static final class BoundProvider {
        final R8NativeServiceLowering.SelectedRecipe recipe;final R8ServiceDomain.Binding binding;final ContentRef actual;final Map<String,Object> proof;
        private BoundProvider(R8NativeServiceLowering.SelectedRecipe recipe,R8ServiceDomain.Binding binding,ContentRef actual,Map<String,Object> proof){this.recipe=recipe;this.binding=binding;this.actual=actual;this.proof=Map.copyOf(proof);}
    }
    static BoundProvider bind(R8EvidenceStore store,R8Budget.Profile budget,R8NativeServiceLowering.SelectedRecipe recipe,R8ServiceDomain.Binding binding,ContentRef provider){
        if(!supportsService(recipe.serviceId()))throw invalid("Exact actor service route required");same(recipe.serviceId(),binding.serviceId(),"Actor service binding");store.verifyPresent(provider);store.verifyPresent(binding.ref());
        R8StandardServiceRoute.Descriptor selected=R8StandardServiceRoute.verify(store,budget,binding,recipe.target());same(recipe.recipeRef(),selected.reference(),"Selected actor route");
        Map<String,Object> source=Json.object(Json.parse(R8Product.current().exactRowAsset("DP15_FinalStandardServicePlanBindingsRecipes.jsonl","service_id",recipe.serviceId()))),row=store.readJson(provider);
        same("NativeActorServiceProvider/1",row.get("kind"),"Actor provider kind");same(recipe.serviceId(),row.get("service_id"),"Actor provider service");same(recipe.target().id,row.get("target"),"Actor target");same(recipe.route(),row.get("route_kind"),"Actor native route");same(binding.ref().sha256(),row.get("service_binding_sha256"),"Exact actor service binding digest");same(selected.reference().sha256(),row.get("selected_route_sha256"),"Exact actor route digest");same(Archive.sha256(R8Product.current().exactRowAsset("DP15_FinalStandardServicePlanBindingsContract.jsonl","id","STD-THREAD-TASK-SYNC")),row.get("sync_contract_sha256"),"Exact shared monitor contract");same(Archive.sha256(R8Product.current().asset(ASSET)),row.get("geometry_sha256"),"Exact actor services geometry");same(source.get("gate_actions"),row.get("gate_actions"),"Approved shared monitor gate actions");
        for(String key:List.of("runtime_profile_ref","gate_identity_ref","gate_layout_ref","guard_binding_ref","actor_registry_plan_ref","worker_registry_plan_ref","scheduler_plan_ref","native_reaper_plan_ref","typed_entry_plan_ref","ownership_handoff_plan_ref","token_plan_ref","tls_lifecycle_plan_ref","result_plan_ref","observation_plan_ref","deadline_plan_ref","provider_artifact_ref"))store.verifyPresent(ContentRef.read(row.get(key)));
        Map<String,Object> nativeSymbols=Json.object(source.get("native_symbols"));boolean windows=recipe.target().id.startsWith("T-W"),darwin=recipe.target().id.startsWith("T-M");Set<String> expected=new HashSet<>(Json.array(nativeSymbols.get(windows?"WINDOWS":"POSIX")).stream().map(Json::text).toList());if(!windows)expected.addAll(Json.array(nativeSymbols.get(darwin?"DARWIN_EXTRA":"LINUX_EXTRA")).stream().map(Json::text).toList());Set<String> actual=new HashSet<>();for(Object raw:Json.array(selected.document().get("selected_endpoints"))){Map<String,Object> endpoint=Json.object(raw);if("APPROVED_NATIVE_API".equals(endpoint.get("kind")))actual.add(Json.text(endpoint.get("native_symbol_or_protocol_id")));}same(expected,actual,"Exact actor native endpoint population");
        return new BoundProvider(recipe,binding,provider,row);
    }
    record Request(Environment environment,ValueShape handle,ValueShape entry,List<R8NativeValueLowering.Slot> arguments,ValueShape capability,ValueShape effect,ValueShape deadline,ValueShape reason,R8NativeSelector.Admission originalAdmission,R8NativeHelperPlans.FrameShape terminalLayout){Request{Objects.requireNonNull(environment);Objects.requireNonNull(effect);arguments=List.copyOf(arguments);}}
    record Handle(Reg descriptor,Reg id,Reg generation,Reg holderActor,Reg holderScope,Reg registeredOwner){}
    record Admission(Reg registry,Reg realm,Reg realmId,Reg realmGeneration,Reg actor,Reg actorGeneration,Reg actorScope,Reg occurrence,Reg reservation,Reg authorization,Reg waiterReservation,R8NativeSyncLowering.Deadline deadline){Admission{for(Object item:List.of(registry,realm,realmId,realmGeneration,actor,actorGeneration,actorScope,occurrence,reservation,authorization,waiterReservation,deadline))Objects.requireNonNull(item);}}
    record Spawn(Admission admission,Reg actorId,Reg actorGeneration,Reg actorScope,Reg actorLifetime,Reg handleId,Reg handleGeneration,Reg handleDescriptor,Reg workerId,Reg workerGeneration,Reg workerReservation,Reg entryPlan,Reg argsEnvelope,Reg childToken,Reg parentStartIntent,Reg resourceReservation){Spawn{for(Object item:List.of(admission,actorId,actorGeneration,actorScope,actorLifetime,handleId,handleGeneration,handleDescriptor,workerId,workerGeneration,workerReservation,entryPlan,argsEnvelope,childToken,parentStartIntent,resourceReservation))Objects.requireNonNull(item);}}
    /** Actual start result: 0 known gated worker, 1 proved unstarted, other unknown. */
    record Birth(Reg status,Reg workerId,Reg workerGeneration,Reg nativeIdentity,Reg membership,Reg gateClosedProof,Reg observation,Reg error,
                 Reg actualThunk,Reg actualCallPlan,Reg actualEntryPlan,Reg actualSelectionObservation){}
    record Handoff(Reg argsPlan,Reg tokenPlan,Reg prepared,List<R8NativeValueLowering.Slot> arguments){Handoff{arguments=List.copyOf(arguments);}}
    record SharedArgumentReceipt(int ordinal,List<R8LegalIR.PathStep> path,Reg active,Reg sourceDescriptor,Reg recipientDescriptor,Reg argsEnvelope,Reg evidence,boolean controlMove,boolean viewMove){
        SharedArgumentReceipt(int ordinal,List<R8LegalIR.PathStep> path,Reg active,Reg sourceDescriptor,Reg recipientDescriptor,Reg argsEnvelope,Reg evidence,boolean controlMove){this(ordinal,path,active,sourceDescriptor,recipientDescriptor,argsEnvelope,evidence,controlMove,false);}
        SharedArgumentReceipt{path=List.copyOf(path);if(controlMove&&viewMove)throw invalid("Exact unique control or view MOVE receipt required");}}

    record OwnerArgumentReceipt(int ordinal,List<R8LegalIR.PathStep> path,Reg active,Reg sourceDescriptor,Reg recipientDescriptor,Reg argsEnvelope,Reg evidence){OwnerArgumentReceipt{path=List.copyOf(path);}}
    record CarrierArgumentReceipt(Reg argsEnvelope,R8NativeActorCarrierTransport.Receipt transfer){}
    record CapabilityArgumentReceipt(Reg argsEnvelope,R8NativeCapabilityLoan.Receipt transfer){}
    record ValueArgumentReceipt(Reg argsEnvelope,R8NativeActorValueTransport.Receipt transfer){}
    record ReferenceArgumentReceipt(Reg argsEnvelope,R8NativeActorLoanTransport.Receipt transfer){}
    record HandoffReceipt(Reg argsReceipt,Reg tokenReceipt,Reg observation,List<SharedArgumentReceipt> shared,List<OwnerArgumentReceipt> owners,List<CarrierArgumentReceipt> carriers,List<CapabilityArgumentReceipt> loans,List<ValueArgumentReceipt> values,List<ReferenceArgumentReceipt> references){HandoffReceipt{shared=List.copyOf(shared);owners=List.copyOf(owners);carriers=List.copyOf(carriers);loans=List.copyOf(loans);values=List.copyOf(values);references=List.copyOf(references);}}
    record Activation(Reg state,Reg observation){}
    /** A prepared actual event/capability/typed ownership transaction. */
    record PreparedResult(Reg preparation,Reg resultPacket,Reg observation){}
    record JoinConsumption(Reg originalPacket,Reg recipientPacket,Reg handleDescriptor,Reg event,Reg sourceClosure,Reg recipientReceipt,Reg observation){}
    record TerminalProof(Reg kind,Reg packet,Reg cleanup,Reg tls,Reg quiescence,Reg proof){}
    record ReapReceipt(Reg status,Reg nativeIdentity,Reg workerId,Reg workerGeneration,Reg quiescence,Reg cleanup,Reg tls,Reg physicalTlsRelease,Reg handleClosed,Reg observation){}
    interface Runtime extends R8NativeActorOwnerTransport.Authority,R8NativeActorLoanTransport.Authority {
        BoundProvider provider();
        Admission admit(R8WordBuilder b,Request request,Handle handle,Kind kind,Label denied,Label unknown);
        Spawn admitSpawn(R8WordBuilder b,Request request,Kind kind,Label denied,Label unknown);
        /** Concrete shared native monitor from the same approved gate_identity_ref; no actor-local native mutex. */
        Reg lock(R8WordBuilder b,Admission a);Reg unlock(R8WordBuilder b,Admission a);Reg broadcast(R8WordBuilder b,Admission a);
        R8NativeSyncLowering.WaitReturn waitUntil(R8WordBuilder b,Admission a,Reg absoluteDeadline);R8NativeSyncLowering.Sample monotonic(R8WordBuilder b,Admission a);
        R8NativeSyncLowering.EventReservation reserveEvent(R8WordBuilder b,Admission a,String transition,Label unavailable);
        R8NativeSyncLowering.PreparedObservation prepareEvent(R8WordBuilder b,Admission a,String transition,R8NativeSyncLowering.EventReservation reserved,List<R8NativeSyncLowering.ClockSource> sources,R8NativeClockLowering.Prepared clock,Reg proof,Label unavailable);
        void commitEvent(R8WordBuilder b,R8NativeSyncLowering.PreparedObservation actual);
        /** Exact actual source descriptor/callee and admitted immutable entry selection, before native creation or enqueue. */
        R8NativeActorWorkerThunk.Observed observeThunk(R8WordBuilder b,Request request,Spawn spawn,Kind kind,List<R8NativeActorWorkerThunk.Binding> admitted,Label denied,Label unknown);
        /** Actual native gated creation or actual managed task worker admission with the selected product-emitted thunk address. */
        Birth createGated(R8WordBuilder b,Spawn spawn,Kind kind,R8NativeActorWorkerThunk.Dispatch selected);
        /** Actual admission reserves the capacity, typed slot and exact source/recipient grant before external creation. */
        R8NativeSharedTransport.SpawnReservation reserveSharedArgument(R8WordBuilder b,Spawn spawn,R8NativeSharedTransport.SpawnArgument argument,Label denied,Label unknown);
        R8NativeActorCarrierTransport.Material reserveCarrierArguments(R8WordBuilder b,Request request,Spawn spawn,List<R8NativePrivateCarrierTransfer.Leaf> leaves,Label denied,Label unknown);
        R8NativeCapabilityLoan.ActorMaterial reserveCapabilityLoans(R8WordBuilder b,Request request,Spawn spawn,List<R8NativePrivateCarrierTransfer.Leaf> leaves,Label denied,Label unknown);
        R8NativeActorValueTransport.Material reserveValueArguments(R8WordBuilder b,Request request,Spawn spawn,List<R8NativePrivateCarrierTransfer.Leaf> leaves,Label denied,Label unknown);
        /** Actual charged scratch and the one arena/atomic domain of the complete START metadata order. */
        R8NativeActorSpawnMetadata.Reservation reserveSpawnMetadata(R8WordBuilder b,Request request,Spawn spawn,R8NativeSharedBoundary.SpawnBatch shares,R8NativeActorOwnerTransport.Pending owners,R8NativeActorLoanTransport.Pending references,Label denied,Label unknown);
        R8NativeOwnerForest.TopAliasAuthority ownerTopArgumentAuthority(Request request,Spawn spawn,List<R8NativeOwnerForest.TopAlias> aliases);
        /** Stage all other exact argument and child-token plans while leaving the listed shared slots private and pending. */
        Handoff prepareHandoff(R8WordBuilder b,Spawn spawn,Birth actual,R8NativeSharedBoundary.SpawnBatch shared,R8NativeActorOwnerTransport.Pending owners,R8NativeActorCarrierTransport.Pending carriers,R8NativeCapabilityLoan.Group loans,R8NativeActorValueTransport.Pending values,R8NativeActorLoanTransport.Pending references,Label unavailable);
        /** Consume the sealed plan once under the already owned directory gate without awaiting external worker activation. */
        HandoffReceipt commitHandoffLocked(R8WordBuilder b,Spawn spawn,Handoff actual,Reg startEvent,Reg startClock,List<R8NativeValueLowering.Slot> arguments,List<R8NativeSharedTransport.PublishedStart> shared,R8NativeActorOwnerTransport.Publication owners,R8NativeActorCarrierTransport.Publication carriers,R8NativeCapabilityLoan.Group loans,R8NativeActorValueTransport.Publication values,R8NativeActorLoanTransport.Publication references,R8NativeActorSpawnMetadata.Prepared metadata,Label unresolved);
        /** Thread activation dispatch once outside the shared monitor, actual pthread gate or exact Windows resume. */
        Activation activateNative(R8WordBuilder b,Spawn spawn,Birth actual,HandoffReceipt handed);
        Reg preparePublishHandle(R8WordBuilder b,Spawn spawn,Label unavailable);
        void publishHandle(R8WordBuilder b,Spawn spawn,Reg prepared,Reg event);
        Reg abandonSpawn(R8WordBuilder b,Spawn spawn,Birth actual,R8NativeSharedBoundary.SpawnBatch shared,R8NativeActorOwnerTransport.Pending owners,R8NativeActorCarrierTransport.Pending carriers,R8NativeCapabilityLoan.Group loans,R8NativeActorValueTransport.Pending values,R8NativeActorLoanTransport.Pending references,R8NativeActorSpawnMetadata.Prepared metadata);
        PreparedResult prepareJoinResult(R8WordBuilder b,Admission a,Reg row,Handle handle,Reg terminalPacket,Label unavailable);
        Reg joinTransferGate(R8WordBuilder b,Admission a,Reg terminalPacket,R8NativeHelperPlans.FrameShape shape,Label unknown);
        R8NativeActorTerminalCatalog terminalCatalog();
        /** Read the existing protected terminal packet registration and backing while the monitor and directory gates are held. No reservation or external action. */
        R8NativeActorTerminalCatalog.ObservedBacking observeTerminalBacking(R8WordBuilder b,Request request,R8NativeActorTerminalCatalog.Snapshot actual,Label unknown);
        R8NativeActorResultTransport.Material reserveJoinTransfer(R8WordBuilder b,Request request,JoinProof join,PreparedResult selected,R8NativeActorTerminalCatalog.Candidate candidate,Reg atomicGate,Label unavailable,Label unknown);
        Reg abandonJoinTransfer(R8WordBuilder b,Admission a,PreparedResult selected,Reg event,Label unknown);
        JoinConsumption consumeJoinResult(R8WordBuilder b,Admission a,Handle handle,PreparedResult actual,R8NativeActorResultTransport.Publication publication,Reg event,Label unknown);
        Reg prepareDetach(R8WordBuilder b,Admission a,Reg row,Handle handle,Reg reaperActor,Reg reaperGeneration,Label unavailable);
        void consumeDetach(R8WordBuilder b,Admission a,Handle handle,Reg detached,Reg event);
        Reg prepareCancellation(R8WordBuilder b,Admission a,Reg row,ValueShape reason,Label unavailable);
        void publishCancellation(R8WordBuilder b,Admission a,Reg actual,Reg event);
        KnownFailure knownFailure(R8WordBuilder b,Admission a,Failure reason);Reg notStarted(R8WordBuilder b,Request request);Reg unknownBefore(R8WordBuilder b,Request request);Reg unknown(R8WordBuilder b,Admission a,Reg actualObservation);Reg guardStopped(R8WordBuilder b,Admission a);
        /** Logical result retirement and physical worker resource settlement are distinct actual observations. */
        JoinRetirement retireJoinedMetadata(R8WordBuilder b,Admission a,Reg row,Reg event,JoinConsumption consumed);
    }
    /** 0 completed, 1 known incomplete retirement with safe transferred value, 2 unknown. */
    record JoinRetirement(Reg disposition,Reg observation,Reg event,Reg consumptionObservation,Reg recipientPacket,Reg errorCode){JoinRetirement{for(Reg value:List.of(disposition,observation,event,consumptionObservation,recipientPacket,errorCode))Objects.requireNonNull(value);}}
    /** completion 0 known typed outcome, 1 known typed error, 2 UNKNOWN, 3 NOT_STARTED, 4 known partial transferred terminal value. */
    record Result(Reg completion,Reg outcome,Reg observation,Reg error,Reg handle,Reg packet,List<Reg> terminalWords){Result{terminalWords=List.copyOf(terminalWords);}}
    private record Registry(Reg root,Reg base,Reg used,Reg capacity,Reg extent){}
    private record Queue(Reg base,Reg head,Reg used,Reg capacity,Reg extent,Reg reserved,String prefix){}
    private record QueueAppend(Reg row,Reg nextUsed){}
    private record PreparedEvent(Reg directoryGate,R8NativeClockLowering.Prepared clock,R8NativeSyncLowering.PreparedObservation observation,Reg evidence){}
    /** Only the actual gated spawn transition can mint this compiler-internal lifecycle witness. */
    static final class StartProof {
        private final Spawn spawn;private final Birth birth;private final Reg row;private final PreparedEvent started;
        private StartProof(Spawn spawn,Birth birth,Reg row,PreparedEvent started){this.spawn=spawn;this.birth=birth;this.row=row;this.started=started;}
        void verify(R8WordBuilder b,R8NativeArenaAllocator.Runtime source,Reg directory,R8NativeArenaAllocator.SharedTransportGrant grant,Label unknown){
            Admission parent=spawn.admission();pointer(b,row,8,unknown);
            expect(b,actor(b,row,"actor_state"),"ACTOR","STARTED",unknown);expect(b,actor(b,row,"activation"),"ACTIVATION","CLOSED",unknown);
            expect(b,actor(b,row,"handle_state"),"HANDLE","RESERVED",unknown);
            for(String absent:List.of("args_handoff","child_token_observation"))constant(b,actor(b,row,absent),0,unknown);
            for(var item:List.of(Map.entry("actor_id",spawn.actorId()),Map.entry("actor_generation",spawn.actorGeneration()),Map.entry("actor_scope",spawn.actorScope()),
                    Map.entry("actor_lifetime",spawn.actorLifetime()),Map.entry("worker_id",birth.workerId()),Map.entry("worker_generation",birth.workerGeneration()),
                    Map.entry("native_identity",birth.nativeIdentity()),Map.entry("worker_membership",birth.membership()),Map.entry("birth_observation",birth.observation()),
                    Map.entry("entry_plan",spawn.entryPlan()),Map.entry("args_envelope",spawn.argsEnvelope()),Map.entry("resource_reservation",spawn.resourceReservation()),
                    Map.entry("start_event",started.clock().eventId()),Map.entry("start_clock",started.clock().clockId()),Map.entry("latest_observation",started.evidence())))
                equal(b,actor(b,row,item.getKey()),item.getValue(),unknown);
            for(Reg actual:List.of(birth.gateClosedProof(),birth.observation(),started.evidence()))nonzero(b,actual,unknown);
            equal(b,source.actor(),parent.actor(),unknown);equal(b,source.scope(),parent.actorScope(),unknown);
            equal(b,started.clock().actorId(),parent.actor(),unknown);equal(b,started.clock().actorGeneration(),parent.actorGeneration(),unknown);
            equal(b,grant.sourceUse().actorGeneration(),parent.actorGeneration(),unknown);
            equal(b,grant.recipientActor(),spawn.actorId(),unknown);equal(b,grant.recipientActorGeneration(),spawn.actorGeneration(),unknown);
            equal(b,grant.recipientScope(),spawn.actorScope(),unknown);equal(b,grant.recipientLifetime(),spawn.actorLifetime(),unknown);
            R8NativeClockLowering.verifyCommitted(b,directory,started.clock(),unknown);
        }
        void verifyOwner(R8WordBuilder b,R8NativeArenaAllocator.Runtime source,Reg directory,R8NativeArenaAllocator.OwnerGrant grant,Label unknown){
            Admission parent=spawn.admission();pointer(b,row,8,unknown);expect(b,actor(b,row,"actor_state"),"ACTOR","STARTED",unknown);expect(b,actor(b,row,"activation"),"ACTIVATION","CLOSED",unknown);
            expect(b,actor(b,row,"handle_state"),"HANDLE","RESERVED",unknown);for(String absent:List.of("args_handoff","child_token_observation"))constant(b,actor(b,row,absent),0,unknown);
            for(var item:List.of(Map.entry("actor_id",spawn.actorId()),Map.entry("actor_generation",spawn.actorGeneration()),Map.entry("actor_scope",spawn.actorScope()),
                    Map.entry("actor_lifetime",spawn.actorLifetime()),Map.entry("worker_id",birth.workerId()),Map.entry("worker_generation",birth.workerGeneration()),
                    Map.entry("native_identity",birth.nativeIdentity()),Map.entry("worker_membership",birth.membership()),Map.entry("birth_observation",birth.observation()),
                    Map.entry("entry_plan",spawn.entryPlan()),Map.entry("args_envelope",spawn.argsEnvelope()),Map.entry("resource_reservation",spawn.resourceReservation()),
                    Map.entry("start_event",started.clock().eventId()),Map.entry("start_clock",started.clock().clockId()),Map.entry("latest_observation",started.evidence())))equal(b,actor(b,row,item.getKey()),item.getValue(),unknown);
            for(Reg proof:List.of(birth.gateClosedProof(),birth.observation(),started.evidence()))nonzero(b,proof,unknown);
            equal(b,source.actor(),parent.actor(),unknown);equal(b,source.scope(),parent.actorScope(),unknown);equal(b,grant.sourceActorGeneration(),parent.actorGeneration(),unknown);
            equal(b,started.clock().actorId(),parent.actor(),unknown);equal(b,started.clock().actorGeneration(),parent.actorGeneration(),unknown);
            equal(b,grant.recipientActor(),spawn.actorId(),unknown);equal(b,grant.recipientActorGeneration(),spawn.actorGeneration(),unknown);equal(b,grant.recipientScope(),spawn.actorScope(),unknown);equal(b,grant.recipientLifetime(),spawn.actorLifetime(),unknown);
            equal(b,grant.sourceClock(),started.clock().clockId(),unknown);equal(b,grant.handoffEvent(),started.clock().eventId(),unknown);constant(b,grant.recipientClock(),0,unknown);
            R8NativeClockLowering.verifyCommitted(b,directory,started.clock(),unknown);
        }
        /** Carrier handoff uses the same actual gated start witness without fabricating a memory-owner grant. */
        void verifyCarrier(R8WordBuilder b,Environment source,Reg directory,Spawn expected,Reg event,Reg clock,Label unknown){
            if(expected!=spawn)throw invalid("Exact actual gated carrier spawn differs");Admission parent=spawn.admission();pointer(b,row,8,unknown);
            expect(b,actor(b,row,"actor_state"),"ACTOR","STARTED",unknown);expect(b,actor(b,row,"activation"),"ACTIVATION","CLOSED",unknown);expect(b,actor(b,row,"handle_state"),"HANDLE","RESERVED",unknown);
            for(String absent:List.of("args_handoff","child_token_observation"))constant(b,actor(b,row,absent),0,unknown);
            for(var item:List.of(Map.entry("actor_id",spawn.actorId()),Map.entry("actor_generation",spawn.actorGeneration()),Map.entry("actor_scope",spawn.actorScope()),Map.entry("actor_lifetime",spawn.actorLifetime()),Map.entry("worker_id",birth.workerId()),Map.entry("worker_generation",birth.workerGeneration()),Map.entry("native_identity",birth.nativeIdentity()),Map.entry("worker_membership",birth.membership()),Map.entry("birth_observation",birth.observation()),Map.entry("entry_plan",spawn.entryPlan()),Map.entry("args_envelope",spawn.argsEnvelope()),Map.entry("resource_reservation",spawn.resourceReservation()),Map.entry("start_event",started.clock().eventId()),Map.entry("start_clock",started.clock().clockId()),Map.entry("latest_observation",started.evidence())))equal(b,actor(b,row,item.getKey()),item.getValue(),unknown);
            for(Reg proof:List.of(birth.gateClosedProof(),birth.observation(),started.evidence()))nonzero(b,proof,unknown);
            equal(b,source.actor(),parent.actor(),unknown);equal(b,source.scope(),parent.actorScope(),unknown);equal(b,started.clock().actorId(),parent.actor(),unknown);equal(b,started.clock().actorGeneration(),parent.actorGeneration(),unknown);
            equal(b,event,started.clock().eventId(),unknown);equal(b,clock,started.clock().clockId(),unknown);R8NativeClockLowering.verifyCommitted(b,directory,started.clock(),unknown);
        }
    }
    /** Exact actual terminal result handoff occurrence. Only the join body can create it from its prepared event. */
    static final class JoinProof implements R8NativeActorResultTransport.Boundary {
        private final Admission admission;private final Reg row;private final Handle handle;private final Reg packet;private final Kind kind;private final PreparedEvent joined;
        private JoinProof(Admission admission,Reg row,Handle handle,Reg packet,Kind kind,PreparedEvent joined){this.admission=admission;this.row=row;this.handle=handle;this.packet=packet;this.kind=kind;this.joined=joined;}
        public Reg packet(){return packet;}Admission admission(){return admission;}public Reg event(){return joined.clock().eventId();}public Reg clock(){return joined.clock().clockId();}public Reg evidence(){return joined.evidence();}
        public Reg child(R8WordBuilder b){return actor(b,row,"actor_id");}public Reg childGeneration(R8WordBuilder b){return actor(b,row,"actor_generation");}public Reg childScope(R8WordBuilder b){return actor(b,row,"actor_scope");}public Reg childLifetime(R8WordBuilder b){return actor(b,row,"actor_lifetime");}public Reg terminalEvent(R8WordBuilder b){return actor(b,row,"terminal_event");}public Reg terminalClock(R8WordBuilder b){return actor(b,row,"terminal_clock");}public Reg quiescence(R8WordBuilder b){return actor(b,row,"quiescence_observation");}public Reg entryPlan(R8WordBuilder b){return actor(b,row,"entry_plan");}
        public Reg terminalKind(R8WordBuilder b){return actor(b,row,"terminal_kind");}
        public Reg escrowScope(R8WordBuilder b){return actor(b,row,"result_escrow_scope");}public Reg escrowIdentity(R8WordBuilder b){return actor(b,row,"result_escrow_identity");}public Reg escrowLifetime(R8WordBuilder b){return actor(b,row,"result_escrow_lifetime");}
        public Reg packetCustody(R8WordBuilder b){return actor(b,row,"result_custody");}public Reg packetStorage(R8WordBuilder b){return actor(b,row,"result_storage");}public Reg packetRegistration(R8WordBuilder b){return actor(b,row,"result_registration");}
        public Reg functionIndex(R8WordBuilder b){return actor(b,row,"result_function_index");}public List<Reg> layoutDigest(R8WordBuilder b){return terminalLayoutDigest(b,row);}public Reg diagnosticRegistration(R8WordBuilder b){return actor(b,row,"result_diagnostic_registration");}
        public void verify(R8WordBuilder b,Environment recipient,Reg directory,boolean committed,Label unknown){
            pointer(b,row,8,unknown);owner(b,admission,row,handle,kind,unknown,unknown);requireWaiter(b,row,admission,unknown);nonzero(b,quiescent(b,row,kind,unknown),unknown);expect(b,actor(b,row,"handle_state"),"HANDLE","JOINABLE",unknown);expect(b,actor(b,row,"result_state"),"RESULT","AVAILABLE",unknown);equal(b,actor(b,row,"result_packet"),packet,unknown);
            var current=R8NativeActorLowering.currentIdentity(b,recipient.context(),unknown);equal(b,recipient.actor(),admission.actor(),unknown);equal(b,recipient.scope(),admission.actorScope(),unknown);equal(b,current.actorId(),admission.actor(),unknown);equal(b,current.actorGeneration(),admission.actorGeneration(),unknown);equal(b,current.actorScope(),admission.actorScope(),unknown);equal(b,joined.clock().actorId(),admission.actor(),unknown);equal(b,joined.clock().actorGeneration(),admission.actorGeneration(),unknown);
            for(Reg proof:List.of(packet,terminalEvent(b),terminalClock(b),quiescence(b),joined.evidence(),joined.clock().eventId(),joined.clock().clockId()))nonzero(b,proof,unknown);clockBefore(b,directory,terminalClock(b),joined.clock().clockId(),unknown,unknown);if(committed)R8NativeClockLowering.verifyCommitted(b,directory,joined.clock(),unknown);
        }
    }
    /** Actual sole reaper claim and physically quiescent detached packet, before its one settlement. */
    static final class DetachedProof implements R8NativeActorResultTransport.Boundary {
        private final Admission reaper;private final Reg registry,row,claim,packet;private final PreparedEvent taken;
        private DetachedProof(Admission reaper,Reg registry,Reg row,Reg claim,Reg packet,PreparedEvent taken){this.reaper=reaper;this.registry=registry;this.row=row;this.claim=claim;this.packet=packet;this.taken=taken;}
        public Reg packet(){return packet;}Reg claim(){return claim;}public Reg event(){return taken.clock().eventId();}public Reg clock(){return taken.clock().clockId();}public Reg evidence(){return taken.evidence();}
        public Reg child(R8WordBuilder b){return actor(b,row,"actor_id");}public Reg childGeneration(R8WordBuilder b){return actor(b,row,"actor_generation");}public Reg childScope(R8WordBuilder b){return actor(b,row,"actor_scope");}public Reg childLifetime(R8WordBuilder b){return actor(b,row,"actor_lifetime");}
        public Reg escrowScope(R8WordBuilder b){return actor(b,row,"result_escrow_scope");}public Reg escrowIdentity(R8WordBuilder b){return actor(b,row,"result_escrow_identity");}public Reg escrowLifetime(R8WordBuilder b){return actor(b,row,"result_escrow_lifetime");}public Reg packetCustody(R8WordBuilder b){return actor(b,row,"result_custody");}public Reg packetStorage(R8WordBuilder b){return actor(b,row,"result_storage");}public Reg packetRegistration(R8WordBuilder b){return actor(b,row,"result_registration");}
        public Reg functionIndex(R8WordBuilder b){return actor(b,row,"result_function_index");}public List<Reg> layoutDigest(R8WordBuilder b){return terminalLayoutDigest(b,row);}public Reg diagnosticRegistration(R8WordBuilder b){return actor(b,row,"result_diagnostic_registration");}
        public Reg terminalEvent(R8WordBuilder b){return actor(b,row,"terminal_event");}public Reg terminalClock(R8WordBuilder b){return actor(b,row,"terminal_clock");}public Reg terminalKind(R8WordBuilder b){return actor(b,row,"terminal_kind");}public Reg quiescence(R8WordBuilder b){return actor(b,row,"quiescence_observation");}public Reg entryPlan(R8WordBuilder b){return actor(b,row,"entry_plan");}Admission reaper(){return reaper;}
        public void verify(R8WordBuilder b,Environment env,Reg directory,boolean committed,Label unknown){
            pointer(b,registry,8,unknown);pointer(b,row,8,unknown);equal(b,get(b,registry,ROOT,"reaper_actor"),reaper.actor(),unknown);equal(b,get(b,registry,ROOT,"reaper_generation"),reaper.actorGeneration(),unknown);equal(b,reaper.registry(),registry,unknown);
            var current=R8NativeActorLowering.closingIdentity(b,env.context(),false,unknown);equal(b,current.actor(),reaper.actor(),unknown);equal(b,current.actorGeneration(),reaper.actorGeneration(),unknown);equal(b,current.actorScope(),reaper.actorScope(),unknown);equal(b,env.actor(),reaper.actor(),unknown);equal(b,env.scope(),reaper.actorScope(),unknown);
            expect(b,actor(b,row,"kind"),"KIND","THREAD",unknown);expect(b,actor(b,row,"actor_state"),"ACTOR","TERMINAL",unknown);expect(b,actor(b,row,"handle_state"),"HANDLE","DETACHED",unknown);expect(b,actor(b,row,"reaper_state"),"REAPER","OBSERVED",unknown);expect(b,actor(b,row,"result_state"),"RESULT","AVAILABLE",unknown);equal(b,actor(b,row,"reaper_claim"),claim,unknown);equal(b,actor(b,row,"result_packet"),packet,unknown);constant(b,actor(b,row,"queue_reservation"),2,unknown);
            nonzero(b,quiescent(b,row,Kind.THREAD,unknown),unknown);for(Reg proof:List.of(packet,claim,actor(b,row,"native_identity"),actor(b,row,"worker_membership"),actor(b,row,"worker_generation"),actor(b,row,"resource_release_observation"),taken.evidence()))nonzero(b,proof,unknown);
            equal(b,reaper.actor(),taken.clock().actorId(),unknown);equal(b,reaper.actorGeneration(),taken.clock().actorGeneration(),unknown);R8NativeClockLowering.verifyHistoricalCommitted(b,directory,taken.clock(),unknown);clockBefore(b,directory,terminalClock(b),taken.clock().clockId(),unknown,unknown);
        }
    }

    private static List<Reg> terminalLayoutDigest(R8WordBuilder b,Reg row){List<Reg> words=new ArrayList<>(4);for(int i=0;i<4;i++)words.add(actor(b,row,"result_layout_hash_"+i));return List.copyOf(words);}
    private static Registry registry(R8WordBuilder b,Request request,Admission a,Label unknown){Reg root=a.registry();pointer(b,root,8,unknown);constant(b,get(b,root,ROOT,"magic"),R8NativeSsaCarrier.ActorGeometry.magic(),unknown);constant(b,get(b,root,ROOT,"version"),R8NativeSsaCarrier.ActorGeometry.version(),unknown);constant(b,get(b,root,ROOT,"header_bytes"),stride(ROOT),unknown);Reg directory=directory(b,request.environment().context(),unknown),ledger=field(b,directory,"MemoryDirectoryPrefix","shared_ledger_ptr");pointer(b,ledger,8,unknown);for(String name:List.of("runtime_instance","domain_generation","process_scope"))equal(b,get(b,root,ROOT,name),field(b,directory,"MemoryDirectoryPrefix",name),unknown);for(String name:List.of("run_ledger_identity","ledger_generation","authority_id"))equal(b,get(b,root,ROOT,name),field(b,ledger,"LedgerDirectoryPrefix",name),unknown);equal(b,get(b,root,ROOT,"realm_id"),a.realmId(),unknown);equal(b,get(b,root,ROOT,"realm_generation"),a.realmGeneration(),unknown);Reg base=get(b,root,ROOT,"base"),used=get(b,root,ROOT,"used"),capacity=get(b,root,ROOT,"capacity"),extent=get(b,root,ROOT,"extent");pointer(b,base,8,unknown);nonzero(b,capacity,unknown);atMost(b,used,capacity,unknown);equal(b,extent,checkedMultiply(b,capacity,stride(ACTOR),unknown),unknown);checkedAdd(b,base,extent,unknown);disjoint(b,base,extent,root,b.literal(stride(ROOT)),unknown);nonzero(b,get(b,root,ROOT,"charge_id"),unknown);return new Registry(root,base,used,capacity,extent);}
    private static void disjoint(R8WordBuilder b,Reg base,Reg extent,Reg other,Reg otherExtent,Label unknown){Reg end=checkedAdd(b,base,extent,unknown),otherEnd=checkedAdd(b,other,otherExtent,unknown);require(b,or(b,not(b,ult(b,base,otherEnd)),not(b,ult(b,other,end))),unknown);}
    private static Reg row(R8WordBuilder b,Registry r,Reg index,Label unknown){require(b,ult(b,index,r.capacity()),unknown);return checkedAdd(b,r.base(),checkedMultiply(b,index,stride(ACTOR),unknown),unknown);}
    private static Reg actorLookup(R8WordBuilder b,Registry r,Reg id,Reg gen,boolean handle,Label unknown){Reg i=b.fresh("actor-registry-index"),found=b.fresh("actor-registry-found-row");b.literal(i,0);b.literal(found,0);Label scan=b.label("actor-registry-scan"),next=b.label("actor-registry-next"),done=b.label("actor-registry-done");b.mark(scan);b.branchZero(ult(b,i,r.used()),done);Reg row=row(b,r,i,unknown);b.branchZero(eq(b,actor(b,row,handle?"handle_id":"actor_id"),id),next);b.branchZero(eq(b,actor(b,row,handle?"handle_generation":"actor_generation"),gen),next);constant(b,found,0,unknown);b.move(found,row);b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);nonzero(b,found,unknown);return found;}
    private static Queue queue(R8WordBuilder b,Registry r,String prefix,Label unknown){Reg base=get(b,r.root(),ROOT,prefix+"_base"),head=get(b,r.root(),ROOT,prefix+"_head"),used=get(b,r.root(),ROOT,prefix+"_used"),capacity=get(b,r.root(),ROOT,prefix+"_capacity"),extent=get(b,r.root(),ROOT,prefix+"_extent");pointer(b,base,8,unknown);nonzero(b,capacity,unknown);require(b,ult(b,head,capacity),unknown);atMost(b,used,capacity,unknown);equal(b,extent,checkedMultiply(b,capacity,stride(QUEUE),unknown),unknown);checkedAdd(b,base,extent,unknown);disjoint(b,base,extent,r.base(),r.extent(),unknown);disjoint(b,base,extent,r.root(),b.literal(stride(ROOT)),unknown);String other=prefix.equals("ready")?"reaper":"ready";Reg otherBase=get(b,r.root(),ROOT,other+"_base"),otherExtent=get(b,r.root(),ROOT,other+"_extent"),otherCapacity=get(b,r.root(),ROOT,other+"_capacity");pointer(b,otherBase,8,unknown);nonzero(b,otherCapacity,unknown);equal(b,otherExtent,checkedMultiply(b,otherCapacity,stride(QUEUE),unknown),unknown);disjoint(b,base,extent,otherBase,otherExtent,unknown);nonzero(b,get(b,r.root(),ROOT,prefix+"_charge"),unknown);Reg reserved=get(b,r.root(),ROOT,prefix+"_reserved");atMost(b,checkedAdd(b,used,reserved,unknown),capacity,unknown);return new Queue(base,head,used,capacity,extent,reserved,prefix);}
    private static Reg ringIndex(R8WordBuilder b,Queue queue,Reg index){Reg actual=add(b,queue.head(),index);Label ready=b.label("actor-queue-index");b.branchZero(not(b,ult(b,actual,queue.capacity())),ready);b.move(actual,sub(b,actual,queue.capacity()));b.mark(ready);return actual;}
    private static Reg queueRow(R8WordBuilder b,Queue q,Reg index){return add(b,q.base(),binary(b,"MULLO",index,b.literal(stride(QUEUE))));}
    private static QueueAppend prepareAppend(R8WordBuilder b,Queue q,Label unavailable,Label unknown){require(b,ult(b,checkedAdd(b,q.used(),q.reserved(),unknown),q.capacity()),unavailable);Reg row=queueRow(b,q,ringIndex(b,q,q.used()));constant(b,get(b,row,QUEUE,"state"),code("QUEUE","EMPTY"),unknown);return new QueueAppend(row,checkedAdd(b,q.used(),b.literal(1),unknown));}
    private static void append(R8WordBuilder b,Registry r,Queue q,QueueAppend item,Reg actor,Reg generation,Reg worker,Reg workerGeneration,Reg proof){set(b,item.row(),QUEUE,"actor_id",actor);set(b,item.row(),QUEUE,"actor_generation",generation);set(b,item.row(),QUEUE,"worker_id",worker);set(b,item.row(),QUEUE,"worker_generation",workerGeneration);set(b,item.row(),QUEUE,"proof",proof);set(b,item.row(),QUEUE,"state",b.literal(code("QUEUE","READY")));set(b,r.root(),ROOT,q.prefix()+"_used",item.nextUsed());}
    private static void pop(R8WordBuilder b,Registry r,Queue q,Reg item){for(String name:List.of("actor_id","actor_generation","worker_id","worker_generation","proof","state"))set(b,item,QUEUE,name,b.literal(0));set(b,r.root(),ROOT,q.prefix()+"_head",ringIndex(b,q,b.literal(1)));set(b,r.root(),ROOT,q.prefix()+"_used",sub(b,q.used(),b.literal(1)));}
    private static Handle readHandle(R8WordBuilder b,Request request,Kind kind,Label rejected,Label unknown){
        ValueShape handle=Objects.requireNonNull(request.handle(),"Actual actor handle operand required");same(kind==Kind.THREAD?TypeKind.THREAD:TypeKind.TASK,handle.type().kind(),"Exact actor handle kind");Environment env=request.environment();Reg directory=directory(b,env.context(),unknown),gate=directoryLock(b,directory);acquire(b,gate);Label unknownLocked=b.label("actor-handle-unresolved"),done=b.label("actor-handle-read");
        Reg id=handle.word(0,64),d=valueDescriptor(b,directory,id,handle.type().kind().wire(),env.index(b,handle.type()),unknownLocked),payload=fixedPayload(b,directory,d,"ACTOR_HANDLE_PAYLOAD",unknownLocked);Reg owner=field(b,payload,"ActorHandlePayload","owner_actor"),holder=field(b,d,"DescriptorHeader","owner_actor_id"),scope=field(b,d,"DescriptorHeader","scope_id"),handleId=field(b,payload,"ActorHandlePayload","handle"),gen=field(b,payload,"ActorHandlePayload","generation");
        for(Reg value:List.of(owner,holder,scope,handleId,gen))nonzero(b,value,unknownLocked);release(b,gate);b.jump(done);b.mark(unknownLocked);release(b,gate);b.jump(unknown);b.mark(done);return new Handle(id,handleId,gen,holder,scope,owner);
    }
    private static void admission(R8WordBuilder b,Request request,Admission actual,Label unknown){equal(b,actual.actor(),request.environment().actor(),unknown);for(Reg value:List.of(actual.registry(),actual.realm(),actual.realmId(),actual.realmGeneration(),actual.actor(),actual.actorGeneration(),actual.actorScope(),actual.occurrence(),actual.reservation(),actual.authorization()))nonzero(b,value,unknown);}
    private static void owner(R8WordBuilder b,Admission a,Reg row,Handle handle,Kind kind,Label rejected,Label unknown){
        expect(b,actor(b,row,"kind"),"KIND",kind.name(),unknown);equal(b,actor(b,row,"handle_id"),handle.id(),unknown);equal(b,actor(b,row,"handle_generation"),handle.generation(),unknown);equal(b,actor(b,row,"handle_descriptor"),handle.descriptor(),rejected);equal(b,actor(b,row,"holder_actor"),a.actor(),rejected);equal(b,actor(b,row,"holder_generation"),a.actorGeneration(),rejected);equal(b,actor(b,row,"holder_scope"),a.actorScope(),rejected);equal(b,handle.holderActor(),actor(b,row,"holder_actor"),rejected);equal(b,handle.holderScope(),actor(b,row,"holder_scope"),rejected);equal(b,handle.registeredOwner(),actor(b,row,"holder_actor"),rejected);
        Reg state=actor(b,row,"handle_state");require(b,not(b,is(b,state,"HANDLE","UNKNOWN")),unknown);expect(b,state,"HANDLE","JOINABLE",rejected);Reg life=actor(b,row,"actor_state");require(b,not(b,is(b,life,"ACTOR","UNKNOWN")),unknown);require(b,or(b,is(b,life,"ACTOR","STARTED"),or(b,is(b,life,"ACTOR","RUNNING"),is(b,life,"ACTOR","TERMINAL"))),unknown);
    }
    private static PreparedEvent prepare(R8WordBuilder b,Runtime runtime,Request request,Admission a,String transition,List<R8NativeSyncLowering.ClockSource> sources,Reg cause,Label unknown){
        R8NativeSyncLowering.EventReservation actual=runtime.reserveEvent(b,a,transition,unknown);nonzero(b,actual.observation(),unknown);Reg directory=directory(b,request.environment().context(),unknown),gate=directoryLock(b,directory);acquire(b,gate);Label bad=b.label("actor-event-preflight-unresolved"),ready=b.label("actor-event-prepared");
        for(var source:sources){nonzero(b,source.event(),bad);nonzero(b,source.clock(),bad);}var clock=R8NativeClockLowering.prepare(b,directory,actual.clock(),a.actor(),a.actorGeneration(),actual.nextTick(),sources.stream().map(R8NativeSyncLowering.ClockSource::clock).toList(),bad);var observation=runtime.prepareEvent(b,a,transition,actual,sources,clock,cause,bad);Objects.requireNonNull(observation,"Actual actor observation required");b.jump(ready);b.mark(bad);release(b,gate);b.jump(unknown);b.mark(ready);return new PreparedEvent(gate,clock,observation,actual.observation());
    }
    private static void commitHeld(R8WordBuilder b,Runtime runtime,PreparedEvent prepared){R8NativeClockLowering.commit(b,prepared.clock());runtime.commitEvent(b,prepared.observation());}
    private static void commit(R8WordBuilder b,Runtime runtime,PreparedEvent prepared){commitHeld(b,runtime,prepared);release(b,prepared.directoryGate());}
    private static Reg min(R8WordBuilder b,Reg a,Reg c){Reg result=b.fresh("actor-wait-deadline");b.move(result,c);Label done=b.label("actor-min-deadline");b.branchZero(ult(b,a,c),done);b.move(result,a);b.mark(done);return result;}
    private static Reg expired(R8WordBuilder b,Runtime runtime,Admission a,boolean user,Label guard,Label unknown){R8NativeSyncLowering.Sample sample=runtime.monotonic(b,a);constant(b,sample.status(),0,unknown);equal(b,sample.origin(),a.deadline().origin(),unknown);nonzero(b,sample.origin(),unknown);require(b,ult(b,sample.nanoseconds(),a.deadline().guardEnd()),guard);atMost(b,a.deadline().immediate(),b.literal(1),unknown);return user?or(b,a.deadline().immediate(),not(b,ult(b,sample.nanoseconds(),a.deadline().userEnd()))):b.literal(0);}
    private static void waitGate(R8WordBuilder b,Runtime runtime,Admission a,boolean user,Label unknown){Reg end=user?min(b,a.deadline().userEnd(),a.deadline().guardEnd()):a.deadline().guardEnd();R8NativeSyncLowering.WaitReturn actual=runtime.waitUntil(b,a,end);atMost(b,actual.status(),b.literal(1),unknown);}
    private static Reg quiescent(R8WordBuilder b,Reg row,Kind kind,Label unknown){Reg terminal=is(b,actor(b,row,"actor_state"),"ACTOR","TERMINAL"),proof=actor(b,row,"quiescence_observation");Reg ready=and(b,terminal,not(b,eq(b,proof,b.literal(0))));Label noReady=b.label("actor-not-physically-terminal"),done=b.label("actor-terminal-evidence-checked");b.branchZero(ready,noReady);for(String name:List.of("terminal_event","terminal_clock","result_packet","cleanup_observation","result_escrow_scope","result_escrow_identity","result_escrow_lifetime","result_custody","result_storage","result_registration","result_function_index"))nonzero(b,actor(b,row,name),unknown);expect(b,actor(b,row,"result_state"),"RESULT","AVAILABLE",unknown);constant(b,actor(b,row,"result_settlement"),0,unknown);constant(b,actor(b,row,"result_recipient_packet"),0,unknown);if(kind==Kind.THREAD){expect(b,actor(b,row,"reaper_state"),"REAPER","OBSERVED",unknown);nonzero(b,actor(b,row,"tls_observation"),unknown);}else expect(b,actor(b,row,"reaper_state"),"REAPER","NONE",unknown);b.jump(done);b.mark(noReady);b.mark(done);return ready;}
    private static void clearWaiter(R8WordBuilder b,Reg row){for(String name:List.of("join_waiter_actor","join_waiter_generation","join_waiter_reservation"))actor(b,row,name,b.literal(0));}
    private static void requireWaiter(R8WordBuilder b,Reg row,Admission a,Label unknown){equal(b,actor(b,row,"join_waiter_actor"),a.actor(),unknown);equal(b,actor(b,row,"join_waiter_generation"),a.actorGeneration(),unknown);equal(b,actor(b,row,"join_waiter_reservation"),a.waiterReservation(),unknown);}
    private static final class Flow {
        final R8WordBuilder b;final Runtime runtime;final Request request;final Label denied,preUnknown,heldUnknown,gateUnknown,done;final Reg completion,outcome,observation,error,handle,packet,unknownActor,unknownGeneration;final List<Reg> terminalWords;Admission a;
        Flow(R8WordBuilder b,Runtime runtime,Request request,String service){this.b=b;this.runtime=runtime;this.request=request;BoundProvider binding=Objects.requireNonNull(runtime.provider(),"Actual selected actor provider required");same(service,binding.recipe.serviceId(),"Actor native service id");if(binding.recipe.target()!=b.target())throw invalid("Actual actor machine target differs");denied=b.label("actor-not-started");preUnknown=b.label("actor-prestart-unknown");heldUnknown=b.label("actor-monitor-held-unknown");gateUnknown=b.label("actor-gate-unknown");done=b.label("actor-service-result");completion=b.fresh("actor-completion");outcome=b.fresh("actor-outcome");observation=b.fresh("actor-observation");error=b.fresh("actor-error");handle=b.fresh("actor-returned-handle");packet=b.fresh("actor-result-packet");unknownActor=b.fresh("actor-uncertain-id");unknownGeneration=b.fresh("actor-uncertain-generation");for(Reg value:List.of(completion,outcome,observation,error,handle,packet,unknownActor,unknownGeneration))b.literal(value,0);
            if(Set.of("thread.join","task.await").contains(service)){var frame=Objects.requireNonNull(request.terminalLayout(),"Actual actor terminal value layout required");if(frame.slots().size()!=1||frame.packet()!=null)throw invalid("Actual actor terminal result frame must carry the admitted typed variant");List<Reg> words=new ArrayList<>();for(var piece:frame.slots().get(0).pieces()){Reg word=b.fresh("actor-transferred-terminal-piece");b.literal(word,0);words.add(word);}terminalWords=List.copyOf(words);}
            else terminalWords=List.of();
        }
        void transferTerminal(R8NativeValueLowering.Slot transferred){
            var shape=request.terminalLayout().slots().get(0);if(transferred==null||!shape.type().equals(transferred.type())||!shape.pieces().stream().map(R8NativeHelperPlans.PieceShape::piece).toList().equals(transferred.pieces())||terminalWords.size()!=transferred.registers().size())throw invalid("Actual transferred actor terminal value differs from admitted result carrier");
            R8NativeValueLowering.copy(b,terminalWords,transferred.registers());
        }
        void remember(Reg row){b.move(unknownActor,actor(b,row,"actor_id"));b.move(unknownGeneration,actor(b,row,"actor_generation"));}
        void acquire(){Reg status=runtime.lock(b,a);Label held=b.label("actor-common-monitor-held");b.branchZero(status,held);b.branchZero(eq(b,status,b.literal(1)),gateUnknown);b.jump(denied);b.mark(held);}
        void reacquire(){constant(b,runtime.lock(b,a),0,gateUnknown);}
        void release(){constant(b,runtime.unlock(b,a),0,gateUnknown);}
        void broadcast(){constant(b,runtime.broadcast(b,a),0,heldUnknown);}
        void publish(int state,Outcome result,Reg actual,Reg diagnostic,Reg created,Reg returned){b.literal(completion,state);b.literal(outcome,result==null?0:code("OUTCOME",result.name()));b.move(observation,actual);b.move(error,diagnostic);b.move(handle,created);b.move(packet,returned);b.jump(done);}
        void known(Outcome result,Reg actual,Reg created,Reg returned){nonzero(b,actual,heldUnknown);b.move(observation,actual);release();publish(0,result,actual,b.literal(0),created,returned);}
        void partialTerminal(Reg actual,Reg diagnostic,Reg returned){nonzero(b,actual,heldUnknown);nonzero(b,returned,heldUnknown);b.move(observation,actual);release();publish(4,null,actual,diagnostic,b.literal(0),returned);}
        void reject(Failure reason){KnownFailure actual=runtime.knownFailure(b,a,reason);nonzero(b,actual.observation(),heldUnknown);nonzero(b,actual.errorCode(),heldUnknown);b.move(observation,actual.observation());release();publish(1,null,actual.observation(),actual.errorCode(),b.literal(0),b.literal(0));}
        void guard(){release();Reg actual=runtime.guardStopped(b,a);nonzero(b,actual,gateUnknown);publish(3,null,actual,b.literal(0),b.literal(0),b.literal(0));}
        Result finish(){b.mark(heldUnknown);Label abandon=b.label("actor-quarantine-unlocated"),terminal=b.label("actor-quarantine-terminal-known"),settled=b.label("actor-quarantine-handle-retired");b.branchZero(unknownActor,abandon);Registry actual=registry(b,request,a,abandon);Reg target=actorLookup(b,actual,unknownActor,unknownGeneration,false,abandon);b.branchZero(not(b,is(b,actor(b,target,"actor_state"),"ACTOR","TERMINAL")),terminal);actor(b,target,"actor_state",b.literal(code("ACTOR","UNKNOWN")));b.mark(terminal);b.branchZero(not(b,is(b,actor(b,target,"handle_state"),"HANDLE","RETIRED")),settled);actor(b,target,"handle_state",b.literal(code("HANDLE","UNKNOWN")));b.mark(settled);Label noLatest=b.label("actor-quarantine-no-new-observation");b.branchZero(observation,noLatest);actor(b,target,"latest_observation",observation);b.mark(noLatest);b.mark(abandon);runtime.unlock(b,a);b.jump(gateUnknown);b.mark(gateUnknown);publish(2,null,runtime.unknown(b,a,observation),b.literal(0),b.literal(0),b.literal(0));b.mark(denied);Reg proof=runtime.notStarted(b,request);nonzero(b,proof,preUnknown);publish(3,null,proof,b.literal(0),b.literal(0),b.literal(0));b.mark(preUnknown);publish(2,null,runtime.unknownBefore(b,request),b.literal(0),b.literal(0),b.literal(0));b.mark(done);return new Result(completion,outcome,observation,error,handle,packet,terminalWords);}
    }
    record KnownFailure(Reg observation,Reg errorCode){}

    /** Join/await consumes the original live owner exactly once, never impersonates the native reaper or treats logical completion as physical quiescence. */
    static Result await(R8WordBuilder b,Runtime runtime,Request request,Kind kind,R8NativeProtectedCalls calls){
        String service=kind==Kind.THREAD?"thread.join":"task.await";Flow f=new Flow(b,runtime,request,service);Handle handle=readHandle(b,request,kind,f.denied,f.preUnknown);Admission a=runtime.admit(b,request,handle,kind,f.denied,f.preUnknown);f.a=a;admission(b,request,a,f.preUnknown);nonzero(b,a.waiterReservation(),f.preUnknown);f.acquire();Registry reg=registry(b,request,a,f.heldUnknown);Reg row=actorLookup(b,reg,handle.id(),handle.generation(),true,f.heldUnknown);Label rejected=b.label("actor-join-rejected"),busy=b.label("actor-join-active-consumer"),self=b.label("actor-join-self"),check=b.label("actor-join-predicate"),park=b.label("actor-join-wait"),timeout=b.label("actor-join-timeout"),guard=b.label("actor-join-guard"),consume=b.label("actor-join-consume");
        owner(b,a,row,handle,kind,rejected,f.heldUnknown);f.remember(row);constant(b,actor(b,row,"join_waiter_reservation"),0,busy);b.branchZero(eq(b,actor(b,row,"actor_id"),a.actor()),check);b.jump(self);
        b.mark(check);actor(b,row,"join_waiter_actor",a.actor());actor(b,row,"join_waiter_generation",a.actorGeneration());actor(b,row,"join_waiter_reservation",a.waiterReservation());Reg waited=b.fresh("actor-join-waited");b.literal(waited,0);Reg actualRow=b.fresh("actor-join-current-row");b.move(actualRow,row);Label predicate=b.label("actor-join-recheck");b.mark(predicate);
        Registry current=registry(b,request,a,f.heldUnknown);b.move(actualRow,actorLookup(b,current,handle.id(),handle.generation(),true,f.heldUnknown));owner(b,a,actualRow,handle,kind,f.heldUnknown,f.heldUnknown);requireWaiter(b,actualRow,a,f.heldUnknown);Reg elapsed=expired(b,runtime,a,true,guard,f.heldUnknown);
        Label first=b.label("actor-join-first-predicate");b.branchZero(waited,first);b.branchZero(elapsed,first);b.jump(timeout);b.mark(first);b.branchZero(quiescent(b,actualRow,kind,f.heldUnknown),park);b.jump(consume);b.mark(park);Label sleep=b.label("actor-join-sleep");b.branchZero(elapsed,sleep);b.jump(timeout);b.mark(sleep);waitGate(b,runtime,a,true,f.gateUnknown);b.literal(waited,1);b.jump(predicate);
        b.mark(consume);Reg packet=actor(b,actualRow,"result_packet");var catalog=calls.terminalCatalog(runtime.terminalCatalog());Reg directory=directory(b,request.environment().context(),f.heldUnknown),directoryGate=directoryLock(b,directory);Label selectionUnknown=b.label("actor-join-terminal-selection-unknown");acquire(b,directoryGate);
        var snapshot=terminalSnapshot(b,actualRow,packet);var backing=Objects.requireNonNull(runtime.observeTerminalBacking(b,request,snapshot,selectionUnknown));var population=R8NativeActorTerminalCatalog.dispatch(b,directory,snapshot,backing,catalog.eligible(kind,request.environment(),request.handle().type().field("result_type")),selectionUnknown);
        for(var dispatch:population){b.mark(dispatch.label());release(b,directoryGate);awaitSelected(b,f,runtime,request,a,handle,kind,actualRow,packet,dispatch.candidate(),backing);}
        b.mark(selectionUnknown);release(b,directoryGate);b.jump(f.heldUnknown);
        b.mark(timeout);PreparedEvent elapsedEvent=prepare(b,runtime,request,a,"ACTOR_WAIT_TIMEOUT",List.of(),b.literal(0),f.heldUnknown);clearWaiter(b,actualRow);actor(b,actualRow,"latest_observation",elapsedEvent.evidence());commit(b,runtime,elapsedEvent);f.known(Outcome.TIMEOUT,elapsedEvent.evidence(),b.literal(0),b.literal(0));
        b.mark(guard);clearWaiter(b,actualRow);f.guard();b.mark(rejected);f.reject(Failure.STALE_HANDLE);b.mark(busy);f.reject(Failure.ACTIVE_JOIN);b.mark(self);f.reject(Failure.RECURSIVE_JOIN);return f.finish();
    }
    private static R8NativeActorTerminalCatalog.Snapshot terminalSnapshot(R8WordBuilder b,Reg row,Reg packet){return new R8NativeActorTerminalCatalog.Snapshot(packet,actor(b,row,"entry_plan"),actor(b,row,"result_registration"),actor(b,row,"result_storage"),actor(b,row,"result_function_index"),terminalLayoutDigest(b,row),actor(b,row,"terminal_kind"));}
    private static void awaitSelected(R8WordBuilder b,Flow f,Runtime runtime,Request request,Admission a,Handle handle,Kind kind,Reg actualRow,Reg packet,R8NativeActorTerminalCatalog.Candidate candidate,R8NativeActorTerminalCatalog.ObservedBacking backing){
        PreparedResult selected=runtime.prepareJoinResult(b,a,actualRow,handle,packet,f.heldUnknown);equal(b,selected.resultPacket(),packet,f.heldUnknown);nonzero(b,selected.preparation(),f.heldUnknown);nonzero(b,selected.observation(),f.heldUnknown);
        Registry settledRegistry=kind==Kind.THREAD?registry(b,request,a,f.heldUnknown):null;Queue heldReaper=kind==Kind.THREAD?queue(b,settledRegistry,"reaper",f.heldUnknown):null;if(kind==Kind.THREAD){constant(b,actor(b,actualRow,"queue_reservation"),2,f.heldUnknown);nonzero(b,heldReaper.reserved(),f.heldUnknown);}
        var terminalLayout=Objects.requireNonNull(request.terminalLayout(),"Exact selected actor terminal frame required");
        Reg atomic=runtime.joinTransferGate(b,a,packet,terminalLayout,f.heldUnknown);pointer(b,atomic,4,f.heldUnknown);acquire(b,atomic);
        Label prepareUnknown=b.label("actor-join-event-unknown"),stageUnknown=b.label("actor-join-transfer-stage-unknown"),stageDenied=b.label("actor-join-transfer-not-started"),commitUnknown=b.label("actor-join-transfer-commit-unknown"),consumptionUnknown=b.label("actor-join-consumption-unknown"),holdUnknown=b.label("actor-join-custody-held");
        PreparedEvent joined=prepare(b,runtime,request,a,"TERMINAL_JOIN",List.of(new R8NativeSyncLowering.ClockSource(actor(b,actualRow,"terminal_event"),actor(b,actualRow,"terminal_clock"))),selected.observation(),prepareUnknown);
        JoinProof proof=new JoinProof(a,actualRow,handle,packet,kind,joined);Reg directory=directory(b,request.environment().context(),stageUnknown);
        var material=Objects.requireNonNull(runtime.reserveJoinTransfer(b,request,proof,selected,candidate,atomic,stageDenied,stageUnknown));if(!candidate.acceptsProjection(material.projection()))throw invalid("Actual join source projection differs from selected registered function/layout/packet choice");equal(b,atomic,material.atomicGate(),stageUnknown);R8NativeActorTerminalCatalog.preserveBacking(b,backing,material.escrow().source(),stageUnknown);
        var pending=R8NativeActorResultTransport.stageLocked(b,request.environment(),directory,proof,request.handle().type(),terminalLayout,material,stageDenied,stageDenied,stageDenied,stageUnknown);
        // The already-prepared actual terminal event commits under the same directory gate as the physical prefix preflight.
        // Keep that gate and the atomic gate through nonblocking result publication/consumption; no unrelated allocation can consume the prefix.
        Reg gate=joined.directoryGate();equal(b,gate,directoryLock(b,directory),stageUnknown);commitHeld(b,runtime,joined);b.move(f.observation,joined.evidence());
        var publication=R8NativeActorResultTransport.commitLocked(b,pending,joined.evidence(),commitUnknown);
        nonzero(b,publication.packet(),commitUnknown);nonzero(b,publication.observation(),commitUnknown);
        JoinConsumption consumed=Objects.requireNonNull(runtime.consumeJoinResult(b,a,handle,selected,publication,joined.clock().eventId(),consumptionUnknown));
        equal(b,consumed.originalPacket(),packet,consumptionUnknown);equal(b,consumed.recipientPacket(),publication.packet(),consumptionUnknown);equal(b,consumed.handleDescriptor(),handle.descriptor(),consumptionUnknown);equal(b,consumed.event(),joined.clock().eventId(),consumptionUnknown);equal(b,consumed.recipientReceipt(),publication.observation(),consumptionUnknown);
        nonzero(b,consumed.sourceClosure(),consumptionUnknown);nonzero(b,consumed.observation(),consumptionUnknown);
        Reg handleRecord=lookup(b,table(b,directory,"DescriptorHeader",consumptionUnknown),handle.descriptor(),consumptionUnknown);Reg handleState=field(b,handleRecord,"DescriptorHeader","state");require(b,or(b,eq(b,handleState,b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","CLOSED"))),or(b,eq(b,handleState,b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","MOVED"))),eq(b,handleState,b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","INVALIDATED"))))),consumptionUnknown);
        if(kind==Kind.THREAD)settleQueueReservation(b,settledRegistry,heldReaper,actualRow);actor(b,actualRow,"result_settlement",consumed.observation());actor(b,actualRow,"result_recipient_packet",publication.packet());actor(b,actualRow,"handle_state",b.literal(code("HANDLE","RETIRED")));actor(b,actualRow,"result_state",b.literal(code("RESULT","CONSUMED")));clearWaiter(b,actualRow);actor(b,actualRow,"latest_observation",consumed.observation());b.move(f.observation,consumed.observation());
        release(b,gate);release(b,atomic);JoinRetirement retirement=Objects.requireNonNull(runtime.retireJoinedMetadata(b,a,actualRow,joined.clock().eventId(),consumed));
        equal(b,retirement.event(),joined.clock().eventId(),f.heldUnknown);equal(b,retirement.consumptionObservation(),consumed.observation(),f.heldUnknown);equal(b,retirement.recipientPacket(),publication.packet(),f.heldUnknown);nonzero(b,retirement.observation(),f.heldUnknown);atMost(b,retirement.disposition(),b.literal(2),f.heldUnknown);
        b.move(f.observation,retirement.observation());Label partialRetirement=b.label("actor-joined-retirement-incomplete");b.branchZero(eq(b,retirement.disposition(),b.literal(0)),partialRetirement);
        constant(b,retirement.errorCode(),0,f.heldUnknown);f.transferTerminal(publication.typed());f.known(kind==Kind.THREAD?Outcome.JOINED:Outcome.READY,retirement.observation(),b.literal(0),publication.packet());
        b.mark(partialRetirement);constant(b,retirement.disposition(),1,f.heldUnknown);f.transferTerminal(publication.typed());f.partialTerminal(retirement.observation(),retirement.errorCode(),publication.packet());
        b.mark(prepareUnknown);release(b,atomic);b.jump(f.heldUnknown);
        b.mark(stageDenied);Reg abandoned=runtime.abandonJoinTransfer(b,a,selected,joined.clock().eventId(),stageUnknown);nonzero(b,abandoned,stageUnknown);release(b,joined.directoryGate());release(b,atomic);clearWaiter(b,actualRow);b.move(f.observation,abandoned);f.release();b.jump(f.denied);
        b.mark(stageUnknown);release(b,joined.directoryGate());release(b,atomic);b.jump(f.heldUnknown);
        b.mark(consumptionUnknown);actor(b,actualRow,"result_recipient_packet",publication.packet());b.move(f.observation,publication.observation());b.jump(commitUnknown);
        b.mark(commitUnknown);actor(b,actualRow,"result_state",b.literal(code("RESULT","UNKNOWN")));R8NativeActorResultTransport.holdTerminalGroupsLocked(b,pending,directory,holdUnknown);b.mark(holdUnknown);release(b,gate);release(b,atomic);b.jump(f.heldUnknown);
    }
    static Result detach(R8WordBuilder b,Runtime runtime,Request request){
        Flow f=new Flow(b,runtime,request,"thread.detach");Handle handle=readHandle(b,request,Kind.THREAD,f.denied,f.preUnknown);Admission a=runtime.admit(b,request,handle,Kind.THREAD,f.denied,f.preUnknown);f.a=a;admission(b,request,a,f.preUnknown);f.acquire();Registry reg=registry(b,request,a,f.heldUnknown);Reg row=actorLookup(b,reg,handle.id(),handle.generation(),true,f.heldUnknown);Label rejected=b.label("detach-rejected"),busy=b.label("detach-active-join"),guard=b.label("detach-guard"),prepare=b.label("detach-transition");
        owner(b,a,row,handle,Kind.THREAD,rejected,f.heldUnknown);f.remember(row);constant(b,actor(b,row,"join_waiter_reservation"),0,busy);expired(b,runtime,a,false,guard,f.heldUnknown);Reg reaper=get(b,reg.root(),ROOT,"reaper_actor"),generation=get(b,reg.root(),ROOT,"reaper_generation");nonzero(b,reaper,f.heldUnknown);nonzero(b,generation,f.heldUnknown);
        // If already physically reaped, enqueue actual detached cleanup once; an outstanding physical reaper claim is never duplicated.
        Reg enqueue=quiescent(b,row,Kind.THREAD,f.heldUnknown);Queue q=queue(b,reg,"reaper",f.heldUnknown);Reg appendRow=b.fresh("detach-cleanup-row"),appendUsed=b.fresh("detach-cleanup-used");b.literal(appendRow,0);b.literal(appendUsed,0);b.branchZero(enqueue,prepare);constant(b,actor(b,row,"queue_reservation"),2,f.heldUnknown);QueueAppend reserved=reservedAppend(b,q,f.heldUnknown);b.move(appendRow,reserved.row());b.move(appendUsed,reserved.nextUsed());b.mark(prepare);
        Reg detached=runtime.prepareDetach(b,a,row,handle,reaper,generation,f.heldUnknown);nonzero(b,detached,f.heldUnknown);PreparedEvent event=prepare(b,runtime,request,a,"THREAD_DETACH",List.of(),detached,f.heldUnknown);actor(b,row,"handle_state",b.literal(code("HANDLE","DETACHED")));actor(b,row,"latest_observation",event.evidence());runtime.consumeDetach(b,a,handle,detached,event.clock().eventId());Label noQueue=b.label("detach-no-extra-cleanup-queue");b.branchZero(enqueue,noQueue);append(b,reg,q,new QueueAppend(appendRow,appendUsed),actor(b,row,"actor_id"),actor(b,row,"actor_generation"),actor(b,row,"worker_id"),actor(b,row,"worker_generation"),detached);settleQueueReservation(b,reg,q,row);b.mark(noQueue);commit(b,runtime,event);f.broadcast();f.known(Outcome.DETACHED,event.evidence(),b.literal(0),b.literal(0));
        b.mark(busy);f.reject(Failure.ACTIVE_JOIN);b.mark(rejected);f.reject(Failure.STALE_HANDLE);b.mark(guard);f.guard();return f.finish();
    }
    static Result cancel(R8WordBuilder b,Runtime runtime,Request request){
        if(request.reason()==null)throw invalid("Actual task cancellation reason required");Flow f=new Flow(b,runtime,request,"task.cancel");Handle handle=readHandle(b,request,Kind.TASK,f.denied,f.preUnknown);Admission a=runtime.admit(b,request,handle,Kind.TASK,f.denied,f.preUnknown);f.a=a;admission(b,request,a,f.preUnknown);f.acquire();Registry reg=registry(b,request,a,f.heldUnknown);Reg row=actorLookup(b,reg,handle.id(),handle.generation(),true,f.heldUnknown);Label rejected=b.label("cancel-rejected"),guard=b.label("cancel-guard"),notTerminal=b.label("cancel-actor-live"),existingRequest=b.label("cancel-request-already-present"),alreadyTerminal=b.label("cancel-already-terminal");
        owner(b,a,row,handle,Kind.TASK,rejected,f.heldUnknown);f.remember(row);expired(b,runtime,a,false,guard,f.heldUnknown);b.branchZero(is(b,actor(b,row,"actor_state"),"ACTOR","TERMINAL"),notTerminal);nonzero(b,actor(b,row,"terminal_event"),f.heldUnknown);nonzero(b,actor(b,row,"cleanup_observation"),f.heldUnknown);Reg cancelled=is(b,actor(b,row,"terminal_kind"),"TERMINAL","CANCELLED");PreparedEvent terminal=prepare(b,runtime,request,a,"CANCEL_OBSERVE_TERMINAL",List.of(),actor(b,row,"terminal_event"),f.heldUnknown);commit(b,runtime,terminal);b.branchZero(cancelled,alreadyTerminal);f.known(Outcome.CANCELLED,terminal.evidence(),b.literal(0),b.literal(0));b.mark(alreadyTerminal);f.known(Outcome.ALREADY_TERMINAL,terminal.evidence(),b.literal(0),b.literal(0));
        b.mark(notTerminal);Reg state=actor(b,row,"cancel_state");b.branchZero(is(b,state,"CANCEL","NONE"),existingRequest);Label newRequest=b.label("cancel-new-request");b.jump(newRequest);
        // The branch target above is existing state; request only when NONE.
        b.mark(existingRequest);require(b,or(b,is(b,state,"CANCEL","REQUESTED"),is(b,state,"CANCEL","ACKNOWLEDGED")),f.heldUnknown);nonzero(b,actor(b,row,"cancel_observation"),f.heldUnknown);PreparedEvent existing=prepare(b,runtime,request,a,"CANCEL_OBSERVE_REQUEST",List.of(),actor(b,row,"cancel_observation"),f.heldUnknown);commit(b,runtime,existing);f.known(Outcome.REQUESTED,existing.evidence(),b.literal(0),b.literal(0));
        b.mark(newRequest);Reg requestProof=runtime.prepareCancellation(b,a,row,request.reason(),f.heldUnknown);nonzero(b,requestProof,f.heldUnknown);PreparedEvent event=prepare(b,runtime,request,a,"CANCEL_REQUEST",List.of(),requestProof,f.heldUnknown);actor(b,row,"cancel_state",b.literal(code("CANCEL","REQUESTED")));actor(b,row,"cancel_observation",event.evidence());actor(b,row,"latest_observation",event.evidence());runtime.publishCancellation(b,a,requestProof,event.clock().eventId());commit(b,runtime,event);f.broadcast();f.known(Outcome.REQUESTED,event.evidence(),b.literal(0),b.literal(0));
        b.mark(rejected);f.reject(Failure.STALE_HANDLE);b.mark(guard);f.guard();return f.finish();
    }
    private static void uniqueSpawnIdentities(R8WordBuilder b,Registry registry,Spawn spawn,Label unknown){
        Reg index=b.fresh("actor-spawn-identity-index");b.literal(index,0);
        Label loop=b.label("actor-spawn-identities"),done=b.label("actor-spawn-identities-checked");
        b.mark(loop);b.branchZero(ult(b,index,registry.used()),done);Reg item=row(b,registry,index,unknown);
        // Actor/handle identity itself is never silently recycled from a retained historical row.
        require(b,not(b,eq(b,actor(b,item,"actor_id"),spawn.actorId())),unknown);
        require(b,not(b,eq(b,actor(b,item,"handle_id"),spawn.handleId())),unknown);
        b.move(index,add(b,index,b.literal(1)));b.jump(loop);b.mark(done);
    }
    private static QueueAppend reservedAppend(R8WordBuilder b,Queue queue,Label unknown){
        nonzero(b,queue.reserved(),unknown);require(b,ult(b,queue.used(),queue.capacity()),unknown);
        Reg item=queueRow(b,queue,ringIndex(b,queue,queue.used()));constant(b,get(b,item,QUEUE,"state"),code("QUEUE","EMPTY"),unknown);
        return new QueueAppend(item,checkedAdd(b,queue.used(),b.literal(1),unknown));
    }
    private static void settleQueueReservation(R8WordBuilder b,Registry registry,Queue queue,Reg row){
        set(b,registry.root(),ROOT,queue.prefix()+"_reserved",sub(b,queue.reserved(),b.literal(1)));actor(b,row,"queue_reservation",b.literal(0));
    }
    private static Reg reservedActor(R8WordBuilder b,Registry registry,Spawn spawn,Kind kind,String lifecycle,String activation,Label unknown){
        Reg row=actorLookup(b,registry,spawn.actorId(),spawn.actorGeneration(),false,unknown);
        expect(b,actor(b,row,"kind"),"KIND",kind.name(),unknown);expect(b,actor(b,row,"actor_state"),"ACTOR",lifecycle,unknown);
        expect(b,actor(b,row,"activation"),"ACTIVATION",activation,unknown);expect(b,actor(b,row,"handle_state"),"HANDLE","RESERVED",unknown);
        equal(b,actor(b,row,"handle_id"),spawn.handleId(),unknown);equal(b,actor(b,row,"handle_generation"),spawn.handleGeneration(),unknown);
        equal(b,actor(b,row,"worker_id"),spawn.workerId(),unknown);equal(b,actor(b,row,"worker_generation"),spawn.workerGeneration(),unknown);
        equal(b,actor(b,row,"entry_plan"),spawn.entryPlan(),unknown);equal(b,actor(b,row,"args_envelope"),spawn.argsEnvelope(),unknown);
        equal(b,actor(b,row,"child_token"),spawn.childToken(),unknown);equal(b,actor(b,row,"resource_reservation"),spawn.resourceReservation(),unknown);
        return row;
    }

    private static List<R8NativeSharedBoundary.Plan> sharedArguments(R8WordBuilder b,Request request,Label invalid){
        var signature=request.environment().graph().signatures().get(request.entry().type().field("signature"));
        if(signature==null||request.arguments().size()<signature.parameters().size()||!"DP09-PRIVATE-CALL".equals(signature.abi()))
            throw invalid("Actual private actor entry parameter signature unavailable");
        List<R8NativeSharedBoundary.Plan> selected=new ArrayList<>();
        for(int i=0;i<request.arguments().size();i++){
            var slot=request.arguments().get(i);boolean shared=R8NativeSharedBoundary.needsTransport(slot);
            if(i>=signature.parameters().size()){
                if(shared)throw invalid("Shared actor variadic argument needs an exact admitted scoped parameter");
                continue;
            }
            var parameter=signature.parameters().get(i);same(slot.type(),parameter.type(),"Exact actor entry argument type");
            if(shared)selected.add(R8NativeSharedBoundary.plan(b,request.environment(),i,parameter,slot,invalid));
        }
        return List.copyOf(selected);
    }
    private static List<R8NativeOwnerBoundary.Plan> ownerArguments(R8WordBuilder b,Request request,Label invalid){
        var signature=request.environment().graph().signatures().get(request.entry().type().field("signature"));List<R8NativeOwnerBoundary.Plan> plans=new ArrayList<>();
        for(int i=0;i<request.arguments().size();i++){
            var slot=request.arguments().get(i);if(!R8NativeOwnerBoundary.needsTransport(slot))continue;
            if(i>=signature.parameters().size())throw invalid("Actor owner variadic argument has no adopted exact MOVE parameter");
            var parameter=signature.parameters().get(i);same(slot.type(),parameter.type(),"Exact actor owner argument type");
            if(parameter.passMode().equals("MOVE"))plans.add(R8NativeOwnerBoundary.plan(b,request.environment(),i,slot,invalid));
        }return List.copyOf(plans);
    }
    private static boolean containedCarrier(aic.R8TypedCore.Type type){return Set.of(TypeKind.REFERENCE,TypeKind.DYNAMIC_ARRAY,TypeKind.BYTES,TypeKind.STRING,TypeKind.FUNCTION_REF,TypeKind.RAW_PTR,TypeKind.CAPABILITY_HANDLE,TypeKind.TASK,TypeKind.THREAD,TypeKind.EFFECT_TOKEN).contains(type.kind());}
    /** Every active managed or externally authorized argument path must have its own product transport plan. */
    private static void verifyArgumentCoverage(R8WordBuilder b,Request request,List<R8NativeSharedBoundary.Plan> shared,List<R8NativeOwnerBoundary.Plan> owners,List<R8NativePrivateCarrierTransfer.Leaf> protectedLeaves,List<R8NativePrivateCarrierTransfer.Leaf> values,R8NativeActorLoanTransport.Plans referencePlans,Label unavailable,Label unknown){
        List<Set<Integer>> covered=new ArrayList<>();for(int i=0;i<request.arguments().size();i++)covered.add(new HashSet<>());
        for(var plan:shared)for(var leaf:plan.leaves())covered.get(plan.ordinal()).add(leaf.pieceOrdinal());
        for(var plan:owners)for(var leaf:plan.leaves()){var pieces=covered.get(plan.ordinal());pieces.add(leaf.descriptorIndex());if(leaf.lengthIndex()>=0){pieces.add(leaf.lengthIndex());pieces.add(leaf.capacityIndex());}}
        for(var population:List.of(protectedLeaves,values))for(var leaf:population){var pieces=covered.get(leaf.ordinal());pieces.add(leaf.descriptorIndex());if(leaf.lengthIndex()>=0)pieces.add(leaf.lengthIndex());}
        for(var leaf:referencePlans.leaves()){var pieces=covered.get(leaf.ordinal());pieces.add(leaf.piece());if(leaf.lengthPiece()>=0){pieces.add(leaf.lengthPiece());pieces.add(leaf.capacityPiece());}}
        for(int i=0;i<request.arguments().size();i++){
            var slot=request.arguments().get(i);var source=new R8NativeValueLowering.Slot(slot.id(),slot.type(),slot.pieces(),R8NativeValueLowering.snapshotActive(b,request.environment().graph(),slot,unknown));
            for(int j=0;j<slot.pieces().size();j++){
                var piece=slot.pieces().get(j);var type=piece.type();if(!containedCarrier(type)||covered.get(i).contains(j))continue;
                Reg active=R8NativeSharedBoundary.activePath(b,request.environment().graph(),source,piece.path(),type);
                if(type.kind()==TypeKind.REFERENCE&&R8TypedCore.bool(type.definition(),"nullable"))active=and(b,active,not(b,eq(b,source.registers().get(j),b.literal(0))));
                constant(b,active,0,unavailable);
            }
        }
    }
    /** Build the child argument bank from the original admitted typed values, then apply exact protected replacements. */
    private static List<R8NativeValueLowering.Slot> originalArgumentBank(R8WordBuilder b,Request request,Handoff handoff,Label unknown){
        if(handoff.arguments().size()!=request.arguments().size())throw invalid("Actual prepared actor argument population differs");List<R8NativeValueLowering.Slot> result=new ArrayList<>();
        for(int i=0;i<request.arguments().size();i++){
            var source=request.arguments().get(i);var recipient=handoff.arguments().get(i);same(source.type(),recipient.type(),"Actual actor argument TypeId");if(source.pieces().size()!=recipient.pieces().size())throw invalid("Actual actor argument piece population differs");
            List<Reg> words=R8NativeValueLowering.snapshotActive(b,request.environment().graph(),source,unknown),prepared=R8NativeValueLowering.snapshotActive(b,request.environment().graph(),recipient,unknown);
            for(int j=0;j<words.size();j++){
                var left=source.pieces().get(j);var right=recipient.pieces().get(j);same(left.type(),right.type(),"Actual actor argument piece TypeId");same(left.path(),right.path(),"Actual actor argument piece path");same(left.bitWidth(),right.bitWidth(),"Actual actor argument piece width");same(left.byteOffset(),right.byteOffset(),"Actual actor argument piece offset");
                if(!containedCarrier(left.type()))equal(b,words.get(j),prepared.get(j),unknown);
            }result.add(new R8NativeValueLowering.Slot(recipient.id(),recipient.type(),recipient.pieces(),words));
        }return List.copyOf(result);
    }
    private static void verifySharedArguments(R8WordBuilder b,Spawn spawn,HandoffReceipt handed,List<R8NativeSharedTransport.PublishedStart> shared,Label unknown){
        if(handed.shared().size()!=shared.size())throw invalid("Actual shared actor argument receipt population differs");
        for(int i=0;i<shared.size();i++){
            var published=shared.get(i);var actual=handed.shared().get(i);var pending=published.pending();var leaf=pending.argument().leaf();
            same(pending.argument().ordinal(),actual.ordinal(),"Actual shared actor argument ordinal");same(leaf.path(),actual.path(),"Actual shared actor argument path");
            same(leaf.controlMove(),actual.controlMove(),"Actual shared actor control MOVE policy");same(leaf.controlMove(),published.actual().controlMove(),"Actual native control transition kind");
            same(leaf.viewMove(),actual.viewMove(),"Actual shared actor view MOVE policy");same(leaf.viewMove(),published.actual().viewMove(),"Actual native view transition kind");
            equal(b,actual.active(),leaf.active(),unknown);equal(b,actual.argsEnvelope(),spawn.argsEnvelope(),unknown);
            Label inactive=b.label("actor-share-receipt-inactive"),done=b.label("actor-share-receipt-path-bound");b.branchZero(leaf.active(),inactive);
            equal(b,actual.sourceDescriptor(),pending.reservation().grant().sourceDescriptor(),unknown);
            equal(b,actual.recipientDescriptor(),published.actual().descriptorId(),unknown);nonzero(b,actual.evidence(),unknown);b.jump(done);
            b.mark(inactive);for(Reg absent:List.of(actual.sourceDescriptor(),actual.recipientDescriptor(),actual.evidence()))constant(b,absent,0,unknown);b.mark(done);
        }
    }
    private static void verifyOwnerArguments(R8WordBuilder b,Spawn spawn,HandoffReceipt handed,R8NativeActorOwnerTransport.Publication actual,Label unknown){
        if(actual==null){if(!handed.owners().isEmpty())throw invalid("Unadmitted actor owner receipt");return;}
        List<Reg> replacements=actual.forest().replacements();if(handed.owners().size()!=replacements.size())throw invalid("Exact actor owner receipt population differs");
        int index=0;for(var plan:actual.pending().plans())for(var leaf:plan.leaves()){
            var receipt=handed.owners().get(index);Reg replacement=replacements.get(index++);same(receipt.ordinal(),plan.ordinal(),"Actor owner receipt ordinal");same(receipt.path(),leaf.path(),"Actor owner receipt path");
            equal(b,receipt.active(),leaf.root().active(),unknown);equal(b,receipt.argsEnvelope(),spawn.argsEnvelope(),unknown);Label absent=b.label("actor-owner-receipt-inactive"),done=b.label("actor-owner-receipt-ready");
            b.branchZero(leaf.root().active(),absent);equal(b,receipt.sourceDescriptor(),leaf.root().descriptor(),unknown);equal(b,receipt.recipientDescriptor(),replacement,unknown);nonzero(b,receipt.evidence(),unknown);b.jump(done);
            b.mark(absent);for(Reg field:List.of(receipt.sourceDescriptor(),receipt.recipientDescriptor(),receipt.evidence()))constant(b,field,0,unknown);b.mark(done);
        }
    }
    private static void verifyCarrierArguments(R8WordBuilder b,Spawn spawn,HandoffReceipt handed,R8NativeActorCarrierTransport.Publication actual,Label unknown){
        List<R8NativeActorCarrierTransport.Receipt> expected=actual==null?List.of():actual.receipts();
        if(handed.carriers().size()!=expected.size())throw invalid("Actual actor carrier receipt population differs");
        for(int i=0;i<expected.size();i++){
            var receipt=handed.carriers().get(i);var source=expected.get(i);var observed=receipt.transfer();
            same(source.ordinal(),observed.ordinal(),"Actor carrier argument ordinal");same(source.piece(),observed.piece(),"Actor carrier argument piece");same(source.path(),observed.path(),"Actor carrier argument path");equal(b,receipt.argsEnvelope(),spawn.argsEnvelope(),unknown);
            List<Reg> left=List.of(source.active(),source.source(),source.recipient(),source.payloadSlice(),source.sourceActor(),source.sourceGeneration(),source.recipientActor(),source.recipientGeneration(),source.recipientScope(),source.recipientLifetime(),source.handle(),source.generation(),source.event(),source.evidence());
            List<Reg> right=List.of(observed.active(),observed.source(),observed.recipient(),observed.payloadSlice(),observed.sourceActor(),observed.sourceGeneration(),observed.recipientActor(),observed.recipientGeneration(),observed.recipientScope(),observed.recipientLifetime(),observed.handle(),observed.generation(),observed.event(),observed.evidence());
            for(int j=0;j<left.size();j++)equal(b,left.get(j),right.get(j),unknown);
        }
    }
    private static void verifyCapabilityArguments(R8WordBuilder b,Spawn spawn,HandoffReceipt handed,R8NativeCapabilityLoan.Group actual,Label unknown){
        List<R8NativeCapabilityLoan.Receipt> expected=actual==null?List.of():actual.receipts();
        if(handed.loans().size()!=expected.size())throw invalid("Actual actor capability loan receipt population differs");
        for(int i=0;i<expected.size();i++){var receipt=handed.loans().get(i);equal(b,receipt.argsEnvelope(),spawn.argsEnvelope(),unknown);R8NativeCapabilityLoan.verifyReceipt(b,expected.get(i),receipt.transfer(),unknown);}
    }
    private static void verifyReferenceArguments(R8WordBuilder b,Spawn spawn,HandoffReceipt handed,R8NativeActorLoanTransport.Publication actual,PreparedEvent started,Label unknown){
        List<R8NativeActorLoanTransport.Receipt> expected=actual==null?List.of():actual.receipts();if(handed.references().size()!=expected.size())throw invalid("Actual actor reference argument receipt population differs");
        if(actual!=null){equal(b,actual.startEvent(),started.clock().eventId(),unknown);equal(b,actual.startClock(),started.clock().clockId(),unknown);nonzero(b,actual.evidence(),unknown);}
        for(int i=0;i<expected.size();i++){
            var wrapped=handed.references().get(i);var before=expected.get(i);var after=wrapped.transfer();equal(b,wrapped.argsEnvelope(),spawn.argsEnvelope(),unknown);same(before.leaf().ordinal(),after.leaf().ordinal(),"Actor reference argument ordinal");same(before.leaf().piece(),after.leaf().piece(),"Actor reference argument piece");same(before.leaf().path(),after.leaf().path(),"Actor reference argument path");same(before.leaf().parameter(),after.leaf().parameter(),"Actor reference argument pass policy");
            List<Reg> left=before.words(),right=after.words();if(left.size()!=right.size())throw invalid("Actor reference receipt geometry differs");for(int j=0;j<left.size();j++)equal(b,left.get(j),right.get(j),unknown);
        }
    }
    private static void verifyValueArguments(R8WordBuilder b,Spawn spawn,HandoffReceipt handed,R8NativeActorValueTransport.Publication actual,Label unknown){
        List<R8NativeActorValueTransport.Receipt> expected=actual==null?List.of():actual.receipts();
        if(handed.values().size()!=expected.size())throw invalid("Actual actor immutable and raw argument receipt population differs");
        for(int i=0;i<expected.size();i++){
            var envelope=handed.values().get(i);var before=expected.get(i);var after=envelope.transfer();equal(b,envelope.argsEnvelope(),spawn.argsEnvelope(),unknown);
            same(before.ordinal(),after.ordinal(),"Actor retained value ordinal");same(before.piece(),after.piece(),"Actor retained value piece");same(before.path(),after.path(),"Actor retained value path");same(before.mode(),after.mode(),"Actor retained value pass mode");equal(b,before.active(),after.active(),unknown);
            List<Reg> left=before.words(),right=after.words();if(left.size()!=right.size())throw invalid("Actor retained value receipt geometry differs");for(int j=0;j<left.size();j++)equal(b,left.get(j),right.get(j),unknown);
        }
    }
    private static R8NativeActorValueTransport.Pending stageValueArguments(R8WordBuilder b,Flow f,Spawn spawn,List<R8NativePrivateCarrierTransfer.Leaf> leaves,R8NativeActorValueTransport.Material material){
        if(leaves.isEmpty())return null;
        Request request=f.request;Environment env=request.environment();Reg directory=directory(b,env.context(),f.heldUnknown),gate=directoryLock(b,directory);
        Label denied=b.label("actor-value-stage-denied"),unknown=b.label("actor-value-stage-unknown"),done=b.label("actor-value-stage-done");acquire(b,gate);
        var pending=R8NativeActorValueTransport.stageLocked(b,env,request.originalAdmission().operation().node(),directory,spawn,leaves,material,denied,denied,unknown);
        release(b,gate);b.jump(done);b.mark(denied);release(b,gate);f.release();b.jump(f.denied);b.mark(unknown);release(b,gate);b.jump(f.heldUnknown);b.mark(done);return pending;
    }
    private static R8NativeActorValueTransport.Publication commitValueArgumentsLocked(R8WordBuilder b,Flow f,Spawn spawn,StartProof proof,R8NativeActorValueTransport.Pending pending,PreparedEvent started,List<R8NativeValueLowering.Slot> arguments,Reg directory,Label unknown){
        if(pending==null)return null;
        Request request=f.request;return R8NativeActorValueTransport.commitLocked(b,request.environment(),request.originalAdmission().operation().node(),directory,spawn,proof,pending,started.clock().eventId(),started.clock().clockId(),arguments,unknown);
    }
    private static R8NativeCapabilityLoan.Group stageCapabilityArguments(R8WordBuilder b,Flow f,List<R8NativePrivateCarrierTransfer.Leaf> leaves,R8NativeCapabilityLoan.ActorMaterial material){
        if(leaves.isEmpty())return null;
        Request request=f.request;Environment env=request.environment();Reg directory=directory(b,env.context(),f.heldUnknown),gate=directoryLock(b,directory);
        Label denied=b.label("actor-loan-stage-denied"),unknown=b.label("actor-loan-stage-unknown"),done=b.label("actor-loan-stage-done");acquire(b,gate);
        var pending=R8NativeCapabilityLoan.stageActorLocked(b,env,request.originalAdmission().operation().node(),directory,leaves,material,denied,denied,denied,unknown);
        release(b,gate);b.jump(done);b.mark(denied);release(b,gate);f.release();b.jump(f.denied);b.mark(unknown);release(b,gate);b.jump(f.heldUnknown);b.mark(done);return pending;
    }
    private static R8NativeCapabilityLoan.Group commitCapabilityArgumentsLocked(R8WordBuilder b,Flow f,StartProof proof,List<R8NativePrivateCarrierTransfer.Leaf> leaves,R8NativeCapabilityLoan.ActorMaterial material,R8NativeCapabilityLoan.Group pending,PreparedEvent started,Reg directory,Label unknown){
        if(pending==null)return null;
        Request request=f.request;return R8NativeCapabilityLoan.commitActorLocked(b,request.environment(),request.originalAdmission().operation().node(),directory,leaves,material,pending,proof,started.clock().eventId(),started.clock().clockId(),unknown);
    }
    private static R8NativeActorCarrierTransport.Pending stageCarrierArguments(R8WordBuilder b,Flow f,Spawn spawn,List<R8NativePrivateCarrierTransfer.Leaf> leaves,R8NativeActorCarrierTransport.Material material){
        if(leaves.isEmpty())return null;
        Request request=f.request;Environment env=request.environment();Reg directory=directory(b,env.context(),f.heldUnknown),gate=directoryLock(b,directory);
        Label denied=b.label("actor-carrier-stage-denied"),unknown=b.label("actor-carrier-stage-unknown"),done=b.label("actor-carrier-stage-done");
        acquire(b,gate);
        var pending=R8NativeActorCarrierTransport.stageLocked(b,env,request.originalAdmission().operation().node(),directory,spawn,leaves,material,denied,denied,denied,unknown);
        release(b,gate);b.jump(done);
        b.mark(denied);release(b,gate);f.release();b.jump(f.denied);
        b.mark(unknown);release(b,gate);b.jump(f.heldUnknown);b.mark(done);return pending;
    }
    private static void verifySpawnReservationsLocked(R8WordBuilder b,Reg directory,R8NativeSharedBoundary.SpawnBatch shares,R8NativeActorOwnerTransport.Pending owners,R8NativeActorCarrierTransport.Pending carriers,R8NativeCapabilityLoan.Group loans,R8NativeCapabilityLoan.ActorMaterial loanMaterial,R8NativeActorLoanTransport.Pending references,R8NativeActorMetadataPrefix.Snapshot prefix,Label denied,Label unknown){
        Reg descriptors=b.literal(0),slices=prefix==null?b.literal(0):prefix.slices(),logicalViews=prefix==null?b.literal(0):prefix.logicalViews();List<R8NativeScopedForestShares.ActiveRange> ranges=new ArrayList<>();
        for(var share:shares.pending()){
            Reg active=share.argument().leaf().active();ranges.add(new R8NativeScopedForestShares.ActiveRange(active,share.identities()));
            b.move(descriptors,checkedAdd(b,descriptors,active,unknown));
        }
        if(carriers!=null){
            b.move(descriptors,checkedAdd(b,descriptors,carriers.count(),unknown));
            ranges.add(new R8NativeScopedForestShares.ActiveRange(not(b,eq(b,carriers.count(),b.literal(0))),carriers.material().identities()));
        }
        if(loans!=null){
            b.move(descriptors,checkedAdd(b,descriptors,loans.count(),unknown));ranges.add(new R8NativeScopedForestShares.ActiveRange(not(b,eq(b,loans.count(),b.literal(0))),loanMaterial.identities()));
            if(carriers!=null)for(var loan:loans.receipts())for(var carrier:carriers.leaves())if(carrier.leaf().type().kind()==TypeKind.CAPABILITY_HANDLE){
                Label inactive=b.label("actor-capability-exclusive-resource-inactive");b.branchZero(and(b,loan.active(),carrier.leaf().active()),inactive);
                constant(b,eq(b,loan.source(),carrier.grant().sourceDescriptor()),0,denied);constant(b,and(b,eq(b,loan.handle(),carrier.handle()),eq(b,loan.generation(),carrier.generation())),0,denied);b.mark(inactive);
            }
        }
        if(references!=null){
            var counts=references.counts();b.move(descriptors,checkedAdd(b,descriptors,counts.descriptors(),unknown));
            ranges.add(new R8NativeScopedForestShares.ActiveRange(not(b,eq(b,counts.descriptors(),b.literal(0))),references.reservation().identities()));
            var leases=table(b,directory,"LeaseRecord",unknown);
            atMost(b,checkedAdd(b,leases.used(),counts.leases(),unknown),leases.capacity(),denied);
        }
        if(owners!=null){
            Reg grouped=owners.ordinaryGroup()==null?b.literal(0):owners.ordinaryGroup().storedCount();Reg ordinaryExternal=checkedAdd(b,owners.cells(),owners.linearCells(),unknown);Reg external=checkedAdd(b,ordinaryExternal,grouped,unknown);
            b.move(descriptors,checkedAdd(b,descriptors,checkedAdd(b,owners.successors(),external,unknown),unknown));
            for(var range:ranges){
                Label inactive=b.label("actor-joint-range-inactive");b.branchZero(range.active(),inactive);
                var reservation=owners.reservation();R8NativeActorOwnerTransport.distinctRange(b,reservation.cellReceipts(),owners.cells(),reservation.identities(),range.identities(),unknown);
                R8NativeNestedLinearViews.disjointRange(b,reservation.pending().forest().linearMaterial(),owners.linearCells(),range.identities(),unknown);R8NativeNestedBorrowGroup.disjointStoredRange(b,owners.ordinaryGroup(),range.identities(),unknown);b.mark(inactive);
            }
        }
        for(int i=0;i<ranges.size();i++)for(int j=0;j<i;j++)R8NativeScopedForestShares.disjoint(b,ranges.get(i),ranges.get(j),unknown);
        var descriptorsTable=table(b,directory,"DescriptorHeader",unknown);var slicesTable=table(b,directory,"SliceDescriptor",unknown);
        atMost(b,checkedAdd(b,descriptorsTable.used(),descriptors,unknown),descriptorsTable.capacity(),denied);
        atMost(b,checkedAdd(b,slicesTable.used(),slices,unknown),slicesTable.capacity(),denied);
        var viewsTable=table(b,directory,"LogicalViewRecord",unknown);atMost(b,checkedAdd(b,viewsTable.used(),logicalViews,unknown),viewsTable.capacity(),denied);
    }
    private static R8NativeActorSpawnMetadata.Prepared stageSpawnMetadata(R8WordBuilder b,Flow f,Spawn spawn,R8NativeActorSpawnMetadata.Reservation material,R8NativeSharedBoundary.SpawnBatch shares,R8NativeActorOwnerTransport.Pending owners,R8NativeActorCarrierTransport.Pending carriers,R8NativeCapabilityLoan.Group loans,R8NativeCapabilityLoan.ActorMaterial loanMaterial,R8NativeActorLoanTransport.Pending references){
        Reg directory=directory(b,f.request.environment().context(),f.heldUnknown),gate=directoryLock(b,directory);Label denied=b.label("actor-joint-reservation-denied"),unknown=b.label("actor-joint-reservation-unknown"),done=b.label("actor-joint-reservation-ready");
        Reg atomic=material==null?null:material.atomicGate();if(atomic!=null){pointer(b,atomic,4,f.heldUnknown);constant(b,eq(b,gate,atomic),0,f.heldUnknown);acquire(b,atomic);}acquire(b,gate);
        var prepared=material==null?null:R8NativeActorSpawnMetadata.stageLocked(b,f.request,spawn,f.runtime,material,directory,shares,owners,references,denied,unknown);
        verifySpawnReservationsLocked(b,directory,shares,owners,carriers,loans,loanMaterial,references,prepared==null?null:prepared.prefix(),denied,unknown);
        release(b,gate);if(atomic!=null)release(b,atomic);b.jump(done);b.mark(denied);release(b,gate);if(atomic!=null)release(b,atomic);f.release();b.jump(f.denied);b.mark(unknown);release(b,gate);if(atomic!=null)release(b,atomic);b.jump(f.heldUnknown);b.mark(done);return prepared;
    }
    private static R8NativeActorCarrierTransport.Publication commitCarrierArgumentsLocked(R8WordBuilder b,Flow f,Spawn spawn,StartProof proof,R8NativeActorCarrierTransport.Pending pending,PreparedEvent started,List<R8NativeValueLowering.Slot> arguments,Reg directory,Label unknown){
        if(pending==null)return null;
        Request request=f.request;return R8NativeActorCarrierTransport.commitLocked(b,request.environment(),request.originalAdmission().operation().node(),directory,spawn,proof,pending,started.clock().eventId(),started.clock().clockId(),arguments,unknown);
    }
    /** Publish only an observed gated start with completed ownership/token transfer. */
    static Result spawn(R8WordBuilder b,Runtime runtime,Request request,Kind kind,R8NativeProtectedCalls calls){
        if(request.entry()==null||request.capability()==null)throw invalid("Actual typed spawn entry/capability operands required");
        same(TypeKind.FUNCTION_REF,request.entry().type().kind(),"Spawn entry kind");same(TypeKind.CAPABILITY_HANDLE,request.capability().type().kind(),"Spawn capability kind");
        String service=kind==Kind.THREAD?"thread.spawn":"task.spawn";Flow f=new Flow(b,runtime,request,service);
        Spawn spawn=runtime.admitSpawn(b,request,kind,f.denied,f.preUnknown);Admission a=spawn.admission();f.a=a;admission(b,request,a,f.preUnknown);
        for(Reg field:List.of(spawn.actorId(),spawn.actorGeneration(),spawn.actorScope(),spawn.actorLifetime(),spawn.handleId(),spawn.handleGeneration(),spawn.handleDescriptor(),spawn.workerId(),spawn.workerGeneration(),spawn.workerReservation(),spawn.entryPlan(),spawn.argsEnvelope(),spawn.childToken(),spawn.parentStartIntent(),spawn.resourceReservation()))nonzero(b,field,f.preUnknown);
        require(b,not(b,eq(b,spawn.actorId(),a.actor())),f.preUnknown);
        List<R8NativeActorWorkerThunk.Binding> admittedThunks=calls.actorWorkers(request.originalAdmission().operation(),kind);
        var observedThunk=Objects.requireNonNull(runtime.observeThunk(b,request,spawn,kind,admittedThunks,f.denied,f.preUnknown));var selectedThunk=R8NativeActorWorkerThunk.selectDispatch(b,request,spawn,admittedThunks,observedThunk,f.denied,f.preUnknown);
        List<R8NativeSharedBoundary.Plan> sharedPlans=sharedArguments(b,request,f.preUnknown);
        var ownerPlans=ownerArguments(b,request,f.preUnknown);
        var protectedLeaves=R8NativeActorCarrierTransport.plans(b,request,f.preUnknown);
        var loanLeaves=protectedLeaves.stream().filter(R8NativeCapabilityLoan::supports).toList();var carrierLeaves=protectedLeaves.stream().filter(leaf->!R8NativeCapabilityLoan.supports(leaf)).toList();
        var valueLeaves=R8NativeActorValueTransport.plans(b,request,f.preUnknown);
        var referencePlans=R8NativeActorLoanTransport.plans(b,request,f.preUnknown);
        verifyArgumentCoverage(b,request,sharedPlans,ownerPlans,protectedLeaves,valueLeaves,referencePlans,f.denied,f.preUnknown);
        var topAliases=ownerPlans.isEmpty()?List.<R8NativeOwnerForest.TopAlias>of():R8NativeActorLoanTransport.topAliases(b,request,spawn,runtime,referencePlans,f.denied,f.preUnknown);
        var pendingShares=R8NativeSharedBoundary.stageSpawn(b,request.environment(),runtime,spawn,sharedPlans,f.denied,f.preUnknown);
        var topAuthority=topAliases.isEmpty()?null:Objects.requireNonNull(runtime.ownerTopArgumentAuthority(request,spawn,topAliases));
        int fixedGroupMaximum=(int)referencePlans.leaves().stream().filter(leaf->!leaf.dynamic()).count();
        var pendingOwners=R8NativeActorOwnerTransport.stage(b,request.environment(),spawn,runtime,ownerPlans,topAliases,topAuthority,fixedGroupMaximum,f.denied,f.preUnknown);
        var movingForest=pendingOwners==null?null:new R8NativeActorLoanTransport.MovingForest(pendingOwners.preparedGrant(),pendingOwners.ownersCount(),pendingOwners.topAliases(),pendingOwners);
        var pendingReferences=R8NativeActorLoanTransport.stage(b,request,spawn,runtime,referencePlans,movingForest,f.denied,f.preUnknown);
        var carrierMaterial=carrierLeaves.isEmpty()?null:Objects.requireNonNull(runtime.reserveCarrierArguments(b,request,spawn,carrierLeaves,f.denied,f.preUnknown));
        if(carrierMaterial!=null&&carrierMaterial.occurrence()!=request.originalAdmission())throw invalid("Exact source actor operation admission required");
        var loanMaterial=loanLeaves.isEmpty()?null:Objects.requireNonNull(runtime.reserveCapabilityLoans(b,request,spawn,loanLeaves,f.denied,f.preUnknown));
        if(loanMaterial!=null&&(loanMaterial.boundary().spawn()!=spawn||loanMaterial.boundary().occurrence()!=request.originalAdmission()))throw invalid("Exact source actor capability loan admission required");
        var valueMaterial=valueLeaves.isEmpty()?null:Objects.requireNonNull(runtime.reserveValueArguments(b,request,spawn,valueLeaves,f.denied,f.preUnknown));
        if(valueMaterial!=null&&valueMaterial.occurrence()!=request.originalAdmission())throw invalid("Exact source actor value operation admission required");
        var metadataMaterial=R8NativeActorSpawnMetadata.required(pendingShares,pendingOwners,pendingReferences)?Objects.requireNonNull(runtime.reserveSpawnMetadata(b,request,spawn,pendingShares,pendingOwners,pendingReferences,f.denied,f.preUnknown)):null;
        f.acquire();Label guard=b.label("actor-spawn-guard"),notStarted=b.label("actor-spawn-proved-unstarted"),knownBirth=b.label("actor-spawn-proved-gated");
        expired(b,runtime,a,false,guard,f.heldUnknown);
        var pendingCarriers=stageCarrierArguments(b,f,spawn,carrierLeaves,carrierMaterial);
        var pendingLoans=stageCapabilityArguments(b,f,loanLeaves,loanMaterial);
        var pendingValues=stageValueArguments(b,f,spawn,valueLeaves,valueMaterial);
        var pendingMetadata=stageSpawnMetadata(b,f,spawn,metadataMaterial,pendingShares,pendingOwners,pendingCarriers,pendingLoans,loanMaterial,pendingReferences);
        Registry reg=registry(b,request,a,f.heldUnknown);uniqueSpawnIdentities(b,reg,spawn,f.heldUnknown);
        require(b,ult(b,reg.used(),reg.capacity()),f.heldUnknown);Reg newRow=row(b,reg,reg.used(),f.heldUnknown),next=checkedAdd(b,reg.used(),b.literal(1),f.heldUnknown);
        String queueName=kind==Kind.THREAD?"reaper":"ready";long queueCode=kind==Kind.THREAD?2:1;
        Queue reservedQueue=queue(b,reg,queueName,f.heldUnknown);
        require(b,ult(b,checkedAdd(b,reservedQueue.used(),reservedQueue.reserved(),f.heldUnknown),reservedQueue.capacity()),f.heldUnknown);
        Reg nextReservation=checkedAdd(b,reservedQueue.reserved(),b.literal(1),f.heldUnknown);
        Reg handleReservation=runtime.preparePublishHandle(b,spawn,f.heldUnknown);nonzero(b,handleReservation,f.heldUnknown);
        // The actual protected reservation is recorded before a potentially effectful external start.
        for(long offset=0;offset<stride(ACTOR);offset+=8)b.storeWord(newRow,offset,b.literal(0));
        Map<String,Reg> fields=new LinkedHashMap<>();
        fields.put("actor_id",spawn.actorId());fields.put("actor_generation",spawn.actorGeneration());fields.put("kind",b.literal(code("KIND",kind.name())));
        fields.put("actor_state",b.literal(code("ACTOR","RESERVED")));fields.put("actor_scope",spawn.actorScope());fields.put("actor_lifetime",spawn.actorLifetime());
        fields.put("worker_id",spawn.workerId());fields.put("worker_generation",spawn.workerGeneration());fields.put("handle_id",spawn.handleId());
        fields.put("handle_generation",spawn.handleGeneration());fields.put("handle_descriptor",spawn.handleDescriptor());fields.put("handle_state",b.literal(code("HANDLE","RESERVED")));
        fields.put("holder_actor",a.actor());fields.put("holder_generation",a.actorGeneration());fields.put("holder_scope",a.actorScope());
        fields.put("activation",b.literal(code("ACTIVATION","CLOSED")));fields.put("start_intent",spawn.parentStartIntent());fields.put("entry_plan",spawn.entryPlan());
        fields.put("args_envelope",spawn.argsEnvelope());fields.put("child_token",spawn.childToken());fields.put("resource_reservation",spawn.resourceReservation());
        fields.put("queue_reservation",b.literal(queueCode));fields.put("handle_publication_reservation",handleReservation);fields.put("latest_observation",spawn.parentStartIntent());
        for(var field:fields.entrySet())actor(b,newRow,field.getKey(),field.getValue());
        set(b,reg.root(),ROOT,queueName+"_reserved",nextReservation);set(b,reg.root(),ROOT,"used",next);f.remember(newRow);f.release();
        Birth birth=runtime.createGated(b,spawn,kind,selectedThunk);nonzero(b,birth.observation(),f.gateUnknown);b.move(f.observation,birth.observation());
        b.branchZero(birth.status(),knownBirth);b.branchZero(eq(b,birth.status(),b.literal(1)),f.gateUnknown);b.jump(notStarted);
        b.mark(notStarted);f.reacquire();Registry stoppedRegistry=registry(b,request,a,f.heldUnknown);
        Reg stopped=reservedActor(b,stoppedRegistry,spawn,kind,"RESERVED","CLOSED",f.heldUnknown);Queue stoppedQueue=queue(b,stoppedRegistry,queueName,f.heldUnknown);
        constant(b,actor(b,stopped,"queue_reservation"),queueCode,f.heldUnknown);nonzero(b,stoppedQueue.reserved(),f.heldUnknown);
        Reg abandoned=runtime.abandonSpawn(b,spawn,birth,pendingShares,pendingOwners,pendingCarriers,pendingLoans,pendingValues,pendingReferences,pendingMetadata);nonzero(b,abandoned,f.heldUnknown);
        settleQueueReservation(b,stoppedRegistry,stoppedQueue,stopped);actor(b,stopped,"handle_state",b.literal(code("HANDLE","RETIRED")));
        actor(b,stopped,"birth_observation",birth.observation());actor(b,stopped,"resource_release_observation",abandoned);actor(b,stopped,"latest_observation",abandoned);
        b.move(f.observation,abandoned);f.release();f.publish(3,null,abandoned,birth.error(),b.literal(0),b.literal(0));
        b.mark(knownBirth);equal(b,birth.workerId(),spawn.workerId(),f.gateUnknown);equal(b,birth.workerGeneration(),spawn.workerGeneration(),f.gateUnknown);
        equal(b,birth.actualThunk(),selectedThunk.thunk(),f.gateUnknown);equal(b,birth.actualCallPlan(),selectedThunk.callPlan(),f.gateUnknown);equal(b,birth.actualEntryPlan(),selectedThunk.entryPlan(),f.gateUnknown);equal(b,birth.actualSelectionObservation(),selectedThunk.selectionObservation(),f.gateUnknown);
        for(Reg proof:List.of(birth.nativeIdentity(),birth.membership(),birth.gateClosedProof()))nonzero(b,proof,f.gateUnknown);
        f.reacquire();Registry bornRegistry=registry(b,request,a,f.heldUnknown);Reg born=reservedActor(b,bornRegistry,spawn,kind,"RESERVED","CLOSED",f.heldUnknown);
        equal(b,actor(b,born,"handle_publication_reservation"),handleReservation,f.heldUnknown);constant(b,actor(b,born,"queue_reservation"),queueCode,f.heldUnknown);
        Queue bornQueue=queue(b,bornRegistry,queueName,f.heldUnknown);nonzero(b,bornQueue.reserved(),f.heldUnknown);
        QueueAppend ready=kind==Kind.TASK?reservedAppend(b,bornQueue,f.heldUnknown):null;
        Handoff handoff=runtime.prepareHandoff(b,spawn,birth,pendingShares,pendingOwners,pendingCarriers,pendingLoans,pendingValues,pendingReferences,f.heldUnknown);
        for(Reg proof:List.of(handoff.argsPlan(),handoff.tokenPlan(),handoff.prepared()))nonzero(b,proof,f.heldUnknown);
        Reg startDirectory=directory(b,request.environment().context(),f.heldUnknown),atomic=metadataMaterial==null?null:metadataMaterial.atomicGate();
        Label startPrepareUnknown=b.label("actor-start-prepare-unresolved"),startGateUnknown=b.label("actor-start-gate-unresolved"),publicationUnknown=b.label("actor-start-publication-unresolved"),holdUnknown=b.label("actor-start-publication-hold-unresolved");
        if(atomic!=null){pointer(b,atomic,4,f.heldUnknown);constant(b,eq(b,directoryLock(b,startDirectory),atomic),0,f.heldUnknown);acquire(b,atomic);}
        PreparedEvent started=prepare(b,runtime,request,a,"ACTOR_START",List.of(),birth.observation(),startPrepareUnknown);Reg startGate=started.directoryGate();equal(b,startGate,directoryLock(b,startDirectory),startGateUnknown);
        actor(b,born,"native_identity",birth.nativeIdentity());actor(b,born,"worker_membership",birth.membership());actor(b,born,"birth_observation",birth.observation());
        actor(b,born,"start_event",started.clock().eventId());actor(b,born,"start_clock",started.clock().clockId());
        actor(b,born,"actor_state",b.literal(code("ACTOR","STARTED")));actor(b,born,"latest_observation",started.evidence());
        // Actual gated birth occurred outside these gates. Keep the prepared START directory and atomic gates until all publishers and handoff finish.
        commitHeld(b,runtime,started);b.move(f.observation,started.evidence());
        StartProof startProof=new StartProof(spawn,birth,born,started);
        var metadata=R8NativeActorSpawnMetadata.reobserveLocked(b,request,spawn,runtime,pendingMetadata,startDirectory,pendingShares,pendingOwners,pendingReferences,startProof,started.clock().eventId(),started.clock().clockId(),publicationUnknown);
        verifySpawnReservationsLocked(b,startDirectory,pendingShares,pendingOwners,pendingCarriers,pendingLoans,loanMaterial,pendingReferences,metadata.prefix(),publicationUnknown,publicationUnknown);
        List<R8NativeSharedTransport.PublishedStart> shared=R8NativeSharedBoundary.commitSpawnLocked(b,request.environment(),spawn,startProof,pendingShares,startDirectory,publicationUnknown);
        List<R8NativeValueLowering.Slot> handedSlots=R8NativeSharedBoundary.replaceSpawn(b,request.environment().graph(),pendingShares,originalArgumentBank(b,request,handoff,publicationUnknown),shared,publicationUnknown);
        var owners=R8NativeActorOwnerTransport.commitLocked(b,request,spawn,runtime,pendingOwners,metadata.owner(),startProof,started.clock().eventId(),handedSlots,startDirectory,publicationUnknown);
        if(owners!=null)handedSlots=owners.arguments();
        var references=R8NativeActorLoanTransport.commitLocked(b,request,spawn,runtime,pendingReferences,startProof,started.clock().eventId(),started.clock().clockId(),handedSlots,owners==null?List.of():owners.forest().topAliases(),startDirectory,publicationUnknown);
        if(references!=null)handedSlots=references.arguments();
        var carriers=commitCarrierArgumentsLocked(b,f,spawn,startProof,pendingCarriers,started,handedSlots,startDirectory,publicationUnknown);
        if(carriers!=null)handedSlots=carriers.arguments();
        var loans=commitCapabilityArgumentsLocked(b,f,startProof,loanLeaves,loanMaterial,pendingLoans,started,startDirectory,publicationUnknown);
        if(loans!=null)handedSlots=R8NativeCapabilityLoan.replace(b,request.environment().graph(),handedSlots,loans,publicationUnknown);
        var values=commitValueArgumentsLocked(b,f,spawn,startProof,pendingValues,started,handedSlots,startDirectory,publicationUnknown);
        if(values!=null)handedSlots=values.arguments();
        R8NativeActorMetadataPrefix.verifyPublished(b,startDirectory,metadata.prefix(),publicationUnknown);
        HandoffReceipt handed=Objects.requireNonNull(runtime.commitHandoffLocked(b,spawn,handoff,started.clock().eventId(),started.clock().clockId(),handedSlots,shared,owners,carriers,loans,values,references,pendingMetadata,publicationUnknown),"Actual complete handoff observation required");
        for(Reg proof:List.of(handed.argsReceipt(),handed.tokenReceipt(),handed.observation()))nonzero(b,proof,publicationUnknown);
        verifySharedArguments(b,spawn,handed,shared,publicationUnknown);
        verifyOwnerArguments(b,spawn,handed,owners,publicationUnknown);
        verifyCarrierArguments(b,spawn,handed,carriers,publicationUnknown);
        verifyCapabilityArguments(b,spawn,handed,loans,publicationUnknown);
        verifyValueArguments(b,spawn,handed,values,publicationUnknown);
        verifyReferenceArguments(b,spawn,handed,references,started,publicationUnknown);
        actor(b,born,"args_handoff",handed.argsReceipt());actor(b,born,"child_token_observation",handed.tokenReceipt());actor(b,born,"latest_observation",handed.observation());b.move(f.observation,handed.observation());
        release(b,startGate);if(atomic!=null)release(b,atomic);
        if(kind==Kind.TASK){
            append(b,bornRegistry,bornQueue,Objects.requireNonNull(ready),spawn.actorId(),spawn.actorGeneration(),spawn.workerId(),spawn.workerGeneration(),started.evidence());
            settleQueueReservation(b,bornRegistry,bornQueue,born);actor(b,born,"activation",b.literal(code("ACTIVATION","OPEN")));
            actor(b,born,"handle_state",b.literal(code("HANDLE","JOINABLE")));runtime.publishHandle(b,spawn,handleReservation,started.clock().eventId());
            f.broadcast();f.known(Outcome.SPAWNED,handed.observation(),spawn.handleDescriptor(),b.literal(0));
        }else{
            actor(b,born,"activation",b.literal(code("ACTIVATION","ARMED")));f.release();
            Activation activation=runtime.activateNative(b,spawn,birth,handed);nonzero(b,activation.observation(),f.gateUnknown);b.move(f.observation,activation.observation());
            constant(b,activation.state(),0,f.gateUnknown);
            f.reacquire();Registry activatedRegistry=registry(b,request,a,f.heldUnknown);Reg activated=reservedActor(b,activatedRegistry,spawn,kind,"STARTED","ARMED",f.heldUnknown);
            equal(b,actor(b,activated,"native_identity"),birth.nativeIdentity(),f.heldUnknown);equal(b,actor(b,activated,"worker_membership"),birth.membership(),f.heldUnknown);
            equal(b,actor(b,activated,"start_event"),started.clock().eventId(),f.heldUnknown);equal(b,actor(b,activated,"handle_publication_reservation"),handleReservation,f.heldUnknown);
            PreparedEvent opened=prepare(b,runtime,request,a,"ACTOR_ACTIVATED",List.of(),activation.observation(),f.heldUnknown);
            actor(b,activated,"activation",b.literal(code("ACTIVATION","OPEN")));actor(b,activated,"handle_state",b.literal(code("HANDLE","JOINABLE")));actor(b,activated,"latest_observation",opened.evidence());
            runtime.publishHandle(b,spawn,handleReservation,opened.clock().eventId());commit(b,runtime,opened);f.broadcast();
            f.known(Outcome.SPAWNED,opened.evidence(),spawn.handleDescriptor(),b.literal(0));
        }
        b.mark(startPrepareUnknown);if(atomic!=null)release(b,atomic);b.jump(f.heldUnknown);
        b.mark(startGateUnknown);release(b,startGate);if(atomic!=null)release(b,atomic);b.jump(f.heldUnknown);
        b.mark(publicationUnknown);if(pendingOwners!=null&&(pendingReferences==null||pendingReferences.mixed()!=pendingOwners.ordinaryGroup()))R8NativeNestedBorrowGroup.hold(b,startDirectory,pendingOwners.ordinaryGroup(),holdUnknown);
        R8NativeActorLoanTransport.holdPendingLocked(b,startDirectory,pendingReferences,holdUnknown);b.mark(holdUnknown);release(b,startGate);if(atomic!=null)release(b,atomic);b.jump(f.heldUnknown);
        b.mark(guard);f.guard();return f.finish();
    }
    static Result emit(R8WordBuilder b,Runtime runtime,Request request,String service,R8NativeProtectedCalls calls){
        Objects.requireNonNull(request.originalAdmission(),"Actual actor service operation admission required");
        return switch(service){
            case "thread.spawn"->spawn(b,runtime,request,Kind.THREAD,calls);
            case "task.spawn"->spawn(b,runtime,request,Kind.TASK,calls);
            case "thread.join"->await(b,runtime,request,Kind.THREAD,calls);
            case "task.await"->await(b,runtime,request,Kind.TASK,calls);
            case "thread.detach"->detach(b,runtime,request);
            case "task.cancel"->cancel(b,runtime,request);
            default->throw invalid("No registered native actor service kernel: "+service);
        };
    }

    /** Trusted private thunk/scheduler/reaper entry; these interfaces require actual selected DI15 providers. */
    record WorkerIdentity(Admission admission,Reg workerId,Reg workerGeneration,Reg nativeIdentity,Reg membership,
                          Reg actorLifetime,Reg identityObservation){}
    record WorkerEntry(Reg preparation,Reg evidence){}
    record WorkerSource(Reg entryPlan,Reg argumentsEnvelope,Reg argumentsHandoff,Reg childToken,Reg tokenObservation,Reg resourceReservation,
                        Reg startEvent,Reg actorEnterObservation){}
    /** Selected compiled thunk for this exact callback CallPlan and actual child envelope. */
    record WorkerCallback(R8NativeHelperPlans.FunctionCall call,R8NativePrivateCalls.CallTarget target,WorkerSource source,
                          Reg functionIndex,Reg moduleGeneration,Reg thunkEvidence,Reg originalSelectionObservation,R8NativeFrameAdmission.Frames frames,
                          R8NativeFrameAdmission.FrameTicket ticket,Reg planAddress,List<R8NativeValueLowering.Slot> arguments){
        WorkerCallback{Objects.requireNonNull(call);Objects.requireNonNull(target);Objects.requireNonNull(source);Objects.requireNonNull(frames);Objects.requireNonNull(ticket);Objects.requireNonNull(originalSelectionObservation);arguments=List.copyOf(arguments);}
    }
    record WorkerArguments(List<R8NativeValueLowering.Slot> arguments,Reg start,Reg committed){
        WorkerArguments{arguments=List.copyOf(arguments);Objects.requireNonNull(start);Objects.requireNonNull(committed);}
    }
    record CancellationTerminal(Reg actor,Reg actorGeneration,Reg requestObservation,Reg acknowledgement,Reg stopIntent,
                                Reg blockedSourceObservation,Reg semanticSite,Reg semanticSequence,Reg sourceOrdinal,Reg frameClosure,Reg terminalProof,Reg propagation){
        CancellationTerminal{for(Reg r:List.of(actor,actorGeneration,requestObservation,acknowledgement,stopIntent,blockedSourceObservation,semanticSite,semanticSequence,sourceOrdinal,frameClosure,terminalProof,propagation))Objects.requireNonNull(r);}
    }
    record WorkerCompletion(TerminalProof terminal,R8NativeActorTerminalProducer.Registration registration,CancellationTerminal cancellation){
        WorkerCompletion{Objects.requireNonNull(terminal);Objects.requireNonNull(registration);}
    }
    record CheckpointProbe(Reg task,Reg actor,Reg actorGeneration,Reg worker,Reg workerGeneration,Reg scope,Reg sourceSite,Reg sourceOccurrence,Reg semanticSequence,Reg ordinal,Reg actualObservation){
        CheckpointProbe{for(Reg r:List.of(task,actor,actorGeneration,worker,workerGeneration,scope,sourceSite,sourceOccurrence,semanticSequence,ordinal,actualObservation))Objects.requireNonNull(r);}
    }
    record CheckpointResult(Result result,Reg originalRequest,Reg acknowledgement){}
    interface CheckpointAuthority {
        /** Independently observe whether the actual active worker/actor is a managed task, including proved non-task presence/absence. Protected local observation only. */
        CheckpointProbe probe(R8WordBuilder b,NativeContext context,R8NativeSelector.Admission occurrence,Label unknown);
        default boolean supportsTask(){return true;}
        R8NativeActorWorkerThunk.Work task(R8WordBuilder b,NativeContext context,R8NativeSelector.Admission occurrence,CheckpointProbe actual,Label unknown);
        /** Retain the exact cooperative stop intent from this acknowledged request and currently admitted source occurrence. */
        Reg retainStopIntent(R8WordBuilder b,NativeContext context,R8NativeSelector.Admission occurrence,CheckpointProbe actual,CheckpointResult checkpoint,Label unknown);
    }
    /** Installed runtime currently admits the initial native worker/actor and only the exact selected resolved source catalog.
     * A catalog without any task-spawn site therefore cannot create a task. Observe the admitted current actor and worker,
     * and retain the source-specific absence observation before entering the source operation. A task-capable catalog
     * requires the separate installed task registry/lifecycle producer, including its real cancellation observation. */
    static CheckpointAuthority installedCheckpoint(R8NativeActorLowering actors,R8LegalIR.Operation operation){
        actors.catalog().entry(operation);
        if(actors.catalog().serviceEntries().stream().anyMatch(site->"task.spawn".equals(R8ServiceRegistry.selected(site.operation().node()))))
            throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual managed task checkpoint lifecycle and cancellation authority is unavailable");
        return new CheckpointAuthority(){
            @Override public boolean supportsTask(){return false;}
            @Override public CheckpointProbe probe(R8WordBuilder b,NativeContext context,R8NativeSelector.Admission occurrence,Label unknown){
                if(occurrence.operation()!=operation)throw invalid("Actual source checkpoint admission differs");
                var admitted=actors.activeAdmission(b,context,operation,unknown);var actual=R8NativeActorLowering.currentIdentity(b,context,unknown);var slot=occurrence.slot();
                equal(b,admitted.ordinal(),occurrence.ordinal(),unknown);equal(b,admitted.slot().occurrenceRecord(),slot.occurrenceRecord(),unknown);
                equal(b,actual.admissionOrdinal(),occurrence.ordinal(),unknown);equal(b,actual.occurrenceSequence(),slot.eventSequence(),unknown);
                equal(b,actual.actorId(),slot.actorId(),unknown);equal(b,actual.actorGeneration(),slot.actorGeneration(),unknown);equal(b,actual.workerId(),slot.workerId(),unknown);equal(b,actual.workerGeneration(),slot.workerGeneration(),unknown);
                Reg arena=R8NativeOperationGuardRoot.validatedArenaDirectory(b,context,unknown);var runtime=new R8NativeArenaAllocator.Runtime(context,arena,actual.actorId(),actual.actorScope());
                R8NativeArenaAllocator.validatedDirectory(b,runtime,unknown);var roots=R8NativeOperationEvents.roots(b,context,unknown);
                var event=R8NativeOperationEvents.reserveMemory(b,runtime,roots,actual,slot.semanticSite(),1,unknown,unknown);
                Reg directory=directory(b,context,unknown),gate=directoryLock(b,directory);Label bad=b.label("task-absence-observation-invalid"),ready=b.label("task-absence-observed");acquire(b,gate);
                Reg row=R8NativeOperationEvents.memoryRow(b,event,bad),observation=loadWord(b,row,96);
                nonzero(b,actual.actorLifecycle(),bad);nonzero(b,actual.workerAdmission(),bad);nonzero(b,actual.workerScope(),bad);
                R8NativeOperationEvents.publishMemory(b,event,row,R8NativeOperationEvents.TASK_CHECKPOINT,List.of(b.literal(0),actual.actorLifecycle(),actual.workerAdmission(),actual.workerScope(),actual.workerLifetime(),actual.nativeThreadIdentity(),actual.frameSlot(),actual.frameDepth()),bad);
                release(b,gate);b.jump(ready);b.mark(bad);release(b,gate);b.jump(unknown);b.mark(ready);
                return new CheckpointProbe(b.literal(0),actual.actorId(),actual.actorGeneration(),actual.workerId(),actual.workerGeneration(),actual.actorScope(),slot.semanticSite(),slot.occurrenceRecord(),actual.occurrenceSequence(),actual.admissionOrdinal(),observation);
            }
            @Override public R8NativeActorWorkerThunk.Work task(R8WordBuilder b,NativeContext context,R8NativeSelector.Admission occurrence,CheckpointProbe actual,Label unknown){throw invalid("Actual installed task lifecycle producer unavailable");}
            @Override public Reg retainStopIntent(R8WordBuilder b,NativeContext context,R8NativeSelector.Admission occurrence,CheckpointProbe actual,CheckpointResult checkpoint,Label unknown){throw invalid("Actual installed cancellation observation unavailable");}
        };
    }
    record ReaperShutdown(Reg requested,Reg admissionsClosed,Reg reaper,Reg generation,Reg reservation,Reg observation){}
    record ReaperIteration(Result result,Reg retirement){}
    interface InternalRuntime extends Runtime,R8NativeTlsLifecycle.Runtime {
        WorkerIdentity admitWorker(R8WordBuilder b,Request request,Kind kind,Label unavailable,Label unknown);
        WorkerEntry prepareEntry(R8WordBuilder b,WorkerIdentity worker,Reg row,Label unavailable);
        void commitEntry(R8WordBuilder b,WorkerIdentity worker,WorkerEntry entry,Reg event,Reg clock,Label unresolved);
        /** Actual admitted selected thunk, physical frame and original child-owned argument envelope; no dispatch here. */
        WorkerCallback prepareCallback(R8WordBuilder b,Request request,WorkerIdentity worker,WorkerEntry entry,R8NativeTlsLifecycle.Entry tls,WorkerSource source,Kind kind,Label unknown);
        /** Exact actor-entry custody under the common directory gate, with START and commit around the typed transfer. */
        WorkerArguments transferCallbackArguments(R8WordBuilder b,Request request,WorkerIdentity worker,WorkerEntry entry,WorkerCallback actual,
                                                  R8NativeValueFrame.EntryFrames frames,R8NativeCallBorrow.ArgumentReceipt receipt,Label unknown);
        /** Observe already-dispatched typed callback and materialize separate protected terminal and custody evidence backing. */
        WorkerCompletion observeCallback(R8WordBuilder b,Request request,WorkerIdentity worker,WorkerEntry entry,WorkerCallback actual,Reg physicalStatus,
                                         R8NativeHelperPlans.PacketChoice choice,R8NativeValueFrame.PacketHeader packet,R8NativeValueLowering.Slot payload,Label unknown);
        /** Reobserve actual acknowledged source cancellation through every propagated private frame FailureRecord and closure. Under shared monitor/directory gate. */
        void verifyCancellationTerminalLocked(R8WordBuilder b,WorkerIdentity worker,Reg actorRow,CancellationTerminal cancellation,R8NativeActorTerminalProducer.Registration registered,Label unknown);
        R8NativeActorTerminalProducer.Registration terminalRegistration(R8WordBuilder b,Request request,WorkerIdentity worker,WorkerEntry entry,TerminalProof terminal,Label unknown);
        R8NativeActorTerminalProducer.Published publishTerminalRegistration(R8WordBuilder b,WorkerIdentity worker,R8NativeActorTerminalProducer.Registration registration,Reg event,Reg clock,Label unknown);
        Admission admitReaper(R8WordBuilder b,Request request,Label unavailable,Label unknown);
        Reg publishReaperReadyLocked(R8WordBuilder b,Admission reaper,Reg actualWorker,Reg workerGeneration,Reg startupObservation,Label unknown);
        /** Already reserved actual shutdown grant only; under the shared native monitor, no external call. */
        ReaperShutdown reaperShutdownLocked(R8WordBuilder b,Admission reaper,Label unknown);
        Reg commitReaperShutdownLocked(R8WordBuilder b,Admission reaper,ReaperShutdown shutdown,Label unknown);
        Reg prepareReaperClaim(R8WordBuilder b,Admission reaper,Reg row,Reg queuedProof,boolean detachedCleanup,Label unavailable);
        /** Exactly one sole reaper native join/wait/exit-code/close and actual physical TLS release. No repeated fini. */
        ReapReceipt reapNative(R8WordBuilder b,Admission reaper,Reg identity,Reg worker,Reg generation,Reg claim,Reg logicalTlsRetirement);
        void settleReapedNative(R8WordBuilder b,Admission reaper,Reg row,ReapReceipt actual,Reg event);
        R8NativeDetachedResultSettlement.Material reserveDetachedResult(R8WordBuilder b,Request request,DetachedProof proof,R8NativeActorTerminalCatalog.Candidate candidate,Label unknown);
        R8NativeDetachedResultSettlement.Settlement settlePreservedDetached(R8WordBuilder b,Admission reaper,R8NativeDetachedResultSettlement.Preserved preserved);
        void settleDetachedResult(R8WordBuilder b,Admission reaper,Reg row,R8NativeDetachedResultSettlement.Preserved preserved,R8NativeDetachedResultSettlement.Settlement actual,Reg event);
        Reg prepareCancellationCheckpoint(R8WordBuilder b,WorkerIdentity worker,Reg row,Reg requestObservation,Label unavailable);
    }
    private static void matchWorkerCandidate(R8WordBuilder b,WorkerIdentity worker,Reg row,Kind kind,Label unknown){
        Admission a=worker.admission();
        expect(b,actor(b,row,"kind"),"KIND",kind.name(),unknown);
        equal(b,actor(b,row,"actor_scope"),a.actorScope(),unknown);equal(b,actor(b,row,"actor_lifetime"),worker.actorLifetime(),unknown);
        equal(b,actor(b,row,"worker_id"),worker.workerId(),unknown);equal(b,actor(b,row,"worker_generation"),worker.workerGeneration(),unknown);
    }
    private static void matchWorker(R8WordBuilder b,WorkerIdentity worker,Reg row,Kind kind,Label unknown){
        matchWorkerCandidate(b,worker,row,kind,unknown);equal(b,actor(b,row,"native_identity"),worker.nativeIdentity(),unknown);equal(b,actor(b,row,"worker_membership"),worker.membership(),unknown);
    }
    private static List<Reg> workerSource(WorkerSource source){
        return List.of(source.entryPlan(),source.argumentsEnvelope(),source.argumentsHandoff(),source.childToken(),source.tokenObservation(),source.resourceReservation(),source.startEvent(),source.actorEnterObservation());
    }
    /** The actual selected generated thunk is already proven by the native worker/entry registration. */
    private static void executeCallback(R8WordBuilder b,InternalRuntime runtime,Request request,WorkerIdentity worker,WorkerEntry entry,R8NativeTlsLifecycle.Entry tls,
                                        WorkerSource source,Kind kind,R8NativeProtectedCalls calls,R8NativeActorWorkerThunk.Invocation invocation,Flow f,Label tlsUnresolved){
        WorkerCallback actual=Objects.requireNonNull(runtime.prepareCallback(b,request,worker,entry,tls,source,kind,tlsUnresolved));
        if(invocation.binding().kind()!=kind||actual.call()!=invocation.binding().call().actual())throw invalid("Actual actor callback differs from generated registered thunk");
        equal(b,source.entryPlan(),invocation.admitted().entryPlan(),tlsUnresolved);equal(b,source.argumentsEnvelope(),invocation.admitted().argsEnvelope(),tlsUnresolved);equal(b,actual.moduleGeneration(),invocation.admitted().moduleGeneration(),tlsUnresolved);equal(b,actual.planAddress(),invocation.admitted().callPlan(),tlsUnresolved);equal(b,actual.originalSelectionObservation(),invocation.admitted().selectedObservation(),tlsUnresolved);
        calls.verifyRegisteredCallback(actual.call(),"ACTOR_CALLBACK");var function=actual.call().entry();
        if(invocation.binding().sourceGraph()!=request.environment().graph()||function.graph().target()!=request.environment().graph().target())throw invalid("Actual worker thunk caller and owning accepted function differ");
        if(function.graph()!=request.environment().graph()){
            var child=request.environment();var callee=new R8NativeManagedLowering.Environment(function.graph(),function.layouts(),function.typeIndices(),child.context(),child.actor(),child.scope());
            for(var parameter:function.function().signature().parameters())R8NativeActorResultProjection.verifySharedType(child,callee,parameter.type().id());
            if(function.function().signature().resultType()!=null)R8NativeActorResultProjection.verifySharedType(child,callee,function.function().signature().resultType().id());
        }
        if(request.originalAdmission()!=null&&!request.originalAdmission().operation().id().equals(actual.call().authority().siteId()))throw invalid("Actual registered actor callback source differs");
        if(request.entry()!=null&&!request.entry().type().field("signature").equals(function.function().signature().id()))throw invalid("Actual actor callback signature differs");
        List<Reg> expected=workerSource(source),observed=workerSource(actual.source());for(int i=0;i<expected.size();i++){nonzero(b,expected.get(i),tlsUnresolved);equal(b,expected.get(i),observed.get(i),tlsUnresolved);}
        constant(b,actual.functionIndex(),function.functionIndex(),tlsUnresolved);nonzero(b,actual.moduleGeneration(),tlsUnresolved);nonzero(b,actual.thunkEvidence(),tlsUnresolved);
        NativeContext context=request.environment().context();var root=calls.root(b,context.context(),tlsUnresolved);
        equal(b,root.actor(),worker.admission().actor(),tlsUnresolved);equal(b,root.actorGeneration(),worker.admission().actorGeneration(),tlsUnresolved);equal(b,root.worker(),worker.workerId(),tlsUnresolved);equal(b,root.workerGeneration(),worker.workerGeneration(),tlsUnresolved);
        equal(b,actual.ticket().parentScope(),worker.admission().actorScope(),tlsUnresolved);
        var reservation=calls.reserveActorCallback(b,context,root,actual.call(),actual.frames(),actual.ticket(),actual.planAddress(),
                source.actorEnterObservation(),actual.moduleGeneration(),actual.arguments(),tlsUnresolved);
        Label unknown=b.label("actor-private-callback-held"),normal=b.label("actor-private-callback-return"),trap=b.label("actor-private-callback-trap"),blocked=b.label("actor-private-callback-refused"),unresolved=b.label("actor-private-callback-unknown");
        var frames=reservation.frames();WorkerArguments custody=Objects.requireNonNull(runtime.transferCallbackArguments(b,request,worker,entry,actual,frames,calls.argumentReceipt(b,context,reservation,unknown),unknown));
        R8NativeValueFrame.validateRegisters(b,function.graph(),function.args(),custody.arguments(),unknown);for(int i=0;i<custody.arguments().size();i++)R8NativeFunctionTransport.preserveBits(b,function.graph(),actual.arguments().get(i),custody.arguments().get(i),unknown);
        calls.verifyAdapterArguments(b,reservation,custody.start(),custody.committed(),unknown);R8NativeValueFrame.storeFrame(b,function.graph(),frames.arguments(),custody.arguments(),unknown);
        calls.argumentPacketReady(b,context,reservation,custody.arguments(),function.graph(),unknown);calls.invocationIntent(b,context,reservation,unknown);
        Reg status=R8NativePrivateCalls.emit(b,calls.adapterTarget(b,actual.call(),actual.target(),unknown),
                new R8NativePrivateCalls.Pointers(reservation.context().context(),reservation.context().plan(),frames.arguments().base(),frames.result().base()),()->b.label("actor-private-call-fixup").labelId());
        R8NativePrivateCalls.dispatchStatus(b,status,new R8NativePrivateCalls.StatusEdges(normal,trap,unresolved,blocked));
        b.mark(trap);calls.beginFailedReturn(b,context,reservation,status,1,unknown);finishCallback(b,runtime,request,worker,entry,tls,source,actual,reservation,kind,calls,f,status,1,null,null,null,unknown,tlsUnresolved);
        b.mark(blocked);calls.beginFailedReturn(b,context,reservation,status,3,unknown);finishCallback(b,runtime,request,worker,entry,tls,source,actual,reservation,kind,calls,f,status,3,null,null,null,unknown,tlsUnresolved);
        b.mark(unresolved);calls.beginFailedReturn(b,context,reservation,status,2,unknown);b.jump(tlsUnresolved);
        b.mark(normal);calls.claimReturned(b,context,reservation,status,0,unknown);
        var result=R8NativeValueFrame.bindFrame(b,function.result(),frames.result().base(),frames.instance(),frames.result().frameSpace(),frames.result().bitmapSpace(),unknown);
        equal(b,result.bitmap(),frames.result().bitmap(),unknown);R8NativeValueFrame.disjoint(b,frames.arguments(),result,unknown);
        var packet=R8NativeValueFrame.readPacketHeader(b,result,unknown);calls.verifyClaimedPacket(b,reservation,packet.origin(),unknown);
        for(var choice:function.result().packet().choices()){
            Label next=b.label("actor-other-private-callback-result");b.branchZero(and(b,eq(b,packet.kind(),b.literal(choice.code())),eq(b,packet.typeIndex(),b.literal(choice.typeIndex()))),next);
            var payload=R8NativeValueFrame.loadPacketChoice(b,function.graph(),result,packet,choice,unknown);
            finishCallback(b,runtime,request,worker,entry,tls,source,actual,reservation,kind,calls,f,status,0,choice,packet,payload,unknown,tlsUnresolved);b.mark(next);
        }
        b.jump(unknown);b.mark(unknown);calls.holdAdapter(b,context,reservation,tlsUnresolved);b.jump(tlsUnresolved);
    }
    private static void independentBacking(R8WordBuilder b,R8NativeProtectedCalls.Reservation reservation,R8NativeHelperPlans.FrameShape shape,
                                           R8NativeActorResultTransport.Backing backing,Label unknown){
        for(var role:reservation.backing()){
            Reg source=role.region().address(),sourceEnd=checkedAdd(b,source,b.literal(role.extent()),unknown);
            Reg terminal=backing.frameBase(),terminalEnd=checkedAdd(b,terminal,b.literal(shape.totalBytes()),unknown);
            constant(b,and(b,ult(b,source,terminalEnd),ult(b,terminal,sourceEnd)),0,unknown);
            if(shape.initBitmapBytes()!=0){
                Reg bitmap=backing.bitmapBase(),bitmapEnd=checkedAdd(b,bitmap,b.literal(shape.initBitmapBytes()),unknown);
                constant(b,and(b,ult(b,source,bitmapEnd),ult(b,bitmap,sourceEnd)),0,unknown);
            }
        }
    }
    /** Prove a separate retained terminal packet and, when needed, separate typed normal/exception evidence before releasing the private result backing. */
    private static void verifyCallbackRetention(R8WordBuilder b,Request request,WorkerIdentity worker,WorkerSource source,WorkerCallback actual,
                                                R8NativeProtectedCalls.Reservation reservation,WorkerCompletion completion,R8NativeHelperPlans.PacketChoice choice,
                                                R8NativeValueFrame.PacketHeader packet,R8NativeValueLowering.Slot payload,Label unknown){
        var registered=completion.registration();var function=actual.call().entry();if(registered.function()!=function)throw invalid("Actual actor terminal registration selects another entry");
        Reg directory=directory(b,request.environment().context(),unknown),gate=directoryLock(b,directory);Label bad=b.label("actor-private-terminal-retention-invalid"),ready=b.label("actor-private-terminal-retention-observed");
        acquire(b,gate);R8NativeActorTerminalProducer.verifyLocked(b,request,worker,directory,source.entryPlan(),completion.terminal(),registered,function,bad);
        independentBacking(b,reservation,registered.layout(),registered.backing(),bad);
        if(registered.normal()!=null)independentBacking(b,reservation,function.result(),registered.normal().backing(),bad);
        if(registered.escaped()!=null)independentBacking(b,reservation,function.result(),registered.escaped().backing(),bad);
        if(choice!=null){
            R8NativeActorResultTransport.Backing retained;
            if(registered.layout()==function.result())retained=registered.backing();
            else if(choice.exception()){
                if(registered.escaped()==null||registered.escaped().function()!=function||!registered.escaped().choice().equals(choice))throw invalid("Actual actor escaped typed payload requires independent retained evidence");
                nonzero(b,registered.escaped().registration(),bad);retained=registered.escaped().backing();
            }else{
                if(registered.normal()==null||registered.normal().function()!=function||!registered.normal().choice().equals(choice))throw invalid("Actual actor success requires independent retained normal packet");
                retained=registered.normal().backing();
            }
            var observed=R8NativeActorResultTransport.frame(b,directory,function.result(),registered.instance(),retained,bad);
            var retainedHeader=R8NativeValueFrame.readPacketHeader(b,observed,bad);equal(b,retainedHeader.origin(),packet.origin(),bad);
            var retainedPayload=R8NativeValueFrame.loadPacketChoice(b,function.graph(),observed,retainedHeader,choice,bad);
            R8NativeFunctionTransport.preserveBits(b,function.graph(),payload,retainedPayload,bad);
        }
        release(b,gate);b.jump(ready);b.mark(bad);release(b,gate);b.jump(unknown);b.mark(ready);
    }
    private static void finishCallback(R8WordBuilder b,InternalRuntime runtime,Request request,WorkerIdentity worker,WorkerEntry entry,R8NativeTlsLifecycle.Entry tls,
                                       WorkerSource source,WorkerCallback actual,R8NativeProtectedCalls.Reservation reservation,Kind kind,R8NativeProtectedCalls calls,Flow f,
                                       Reg status,int classification,R8NativeHelperPlans.PacketChoice choice,R8NativeValueFrame.PacketHeader packet,R8NativeValueLowering.Slot payload,
                                       Label unknown,Label tlsUnresolved){
        WorkerCompletion completion=Objects.requireNonNull(runtime.observeCallback(b,request,worker,entry,actual,status,choice,packet,payload,unknown));TerminalProof terminal=completion.terminal();
        nonzero(b,terminal.proof(),unknown);
        if(classification==0)constant(b,terminal.kind(),code("TERMINAL",choice.exception()?"FAILED":"RETURNED"),unknown);
        else require(b,not(b,eq(b,terminal.kind(),b.literal(code("TERMINAL","RETURNED")))),unknown);
        if(classification!=1||kind!=Kind.TASK)constant(b,is(b,terminal.kind(),"TERMINAL","CANCELLED"),0,unknown);
        verifyCallbackRetention(b,request,worker,source,actual,reservation,completion,choice,packet,payload,unknown);
        NativeContext context=request.environment().context();
        if(classification==0)calls.settleReturned(b,context,reservation,terminal.proof(),unknown);
        else calls.failedReturn(b,context,reservation,terminal.proof(),classification,unknown);
        finishWorker(b,runtime,request,worker,entry,tls,kind,terminal,completion.registration(),completion.cancellation(),actual.call().entry(),f,tlsUnresolved);
    }
    /** The protected gate and FIFO permit user entry only after the actual birth and parent handoff. */
    static Result executeWorker(R8WordBuilder b,InternalRuntime runtime,Request request,Kind kind,R8NativeProtectedCalls calls,R8NativeActorWorkerThunk.Invocation invocation){
        Flow f=new Flow(b,runtime,request,kind==Kind.THREAD?"thread.spawn":"task.spawn");
        WorkerIdentity worker=runtime.admitWorker(b,request,kind,f.denied,f.preUnknown);Admission a=worker.admission();f.a=a;admission(b,request,a,f.preUnknown);
        for(Reg field:List.of(worker.workerId(),worker.workerGeneration(),worker.nativeIdentity(),worker.membership(),worker.actorLifetime(),worker.identityObservation()))nonzero(b,field,f.preUnknown);
        f.acquire();Label loop=b.label("actor-worker-gate-predicate"),guard=b.label("actor-worker-guard"),park=b.label("actor-worker-gate-wait"),entered=b.label("actor-worker-approved-entry");b.mark(loop);
        Registry reg=registry(b,request,a,f.heldUnknown);Reg row=actorLookup(b,reg,a.actor(),a.actorGeneration(),false,f.heldUnknown);
        matchWorkerCandidate(b,worker,row,kind,f.heldUnknown);f.remember(row);
        expired(b,runtime,a,false,guard,f.heldUnknown);
        Reg lifetime=actor(b,row,"actor_state"),gate=actor(b,row,"activation");
        require(b,or(b,is(b,lifetime,"ACTOR","RESERVED"),is(b,lifetime,"ACTOR","STARTED")),f.heldUnknown);
        require(b,or(b,is(b,gate,"ACTIVATION","CLOSED"),or(b,is(b,gate,"ACTIVATION","ARMED"),is(b,gate,"ACTIVATION","OPEN"))),f.heldUnknown);
        Reg open=and(b,is(b,lifetime,"ACTOR","STARTED"),is(b,gate,"ACTIVATION","OPEN"));b.branchZero(open,park);matchWorker(b,worker,row,kind,f.heldUnknown);
        for(String name:List.of("start_event","start_clock","args_handoff","child_token_observation","entry_plan","args_envelope","child_token"))nonzero(b,actor(b,row,name),f.heldUnknown);
        equal(b,actor(b,row,"entry_plan"),invocation.admitted().entryPlan(),f.heldUnknown);equal(b,actor(b,row,"args_envelope"),invocation.admitted().argsEnvelope(),f.heldUnknown);
        Queue readyQueue=kind==Kind.TASK?queue(b,reg,"ready",f.heldUnknown):null;Reg head=kind==Kind.TASK?queueRow(b,readyQueue,readyQueue.head()):null;
        if(kind==Kind.TASK){
            b.branchZero(readyQueue.used(),park);expect(b,get(b,head,QUEUE,"state"),"QUEUE","READY",f.heldUnknown);
            b.branchZero(eq(b,get(b,head,QUEUE,"actor_id"),a.actor()),park);
            equal(b,get(b,head,QUEUE,"actor_generation"),a.actorGeneration(),f.heldUnknown);equal(b,get(b,head,QUEUE,"worker_id"),worker.workerId(),f.heldUnknown);
            equal(b,get(b,head,QUEUE,"worker_generation"),worker.workerGeneration(),f.heldUnknown);nonzero(b,get(b,head,QUEUE,"proof"),f.heldUnknown);
        }
        b.jump(entered);b.mark(park);waitGate(b,runtime,a,false,f.gateUnknown);b.jump(loop);b.mark(entered);
        WorkerEntry entry=runtime.prepareEntry(b,worker,row,f.heldUnknown);nonzero(b,entry.preparation(),f.heldUnknown);nonzero(b,entry.evidence(),f.heldUnknown);
        PreparedEvent enteredEvent=prepare(b,runtime,request,a,"ACTOR_ENTER",List.of(new R8NativeSyncLowering.ClockSource(actor(b,row,"start_event"),actor(b,row,"start_clock"))),entry.evidence(),f.heldUnknown);
        if(kind==Kind.TASK)pop(b,reg,readyQueue,head);
        actor(b,row,"actor_state",b.literal(code("ACTOR","RUNNING")));actor(b,row,"latest_observation",enteredEvent.evidence());
        commit(b,runtime,enteredEvent);b.move(f.observation,enteredEvent.evidence());
        Reg directory=directory(b,request.environment().context(),f.heldUnknown),directoryGate=directoryLock(b,directory);
        Label clockUnknown=b.label("actor-entry-clock-unresolved"),clockReady=b.label("actor-entry-clock-committed");acquire(b,directoryGate);
        R8NativeClockLowering.verifyCommitted(b,directory,enteredEvent.clock(),clockUnknown);
        clockBefore(b,directory,actor(b,row,"start_clock"),enteredEvent.clock().clockId(),clockUnknown,clockUnknown);
        release(b,directoryGate);b.jump(clockReady);b.mark(clockUnknown);release(b,directoryGate);b.jump(f.heldUnknown);b.mark(clockReady);
        WorkerSource source=new WorkerSource(actor(b,row,"entry_plan"),actor(b,row,"args_envelope"),actor(b,row,"args_handoff"),actor(b,row,"child_token"),actor(b,row,"child_token_observation"),actor(b,row,"resource_reservation"),actor(b,row,"start_event"),enteredEvent.evidence());
        runtime.commitEntry(b,worker,entry,enteredEvent.clock().eventId(),enteredEvent.clock().clockId(),f.heldUnknown);f.broadcast();f.release();
        Label tlsUnresolved=b.label("actor-worker-tls-unresolved");
        // Exact actual worker TLS init/reuse before user entry, outside the shared monitor.
        var tlsEntry=R8NativeTlsLifecycle.initialize(b,runtime,request,worker,entry,kind,tlsUnresolved);b.move(f.observation,tlsEntry.evidence());
        R8NativeTlsLifecycle.validatePopulation(b,tlsEntry,tlsUnresolved);
        Label initializationFailed=b.label("actor-worker-tls-initialization-failed");b.branchZero(eq(b,tlsEntry.status(),b.literal(0)),initializationFailed);
        executeCallback(b,runtime,request,worker,entry,tlsEntry,source,kind,calls,invocation,f,tlsUnresolved);
        b.mark(initializationFailed);b.move(f.observation,tlsEntry.primary());
        require(b,or(b,is(b,tlsEntry.failureKind(),"TERMINAL","FAILED"),
                or(b,is(b,tlsEntry.failureKind(),"TERMINAL","TRAPPED"),or(b,is(b,tlsEntry.failureKind(),"TERMINAL","TIMEOUT"),
                        is(b,tlsEntry.failureKind(),"TERMINAL","LIMIT")))),tlsUnresolved);
        TerminalProof failed=R8NativeTlsLifecycle.initializationFailure(b,runtime,worker,entry,tlsEntry,kind,tlsUnresolved);
        finishWorker(b,runtime,request,worker,entry,tlsEntry,kind,failed,null,null,invocation.binding().call().actual().entry(),f,tlsUnresolved);
        b.mark(tlsUnresolved);f.reacquire();b.jump(f.heldUnknown);
        b.mark(guard);f.guard();return f.finish();
    }

    private static void finishWorker(R8WordBuilder b,InternalRuntime runtime,Request request,WorkerIdentity worker,WorkerEntry entry,R8NativeTlsLifecycle.Entry tlsEntry,
                                     Kind kind,TerminalProof actual,R8NativeActorTerminalProducer.Registration retained,CancellationTerminal cancellation,R8NativeHelperPlans.FunctionEntry function,Flow f,Label tlsUnresolved){
        Admission a=worker.admission();
        nonzero(b,actual.proof(),f.gateUnknown);b.move(f.observation,actual.proof());
        require(b,not(b,ult(b,actual.kind(),b.literal(code("TERMINAL","RETURNED")))),f.gateUnknown);atMost(b,actual.kind(),b.literal(code("TERMINAL","LIMIT")),f.gateUnknown);
        nonzero(b,actual.packet(),f.gateUnknown);nonzero(b,actual.cleanup(),f.gateUnknown);
        constant(b,actual.tls(),0,f.gateUnknown);Reg tlsObservation=b.literal(0);
        if(kind==Kind.THREAD){
            constant(b,actual.quiescence(),0,f.gateUnknown);constant(b,is(b,actual.kind(),"TERMINAL","CANCELLED"),0,f.gateUnknown);
            var tlsExit=R8NativeTlsLifecycle.finish(b,runtime,tlsEntry,actual);b.move(f.observation,tlsExit.evidence());
            nonzero(b,tlsExit.evidence(),tlsUnresolved);constant(b,tlsExit.status(),0,tlsUnresolved);tlsObservation=tlsExit.evidence();
        }else nonzero(b,actual.quiescence(),f.gateUnknown);
        f.reacquire();Registry terminalRegistry=registry(b,request,a,f.heldUnknown);Reg terminalRow=actorLookup(b,terminalRegistry,a.actor(),a.actorGeneration(),false,f.heldUnknown);
        matchWorker(b,worker,terminalRow,kind,f.heldUnknown);expect(b,actor(b,terminalRow,"actor_state"),"ACTOR","RUNNING",f.heldUnknown);expect(b,actor(b,terminalRow,"result_state"),"RESULT","NONE",f.heldUnknown);for(String name:List.of("result_packet","result_escrow_scope","result_escrow_identity","result_escrow_lifetime","result_custody","result_storage","result_registration","result_settlement","result_recipient_packet","result_function_index","result_layout_hash_0","result_layout_hash_1","result_layout_hash_2","result_layout_hash_3","result_diagnostic_registration"))constant(b,actor(b,terminalRow,name),0,f.heldUnknown);
        Label nonCancellation=b.label("actor-terminal-not-cancelled");b.branchZero(is(b,actual.kind(),"TERMINAL","CANCELLED"),nonCancellation);
        if(kind==Kind.TASK&&cancellation!=null&&retained!=null){
            expect(b,actor(b,terminalRow,"cancel_state"),"CANCEL","ACKNOWLEDGED",f.heldUnknown);equal(b,cancellation.actor(),a.actor(),f.heldUnknown);equal(b,cancellation.actorGeneration(),a.actorGeneration(),f.heldUnknown);equal(b,cancellation.requestObservation(),actor(b,terminalRow,"cancel_observation"),f.heldUnknown);equal(b,cancellation.terminalProof(),actual.proof(),f.heldUnknown);equal(b,cancellation.frameClosure(),retained.frameClosure(),f.heldUnknown);
            for(Reg proof:List.of(cancellation.requestObservation(),cancellation.acknowledgement(),cancellation.stopIntent(),cancellation.blockedSourceObservation(),cancellation.semanticSite(),cancellation.semanticSequence(),cancellation.sourceOrdinal(),cancellation.frameClosure(),cancellation.propagation()))nonzero(b,proof,f.heldUnknown);
            Reg directory=directory(b,request.environment().context(),f.heldUnknown),gate=directoryLock(b,directory);Label bad=b.label("actor-cancellation-propagation-unresolved"),ready=b.label("actor-cancellation-propagation-proved");acquire(b,gate);runtime.verifyCancellationTerminalLocked(b,worker,terminalRow,cancellation,retained,bad);release(b,gate);b.jump(ready);b.mark(bad);release(b,gate);b.jump(f.heldUnknown);b.mark(ready);
        }else b.jump(f.heldUnknown);
        b.mark(nonCancellation);
        Queue reapQueue=kind==Kind.THREAD?queue(b,terminalRegistry,"reaper",f.heldUnknown):null;
        QueueAppend reap=kind==Kind.THREAD?reservedAppend(b,reapQueue,f.heldUnknown):null;
        if(kind==Kind.THREAD){constant(b,actor(b,terminalRow,"queue_reservation"),2,f.heldUnknown);expect(b,actor(b,terminalRow,"reaper_state"),"REAPER","NONE",f.heldUnknown);}
        var registration=retained==null?Objects.requireNonNull(runtime.terminalRegistration(b,request,worker,entry,actual,f.heldUnknown)):retained;
        PreparedEvent finished=prepare(b,runtime,request,a,"ACTOR_TERMINAL",List.of(),actual.proof(),f.heldUnknown);
        Label packetUnknown=b.label("actor-terminal-escrow-unresolved");
        Reg terminalDirectory=directory(b,request.environment().context(),packetUnknown);
        R8NativeActorTerminalProducer.verifyLocked(b,request,worker,terminalDirectory,actor(b,terminalRow,"entry_plan"),actual,registration,function,packetUnknown);
        var registered=runtime.publishTerminalRegistration(b,worker,registration,finished.clock().eventId(),finished.clock().clockId(),packetUnknown);
        R8NativeActorTerminalProducer.verifyPublished(b,registration,registered,finished.clock().eventId(),finished.clock().clockId(),packetUnknown);
        actor(b,terminalRow,"terminal_kind",actual.kind());actor(b,terminalRow,"terminal_event",finished.clock().eventId());actor(b,terminalRow,"terminal_clock",finished.clock().clockId());
        actor(b,terminalRow,"result_packet",actual.packet());actor(b,terminalRow,"result_state",b.literal(code("RESULT","AVAILABLE")));actor(b,terminalRow,"cleanup_observation",actual.cleanup());
        actor(b,terminalRow,"result_escrow_scope",registered.escrowScope());actor(b,terminalRow,"result_escrow_identity",registered.escrowIdentity());actor(b,terminalRow,"result_escrow_lifetime",registered.escrowLifetime());actor(b,terminalRow,"result_custody",registered.custody());actor(b,terminalRow,"result_storage",registered.storageEvidence());actor(b,terminalRow,"result_registration",registered.observation());
        actor(b,terminalRow,"result_function_index",registered.functionIndex());for(int i=0;i<registered.layoutDigest().size();i++)actor(b,terminalRow,"result_layout_hash_"+i,registered.layoutDigest().get(i));actor(b,terminalRow,"result_diagnostic_registration",registered.diagnosticRegistration());
        actor(b,terminalRow,"tls_observation",tlsObservation);actor(b,terminalRow,"quiescence_observation",actual.quiescence());actor(b,terminalRow,"actor_state",b.literal(code("ACTOR","TERMINAL")));
        actor(b,terminalRow,"latest_observation",registered.observation());
        if(kind==Kind.THREAD){append(b,terminalRegistry,reapQueue,reap,a.actor(),a.actorGeneration(),worker.workerId(),worker.workerGeneration(),finished.evidence());
            settleQueueReservation(b,terminalRegistry,reapQueue,terminalRow);actor(b,terminalRow,"reaper_state",b.literal(code("REAPER","READY")));}
        commit(b,runtime,finished);b.move(f.observation,registered.observation());f.broadcast();f.known(null,registered.observation(),b.literal(0),b.literal(0));
        b.mark(packetUnknown);release(b,finished.directoryGate());b.jump(f.heldUnknown);
    }

    /** Sole actual reaper, never called as the user join consumer. */
    static Reg reaperReady(R8WordBuilder b,InternalRuntime runtime,Request request,R8NativeFrameAdmission.Root root,Reg startup,Label unknown){
        Admission admitted=runtime.admitReaper(b,request,unknown,unknown);admission(b,request,admitted,unknown);equal(b,admitted.actor(),root.actor(),unknown);equal(b,admitted.actorGeneration(),root.actorGeneration(),unknown);nonzero(b,startup,unknown);constant(b,runtime.lock(b,admitted),0,unknown);Label bad=b.label("actor-reaper-ready-unresolved"),done=b.label("actor-reaper-ready-published");Reg observed=b.fresh("actor-reaper-ready-observation");
        Registry registry=registry(b,request,admitted,bad);equal(b,get(b,registry.root(),ROOT,"reaper_actor"),admitted.actor(),bad);equal(b,get(b,registry.root(),ROOT,"reaper_generation"),admitted.actorGeneration(),bad);Queue queue=queue(b,registry,"reaper",bad);constant(b,queue.used(),0,bad);constant(b,queue.reserved(),0,bad);
        Reg ready=Objects.requireNonNull(runtime.publishReaperReadyLocked(b,admitted,root.worker(),root.workerGeneration(),startup,bad));nonzero(b,ready,bad);b.move(observed,ready);constant(b,runtime.broadcast(b,admitted),0,bad);constant(b,runtime.unlock(b,admitted),0,unknown);b.jump(done);
        b.mark(bad);runtime.unlock(b,admitted);b.jump(unknown);b.mark(done);return observed;
    }
    static ReaperIteration reapOne(R8WordBuilder b,InternalRuntime runtime,Request request,R8NativeProtectedCalls calls){
        Flow f=new Flow(b,runtime,request,"thread.join");Reg retirement=b.literal(0);Admission a=runtime.admitReaper(b,request,f.denied,f.preUnknown);f.a=a;admission(b,request,a,f.preUnknown);f.acquire();
        Label check=b.label("actor-reaper-predicate"),park=b.label("actor-reaper-wait"),guard=b.label("actor-reaper-guard"),detachedQueue=b.label("actor-reaper-detached-cleanup"),claimed=b.label("actor-reaper-claim");
        b.mark(check);Registry r=registry(b,request,a,f.heldUnknown);
        equal(b,get(b,r.root(),ROOT,"reaper_actor"),a.actor(),f.heldUnknown);equal(b,get(b,r.root(),ROOT,"reaper_generation"),a.actorGeneration(),f.heldUnknown);
        expired(b,runtime,a,false,guard,f.heldUnknown);Queue q=queue(b,r,"reaper",f.heldUnknown);b.branchZero(q.used(),park);
        Reg head=queueRow(b,q,q.head());expect(b,get(b,head,QUEUE,"state"),"QUEUE","READY",f.heldUnknown);
        Reg targetId=get(b,head,QUEUE,"actor_id"),targetGen=get(b,head,QUEUE,"actor_generation"),queuedProof=get(b,head,QUEUE,"proof");
        nonzero(b,queuedProof,f.heldUnknown);Reg target=actorLookup(b,r,targetId,targetGen,false,f.heldUnknown);f.remember(target);
        expect(b,actor(b,target,"kind"),"KIND","THREAD",f.heldUnknown);expect(b,actor(b,target,"actor_state"),"ACTOR","TERMINAL",f.heldUnknown);
        equal(b,actor(b,target,"worker_id"),get(b,head,QUEUE,"worker_id"),f.heldUnknown);equal(b,actor(b,target,"worker_generation"),get(b,head,QUEUE,"worker_generation"),f.heldUnknown);
        nonzero(b,actor(b,target,"terminal_event"),f.heldUnknown);nonzero(b,actor(b,target,"tls_observation"),f.heldUnknown);
        expect(b,actor(b,target,"result_state"),"RESULT","AVAILABLE",f.heldUnknown);constant(b,actor(b,target,"queue_reservation"),0,f.heldUnknown);
        Reg logicalTlsRetirement=actor(b,target,"tls_observation");Reg mode=b.fresh("actor-reaper-cleanup-only"),claim=b.fresh("actor-reaper-claim-proof");b.literal(mode,0);b.literal(claim,0);
        Reg state=actor(b,target,"reaper_state");b.branchZero(is(b,state,"REAPER","READY"),detachedQueue);
        Reg physicalClaim=runtime.prepareReaperClaim(b,a,target,queuedProof,false,f.heldUnknown);nonzero(b,physicalClaim,f.heldUnknown);b.move(claim,physicalClaim);b.jump(claimed);
        b.mark(detachedQueue);expect(b,state,"REAPER","OBSERVED",f.heldUnknown);expect(b,actor(b,target,"handle_state"),"HANDLE","DETACHED",f.heldUnknown);
        nonzero(b,actor(b,target,"quiescence_observation"),f.heldUnknown);Reg cleanupClaim=runtime.prepareReaperClaim(b,a,target,queuedProof,true,f.heldUnknown);
        nonzero(b,cleanupClaim,f.heldUnknown);b.move(claim,cleanupClaim);b.literal(mode,1);b.jump(claimed);
        b.mark(park);ReaperShutdown shutdown=Objects.requireNonNull(runtime.reaperShutdownLocked(b,a,f.heldUnknown));atMost(b,shutdown.requested(),b.literal(1),f.heldUnknown);Label wait=b.label("actor-reaper-no-shutdown-request");b.branchZero(shutdown.requested(),wait);
        constant(b,shutdown.admissionsClosed(),1,f.heldUnknown);equal(b,shutdown.reaper(),a.actor(),f.heldUnknown);equal(b,shutdown.generation(),a.actorGeneration(),f.heldUnknown);nonzero(b,shutdown.reservation(),f.heldUnknown);nonzero(b,shutdown.observation(),f.heldUnknown);verifyReaperQuiescence(b,r,q,f.heldUnknown);
        Reg closed=Objects.requireNonNull(runtime.commitReaperShutdownLocked(b,a,shutdown,f.heldUnknown));nonzero(b,closed,f.heldUnknown);b.move(retirement,closed);f.known(null,closed,b.literal(0),b.literal(0));
        b.mark(wait);waitGate(b,runtime,a,false,f.gateUnknown);b.jump(check);b.mark(claimed);
        Reg reservation=checkedAdd(b,q.reserved(),b.literal(1),f.heldUnknown);
        Reg identity=actor(b,target,"native_identity"),worker=actor(b,target,"worker_id"),workerGen=actor(b,target,"worker_generation");
        for(Reg field:List.of(identity,worker,workerGen))nonzero(b,field,f.heldUnknown);
        PreparedEvent taken=prepare(b,runtime,request,a,"REAPER_CLAIM",List.of(new R8NativeSyncLowering.ClockSource(actor(b,target,"terminal_event"),actor(b,target,"terminal_clock"))),claim,f.heldUnknown);
        pop(b,r,q,head);set(b,r.root(),ROOT,"reaper_reserved",reservation);actor(b,target,"queue_reservation",b.literal(2));
        actor(b,target,"reaper_claim",claim);actor(b,target,"latest_observation",taken.evidence());Label skipPhysicalState=b.label("actor-cleanup-preserve-reap-state");
        b.branchZero(mode,skipPhysicalState);Label claimStateDone=b.label("actor-reaper-claim-state-done");b.jump(claimStateDone);
        b.mark(skipPhysicalState);actor(b,target,"reaper_state",b.literal(code("REAPER","CLAIMED")));b.mark(claimStateDone);
        commit(b,runtime,taken);b.move(f.observation,taken.evidence());f.release();

        Label cleanup=b.label("actor-reaper-discard-detached"),readyCleanup=b.label("actor-reaper-result-transfer");
        b.branchZero(mode,readyCleanup);b.jump(cleanup);b.mark(readyCleanup);
        // The native physical action is dispatched once outside the monitor. Its exact retained OS identity is the authority.
        ReapReceipt actual=runtime.reapNative(b,a,identity,worker,workerGen,claim,logicalTlsRetirement);nonzero(b,actual.observation(),f.gateUnknown);b.move(f.observation,actual.observation());
        constant(b,actual.status(),0,f.gateUnknown);equal(b,actual.nativeIdentity(),identity,f.gateUnknown);equal(b,actual.workerId(),worker,f.gateUnknown);
        equal(b,actual.workerGeneration(),workerGen,f.gateUnknown);equal(b,actual.tls(),logicalTlsRetirement,f.gateUnknown);
        for(Reg proof:List.of(actual.quiescence(),actual.cleanup(),actual.physicalTlsRelease(),actual.handleClosed()))nonzero(b,proof,f.gateUnknown);
        f.reacquire();Registry after=registry(b,request,a,f.heldUnknown);Reg reaped=actorLookup(b,after,targetId,targetGen,false,f.heldUnknown);
        expect(b,actor(b,reaped,"reaper_state"),"REAPER","CLAIMED",f.heldUnknown);equal(b,actor(b,reaped,"reaper_claim"),claim,f.heldUnknown);
        equal(b,actor(b,reaped,"tls_observation"),actual.tls(),f.heldUnknown);constant(b,actor(b,reaped,"queue_reservation"),2,f.heldUnknown);
        Queue afterQueue=queue(b,after,"reaper",f.heldUnknown);nonzero(b,afterQueue.reserved(),f.heldUnknown);
        Reg owner=actor(b,reaped,"handle_state");require(b,or(b,is(b,owner,"HANDLE","JOINABLE"),is(b,owner,"HANDLE","DETACHED")),f.heldUnknown);
        Reg detached=is(b,owner,"HANDLE","DETACHED");
        PreparedEvent observed=prepare(b,runtime,request,a,"NATIVE_REAP_OBSERVED",List.of(),actual.observation(),f.heldUnknown);
        actor(b,reaped,"reaper_state",b.literal(code("REAPER","OBSERVED")));actor(b,reaped,"quiescence_observation",actual.quiescence());
        actor(b,reaped,"resource_release_observation",actual.cleanup());actor(b,reaped,"latest_observation",observed.evidence());
        runtime.settleReapedNative(b,a,reaped,actual,observed.clock().eventId());commit(b,runtime,observed);f.broadcast();b.move(f.observation,observed.evidence());
        // Retain the precharged reaper slot for a possible future detach. Join or actual detached cleanup settles it.
        Label retained=b.label("actor-reaper-join-owner-remains");b.branchZero(detached,retained);f.release();b.jump(cleanup);
        b.mark(retained);f.known(null,observed.evidence(),b.literal(0),b.literal(0));

        b.mark(cleanup);f.reacquire();Registry detachedRegistry=registry(b,request,a,f.heldUnknown);Reg detachedRow=actorLookup(b,detachedRegistry,targetId,targetGen,false,f.heldUnknown);
        expect(b,actor(b,detachedRow,"handle_state"),"HANDLE","DETACHED",f.heldUnknown);expect(b,actor(b,detachedRow,"reaper_state"),"REAPER","OBSERVED",f.heldUnknown);
        expect(b,actor(b,detachedRow,"result_state"),"RESULT","AVAILABLE",f.heldUnknown);equal(b,actor(b,detachedRow,"reaper_claim"),claim,f.heldUnknown);
        nonzero(b,actor(b,detachedRow,"quiescence_observation"),f.heldUnknown);Reg packet=actor(b,detachedRow,"result_packet");nonzero(b,packet,f.heldUnknown);
        DetachedProof detachedProof=new DetachedProof(a,detachedRegistry.root(),detachedRow,claim,packet,taken);
        var catalog=calls.terminalCatalog(runtime.terminalCatalog());Reg selectionDirectory=directory(b,request.environment().context(),f.heldUnknown),selectionGate=directoryLock(b,selectionDirectory);Label selectionUnknown=b.label("actor-detached-terminal-selection-unknown");acquire(b,selectionGate);
        var snapshot=terminalSnapshot(b,detachedRow,packet);var backing=Objects.requireNonNull(runtime.observeTerminalBacking(b,request,snapshot,selectionUnknown));var dispatch=R8NativeActorTerminalCatalog.dispatch(b,selectionDirectory,snapshot,backing,catalog.eligible(Kind.THREAD,request.environment(),null),selectionUnknown);
        for(var choice:dispatch){b.mark(choice.label());release(b,selectionGate);settleSelectedDetached(b,f,runtime,request,a,targetId,targetGen,claim,packet,taken,detachedRow,detachedProof,choice.candidate(),backing);}
        b.mark(selectionUnknown);release(b,selectionGate);b.jump(f.heldUnknown);
        b.mark(guard);f.guard();return new ReaperIteration(f.finish(),retirement);
    }
    private static void settleSelectedDetached(R8WordBuilder b,Flow f,InternalRuntime runtime,Request request,Admission a,Reg targetId,Reg targetGen,Reg claim,Reg packet,PreparedEvent taken,Reg detachedRow,DetachedProof detachedProof,R8NativeActorTerminalCatalog.Candidate candidate,R8NativeActorTerminalCatalog.ObservedBacking backing){
        var material=Objects.requireNonNull(runtime.reserveDetachedResult(b,request,detachedProof,candidate,f.heldUnknown));if(material.function()!=candidate.function()||!candidate.shape(material.terminalLayout())||(candidate.canonical()?material.canonical()==null||!candidate.accepts(material.canonical()):material.canonical()!=null))throw invalid("Actual detached result differs from selected registered actor terminal candidate");Reg atomic=material.transfer().atomicGate();pointer(b,atomic,4,f.heldUnknown);
        Reg directory=directory(b,request.environment().context(),f.heldUnknown),gate=directoryLock(b,directory);Label transferUnknown=b.label("actor-detached-preservation-unresolved"),settlementUnknown=b.label("actor-detached-settlement-unresolved"),disposalUnknown=b.label("actor-detached-external-disposal-unresolved"),closureUnknown=b.label("actor-detached-closure-unresolved"),holdUnknown=b.label("actor-detached-custody-held");
        acquire(b,atomic);acquire(b,gate);R8NativeActorTerminalCatalog.preserveBacking(b,backing,material.transfer().escrow().source(),transferUnknown);var preserved=R8NativeDetachedResultSettlement.preserveLocked(b,request.environment(),directory,detachedProof,material,candidate.choice(),transferUnknown,transferUnknown,transferUnknown,transferUnknown);
        nonzero(b,preserved.recipientPacket(),transferUnknown);nonzero(b,preserved.observation(),transferUnknown);b.move(f.observation,preserved.observation());release(b,gate);release(b,atomic);f.release();
        var disposal=runtime.settlePreservedDetached(b,a,preserved);nonzero(b,disposal.observation(),disposalUnknown);b.move(f.observation,disposal.observation());
        constant(b,disposal.status(),0,disposalUnknown);nonzero(b,disposal.cleanup(),disposalUnknown);
        f.reacquire();Registry disposedRegistry=registry(b,request,a,f.heldUnknown);Reg disposed=actorLookup(b,disposedRegistry,targetId,targetGen,false,f.heldUnknown);
        expect(b,actor(b,disposed,"handle_state"),"HANDLE","DETACHED",f.heldUnknown);expect(b,actor(b,disposed,"result_state"),"RESULT","AVAILABLE",f.heldUnknown);
        equal(b,actor(b,disposed,"result_packet"),packet,f.heldUnknown);equal(b,actor(b,disposed,"reaper_claim"),claim,f.heldUnknown);constant(b,actor(b,disposed,"queue_reservation"),2,f.heldUnknown);
        DetachedProof settledProof=new DetachedProof(a,disposedRegistry.root(),disposed,claim,packet,taken);Reg currentDirectory=directory(b,request.environment().context(),f.heldUnknown);equal(b,currentDirectory,directory,f.heldUnknown);equal(b,directoryLock(b,currentDirectory),gate,f.heldUnknown);acquire(b,atomic);acquire(b,gate);
        Reg settlement=R8NativeDetachedResultSettlement.verifySettledLocked(b,request.environment(),directory,settledProof,preserved,disposal,settlementUnknown);nonzero(b,settlement,settlementUnknown);release(b,gate);release(b,atomic);
        Queue disposedQueue=queue(b,disposedRegistry,"reaper",closureUnknown);nonzero(b,disposedQueue.reserved(),closureUnknown);
        PreparedEvent disposedEvent=prepare(b,runtime,request,a,"DETACHED_RESULT_DISPOSED",List.of(),settlement,closureUnknown);
        actor(b,disposed,"result_settlement",settlement);actor(b,disposed,"result_recipient_packet",preserved.recipientPacket());actor(b,disposed,"handle_state",b.literal(code("HANDLE","RETIRED")));actor(b,disposed,"result_state",b.literal(code("RESULT","CONSUMED")));
        actor(b,disposed,"latest_observation",disposedEvent.evidence());settleQueueReservation(b,disposedRegistry,disposedQueue,disposed);
        runtime.settleDetachedResult(b,a,disposed,preserved,disposal,disposedEvent.clock().eventId());commit(b,runtime,disposedEvent);f.broadcast();f.known(null,disposedEvent.evidence(),b.literal(0),b.literal(0));
        b.mark(transferUnknown);actor(b,detachedRow,"result_state",b.literal(code("RESULT","UNKNOWN")));actor(b,detachedRow,"reaper_state",b.literal(code("REAPER","UNKNOWN")));release(b,gate);release(b,atomic);b.jump(f.heldUnknown);
        b.mark(disposalUnknown);f.reacquire();Registry unresolvedRegistry=registry(b,request,a,f.heldUnknown);Reg unresolved=actorLookup(b,unresolvedRegistry,targetId,targetGen,false,f.heldUnknown);
        expect(b,actor(b,unresolved,"handle_state"),"HANDLE","DETACHED",f.heldUnknown);expect(b,actor(b,unresolved,"result_state"),"RESULT","AVAILABLE",f.heldUnknown);expect(b,actor(b,unresolved,"reaper_state"),"REAPER","OBSERVED",f.heldUnknown);equal(b,actor(b,unresolved,"result_packet"),packet,f.heldUnknown);equal(b,actor(b,unresolved,"reaper_claim"),claim,f.heldUnknown);
        // The supervisor packet was actually published before the external disposal became unresolved.
        actor(b,unresolved,"result_recipient_packet",preserved.recipientPacket());actor(b,unresolved,"result_state",b.literal(code("RESULT","UNKNOWN")));actor(b,unresolved,"reaper_state",b.literal(code("REAPER","UNKNOWN")));
        Reg unresolvedDirectory=directory(b,request.environment().context(),f.heldUnknown);equal(b,unresolvedDirectory,directory,f.heldUnknown);equal(b,directoryLock(b,unresolvedDirectory),gate,f.heldUnknown);
        acquire(b,atomic);acquire(b,gate);b.jump(holdUnknown);
        b.mark(closureUnknown);actor(b,disposed,"result_recipient_packet",preserved.recipientPacket());actor(b,disposed,"result_state",b.literal(code("RESULT","UNKNOWN")));actor(b,disposed,"reaper_state",b.literal(code("REAPER","UNKNOWN")));
        Reg closureDirectory=directory(b,request.environment().context(),f.heldUnknown);equal(b,closureDirectory,directory,f.heldUnknown);equal(b,directoryLock(b,closureDirectory),gate,f.heldUnknown);
        acquire(b,atomic);acquire(b,gate);b.jump(holdUnknown);
        b.mark(settlementUnknown);actor(b,disposed,"result_recipient_packet",preserved.recipientPacket());actor(b,disposed,"result_state",b.literal(code("RESULT","UNKNOWN")));actor(b,disposed,"reaper_state",b.literal(code("REAPER","UNKNOWN")));
        b.mark(holdUnknown);Label releaseUnknown=b.label("actor-detached-release-held-custody");R8NativeDetachedResultSettlement.holdPreservedGroupsLocked(b,directory,preserved,releaseUnknown);b.mark(releaseUnknown);release(b,gate);release(b,atomic);b.jump(f.heldUnknown);
    }

    private static void verifyReaperQuiescence(R8WordBuilder b,Registry r,Queue reaper,Label unknown){
        constant(b,reaper.used(),0,unknown);constant(b,reaper.reserved(),0,unknown);Queue ready=queue(b,r,"ready",unknown);constant(b,ready.used(),0,unknown);constant(b,ready.reserved(),0,unknown);
        Reg index=b.literal(0);Label loop=b.label("actor-reaper-quiescence-scan"),done=b.label("actor-reaper-quiescence-proved"),terminal=b.label("actor-reaper-quiescence-terminal"),next=b.label("actor-reaper-quiescence-next"),task=b.label("actor-reaper-quiescence-task");b.mark(loop);b.branchZero(ult(b,index,r.used()),done);Reg current=row(b,r,index,unknown);
        expect(b,actor(b,current,"handle_state"),"HANDLE","RETIRED",unknown);constant(b,actor(b,current,"queue_reservation"),0,unknown);b.branchZero(is(b,actor(b,current,"actor_state"),"ACTOR","RESERVED"),terminal);
        expect(b,actor(b,current,"result_state"),"RESULT","NONE",unknown);nonzero(b,actor(b,current,"resource_release_observation"),unknown);b.jump(next);
        b.mark(terminal);expect(b,actor(b,current,"actor_state"),"ACTOR","TERMINAL",unknown);expect(b,actor(b,current,"result_state"),"RESULT","CONSUMED",unknown);for(String name:List.of("terminal_event","cleanup_observation","result_settlement","quiescence_observation"))nonzero(b,actor(b,current,name),unknown);
        b.branchZero(is(b,actor(b,current,"kind"),"KIND","THREAD"),task);expect(b,actor(b,current,"reaper_state"),"REAPER","OBSERVED",unknown);nonzero(b,actor(b,current,"tls_observation"),unknown);b.jump(next);b.mark(task);expect(b,actor(b,current,"kind"),"KIND","TASK",unknown);expect(b,actor(b,current,"reaper_state"),"REAPER","NONE",unknown);
        b.mark(next);b.binary("ADD",index,index,b.literal(1));b.jump(loop);b.mark(done);
    }

    /** Actual cooperative task checkpoint. Acknowledgment is only a recorded request observation, not terminal success. */
    static CheckpointResult cancellationCheckpoint(R8WordBuilder b,InternalRuntime runtime,Request request){
        Flow f=new Flow(b,runtime,request,"task.spawn");Reg originalRequest=b.literal(0),acknowledgement=b.literal(0);WorkerIdentity worker=runtime.admitWorker(b,request,Kind.TASK,f.denied,f.preUnknown);
        Admission a=worker.admission();f.a=a;admission(b,request,a,f.preUnknown);f.acquire();
        Registry r=registry(b,request,a,f.heldUnknown);Reg row=actorLookup(b,r,a.actor(),a.actorGeneration(),false,f.heldUnknown);matchWorker(b,worker,row,Kind.TASK,f.heldUnknown);f.remember(row);
        expect(b,actor(b,row,"actor_state"),"ACTOR","RUNNING",f.heldUnknown);Label guard=b.label("task-checkpoint-guard"),existing=b.label("task-checkpoint-existing-request"),newAck=b.label("task-checkpoint-new-acknowledgment"),noRequest=b.label("task-checkpoint-no-request");
        expired(b,runtime,a,false,guard,f.heldUnknown);Reg state=actor(b,row,"cancel_state"),requested=actor(b,row,"cancel_observation");
        b.branchZero(is(b,state,"CANCEL","NONE"),existing);constant(b,requested,0,f.heldUnknown);b.jump(noRequest);
        b.mark(existing);nonzero(b,requested,f.heldUnknown);require(b,or(b,is(b,state,"CANCEL","REQUESTED"),is(b,state,"CANCEL","ACKNOWLEDGED")),f.heldUnknown);
        b.branchZero(is(b,state,"CANCEL","ACKNOWLEDGED"),newAck);
        Reg observed=runtime.prepareCancellationCheckpoint(b,worker,row,requested,f.heldUnknown);nonzero(b,observed,f.heldUnknown);
        PreparedEvent already=prepare(b,runtime,request,a,"TASK_CHECKPOINT_REOBSERVE_REQUEST",List.of(),observed,f.heldUnknown);commit(b,runtime,already);b.move(originalRequest,requested);b.move(acknowledgement,already.evidence());f.known(Outcome.REQUESTED,already.evidence(),b.literal(0),b.literal(0));
        b.mark(newAck);Reg acknowledged=runtime.prepareCancellationCheckpoint(b,worker,row,requested,f.heldUnknown);nonzero(b,acknowledged,f.heldUnknown);
        PreparedEvent ack=prepare(b,runtime,request,a,"TASK_CHECKPOINT_ACKNOWLEDGE",List.of(),acknowledged,f.heldUnknown);actor(b,row,"cancel_state",b.literal(code("CANCEL","ACKNOWLEDGED")));actor(b,row,"latest_observation",ack.evidence());commit(b,runtime,ack);b.move(originalRequest,requested);b.move(acknowledgement,ack.evidence());f.known(Outcome.REQUESTED,ack.evidence(),b.literal(0),b.literal(0));
        b.mark(noRequest);Reg continued=runtime.prepareCancellationCheckpoint(b,worker,row,b.literal(0),f.heldUnknown);nonzero(b,continued,f.heldUnknown);
        PreparedEvent noCancel=prepare(b,runtime,request,a,"TASK_CHECKPOINT_CONTINUE",List.of(),continued,f.heldUnknown);commit(b,runtime,noCancel);f.known(null,noCancel.evidence(),b.literal(0),b.literal(0));
        b.mark(guard);f.guard();return new CheckpointResult(f.finish(),originalRequest,acknowledgement);
    }

    /** Exact original semantic admission has occurred; the next source's operations/effects have not begun. */
    static Reg cooperativeCheckpoint(R8WordBuilder b,NativeContext context,R8LegalIR.Result legal,R8NativeSelector.Admission occurrence,
                                     Reg ancestryAllowed,R8NativeActorLowering actorAuthority,CheckpointAuthority authority,Label unknown){
        Reg stop=b.literal(0);Label done=b.label("task-source-checkpoint-complete"),none=b.label("task-source-no-cancellation");b.branchZero(ancestryAllowed,done);
        CheckpointProbe actual=Objects.requireNonNull(authority.probe(b,context,occurrence,unknown));var slot=occurrence.slot();atMost(b,actual.task(),b.literal(1),unknown);
        equal(b,actual.actor(),slot.actorId(),unknown);equal(b,actual.actorGeneration(),slot.actorGeneration(),unknown);equal(b,actual.worker(),slot.workerId(),unknown);equal(b,actual.workerGeneration(),slot.workerGeneration(),unknown);equal(b,actual.sourceSite(),slot.semanticSite(),unknown);equal(b,actual.sourceOccurrence(),slot.occurrenceRecord(),unknown);equal(b,actual.semanticSequence(),slot.eventSequence(),unknown);equal(b,actual.ordinal(),occurrence.ordinal(),unknown);nonzero(b,actual.actualObservation(),unknown);
        if(!authority.supportsTask()){constant(b,actual.task(),0,unknown);b.mark(done);return stop;}
        b.branchZero(actual.task(),done);var actor=actorAuthority.scope(b,context,unknown);equal(b,actual.actor(),actor.actor(),unknown);equal(b,actual.actorGeneration(),actor.generation(),unknown);equal(b,actual.scope(),actor.scope(),unknown);equal(b,actual.worker(),actor.worker(),unknown);equal(b,actual.workerGeneration(),actor.workerGeneration(),unknown);
        var work=Objects.requireNonNull(authority.task(b,context,occurrence,actual,unknown));Request request=work.request();if(request.originalAdmission()!=occurrence||request.environment().graph()!=legal.graph())throw invalid("Actual cooperative checkpoint belongs to a different typed source");equal(b,request.environment().context().context(),context.context(),unknown);equal(b,request.environment().actor(),actor.actor(),unknown);equal(b,request.environment().scope(),actor.scope(),unknown);
        CheckpointResult checkpoint=cancellationCheckpoint(b,work.runtime(),request);constant(b,checkpoint.result().completion(),0,unknown);nonzero(b,checkpoint.result().observation(),unknown);b.branchZero(checkpoint.result().outcome(),none);
        constant(b,checkpoint.result().outcome(),code("OUTCOME","REQUESTED"),unknown);nonzero(b,checkpoint.originalRequest(),unknown);equal(b,checkpoint.acknowledgement(),checkpoint.result().observation(),unknown);Reg intent=Objects.requireNonNull(authority.retainStopIntent(b,context,occurrence,actual,checkpoint,unknown));nonzero(b,intent,unknown);b.move(stop,intent);b.jump(done);
        b.mark(none);constant(b,checkpoint.originalRequest(),0,unknown);constant(b,checkpoint.acknowledgement(),0,unknown);b.jump(done);b.mark(done);return stop;
    }
}
