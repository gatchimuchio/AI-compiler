package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeGuardLowering.NativeContext;
import java.util.*;
import static aic.R8NativeGuardLowering.*;

/** Protected common-monitor transitions. All physical gate, clock and observation actions use the actual selected DI15 provider. */
final class R8NativeSyncLowering {
    static final String GEOMETRY="DP12_NativeSynchronizationSupplement.json";
    private static final String STATE="NativeSyncState",WAITER="NativeSyncWaiter",PERMIT="NativeSyncPermitRange";
    private static final String RECIPES="DP15_FinalStandardServicePlanBindingsRecipes.jsonl",CONTRACT="DP15_FinalStandardServicePlanBindingsContract.jsonl";
    enum Kind {MUTEX,CONDITION,ONCE,SEMAPHORE}
    enum Outcome {ACQUIRED,TIMEOUT,RETURNED,RECURSIVE_LOCK,NON_OWNER,BUSY,INITIALIZED,ALREADY_INITIALIZED,INIT_FAILED,REENTRANT_ONCE,CLOSED,INVALID_COUNT,WOKE,SPURIOUS}
    /** Compiler-created descriptor verified against adopted recipe, provider binary and actual resolved plans. */
    static final class BoundProvider {
        final R8NativeServiceLowering.SelectedRecipe recipe;final ContentRef descriptor;final Map<String,Object> proof;
        private BoundProvider(R8NativeServiceLowering.SelectedRecipe recipe,ContentRef descriptor,Map<String,Object> proof){this.recipe=recipe;this.descriptor=descriptor;this.proof=Map.copyOf(proof);}
    }
    static BoundProvider bind(R8EvidenceStore store,R8NativeServiceLowering.SelectedRecipe recipe,ContentRef descriptor){
        store.verifyPresent(descriptor);store.verifyPresent(recipe.recipeRef());Map<String,Object> body=store.readJson(descriptor);
        Map<String,Object> selected=Json.object(Json.parse(R8Product.current().exactRowAsset(RECIPES,"service_id",recipe.serviceId())));
        Map<String,Object> geometry=geometry();Map<String,Object> contract=Json.object(geometry.get("provider_contract"));
        same("NativeSyncProvider/1",body.get("kind"),"Synchronization provider kind");same(recipe.serviceId(),body.get("service_id"),"Provider service");same(recipe.target().id,body.get("target"),"Provider target");same(recipe.route(),body.get("route_kind"),"Provider route");
        same(recipe.recipeRef().sha256(),body.get("selected_route_sha256"),"Exact selected route digest");same(Archive.sha256(R8Product.current().exactRowAsset(RECIPES,"service_id",recipe.serviceId())),body.get("recipe_sha256"),"Exact service recipe digest");same(Archive.sha256(R8Product.current().exactRowAsset(CONTRACT,"id","STD-THREAD-TASK-SYNC")),body.get("sync_contract_sha256"),"Exact shared native monitor contract");same(Archive.sha256(R8Product.current().asset(GEOMETRY)),body.get("geometry_sha256"),"Exact protected geometry");
        same(selected.get("gate_actions"),body.get("gate_actions"),"Exact approved gate action set");
        if(!"MANAGED_WITH_RUNTIME_GATE".equals(recipe.route()))throw invalid("Service is not selected for managed common-monitor transitions");
        for(Object field:Json.array(contract.get("runtime_binding_fields")))store.verifyPresent(ContentRef.read(body.get(Json.text(field))));
        return new BoundProvider(recipe,descriptor,body);
    }

    record Request(NativeContext context,Reg actor,Reg actorGeneration,Reg resourceHandle,Reg relatedHandle,Reg deadlineValue,Reg count,Reg initializer,Reg effectToken,List<R8NativeValueLowering.Slot> sourceOperands){Request{Objects.requireNonNull(context);Objects.requireNonNull(actor);Objects.requireNonNull(actorGeneration);Objects.requireNonNull(effectToken);sourceOperands=List.copyOf(sourceOperands);}}
    record ObjectBinding(Reg record,Reg realmId,Reg realmGeneration,Reg resourceId,Reg resourceGeneration,Reg reservation,Reg exclusive){
        ObjectBinding{for(Reg value:List.of(record,realmId,realmGeneration,resourceId,resourceGeneration,reservation,exclusive))Objects.requireNonNull(value);}
    }
    record WaiterBinding(Reg id,Reg generation,Reg index,Reg reservation){WaiterBinding{for(Reg value:List.of(id,generation,index,reservation))Objects.requireNonNull(value);}}
    record Deadline(Reg immediate,Reg userEnd,Reg guardEnd,Reg origin){Deadline{for(Reg value:List.of(immediate,userEnd,guardEnd,origin))Objects.requireNonNull(value);}}
    record Admission(ObjectBinding object,ObjectBinding related,Reg actor,Reg actorGeneration,Reg realm,Reg occurrence,WaiterBinding waiter,Deadline deadline){
        Admission{for(Object value:List.of(object,actor,actorGeneration,realm,occurrence,deadline))Objects.requireNonNull(value);}
    }
    /** Provider status zero is known actual success. Other statuses remain explicit observed failures or uncertainty. */
    record Sample(Reg status,Reg nanoseconds,Reg origin){Sample{for(Reg value:List.of(status,nanoseconds,origin))Objects.requireNonNull(value);}}
    record CreatedBacking(Admission admission,Reg waiterBase,Reg waiterCapacity,Reg waiterExtent,Reg waiterCharge,Reg permitBase,Reg permitCapacity,Reg permitExtent,Reg permitCharge,Reg initialCount,Reg bound,Reg initialRangeCharge,Reg capabilityReservation){CreatedBacking{for(Object value:List.of(admission,waiterBase,waiterCapacity,waiterExtent,waiterCharge,permitBase,permitCapacity,permitExtent,permitCharge,initialCount,bound,initialRangeCharge,capabilityReservation))Objects.requireNonNull(value);}}
    record CreatedCapability(Reg status,Reg handle){CreatedCapability{Objects.requireNonNull(status);Objects.requireNonNull(handle);}}
    record WaitReturn(Reg status,Reg actualSpuriousObservation){WaitReturn{Objects.requireNonNull(status);Objects.requireNonNull(actualSpuriousObservation);}}
    record InitializerResult(Reg state,Reg completionObservation){InitializerResult{Objects.requireNonNull(state);Objects.requireNonNull(completionObservation);}}
    record InitializerCandidate(R8NativeHelperPlans.FunctionCall call,R8NativePrivateCalls.CallTarget target,Reg codeIdentity,Reg moduleGeneration,
                                R8NativeFunctionTransport.IndirectIdentity owner){
        InitializerCandidate{Objects.requireNonNull(call);Objects.requireNonNull(target);Objects.requireNonNull(codeIdentity);Objects.requireNonNull(moduleGeneration);Objects.requireNonNull(owner);}
    }
    record InitializerPopulation(List<InitializerCandidate> candidates,Reg evidence){
        InitializerPopulation{candidates=List.copyOf(candidates);Objects.requireNonNull(evidence);}
    }
    record InitializerPrepared(R8NativeFrameAdmission.Frames frames,R8NativeFrameAdmission.FrameTicket ticket,Reg planAddress,Reg sourceObservation){
        InitializerPrepared{Objects.requireNonNull(frames);Objects.requireNonNull(ticket);Objects.requireNonNull(planAddress);Objects.requireNonNull(sourceObservation);}
    }
    record ClockSource(Reg event,Reg clock){ClockSource{Objects.requireNonNull(event);Objects.requireNonNull(clock);}}
    record SelectionScratch(Reg base,Reg capacity,Reg extent,Reg charge){SelectionScratch{for(Reg value:List.of(base,capacity,extent,charge))Objects.requireNonNull(value);}}
    record PermitRelease(Reg charge,Reg observation){PermitRelease{Objects.requireNonNull(charge);Objects.requireNonNull(observation);}}
    record EventReservation(R8NativeClockLowering.Storage clock,Reg nextTick,Reg observation){EventReservation{Objects.requireNonNull(clock);Objects.requireNonNull(nextTick);Objects.requireNonNull(observation);}}
    /** Exact retained interruption settlement. 2 UNKNOWN, 3 NOT_STARTED, 4 known PARTIAL. */
    record InterruptedSettlement(Reg status,Reg observation){InterruptedSettlement{Objects.requireNonNull(status);Objects.requireNonNull(observation);}}
    interface PreparedObservation {}
    /** Actual DI15 compiler-owned construction. No semantic state transition is delegated to these physical/authority operations. */
    interface Runtime {
        BoundProvider provider();
        Admission admit(R8WordBuilder b,Request request,Kind kind,Label denied,Label unknown);
        CreatedBacking admitCreate(R8WordBuilder b,Request request,Kind kind,Label denied,Label unknown);
        Reg prepareCreatePublication(R8WordBuilder b,CreatedBacking backing,Label unavailable);
        CreatedCapability publishCreated(R8WordBuilder b,CreatedBacking backing,Reg prepared,Reg eventId);
        Reg lock(R8WordBuilder b,Admission admission); // 0 held, 1 known not held, other unknown
        WaitReturn waitUntil(R8WordBuilder b,Admission admission,Reg absoluteDeadline); // 0/1 known gate reacquired, other unknown; spurious proof is actual independent observation only
        Reg broadcast(R8WordBuilder b,Admission admission); // 0 observed physical broadcast
        Reg unlock(R8WordBuilder b,Admission admission); // 0 observed release
        Sample monotonic(R8WordBuilder b,Admission admission);
        EventReservation reserveEvent(R8WordBuilder b,Admission admission,String transition,Label unavailable);
        PreparedObservation prepareObservation(R8WordBuilder b,Admission admission,String transition,EventReservation reservation,
                                               List<ClockSource> sources,R8NativeClockLowering.Prepared clock,Reg actualCauseObservation,Label unavailable);
        void commitObservation(R8WordBuilder b,PreparedObservation observation);
        /* Reservations are still held across unknown and must be quarantined; no speculative native release or retry. */
        Reg prestartFailure(R8WordBuilder b,Request request,boolean uncertain);
        Reg unknown(R8WordBuilder b,Admission admission);
        void unknownInitializer(R8WordBuilder b,Admission admission,InitializerResult actual,Reg claim);
        /** A nonzero committed event identifies the known effect already performed before the guard stop. */
        InterruptedSettlement guardStoppedAfterWait(R8WordBuilder b,Admission admission,Reg committedEvent);
        SelectionScratch selectionScratch(R8WordBuilder b,Admission admission,Reg requiredCapacity,Label unavailable);
        Reg prepareWaiterSelection(R8WordBuilder b,Admission admission,SelectionScratch actual,Reg selectedCount,Label unavailable);
        void releaseSelectionScratch(R8WordBuilder b,Admission admission,SelectionScratch actual,Reg eventId);
        Reg prepareConditionWake(R8WordBuilder b,Admission admission,Reg waiter,Reg wakeKind,Reg actualSpuriousObservation,Reg releaseEvent,Label unavailable);
        PermitRelease preparePermitRelease(R8WordBuilder b,Admission admission,Reg first,Reg count,Label unavailable);
        Reg preparePermitMatch(R8WordBuilder b,Admission admission,Reg rangeBase,Reg capacity,Reg head,Reg wholeRanges,Reg partialCount,Reg requested,Label unavailable);
        void commitPermitMatch(R8WordBuilder b,Admission admission,Reg actualMatch,Reg eventId);
        void releaseMatchedRanges(R8WordBuilder b,Admission admission,Reg actualMatch,Reg eventId);
        Reg observedRejection(R8WordBuilder b,Admission admission,Outcome actual);
        void releaseWaiter(R8WordBuilder b,Admission admission);
        Reg prepareRetirement(R8WordBuilder b,Admission admission,ObjectBinding object,Label unavailable);
        void commitRetirement(R8WordBuilder b,Admission admission,ObjectBinding object,Reg retirement,Reg eventId);
        void releaseRetiredBacking(R8WordBuilder b,Admission admission,ObjectBinding object,Reg retirement);
        InitializerPopulation initializerPopulation(R8WordBuilder b,Request request,Admission admission,Label denied,Label unknown);
        /** Actual complete pre-consumption reservation outside the common monitor, before ONCE_CLAIM. */
        InitializerPrepared reserveInitializer(R8WordBuilder b,Request request,Admission admission,InitializerCandidate selected,Label denied,Label unknown);
        /** Reconcile only positively unused callback grants; product releases its exact admitted frame backing. */
        Reg cancelInitializer(R8WordBuilder b,Request request,Admission admission,InitializerPrepared prepared,Label unknown);
        void verifyInitializerClaim(R8WordBuilder b,Request request,Admission admission,InitializerPrepared prepared,Reg actualClaim,Label unknown);
        /** Observe the actual private callback dispatch; this observer does not dispatch an initializer. */
        InitializerResult observeInitializer(R8WordBuilder b,Admission admission,InitializerPrepared prepared,Reg claimEvent,Reg physicalStatus,
                                             R8NativeHelperPlans.PacketChoice choice,R8NativeValueFrame.PacketHeader packet,R8NativeValueLowering.Slot payload,Label unknown);
    }
    record Result(Reg status,Reg outcome,Reg eventId,Reg capability){Result(Reg status,Reg outcome,Reg eventId){this(status,outcome,eventId,null);}}
    record CreateResult(Result result,Reg capability){}
    private record PreparedEvent(Reg directoryGate,R8NativeClockLowering.Prepared clock,PreparedObservation observation,Reg evidence){}
    private record Queue(Reg base,Reg capacity,Reg extent){}
    private record WaitRemoval(Reg row,Reg count){}
    private record WaitRegistration(Reg row,Reg count,Reg mutexId,Reg mutexGeneration,Reg requested){}
    private record Ranges(Reg base,Reg capacity,Reg head,Reg used){}
    private record PermitMatch(Reg whole,Reg partial,Reg nextHead,Reg nextUsed,Reg remaining){}
    @FunctionalInterface private interface ClockStream{void emit(java.util.function.Consumer<Reg> accept,Label unavailable);}
    private R8NativeSyncLowering(){}

    private static final class Geometry{static final Map<String,Object> VALUE=Json.object(Json.object(Json.parse(R8Product.current().asset(GEOMETRY))).get("correction"));}
    private static Map<String,Object> geometry(){return Geometry.VALUE;}
    private static Map<String,Object> layout(String name){return Json.object(Json.object(geometry().get("records")).get(name));}
    private static long integer(Object value){return Long.parseLong(value.toString());}
    private static long offset(String record,String name){return integer(Json.object(layout(record).get("fields")).get(name));}
    private static long bytes(String name){return integer(layout(name).get("stride_bytes"));}
    private static long code(String kind,String name){return integer(Json.object(Json.object(geometry().get("enums")).get(kind)).get(name));}
    static long outcomeCode(Outcome actual){return code("OUTCOME",actual.name());}
    private static Reg read(R8WordBuilder b,Reg object,String name){return loadWord(b,object,offset(STATE,name));}
    private static void write(R8WordBuilder b,Reg object,String field,Reg value){b.storeWord(object,offset(STATE,field),value);}
    private static Reg waiterField(R8WordBuilder b,Reg row,String name){return loadWord(b,row,offset(WAITER,name));}
    private static void waiterWrite(R8WordBuilder b,Reg row,String name,Reg value){b.storeWord(row,offset(WAITER,name),value);}
    private static void same(Object expected,Object actual,String label){if(!Objects.equals(expected,actual))throw invalid(label+" differs");}
    private static Reg boolOr(R8WordBuilder b,Reg a,Reg c){return binary(b,"OR",a,c);}
    private static Reg min(R8WordBuilder b,Reg a,Reg c){Reg result=b.fresh("sync-deadline");b.move(result,c);Label done=b.label("sync-min-deadline");b.branchZero(ult(b,a,c),done);b.move(result,a);b.mark(done);return result;}
    private static void validate(R8WordBuilder b,Admission a,ObjectBinding ref,Kind kind,Label unknown){
        Reg state=ref.record();pointer(b,state,8,unknown);checkedAdd(b,state,b.literal(bytes(STATE)),unknown);
        for(Reg nonzero:List.of(ref.realmId(),ref.realmGeneration(),ref.resourceId(),ref.resourceGeneration(),ref.reservation(),a.actor(),a.actorGeneration(),a.realm(),a.occurrence()))nonzero(b,nonzero,unknown);
        equal(b,read(b,state,"realm_id"),ref.realmId(),unknown);equal(b,read(b,state,"realm_generation"),ref.realmGeneration(),unknown);
        equal(b,read(b,state,"resource_id"),ref.resourceId(),unknown);equal(b,read(b,state,"resource_generation"),ref.resourceGeneration(),unknown);
        constant(b,read(b,state,"kind"),code("KIND",kind.name()),unknown);atMost(b,ref.exclusive(),b.literal(1),unknown);
        Reg owner=read(b,state,"owner_actor"),generation=read(b,state,"owner_generation");equal(b,eq(b,owner,b.literal(0)),eq(b,generation,b.literal(0)),unknown);
        Reg release=read(b,state,"release_event"),clock=read(b,state,"release_clock");equal(b,eq(b,release,b.literal(0)),eq(b,clock,b.literal(0)),unknown);
    }
    private static Reg currentOwner(R8WordBuilder b,Admission a,Reg state){return and(b,eq(b,read(b,state,"owner_actor"),a.actor()),eq(b,read(b,state,"owner_generation"),a.actorGeneration()));}
    private static void live(R8WordBuilder b,Reg state,Label closed,Label unknown){Reg actual=read(b,state,"lifecycle");Label valid=b.label("sync-live");b.branchZero(eq(b,actual,b.literal(code("LIFECYCLE","LIVE"))),closed);b.jump(valid);b.mark(valid);}
    private static Queue queue(R8WordBuilder b,Reg state,Label unknown){Reg base=read(b,state,"waiter_base"),cap=read(b,state,"waiter_capacity"),extent=read(b,state,"waiter_extent");nonzero(b,cap,unknown);pointer(b,base,8,unknown);equal(b,extent,checkedMultiply(b,cap,bytes(WAITER),unknown),unknown);checkedAdd(b,base,extent,unknown);nonzero(b,read(b,state,"waiter_charge"),unknown);atMost(b,read(b,state,"waiter_count"),cap,unknown);return new Queue(base,cap,extent);}
    private static Reg row(R8WordBuilder b,Queue queue,Reg index,Label unknown){require(b,ult(b,index,queue.capacity()),unknown);return checkedAdd(b,queue.base(),checkedMultiply(b,index,bytes(WAITER),unknown),unknown);}
    private static WaitRegistration prepareWaiter(R8WordBuilder b,Admission a,Reg state,Reg mutexId,Reg mutexGen,Reg requested,Label unknown){
        WaiterBinding w=Objects.requireNonNull(a.waiter(),"Actual pre-reserved waiter required");for(Reg value:List.of(w.id(),w.generation(),w.reservation()))nonzero(b,value,unknown);
        Queue q=queue(b,state,unknown);Reg row=row(b,q,w.index(),unknown);constant(b,waiterField(b,row,"state"),code("WAITER","EMPTY"),unknown);
        Reg next=checkedAdd(b,read(b,state,"waiter_count"),b.literal(1),unknown);atMost(b,next,q.capacity(),unknown);return new WaitRegistration(row,next,mutexId,mutexGen,requested);
    }
    private static Reg applyWaiter(R8WordBuilder b,Admission a,Reg state,WaitRegistration prepared){
        WaiterBinding w=a.waiter();Reg row=prepared.row();waiterWrite(b,row,"waiter_id",w.id());waiterWrite(b,row,"waiter_generation",w.generation());waiterWrite(b,row,"actor_id",a.actor());waiterWrite(b,row,"actor_generation",a.actorGeneration());
        waiterWrite(b,row,"resource_id",read(b,state,"resource_id"));waiterWrite(b,row,"resource_generation",read(b,state,"resource_generation"));waiterWrite(b,row,"associated_mutex_id",prepared.mutexId());waiterWrite(b,row,"associated_mutex_generation",prepared.mutexGeneration());waiterWrite(b,row,"requested_count",prepared.requested());
        waiterWrite(b,row,"state",b.literal(code("WAITER","WAITING")));write(b,state,"waiter_count",prepared.count());return row;
    }
    private static Reg reserveWaiter(R8WordBuilder b,Admission a,Reg state,Reg mutexId,Reg mutexGen,Reg requested,Label unknown){return applyWaiter(b,a,state,prepareWaiter(b,a,state,mutexId,mutexGen,requested,unknown));}
    private static Reg waiterStatus(R8WordBuilder b,Admission a,Reg state,Reg row,Label unknown){
        WaiterBinding w=a.waiter();equal(b,waiterField(b,row,"waiter_id"),w.id(),unknown);equal(b,waiterField(b,row,"waiter_generation"),w.generation(),unknown);
        equal(b,waiterField(b,row,"actor_id"),a.actor(),unknown);equal(b,waiterField(b,row,"actor_generation"),a.actorGeneration(),unknown);
        equal(b,waiterField(b,row,"resource_id"),read(b,state,"resource_id"),unknown);equal(b,waiterField(b,row,"resource_generation"),read(b,state,"resource_generation"),unknown);
        Reg status=waiterField(b,row,"state");require(b,boolOr(b,eq(b,status,b.literal(code("WAITER","WAITING"))),eq(b,status,b.literal(code("WAITER","SELECTED")))),unknown);return status;
    }
    private static WaitRemoval prepareRemoval(R8WordBuilder b,Admission a,Reg state,Reg row,Label unknown){Reg count=b.fresh("sync-waiter-remaining");b.literal(count,0);Label done=b.label("sync-no-waiter-to-remove");b.branchZero(row,done);waiterStatus(b,a,state,row,unknown);b.move(count,checkedSubtract(b,read(b,state,"waiter_count"),b.literal(1),unknown));b.mark(done);return new WaitRemoval(row,count);}
    private static void applyRemoval(R8WordBuilder b,Reg state,WaitRemoval removal){Reg row=removal.row();Label done=b.label("sync-waiter-removed");b.branchZero(row,done);
        for(String field:List.of("waiter_id","waiter_generation","actor_id","actor_generation","resource_id","resource_generation","associated_mutex_id","associated_mutex_generation","requested_count"))waiterWrite(b,row,field,b.literal(0));waiterWrite(b,row,"state",b.literal(code("WAITER","EMPTY")));write(b,state,"waiter_count",removal.count());b.mark(done);}
    private static void unregister(R8WordBuilder b,Admission a,Reg state,Reg row,Label unknown){applyRemoval(b,state,prepareRemoval(b,a,state,row,unknown));}
    private static Reg expired(R8WordBuilder b,Runtime runtime,Admission a,boolean user,Label guardExpired,Label unknown){
        Sample sample=runtime.monotonic(b,a);constant(b,sample.status(),0,unknown);equal(b,sample.origin(),a.deadline().origin(),unknown);nonzero(b,sample.origin(),unknown);
        require(b,ult(b,sample.nanoseconds(),a.deadline().guardEnd()),guardExpired);
        atMost(b,a.deadline().immediate(),b.literal(1),unknown);
        if(!user)return b.literal(0);return boolOr(b,a.deadline().immediate(),not(b,ult(b,sample.nanoseconds(),a.deadline().userEnd())));
    }
    private static Reg waitGate(R8WordBuilder b,Runtime runtime,Admission a,boolean user,Label unknown){
        Reg end=user?min(b,a.deadline().userEnd(),a.deadline().guardEnd()):a.deadline().guardEnd();WaitReturn actual=runtime.waitUntil(b,a,end);atMost(b,actual.status(),b.literal(1),unknown);return actual.actualSpuriousObservation();
    }
    private static PreparedEvent prepare(R8WordBuilder b,Runtime runtime,Admission a,Request request,String transition,List<ClockSource> sources,Label unavailable){return prepare(b,runtime,a,request,transition,sources,b.literal(0),unavailable);}
    private static PreparedEvent prepare(R8WordBuilder b,Runtime runtime,Admission a,Request request,String transition,List<ClockSource> sources,Reg actualCause,Label unavailable){return prepare(b,runtime,a,request,transition,sources,actualCause,(sink,failed)->{},unavailable);}
    private static PreparedEvent prepare(R8WordBuilder b,Runtime runtime,Admission a,Request request,String transition,List<ClockSource> sources,Reg actualCause,ClockStream dynamic,Label unavailable){
        EventReservation reserved=runtime.reserveEvent(b,a,transition,unavailable);nonzero(b,reserved.observation(),unavailable);Reg directory=directory(b,request.context(),unavailable),gate=directoryLock(b,directory);acquire(b,gate);
        Label failed=b.label("sync-observation-preflight-failed"),ready=b.label("sync-observation-staged");
        for(ClockSource source:sources)equal(b,eq(b,source.event(),b.literal(0)),eq(b,source.clock(),b.literal(0)),failed);
        var clock=R8NativeClockLowering.prepare(b,directory,reserved.clock(),a.actor(),a.actorGeneration(),reserved.nextTick(),merge->{for(ClockSource source:sources)merge.accept(source.clock());dynamic.emit(merge,failed);},failed);
        PreparedObservation observation=runtime.prepareObservation(b,a,transition,reserved,sources,clock,actualCause,failed);Objects.requireNonNull(observation,"Actual prepared synchronized event required");b.jump(ready);
        b.mark(failed);release(b,gate);b.jump(unavailable);b.mark(ready);return new PreparedEvent(gate,clock,observation,reserved.observation());
    }
    private static void commit(R8WordBuilder b,Runtime runtime,PreparedEvent event){R8NativeClockLowering.commit(b,event.clock());runtime.commitObservation(b,event.observation());release(b,event.directoryGate());}
    private static ClockSource prior(R8WordBuilder b,Reg state){return new ClockSource(read(b,state,"release_event"),read(b,state,"release_clock"));}
    private static void setOwner(R8WordBuilder b,Admission a,Reg state){write(b,state,"owner_actor",a.actor());write(b,state,"owner_generation",a.actorGeneration());}
    private static void clearOwner(R8WordBuilder b,Reg state){write(b,state,"owner_actor",b.literal(0));write(b,state,"owner_generation",b.literal(0));}
    private static void publishRelease(R8WordBuilder b,Reg state,PreparedEvent event){write(b,state,"release_event",event.clock().eventId());write(b,state,"release_clock",event.clock().clockId());}

    private static final class Flow {
        final R8WordBuilder b;final Runtime runtime;final Request request;final Reg status,outcome,event;final Label denied,preUnknown,heldUnknown,postUnknown,done;Admission admission;
        Flow(R8WordBuilder b,Runtime runtime,Request request,String service){this.b=b;this.runtime=runtime;this.request=request;BoundProvider actual=Objects.requireNonNull(runtime.provider(),"Actual bound DI15 monitor provider required");same(service,actual.recipe.serviceId(),"Actual sync service route");if(actual.recipe.target()!=b.target())throw invalid("Native sync machine target differs");status=b.fresh("sync-status");outcome=b.fresh("sync-outcome");event=b.fresh("sync-event");denied=b.label("sync-prestart-denied");preUnknown=b.label("sync-prestart-unknown");heldUnknown=b.label("sync-held-unknown");postUnknown=b.label("sync-gate-unknown");done=b.label("sync-result");}
        void enter(Kind kind){Objects.requireNonNull(request.resourceHandle(),"Actual synchronization capability required");admission=runtime.admit(b,request,kind,denied,preUnknown);Objects.requireNonNull(admission);equal(b,admission.actor(),request.actor(),preUnknown);equal(b,admission.actorGeneration(),request.actorGeneration(),preUnknown);nonzero(b,admission.occurrence(),preUnknown);pointer(b,admission.object().record(),8,preUnknown);Reg gate=runtime.lock(b,admission);Label held=b.label("sync-gate-held");b.branchZero(gate,held);b.branchZero(eq(b,gate,b.literal(1)),postUnknown);b.jump(denied);b.mark(held);validate(b,admission,admission.object(),kind,heldUnknown);}
        void reacquire(){Reg actual=runtime.lock(b,admission);constant(b,actual,0,postUnknown);}
        void release(){constant(b,runtime.unlock(b,admission),0,postUnknown);}
        void known(Outcome actual,Reg actualEvent){nonzero(b,actualEvent,heldUnknown);release();result(0,actual,actualEvent);}
        void reject(Outcome actual){Reg obs=runtime.observedRejection(b,admission,actual);known(actual,obs);}
        void blockedWhileHeld(){blockedWhileHeld(null);}
        void blockedWhileHeld(Reg committedEvent){
            release();InterruptedSettlement actual=Objects.requireNonNull(runtime.guardStoppedAfterWait(b,admission,committedEvent==null?b.literal(0):committedEvent));nonzero(b,actual.observation(),postUnknown);
            Reg allowed=boolOr(b,eq(b,actual.status(),b.literal(2)),eq(b,actual.status(),b.literal(4)));
            if(committedEvent==null)allowed=boolOr(b,allowed,eq(b,actual.status(),b.literal(3)));
            require(b,allowed,postUnknown);b.move(status,actual.status());b.literal(outcome,0);b.move(event,actual.observation());b.jump(done);
        }
        void result(int code,Outcome actual,Reg observation){b.literal(status,code);b.literal(outcome,actual==null?0:code("OUTCOME",actual.name()));b.move(event,observation);b.jump(done);}
        Result close(){b.mark(heldUnknown);runtime.unlock(b,admission);b.jump(postUnknown);b.mark(postUnknown);result(2,null,runtime.unknown(b,admission));b.mark(denied);result(3,null,runtime.prestartFailure(b,request,false));b.mark(preUnknown);result(2,null,runtime.prestartFailure(b,request,true));b.mark(done);return new Result(status,outcome,event);}
    }

    static boolean supportsService(String serviceId){return serviceId!=null&&Set.of("mutex.create","mutex.lock","mutex.unlock","mutex.destroy","condition.create","condition.wait","condition.notify_one","condition.notify_all","sync.condition.destroy","sync.once.create","once.run","sync.once.destroy","semaphore.create","semaphore.acquire","semaphore.release","sync.semaphore.destroy").contains(serviceId);}
    static Result emit(R8WordBuilder b,Runtime runtime,Request request,String serviceId,R8NativeManagedLowering.Environment environment,R8NativeProtectedCalls calls,String sourceSite){
        if(!supportsService(serviceId))throw invalid("No exact selected native synchronization transition: "+serviceId);
        return switch(serviceId){case "mutex.lock"->mutexLock(b,runtime,request);case "mutex.unlock"->mutexUnlock(b,runtime,request);case "condition.wait"->conditionWait(b,runtime,request);case "condition.notify_one"->conditionNotify(b,runtime,request,false);case "condition.notify_all"->conditionNotify(b,runtime,request,true);case "once.run"->onceRun(b,runtime,request,environment,calls,sourceSite);case "semaphore.acquire"->semaphoreAcquire(b,runtime,request);case "semaphore.release"->semaphoreRelease(b,runtime,request);case "mutex.destroy"->destroy(b,runtime,request,Kind.MUTEX);case "sync.condition.destroy"->destroy(b,runtime,request,Kind.CONDITION);case "sync.once.destroy"->destroy(b,runtime,request,Kind.ONCE);case "sync.semaphore.destroy"->destroy(b,runtime,request,Kind.SEMAPHORE);case "mutex.create"->creationResult(create(b,runtime,request,Kind.MUTEX));case "condition.create"->creationResult(create(b,runtime,request,Kind.CONDITION));case "sync.once.create"->creationResult(create(b,runtime,request,Kind.ONCE));case "semaphore.create"->creationResult(create(b,runtime,request,Kind.SEMAPHORE));default->throw invalid("Unregistered native synchronization transition");};
    }
    private static Result creationResult(CreateResult created){Result result=created.result();return new Result(result.status(),result.outcome(),result.eventId(),created.capability());}

    private record InitializerInvocation(InitializerResult result,Reg claim){}
    private record FunctionIdentity(Reg code,Reg generation){}
    private static FunctionIdentity initializerIdentity(R8WordBuilder b,Request request,R8NativeManagedLowering.Environment environment,Label invalid){
        var slots=request.sourceOperands().stream().filter(s->s.type().kind()==R8TypedCore.TypeKind.FUNCTION_REF&&s.registers().equals(List.of(request.initializer()))).toList();
        if(slots.size()!=1||!environment.context().equals(request.context()))throw invalid("Exact protected once initializer operand unavailable");
        Reg root=directory(b,request.context(),invalid),gate=directoryLock(b,root);Label bad=b.label("once-initializer-descriptor-invalid"),ready=b.label("once-initializer-descriptor-ready");
        acquire(b,gate);Reg descriptor=valueDescriptor(b,root,request.initializer(),"function_ref",environment.index(b,slots.get(0).type()),bad);
        Reg payload=fixedPayload(b,root,descriptor,"FUNCTION_REF_PAYLOAD",bad),code=field(b,payload,"FunctionRefPayload","code_identity"),generation=field(b,payload,"FunctionRefPayload","module_generation");nonzero(b,code,bad);nonzero(b,generation,bad);
        release(b,gate);b.jump(ready);b.mark(bad);release(b,gate);b.jump(invalid);b.mark(ready);return new FunctionIdentity(code,generation);
    }
    private static InitializerInvocation invokeRegisteredInitializer(R8WordBuilder b,Flow f,R8NativeManagedLowering.Environment environment,R8NativeProtectedCalls calls,String sourceSite,Reg state,Reg waiter,Label check){
        Runtime runtime=f.runtime;Request request=f.request;Admission admission=f.admission;
        InitializerPopulation population=Objects.requireNonNull(runtime.initializerPopulation(b,request,admission,f.denied,f.postUnknown));nonzero(b,population.evidence(),f.postUnknown);
        FunctionIdentity identity=initializerIdentity(b,request,environment,f.postUnknown);Reg count=b.literal(0);List<Reg> matches=new ArrayList<>();
        Set<ContentRef> unique=new HashSet<>();
        for(InitializerCandidate candidate:population.candidates()){
            if(!unique.add(candidate.call().ref())||!candidate.call().authority().siteId().equals(sourceSite))throw invalid("Actual once callback caller population differs");
            calls.verifyRegisteredCallback(candidate.call(),"ONCE_CALLBACK");var function=candidate.call().entry().function();var signature=function.signature();
            if(!signature.parameters().isEmpty()||signature.resultType()!=null&&!signature.resultType().isVoid())throw invalid("Once initializer requires exact no-argument void signature");
            var initializer=request.sourceOperands().stream().filter(s->s.registers().equals(List.of(request.initializer()))&&s.type().kind()==R8TypedCore.TypeKind.FUNCTION_REF).findFirst().orElseThrow(()->invalid("Exact initializer function reference missing"));
            if(!signature.id().equals(initializer.type().field("signature"))||!signature.abi().equals(initializer.type().field("abi")))throw invalid("Actual initializer signature differs from admitted reference");
            Reg match=and(b,eq(b,identity.code(),candidate.codeIdentity()),eq(b,identity.generation(),candidate.moduleGeneration()));matches.add(match);b.move(count,checkedAdd(b,count,match,f.postUnknown));
        }
        constant(b,count,1,f.denied);Reg actualState=b.fresh("once-actual-initializer-state"),actualObservation=b.fresh("once-actual-initializer-observation"),actualClaim=b.fresh("once-actual-claim");
        Label returned=b.label("once-registered-initializer-returned");List<Label> selected=new ArrayList<>();
        for(Reg match:matches){Label label=b.label("once-selected-initializer");selected.add(label);b.branchZero(not(b,match),label);}b.jump(f.denied);
        for(int i=0;i<selected.size();i++){b.mark(selected.get(i));invokeSelectedInitializer(b,f,environment,calls,population.candidates().get(i),state,waiter,check,actualState,actualObservation,actualClaim,returned);}
        b.mark(returned);return new InitializerInvocation(new InitializerResult(actualState,actualObservation),actualClaim);
    }
    private static void invokeSelectedInitializer(R8WordBuilder b,Flow f,R8NativeManagedLowering.Environment environment,R8NativeProtectedCalls calls,InitializerCandidate candidate,
                                                  Reg state,Reg waiter,Label check,Reg actualState,Reg actualObservation,Reg actualClaim,Label returned){
        Runtime runtime=f.runtime;Request request=f.request;Admission admission=f.admission;var function=candidate.call().entry();
        InitializerPrepared prepared=Objects.requireNonNull(runtime.reserveInitializer(b,request,admission,candidate,f.denied,f.postUnknown));
        var root=calls.root(b,request.context().context(),f.postUnknown);equal(b,root.actor(),admission.actor(),f.postUnknown);equal(b,root.actorGeneration(),admission.actorGeneration(),f.postUnknown);
        var reservation=calls.reserveCallback(b,request.context(),root,candidate.call(),prepared.frames(),prepared.ticket(),prepared.planAddress(),
                R8NativePrivateReceipts.SourceKind.ADMITTED_CALLBACK,prepared.sourceObservation(),candidate.owner(),List.of(),f.postUnknown);
        Label cancel=b.label("once-unstarted-callback-cancel"),unknownLocked=b.label("once-initializer-locked-unresolved"),unknown=b.label("once-initializer-held");
        f.reacquire();validate(b,admission,admission.object(),Kind.ONCE,unknownLocked);
        Reg canClaim=and(b,eq(b,read(b,state,"lifecycle"),b.literal(code("LIFECYCLE","LIVE"))),eq(b,read(b,state,"once_state"),b.literal(code("ONCE","UNINITIALIZED"))));
        b.branchZero(canClaim,cancel);expired(b,runtime,admission,false,cancel,unknownLocked);
        FunctionIdentity current=initializerIdentity(b,request,environment,unknownLocked);equal(b,current.code(),candidate.codeIdentity(),unknownLocked);equal(b,current.generation(),candidate.moduleGeneration(),unknownLocked);
        calls.verifyCallbackOwner(b,request.context(),candidate.call(),candidate.owner(),current.code(),current.generation(),unknownLocked);
        constant(b,read(b,state,"owner_actor"),0,unknownLocked);constant(b,read(b,state,"once_claim_event"),0,unknownLocked);constant(b,read(b,state,"once_terminal_event"),0,unknownLocked);constant(b,read(b,state,"once_terminal_clock"),0,unknownLocked);
        WaitRemoval removal=prepareRemoval(b,admission,state,waiter,unknownLocked);PreparedEvent begin=prepare(b,runtime,admission,request,"ONCE_CLAIM",List.of(),unknownLocked);
        applyRemoval(b,state,removal);write(b,state,"once_state",b.literal(code("ONCE","RUNNING")));setOwner(b,admission,state);write(b,state,"once_claim_event",begin.clock().eventId());
        commit(b,runtime,begin);runtime.releaseWaiter(b,admission);f.release();
        Reg claim=begin.clock().eventId();runtime.verifyInitializerClaim(b,request,admission,prepared,claim,unknown);
        calls.emptyArguments(b,request.context(),reservation,unknown);var frames=reservation.frames();R8NativeValueFrame.storeFrame(b,function.graph(),frames.arguments(),List.of(),unknown);
        calls.argumentPacketReady(b,request.context(),reservation,List.of(),function.graph(),unknown);calls.invocationIntent(b,request.context(),reservation,unknown);
        Reg status=R8NativePrivateCalls.emit(b,calls.adapterTarget(b,candidate.call(),candidate.target(),unknown),
            new R8NativePrivateCalls.Pointers(reservation.context().context(),reservation.context().plan(),frames.arguments().base(),frames.result().base()),()->b.label("once-private-call-fixup").labelId());
        Label normal=b.label("once-private-return"),trap=b.label("once-private-trap"),refusal=b.label("once-private-refused"),uncertain=b.label("once-private-unknown");
        R8NativePrivateCalls.dispatchStatus(b,status,new R8NativePrivateCalls.StatusEdges(normal,trap,uncertain,refusal));
        b.mark(trap);calls.beginFailedReturn(b,request.context(),reservation,status,1,unknown);observeInitializer(b,f,calls,prepared,reservation,claim,status,1,null,null,null,actualState,actualObservation,actualClaim,returned,unknown);
        b.mark(refusal);calls.beginFailedReturn(b,request.context(),reservation,status,3,unknown);observeInitializer(b,f,calls,prepared,reservation,claim,status,3,null,null,null,actualState,actualObservation,actualClaim,returned,unknown);
        b.mark(uncertain);calls.beginFailedReturn(b,request.context(),reservation,status,2,unknown);observeInitializer(b,f,calls,prepared,reservation,claim,status,2,null,null,null,actualState,actualObservation,actualClaim,returned,unknown);
        b.mark(normal);calls.claimReturned(b,request.context(),reservation,status,0,unknown);
        var result=R8NativeValueFrame.bindFrame(b,function.result(),frames.result().base(),frames.instance(),frames.result().frameSpace(),frames.result().bitmapSpace(),unknown);equal(b,result.bitmap(),frames.result().bitmap(),unknown);R8NativeValueFrame.disjoint(b,frames.arguments(),result,unknown);
        var packet=R8NativeValueFrame.readPacketHeader(b,result,unknown);calls.verifyClaimedPacket(b,reservation,packet.origin(),unknown);
        for(var choice:function.result().packet().choices()){
            Label next=b.label("once-other-return-packet");b.branchZero(and(b,eq(b,packet.kind(),b.literal(choice.code())),eq(b,packet.typeIndex(),b.literal(choice.typeIndex()))),next);
            var payload=R8NativeValueFrame.loadPacketChoice(b,function.graph(),result,packet,choice,unknown);
            if(!choice.exception()&&payload!=null)throw invalid("Once initializer normal result must be void");
            observeInitializer(b,f,calls,prepared,reservation,claim,status,0,choice,packet,payload,actualState,actualObservation,actualClaim,returned,unknown);b.mark(next);
        }
        b.jump(unknown);b.mark(cancel);f.release();calls.beginAdapterUnstarted(b,request.context(),reservation,unknown);Reg unused=runtime.cancelInitializer(b,request,admission,prepared,unknown);nonzero(b,unused,unknown);
        calls.settleAdapterUnstarted(b,request.context(),reservation,unused,unknown);f.reacquire();b.jump(check);
        b.mark(unknownLocked);f.release();b.jump(unknown);b.mark(unknown);calls.holdAdapter(b,request.context(),reservation,f.postUnknown);b.jump(f.postUnknown);
    }
    private static void observeInitializer(R8WordBuilder b,Flow f,R8NativeProtectedCalls calls,InitializerPrepared prepared,R8NativeProtectedCalls.Reservation reservation,
                                           Reg claim,Reg physicalStatus,int classification,R8NativeHelperPlans.PacketChoice choice,R8NativeValueFrame.PacketHeader packet,
                                           R8NativeValueLowering.Slot payload,Reg actualState,Reg actualObservation,Reg actualClaim,Label returned,Label unknown){
        InitializerResult observed=Objects.requireNonNull(f.runtime.observeInitializer(b,f.admission,prepared,claim,physicalStatus,choice,packet,payload,unknown));nonzero(b,observed.completionObservation(),unknown);
        int state=classification==2?3:classification!=0||choice.exception()?2:1;constant(b,observed.state(),state,unknown);
        if(classification==0)calls.settleReturned(b,f.request.context(),reservation,observed.completionObservation(),unknown);
        else if(classification!=2)calls.failedReturn(b,f.request.context(),reservation,observed.completionObservation(),classification,unknown);
        b.move(actualState,observed.state());b.move(actualObservation,observed.completionObservation());b.move(actualClaim,claim);b.jump(returned);
    }

    /** Nonrecursive ownership, finite exact monotonic predicate loop, observed release/acquire clock. */
    static Result mutexLock(R8WordBuilder b,Runtime runtime,Request request){
        Flow f=new Flow(b,runtime,request,"mutex.lock");f.enter(Kind.MUTEX);Admission a=f.admission;Reg state=a.object().record(),waiter=b.fresh("mutex-waiter");b.literal(waiter,0);
        Label check=b.label("mutex-check"),closed=b.label("mutex-closed"),recursive=b.label("mutex-recursive"),available=b.label("mutex-available"),timeout=b.label("mutex-timeout"),guard=b.label("mutex-guard-expired"),register=b.label("mutex-register"),park=b.label("mutex-park"),claim=b.label("mutex-claim");
        b.mark(check);live(b,state,closed,f.heldUnknown);b.branchZero(currentOwner(b,a,state),available);b.jump(recursive);
        b.mark(available);Reg expired=expired(b,runtime,a,true,guard,f.heldUnknown);Label first=b.label("mutex-first-attempt"),occupied=b.label("mutex-occupied");b.branchZero(waiter,first);b.branchZero(expired,first);b.jump(timeout);
        b.mark(first);b.branchZero(read(b,state,"owner_actor"),claim);b.jump(occupied);
        b.mark(occupied);b.branchZero(expired,register);b.jump(timeout);
        b.mark(register);b.branchZero(waiter,park);waiterStatus(b,a,state,waiter,f.heldUnknown);Label sleeping=b.label("mutex-sleep");b.jump(sleeping);
        b.mark(park);b.move(waiter,reserveWaiter(b,a,state,b.literal(0),b.literal(0),b.literal(0),f.heldUnknown));b.mark(sleeping);waitGate(b,runtime,a,true,f.postUnknown);b.jump(check);
        b.mark(claim);WaitRemoval acquiredRemoval=prepareRemoval(b,a,state,waiter,f.heldUnknown);PreparedEvent event=prepare(b,runtime,a,request,"MUTEX_ACQUIRE",List.of(prior(b,state)),f.heldUnknown);applyRemoval(b,state,acquiredRemoval);setOwner(b,a,state);commit(b,runtime,event);runtime.releaseWaiter(b,a);f.known(Outcome.ACQUIRED,event.clock().eventId());
        b.mark(timeout);WaitRemoval timeoutRemoval=prepareRemoval(b,a,state,waiter,f.heldUnknown);PreparedEvent elapsed=prepare(b,runtime,a,request,"MUTEX_TIMEOUT",List.of(),f.heldUnknown);applyRemoval(b,state,timeoutRemoval);commit(b,runtime,elapsed);runtime.releaseWaiter(b,a);f.known(Outcome.TIMEOUT,elapsed.clock().eventId());
        b.mark(recursive);unregister(b,a,state,waiter,f.heldUnknown);runtime.releaseWaiter(b,a);f.reject(Outcome.RECURSIVE_LOCK);
        b.mark(closed);constant(b,read(b,state,"lifecycle"),code("LIFECYCLE","RETIRED"),f.heldUnknown);unregister(b,a,state,waiter,f.heldUnknown);runtime.releaseWaiter(b,a);f.reject(Outcome.CLOSED);
        b.mark(guard);unregister(b,a,state,waiter,f.heldUnknown);runtime.releaseWaiter(b,a);f.blockedWhileHeld();return f.close();
    }

    static Result mutexUnlock(R8WordBuilder b,Runtime runtime,Request request){
        Flow f=new Flow(b,runtime,request,"mutex.unlock");f.enter(Kind.MUTEX);Admission a=f.admission;Reg state=a.object().record();Label closed=b.label("mutex-unlock-closed"),notOwner=b.label("mutex-unlock-nonowner"),guard=b.label("mutex-unlock-guard");
        live(b,state,closed,f.heldUnknown);require(b,currentOwner(b,a,state),notOwner);expired(b,runtime,a,false,guard,f.heldUnknown);
        PreparedEvent event=prepare(b,runtime,a,request,"MUTEX_RELEASE",List.of(),f.heldUnknown);clearOwner(b,state);publishRelease(b,state,event);commit(b,runtime,event);
        constant(b,runtime.broadcast(b,a),0,f.heldUnknown);f.known(Outcome.RETURNED,event.clock().eventId());
        b.mark(notOwner);f.reject(Outcome.NON_OWNER);b.mark(closed);constant(b,read(b,state,"lifecycle"),code("LIFECYCLE","RETIRED"),f.heldUnknown);f.reject(Outcome.CLOSED);b.mark(guard);f.blockedWhileHeld();return f.close();
    }

    /** Exact consuming capability and logical quiescence; never destroys the common native gate. */
    static Result destroy(R8WordBuilder b,Runtime runtime,Request request,Kind kind){
        String service=switch(kind){case MUTEX->"mutex.destroy";case CONDITION->"sync.condition.destroy";case ONCE->"sync.once.destroy";case SEMAPHORE->"sync.semaphore.destroy";};
        Flow f=new Flow(b,runtime,request,service);f.enter(kind);Admission a=f.admission;Reg state=a.object().record();Label closed=b.label("sync-destroy-closed"),busy=b.label("sync-destroy-busy"),guard=b.label("sync-destroy-guard");
        live(b,state,closed,f.heldUnknown);constant(b,a.object().exclusive(),1,busy);constant(b,read(b,state,"owner_actor"),0,busy);constant(b,read(b,state,"waiter_count"),0,busy);constant(b,read(b,state,"borrower_count"),0,busy);
        if(kind==Kind.ONCE){Reg once=read(b,state,"once_state");require(b,boolOr(b,eq(b,once,b.literal(code("ONCE","UNINITIALIZED"))),boolOr(b,eq(b,once,b.literal(code("ONCE","DONE"))),eq(b,once,b.literal(code("ONCE","FAILED"))))),busy);}
        Queue q=queue(b,state,f.heldUnknown);Reg i=b.fresh("sync-destroy-index");b.literal(i,0);Label scan=b.label("sync-destroy-queue-scan"),quiescent=b.label("sync-destroy-quiescent");b.mark(scan);b.branchZero(ult(b,i,q.capacity()),quiescent);constant(b,waiterField(b,row(b,q,i,f.heldUnknown),"state"),code("WAITER","EMPTY"),f.heldUnknown);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(quiescent);
        if(kind==Kind.SEMAPHORE)validateRanges(b,state,ranges(b,state,f.heldUnknown),f.heldUnknown);expired(b,runtime,a,false,guard,f.heldUnknown);Reg retirement=runtime.prepareRetirement(b,a,a.object(),f.heldUnknown);nonzero(b,retirement,f.heldUnknown);PreparedEvent event=prepare(b,runtime,a,request,"SYNC_RETIRE",List.of(),f.heldUnknown);
        write(b,state,"lifecycle",b.literal(code("LIFECYCLE","RETIRED")));runtime.commitRetirement(b,a,a.object(),retirement,event.clock().eventId());commit(b,runtime,event);f.release();runtime.releaseRetiredBacking(b,a,a.object(),retirement);f.result(0,Outcome.RETURNED,event.clock().eventId());
        b.mark(busy);f.reject(Outcome.BUSY);b.mark(closed);constant(b,read(b,state,"lifecycle"),code("LIFECYCLE","RETIRED"),f.heldUnknown);f.reject(Outcome.CLOSED);b.mark(guard);f.blockedWhileHeld();return f.close();
    }

    /** One actual initializer in the admitted actor outside the common monitor; no retry and no success on unknown. */
    static Result onceRun(R8WordBuilder b,Runtime runtime,Request request,R8NativeManagedLowering.Environment environment,R8NativeProtectedCalls calls,String sourceSite){
        if(request.initializer()==null)throw invalid("Actual approved typed once initializer required");Flow f=new Flow(b,runtime,request,"once.run");f.enter(Kind.ONCE);Admission a=f.admission;Reg state=a.object().record(),waiter=b.fresh("once-waiter");b.literal(waiter,0);
        Label check=b.label("once-check"),closed=b.label("once-closed"),running=b.label("once-running"),notRunning=b.label("once-not-running"),claim=b.label("once-claim"),published=b.label("once-published"),knownFailed=b.label("once-failed"),reentrant=b.label("once-reentrant"),guard=b.label("once-guard"),register=b.label("once-register"),park=b.label("once-park");
        b.mark(check);live(b,state,closed,f.heldUnknown);Reg once=read(b,state,"once_state");b.branchZero(eq(b,once,b.literal(code("ONCE","RUNNING"))),notRunning);b.jump(running);
        b.mark(notRunning);b.branchZero(eq(b,once,b.literal(code("ONCE","UNINITIALIZED"))),published);b.jump(claim);
        b.mark(published);Label failedOrUnknown=b.label("once-failed-or-unknown");b.branchZero(eq(b,once,b.literal(code("ONCE","DONE"))),failedOrUnknown);
        expired(b,runtime,a,false,guard,f.heldUnknown);Reg publishedEvent=read(b,state,"once_terminal_event"),publishedClock=read(b,state,"once_terminal_clock");nonzero(b,publishedEvent,f.heldUnknown);nonzero(b,publishedClock,f.heldUnknown);WaitRemoval observedRemoval=prepareRemoval(b,a,state,waiter,f.heldUnknown);PreparedEvent observed=prepare(b,runtime,a,request,"ONCE_OBSERVE",List.of(new ClockSource(publishedEvent,publishedClock)),f.heldUnknown);applyRemoval(b,state,observedRemoval);commit(b,runtime,observed);runtime.releaseWaiter(b,a);f.known(Outcome.ALREADY_INITIALIZED,observed.clock().eventId());
        b.mark(failedOrUnknown);b.branchZero(eq(b,once,b.literal(code("ONCE","FAILED"))),f.heldUnknown);b.jump(knownFailed);
        b.mark(knownFailed);unregister(b,a,state,waiter,f.heldUnknown);runtime.releaseWaiter(b,a);f.reject(Outcome.INIT_FAILED);
        b.mark(running);nonzero(b,read(b,state,"owner_actor"),f.heldUnknown);nonzero(b,read(b,state,"once_claim_event"),f.heldUnknown);b.branchZero(currentOwner(b,a,state),register);b.jump(reentrant);
        b.mark(register);expired(b,runtime,a,false,guard,f.heldUnknown);b.branchZero(waiter,park);waiterStatus(b,a,state,waiter,f.heldUnknown);Label sleeping=b.label("once-sleep");b.jump(sleeping);b.mark(park);b.move(waiter,reserveWaiter(b,a,state,b.literal(0),b.literal(0),b.literal(0),f.heldUnknown));b.mark(sleeping);waitGate(b,runtime,a,false,f.postUnknown);b.jump(check);
        b.mark(claim);expired(b,runtime,a,false,guard,f.heldUnknown);f.release();
        InitializerInvocation invocation=invokeRegisteredInitializer(b,f,environment,calls,sourceSite,state,waiter,check);InitializerResult actual=invocation.result();Reg claimEvent=invocation.claim();
        nonzero(b,actual.completionObservation(),f.postUnknown);f.reacquire();validate(b,a,a.object(),Kind.ONCE,f.heldUnknown);constant(b,read(b,state,"lifecycle"),code("LIFECYCLE","LIVE"),f.heldUnknown);constant(b,read(b,state,"once_state"),code("ONCE","RUNNING"),f.heldUnknown);require(b,currentOwner(b,a,state),f.heldUnknown);equal(b,read(b,state,"once_claim_event"),claimEvent,f.heldUnknown);
        Label initFailed=b.label("once-init-failed"),initUnknown=b.label("once-init-unknown");b.branchZero(eq(b,actual.state(),b.literal(1)),initFailed);
        PreparedEvent completed=prepare(b,runtime,a,request,"ONCE_DONE",List.of(),actual.completionObservation(),f.heldUnknown);write(b,state,"once_state",b.literal(code("ONCE","DONE")));clearOwner(b,state);write(b,state,"once_terminal_event",completed.clock().eventId());write(b,state,"once_terminal_clock",completed.clock().clockId());commit(b,runtime,completed);constant(b,runtime.broadcast(b,a),0,f.heldUnknown);f.known(Outcome.INITIALIZED,completed.clock().eventId());
        b.mark(initFailed);b.branchZero(eq(b,actual.state(),b.literal(2)),initUnknown);PreparedEvent failed=prepare(b,runtime,a,request,"ONCE_FAILED",List.of(),actual.completionObservation(),f.heldUnknown);write(b,state,"once_state",b.literal(code("ONCE","FAILED")));clearOwner(b,state);write(b,state,"once_terminal_event",failed.clock().eventId());write(b,state,"once_terminal_clock",b.literal(0));commit(b,runtime,failed);constant(b,runtime.broadcast(b,a),0,f.heldUnknown);f.known(Outcome.INIT_FAILED,failed.clock().eventId());
        b.mark(initUnknown);runtime.unknownInitializer(b,a,actual,claimEvent);write(b,state,"once_state",b.literal(code("ONCE","UNKNOWN")));write(b,state,"lifecycle",b.literal(code("LIFECYCLE","UNKNOWN")));runtime.broadcast(b,a);b.jump(f.heldUnknown);
        b.mark(reentrant);unregister(b,a,state,waiter,f.heldUnknown);runtime.releaseWaiter(b,a);f.reject(Outcome.REENTRANT_ONCE);b.mark(closed);constant(b,read(b,state,"lifecycle"),code("LIFECYCLE","RETIRED"),f.heldUnknown);unregister(b,a,state,waiter,f.heldUnknown);runtime.releaseWaiter(b,a);f.reject(Outcome.CLOSED);b.mark(guard);unregister(b,a,state,waiter,f.heldUnknown);runtime.releaseWaiter(b,a);f.blockedWhileHeld();return f.close();
    }

    /** Native condition wait uses one logical condition token and a same-realm mutex; release and reacquire are distinct actual events. */
    static Result conditionWait(R8WordBuilder b,Runtime runtime,Request request){
        if(request.relatedHandle()==null)throw invalid("Actual condition and mutex capability pair required");Flow f=new Flow(b,runtime,request,"condition.wait");f.enter(Kind.CONDITION);Admission a=f.admission;ObjectBinding mutex=Objects.requireNonNull(a.related(),"Actual paired mutex binding required");Reg condition=a.object().record(),state=mutex.record();
        Label closed=b.label("condition-closed"),notOwner=b.label("condition-mutex-owner-mismatch"),guardBefore=b.label("condition-guard-before-release"),waitCheck=b.label("condition-check-selected"),selected=b.label("condition-selected"),timeout=b.label("condition-user-timeout"),park=b.label("condition-park"),reacquire=b.label("condition-reacquire"),reacquirePark=b.label("condition-reacquire-park"),claimed=b.label("condition-mutex-available"),guardAfter=b.label("condition-reacquire-unresolved"),wakeResult=b.label("condition-wake-result"),spurious=b.label("condition-actual-spurious"),timeoutResult=b.label("condition-timeout-result");
        validate(b,a,mutex,Kind.MUTEX,f.heldUnknown);equal(b,a.object().realmId(),mutex.realmId(),f.heldUnknown);equal(b,a.object().realmGeneration(),mutex.realmGeneration(),f.heldUnknown);
        live(b,condition,closed,f.heldUnknown);live(b,state,closed,f.heldUnknown);require(b,currentOwner(b,a,state),notOwner);expired(b,runtime,a,false,guardBefore,f.heldUnknown);
        WaitRegistration registration=prepareWaiter(b,a,condition,mutex.resourceId(),mutex.resourceGeneration(),b.literal(0),f.heldUnknown);
        PreparedEvent released=prepare(b,runtime,a,request,"CONDITION_RELEASE_MUTEX",List.of(),f.heldUnknown);Reg waiter=applyWaiter(b,a,condition,registration);clearOwner(b,state);publishRelease(b,state,released);commit(b,runtime,released);
        constant(b,runtime.broadcast(b,a),0,f.heldUnknown);Reg woke=b.fresh("condition-selected-result"),spuriousProof=b.fresh("condition-spurious-observation");b.literal(spuriousProof,0);b.mark(waitCheck);
        constant(b,read(b,condition,"lifecycle"),code("LIFECYCLE","LIVE"),f.heldUnknown);Reg status=waiterStatus(b,a,condition,waiter,f.heldUnknown);equal(b,waiterField(b,waiter,"associated_mutex_id"),mutex.resourceId(),f.heldUnknown);equal(b,waiterField(b,waiter,"associated_mutex_generation"),mutex.resourceGeneration(),f.heldUnknown);
        b.branchZero(eq(b,status,b.literal(code("WAITER","SELECTED"))),park);b.jump(selected);
        b.mark(park);Reg elapsed=expired(b,runtime,a,true,guardAfter,f.heldUnknown);Label sleep=b.label("condition-sleep"),maybeSpurious=b.label("condition-check-spurious-proof");b.branchZero(elapsed,maybeSpurious);b.jump(timeout);b.mark(maybeSpurious);b.branchZero(spuriousProof,sleep);b.jump(spurious);b.mark(sleep);b.move(spuriousProof,waitGate(b,runtime,a,true,f.postUnknown));b.jump(waitCheck);
        b.mark(selected);b.literal(woke,1);b.jump(reacquire);b.mark(timeout);b.literal(woke,0);b.jump(reacquire);b.mark(spurious);b.literal(woke,2);b.jump(reacquire);
        b.mark(reacquire);expired(b,runtime,a,false,guardAfter,f.heldUnknown);constant(b,read(b,state,"lifecycle"),code("LIFECYCLE","LIVE"),f.heldUnknown);b.branchZero(read(b,state,"owner_actor"),claimed);b.branchZero(currentOwner(b,a,state),reacquirePark);b.jump(f.heldUnknown);
        b.mark(reacquirePark);waitGate(b,runtime,a,false,f.postUnknown);b.jump(reacquire);
        b.mark(claimed);Reg wakeProof=runtime.prepareConditionWake(b,a,waiter,woke,spuriousProof,released.clock().eventId(),f.heldUnknown);nonzero(b,wakeProof,f.heldUnknown);WaitRemoval removal=prepareRemoval(b,a,condition,waiter,f.heldUnknown);PreparedEvent acquired=prepare(b,runtime,a,request,"CONDITION_REACQUIRE_MUTEX",List.of(prior(b,state)),wakeProof,f.heldUnknown);applyRemoval(b,condition,removal);setOwner(b,a,state);commit(b,runtime,acquired);runtime.releaseWaiter(b,a);
        b.branchZero(woke,timeoutResult);b.branchZero(eq(b,woke,b.literal(1)),wakeResult);f.known(Outcome.WOKE,acquired.clock().eventId());b.mark(wakeResult);f.known(Outcome.SPURIOUS,acquired.clock().eventId());b.mark(timeoutResult);f.known(Outcome.TIMEOUT,acquired.clock().eventId());
        b.mark(guardAfter);f.blockedWhileHeld(released.clock().eventId());
        b.mark(notOwner);f.reject(Outcome.NON_OWNER);b.mark(closed);Reg either=boolOr(b,eq(b,read(b,condition,"lifecycle"),b.literal(code("LIFECYCLE","RETIRED"))),eq(b,read(b,state,"lifecycle"),b.literal(code("LIFECYCLE","RETIRED"))));require(b,either,f.heldUnknown);f.reject(Outcome.CLOSED);
        b.mark(guardBefore);f.blockedWhileHeld();return f.close();
    }

    /** Notify exactly the actual subset under the shared gate. Broadcast wakes physical contenders but gives no unselected token a logical wake. */
    static Result conditionNotify(R8WordBuilder b,Runtime runtime,Request request,boolean all){
        Flow f=new Flow(b,runtime,request,all?"condition.notify_all":"condition.notify_one");f.enter(Kind.CONDITION);Admission a=f.admission;Reg state=a.object().record();Label closed=b.label("condition-notify-closed"),guard=b.label("condition-notify-guard");
        live(b,state,closed,f.heldUnknown);expired(b,runtime,a,false,guard,f.heldUnknown);Queue q=queue(b,state,f.heldUnknown);SelectionScratch scratch=runtime.selectionScratch(b,a,q.capacity(),f.heldUnknown);Reg staging=scratch.base();pointer(b,staging,8,f.heldUnknown);nonzero(b,scratch.charge(),f.heldUnknown);atMost(b,q.capacity(),scratch.capacity(),f.heldUnknown);equal(b,scratch.extent(),checkedMultiply(b,scratch.capacity(),8,f.heldUnknown),f.heldUnknown);disjoint(b,state,b.literal(bytes(STATE)),staging,scratch.extent(),f.heldUnknown);disjoint(b,q.base(),q.extent(),staging,scratch.extent(),f.heldUnknown);Reg count=b.fresh("condition-selected-count"),index=b.fresh("condition-waiter-index");b.literal(count,0);b.literal(index,0);
        Label scan=b.label("condition-select-scan"),next=b.label("condition-select-next"),empty=b.label("condition-select-empty"),ready=b.label("condition-selection-ready");b.mark(scan);b.branchZero(ult(b,index,q.capacity()),ready);Reg waiter=row(b,q,index,f.heldUnknown),status=waiterField(b,waiter,"state");b.branchZero(status,empty);
        require(b,boolOr(b,eq(b,status,b.literal(code("WAITER","WAITING"))),eq(b,status,b.literal(code("WAITER","SELECTED")))),f.heldUnknown);
        equal(b,waiterField(b,waiter,"resource_id"),a.object().resourceId(),f.heldUnknown);equal(b,waiterField(b,waiter,"resource_generation"),a.object().resourceGeneration(),f.heldUnknown);for(String name:List.of("waiter_id","waiter_generation","actor_id","actor_generation","associated_mutex_id","associated_mutex_generation"))nonzero(b,waiterField(b,waiter,name),f.heldUnknown);
        b.branchZero(eq(b,status,b.literal(code("WAITER","WAITING"))),next);require(b,ult(b,count,scratch.capacity()),f.heldUnknown);Reg at=checkedAdd(b,staging,checkedMultiply(b,count,8,f.heldUnknown),f.heldUnknown);b.storeWord(at,0,waiter);b.move(count,checkedAdd(b,count,b.literal(1),f.heldUnknown));if(!all)b.jump(ready);else b.jump(next);
        b.mark(empty);b.jump(next);b.mark(next);b.move(index,add(b,index,b.literal(1)));b.jump(scan);b.mark(ready);atMost(b,count,read(b,state,"waiter_count"),f.heldUnknown);
        Reg selection=runtime.prepareWaiterSelection(b,a,scratch,count,f.heldUnknown);nonzero(b,selection,f.heldUnknown);PreparedEvent notified=prepare(b,runtime,a,request,all?"CONDITION_NOTIFY_ALL":"CONDITION_NOTIFY_ONE",List.of(),selection,f.heldUnknown);
        Reg publish=b.fresh("condition-selected-publish-index");b.literal(publish,0);Label apply=b.label("condition-publish-selection"),finished=b.label("condition-selection-published"),noWake=b.label("condition-no-native-broadcast");b.mark(apply);b.branchZero(ult(b,publish,count),finished);Reg selectedRow=loadWord(b,add(b,staging,binary(b,"MULLO",publish,b.literal(8))),0);waiterWrite(b,selectedRow,"state",b.literal(code("WAITER","SELECTED")));b.move(publish,add(b,publish,b.literal(1)));b.jump(apply);b.mark(finished);commit(b,runtime,notified);runtime.releaseSelectionScratch(b,a,scratch,notified.clock().eventId());
        b.branchZero(count,noWake);constant(b,runtime.broadcast(b,a),0,f.heldUnknown);b.mark(noWake);f.known(Outcome.RETURNED,notified.clock().eventId());
        b.mark(closed);constant(b,read(b,state,"lifecycle"),code("LIFECYCLE","RETIRED"),f.heldUnknown);f.reject(Outcome.CLOSED);b.mark(guard);f.blockedWhileHeld();return f.close();
    }


    /** Initialize only new protected logical state in the already admitted common native monitor. */
    static CreateResult create(R8WordBuilder b,Runtime runtime,Request request,Kind kind){
        String service=switch(kind){case MUTEX->"mutex.create";case CONDITION->"condition.create";case ONCE->"sync.once.create";case SEMAPHORE->"semaphore.create";};
        Flow f=new Flow(b,runtime,request,service);Reg handle=b.fresh("sync-created-capability");b.literal(handle,0);CreatedBacking backing=runtime.admitCreate(b,request,kind,f.denied,f.preUnknown);Admission a=backing.admission();f.admission=a;ObjectBinding object=a.object();Reg state=object.record();pointer(b,state,8,f.preUnknown);checkedAdd(b,state,b.literal(bytes(STATE)),f.preUnknown);
        equal(b,a.actor(),request.actor(),f.preUnknown);equal(b,a.actorGeneration(),request.actorGeneration(),f.preUnknown);
        for(Reg value:List.of(object.realmId(),object.realmGeneration(),object.resourceId(),object.resourceGeneration(),object.reservation(),a.realm(),a.actor(),a.actorGeneration(),a.occurrence(),backing.capabilityReservation()))nonzero(b,value,f.preUnknown);
        Reg locked=runtime.lock(b,a);Label held=b.label("sync-create-monitor-held"),guard=b.label("sync-create-guard-expired");b.branchZero(locked,held);b.branchZero(eq(b,locked,b.literal(1)),f.postUnknown);b.jump(f.denied);b.mark(held);
        for(long off=0;off<bytes(STATE);off+=8)constant(b,loadWord(b,state,off),0,f.heldUnknown);
        pointer(b,backing.waiterBase(),8,f.heldUnknown);nonzero(b,backing.waiterCharge(),f.heldUnknown);nonzero(b,backing.waiterCapacity(),f.heldUnknown);equal(b,backing.waiterExtent(),checkedMultiply(b,backing.waiterCapacity(),bytes(WAITER),f.heldUnknown),f.heldUnknown);disjoint(b,state,b.literal(bytes(STATE)),backing.waiterBase(),backing.waiterExtent(),f.heldUnknown);
        zeroRegion(b,backing.waiterBase(),backing.waiterExtent(),f.heldUnknown);Reg initial=b.literal(0);
        if(kind==Kind.SEMAPHORE){initial=Objects.requireNonNull(request.count(),"Actual unsigned semaphore initial count required");equal(b,initial,backing.initialCount(),f.heldUnknown);atMost(b,initial,backing.bound(),f.heldUnknown);nonzero(b,backing.bound(),f.heldUnknown);
            pointer(b,backing.permitBase(),8,f.heldUnknown);nonzero(b,backing.permitCapacity(),f.heldUnknown);nonzero(b,backing.permitCharge(),f.heldUnknown);equal(b,backing.permitExtent(),checkedMultiply(b,backing.permitCapacity(),bytes(PERMIT),f.heldUnknown),f.heldUnknown);disjoint(b,state,b.literal(bytes(STATE)),backing.permitBase(),backing.permitExtent(),f.heldUnknown);disjoint(b,backing.waiterBase(),backing.waiterExtent(),backing.permitBase(),backing.permitExtent(),f.heldUnknown);zeroRegion(b,backing.permitBase(),backing.permitExtent(),f.heldUnknown);
            equal(b,eq(b,initial,b.literal(0)),eq(b,backing.initialRangeCharge(),b.literal(0)),f.heldUnknown);
        }else for(Reg value:List.of(backing.permitBase(),backing.permitCapacity(),backing.permitExtent(),backing.permitCharge(),backing.initialCount(),backing.bound(),backing.initialRangeCharge()))constant(b,value,0,f.heldUnknown);
        expired(b,runtime,a,false,guard,f.heldUnknown);Reg publication=runtime.prepareCreatePublication(b,backing,f.heldUnknown);nonzero(b,publication,f.heldUnknown);PreparedEvent event=prepare(b,runtime,a,request,"SYNC_CREATE",List.of(),publication,f.heldUnknown);
        write(b,state,"realm_id",object.realmId());write(b,state,"realm_generation",object.realmGeneration());write(b,state,"resource_id",object.resourceId());write(b,state,"resource_generation",object.resourceGeneration());write(b,state,"kind",b.literal(code("KIND",kind.name())));write(b,state,"waiter_base",backing.waiterBase());write(b,state,"waiter_capacity",backing.waiterCapacity());write(b,state,"waiter_extent",backing.waiterExtent());write(b,state,"waiter_charge",backing.waiterCharge());
        if(kind==Kind.ONCE)write(b,state,"once_state",b.literal(code("ONCE","UNINITIALIZED")));
        if(kind==Kind.SEMAPHORE){write(b,state,"count",initial);write(b,state,"bound",backing.bound());write(b,state,"permit_base",backing.permitBase());write(b,state,"permit_capacity",backing.permitCapacity());write(b,state,"permit_extent",backing.permitExtent());write(b,state,"permit_charge",backing.permitCharge());write(b,state,"next_permit_id",add(b,initial,b.literal(1)));Label noInitial=b.label("semaphore-create-no-initial-permits");b.branchZero(initial,noInitial);Reg row=backing.permitBase();permitWrite(b,row,"first_id",b.literal(1));permitWrite(b,row,"count",initial);permitWrite(b,row,"charge_id",backing.initialRangeCharge());permitWrite(b,row,"state",b.literal(code("PERMIT","LIVE")));write(b,state,"permit_used",b.literal(1));b.mark(noInitial);}
        write(b,state,"lifecycle",b.literal(code("LIFECYCLE","LIVE")));commit(b,runtime,event);CreatedCapability capability=runtime.publishCreated(b,backing,publication,event.clock().eventId());constant(b,capability.status(),0,f.heldUnknown);nonzero(b,capability.handle(),f.heldUnknown);b.move(handle,capability.handle());f.known(Outcome.RETURNED,event.clock().eventId());
        b.mark(guard);f.blockedWhileHeld();return new CreateResult(f.close(),handle);
    }
    private static void disjoint(R8WordBuilder b,Reg first,Reg firstExtent,Reg second,Reg secondExtent,Label unknown){Reg firstEnd=checkedAdd(b,first,firstExtent,unknown),secondEnd=checkedAdd(b,second,secondExtent,unknown);require(b,boolOr(b,not(b,ult(b,first,secondEnd)),not(b,ult(b,second,firstEnd))),unknown);}
    private static void zeroRegion(R8WordBuilder b,Reg base,Reg extent,Label unknown){Reg index=b.fresh("sync-zero-check-index");b.literal(index,0);Label loop=b.label("sync-zero-check"),done=b.label("sync-zero-check-complete");b.mark(loop);b.branchZero(ult(b,index,extent),done);constant(b,loadWord(b,add(b,base,index),0),0,unknown);b.move(index,add(b,index,b.literal(8)));b.jump(loop);b.mark(done);}

    private static Reg permitField(R8WordBuilder b,Reg row,String name){return loadWord(b,row,offset(PERMIT,name));}
    private static void permitWrite(R8WordBuilder b,Reg row,String name,Reg value){b.storeWord(row,offset(PERMIT,name),value);}
    private static Ranges ranges(R8WordBuilder b,Reg state,Label unknown){
        Reg base=read(b,state,"permit_base"),capacity=read(b,state,"permit_capacity"),extent=read(b,state,"permit_extent"),head=read(b,state,"permit_head"),used=read(b,state,"permit_used");
        nonzero(b,capacity,unknown);pointer(b,base,8,unknown);equal(b,extent,checkedMultiply(b,capacity,bytes(PERMIT),unknown),unknown);checkedAdd(b,base,extent,unknown);nonzero(b,read(b,state,"permit_charge"),unknown);require(b,ult(b,head,capacity),unknown);atMost(b,used,capacity,unknown);
        atMost(b,read(b,state,"count"),read(b,state,"bound"),unknown);equal(b,eq(b,used,b.literal(0)),eq(b,read(b,state,"count"),b.literal(0)),unknown);return new Ranges(base,capacity,head,used);
    }
    private static Reg ringIndex(R8WordBuilder b,Ranges ranges,Reg offset){Reg index=add(b,ranges.head(),offset);Label done=b.label("permit-ring-index");b.branchZero(not(b,ult(b,index,ranges.capacity())),done);b.move(index,sub(b,index,ranges.capacity()));b.mark(done);return index;}
    private static Reg permitRow(R8WordBuilder b,Ranges ranges,Reg index){return add(b,ranges.base(),binary(b,"MULLO",index,b.literal(bytes(PERMIT))));}
    private static void validateRanges(R8WordBuilder b,Reg state,Ranges ranges,Label unknown){
        Reg i=b.fresh("permit-check-index"),sum=b.fresh("permit-check-sum"),previous=b.fresh("permit-previous-id");b.literal(i,0);b.literal(sum,0);b.literal(previous,0);Label scan=b.label("permit-scan"),complete=b.label("permit-scan-complete");
        b.mark(scan);b.branchZero(ult(b,i,ranges.used()),complete);Reg row=permitRow(b,ranges,ringIndex(b,ranges,i));constant(b,permitField(b,row,"state"),code("PERMIT","LIVE"),unknown);
        Reg first=permitField(b,row,"first_id"),count=permitField(b,row,"count"),event=permitField(b,row,"release_event"),clock=permitField(b,row,"release_clock");nonzero(b,first,unknown);nonzero(b,count,unknown);require(b,ult(b,previous,first),unknown);equal(b,eq(b,event,b.literal(0)),eq(b,clock,b.literal(0)),unknown);
        Reg end=checkedAdd(b,first,sub(b,count,b.literal(1)),unknown);b.move(previous,end);b.move(sum,checkedAdd(b,sum,count,unknown));b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(complete);
        equal(b,sum,read(b,state,"count"),unknown);Label noPrior=b.label("permit-no-range");b.branchZero(ranges.used(),noPrior);equal(b,read(b,state,"next_permit_id"),add(b,previous,b.literal(1)),unknown);b.mark(noPrior);
    }
    private static PermitMatch match(R8WordBuilder b,Reg state,Ranges ranges,Reg requested,Label unknown){
        Reg whole=b.fresh("permit-whole-count"),left=b.fresh("permit-match-left"),partial=b.fresh("permit-partial-count");b.literal(whole,0);b.move(left,requested);b.literal(partial,0);
        Label scan=b.label("permit-match-scan"),full=b.label("permit-match-full"),complete=b.label("permit-match-complete");b.mark(scan);b.branchZero(left,complete);require(b,ult(b,whole,ranges.used()),unknown);Reg row=permitRow(b,ranges,ringIndex(b,ranges,whole)),amount=permitField(b,row,"count");
        b.branchZero(ult(b,left,amount),full);b.move(partial,left);b.literal(left,0);b.jump(complete);b.mark(full);b.move(left,sub(b,left,amount));b.move(whole,add(b,whole,b.literal(1)));b.jump(scan);b.mark(complete);
        Reg head=ringIndex(b,ranges,whole),used=checkedSubtract(b,ranges.used(),whole,unknown),remaining=checkedSubtract(b,read(b,state,"count"),requested,unknown);return new PermitMatch(whole,partial,head,used,remaining);
    }
    private static void mergePermitClocks(R8WordBuilder b,Ranges ranges,PermitMatch match,java.util.function.Consumer<Reg> merge,Label unknown){
        Reg i=b.fresh("permit-clock-index");b.literal(i,0);Label scan=b.label("permit-clock-scan"),partial=b.label("permit-clock-partial"),done=b.label("permit-clock-done");b.mark(scan);b.branchZero(ult(b,i,match.whole()),partial);Reg row=permitRow(b,ranges,ringIndex(b,ranges,i));Reg event=permitField(b,row,"release_event"),clock=permitField(b,row,"release_clock");equal(b,eq(b,event,b.literal(0)),eq(b,clock,b.literal(0)),unknown);merge.accept(clock);b.move(i,add(b,i,b.literal(1)));b.jump(scan);
        b.mark(partial);b.branchZero(match.partial(),done);Reg tail=permitRow(b,ranges,match.nextHead());Reg trailing=permitField(b,tail,"release_clock");equal(b,eq(b,permitField(b,tail,"release_event"),b.literal(0)),eq(b,trailing,b.literal(0)),unknown);merge.accept(trailing);b.mark(done);
    }
    private static void applyMatch(R8WordBuilder b,Reg state,Ranges ranges,PermitMatch match){
        Reg i=b.fresh("permit-commit-index");b.literal(i,0);Label clear=b.label("permit-clear-consumed"),partial=b.label("permit-update-partial"),done=b.label("permit-match-applied");
        b.mark(clear);b.branchZero(ult(b,i,match.whole()),partial);Reg row=permitRow(b,ranges,ringIndex(b,ranges,i));for(String name:List.of("first_id","count","release_event","release_clock","charge_id"))permitWrite(b,row,name,b.literal(0));permitWrite(b,row,"state",b.literal(code("PERMIT","EMPTY")));b.move(i,add(b,i,b.literal(1)));b.jump(clear);
        b.mark(partial);b.branchZero(match.partial(),done);Reg last=permitRow(b,ranges,match.nextHead());permitWrite(b,last,"first_id",add(b,permitField(b,last,"first_id"),match.partial()));permitWrite(b,last,"count",sub(b,permitField(b,last,"count"),match.partial()));b.mark(done);
        write(b,state,"permit_head",match.nextHead());write(b,state,"permit_used",match.nextUsed());write(b,state,"count",match.remaining());
    }
    static Result semaphoreAcquire(R8WordBuilder b,Runtime runtime,Request request){
        Reg requested=Objects.requireNonNull(request.count(),"Actual u64 requested count required");Flow f=new Flow(b,runtime,request,"semaphore.acquire");f.enter(Kind.SEMAPHORE);Admission a=f.admission;Reg state=a.object().record(),waiter=b.fresh("semaphore-waiter");b.literal(waiter,0);
        Label check=b.label("semaphore-check"),closed=b.label("semaphore-acquire-closed"),invalid=b.label("semaphore-acquire-invalid-count"),guard=b.label("semaphore-acquire-guard"),timeout=b.label("semaphore-timeout"),available=b.label("semaphore-available"),occupied=b.label("semaphore-occupied"),register=b.label("semaphore-register"),park=b.label("semaphore-park"),claim=b.label("semaphore-claim");
        live(b,state,closed,f.heldUnknown);nonzero(b,requested,invalid);atMost(b,requested,read(b,state,"bound"),invalid);b.mark(check);live(b,state,closed,f.heldUnknown);Ranges actual=ranges(b,state,f.heldUnknown);validateRanges(b,state,actual,f.heldUnknown);Reg elapsed=expired(b,runtime,a,true,guard,f.heldUnknown);
        b.branchZero(waiter,available);b.branchZero(elapsed,available);b.jump(timeout);b.mark(available);b.branchZero(ult(b,read(b,state,"count"),requested),claim);b.jump(occupied);b.mark(occupied);b.branchZero(elapsed,register);b.jump(timeout);
        b.mark(register);b.branchZero(waiter,park);waiterStatus(b,a,state,waiter,f.heldUnknown);Label sleeping=b.label("semaphore-sleep");b.jump(sleeping);b.mark(park);b.move(waiter,reserveWaiter(b,a,state,b.literal(0),b.literal(0),requested,f.heldUnknown));b.mark(sleeping);waitGate(b,runtime,a,true,f.postUnknown);b.jump(check);
        b.mark(claim);PermitMatch selected=match(b,state,actual,requested,f.heldUnknown);Reg proof=runtime.preparePermitMatch(b,a,actual.base(),actual.capacity(),actual.head(),selected.whole(),selected.partial(),requested,f.heldUnknown);nonzero(b,proof,f.heldUnknown);WaitRemoval removal=prepareRemoval(b,a,state,waiter,f.heldUnknown);
        PreparedEvent acquired=prepare(b,runtime,a,request,"SEMAPHORE_ACQUIRE",List.of(),proof,(merge,failed)->mergePermitClocks(b,actual,selected,merge,failed),f.heldUnknown);applyMatch(b,state,actual,selected);applyRemoval(b,state,removal);runtime.commitPermitMatch(b,a,proof,acquired.clock().eventId());commit(b,runtime,acquired);runtime.releaseMatchedRanges(b,a,proof,acquired.clock().eventId());runtime.releaseWaiter(b,a);f.known(Outcome.ACQUIRED,acquired.clock().eventId());
        b.mark(timeout);WaitRemoval elapsedRemoval=prepareRemoval(b,a,state,waiter,f.heldUnknown);PreparedEvent expired=prepare(b,runtime,a,request,"SEMAPHORE_TIMEOUT",List.of(),f.heldUnknown);applyRemoval(b,state,elapsedRemoval);commit(b,runtime,expired);runtime.releaseWaiter(b,a);f.known(Outcome.TIMEOUT,expired.clock().eventId());
        b.mark(invalid);runtime.releaseWaiter(b,a);f.reject(Outcome.INVALID_COUNT);b.mark(closed);constant(b,read(b,state,"lifecycle"),code("LIFECYCLE","RETIRED"),f.heldUnknown);unregister(b,a,state,waiter,f.heldUnknown);runtime.releaseWaiter(b,a);f.reject(Outcome.CLOSED);b.mark(guard);unregister(b,a,state,waiter,f.heldUnknown);runtime.releaseWaiter(b,a);f.blockedWhileHeld();return f.close();
    }
    static Result semaphoreRelease(R8WordBuilder b,Runtime runtime,Request request){
        Reg amount=Objects.requireNonNull(request.count(),"Actual unsigned release count required");Flow f=new Flow(b,runtime,request,"semaphore.release");f.enter(Kind.SEMAPHORE);Admission a=f.admission;Reg state=a.object().record();Label closed=b.label("semaphore-release-closed"),invalid=b.label("semaphore-release-invalid-count"),guard=b.label("semaphore-release-guard"),full=b.label("semaphore-release-no-reserved-range");
        live(b,state,closed,f.heldUnknown);nonzero(b,amount,invalid);expired(b,runtime,a,false,guard,f.heldUnknown);Ranges actual=ranges(b,state,f.heldUnknown);validateRanges(b,state,actual,f.heldUnknown);Reg total=checkedAdd(b,read(b,state,"count"),amount,invalid);atMost(b,total,read(b,state,"bound"),invalid);
        Reg first=read(b,state,"next_permit_id");nonzero(b,first,invalid);Reg last=checkedAdd(b,first,sub(b,amount,b.literal(1)),invalid),next=add(b,last,b.literal(1));require(b,ult(b,actual.used(),actual.capacity()),full);Reg tail=permitRow(b,actual,ringIndex(b,actual,actual.used()));constant(b,permitField(b,tail,"state"),code("PERMIT","EMPTY"),f.heldUnknown);Reg used=checkedAdd(b,actual.used(),b.literal(1),f.heldUnknown);
        PermitRelease reserved=runtime.preparePermitRelease(b,a,first,amount,f.heldUnknown);nonzero(b,reserved.charge(),f.heldUnknown);nonzero(b,reserved.observation(),f.heldUnknown);PreparedEvent release=prepare(b,runtime,a,request,"SEMAPHORE_RELEASE",List.of(),reserved.observation(),f.heldUnknown);
        permitWrite(b,tail,"first_id",first);permitWrite(b,tail,"count",amount);permitWrite(b,tail,"release_event",release.clock().eventId());permitWrite(b,tail,"release_clock",release.clock().clockId());permitWrite(b,tail,"charge_id",reserved.charge());permitWrite(b,tail,"state",b.literal(code("PERMIT","LIVE")));write(b,state,"count",total);write(b,state,"next_permit_id",next);write(b,state,"permit_used",used);commit(b,runtime,release);constant(b,runtime.broadcast(b,a),0,f.heldUnknown);f.known(Outcome.RETURNED,release.clock().eventId());
        b.mark(invalid);f.reject(Outcome.INVALID_COUNT);b.mark(closed);constant(b,read(b,state,"lifecycle"),code("LIFECYCLE","RETIRED"),f.heldUnknown);f.reject(Outcome.CLOSED);b.mark(full);f.blockedWhileHeld();b.mark(guard);f.blockedWhileHeld();return f.close();
    }

}
