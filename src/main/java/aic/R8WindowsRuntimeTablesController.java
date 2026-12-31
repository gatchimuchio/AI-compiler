package aic;

import aic.R8GuardChannel.Ref;
import aic.R8NativeLedgerBootstrap.Allocation;
import aic.R8NativeLedgerBootstrap.Claim;
import aic.R8NativeLedgerBootstrap.ClaimState;
import aic.R8NativeLedgerBootstrap.Region;
import aic.R8NativeRuntimeTablesBootstrap.*;
import aic.R8NativeSidecars.Field;
import aic.R8NativeSidecars.ObservedRecord;
import aic.R8NativeSidecars.RecordImage;
import aic.R8ProtectedNativeManagedPlan.Binding;
import aic.R8ProtectedNativeManagedPlan.Worker;
import java.math.BigInteger;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.*;

/** Actual Windows startup controller for the selected DP12 runtime registry and outcome backing roles. */
final class R8WindowsRuntimeTablesController implements R8NativeRuntimeTablesBootstrap.Controller {
    private enum State { LOCAL, TARGETS, ADMITTED, CLAIMED, PUBLISHED, REFUSED, UNKNOWN }
    record WorkerSelection(Worker worker,long contextMaximumCharge,long runtimeMaximumCharge){
        WorkerSelection{Objects.requireNonNull(worker);require(contextMaximumCharge>0&&runtimeMaximumCharge>0,"Actual worker backing allowance unavailable");}
    }
    record ActorSelection(int ordinal,long occurrenceMaximumCharge){
        ActorSelection{require(ordinal>=0&&occurrenceMaximumCharge>0,"Actual actor occurrence backing allowance unavailable");}
    }
    record Selection(int workerCapacity,long workerMaximumCharge,int actorCapacity,long actorMaximumCharge,List<WorkerSelection> workers,List<ActorSelection> actors,
                     RingMode ringMode,int outcomeCapacity,long directoryMaximumCharge,long rowsMaximumCharge){
        Selection{workers=List.copyOf(workers);actors=List.copyOf(actors);Objects.requireNonNull(ringMode);
            require(workerCapacity>0&&actorCapacity>0&&workerMaximumCharge>0&&actorMaximumCharge>0&&!workers.isEmpty()&&!actors.isEmpty()&&workers.size()<=workerCapacity&&actors.size()<=actorCapacity,"Actual selected runtime table capacities differ");
            require(outcomeCapacity>0&&(outcomeCapacity&(outcomeCapacity-1))==0&&(ringMode==RingMode.NEW_SHARED_RUN?directoryMaximumCharge>0&&rowsMaximumCharge>0:directoryMaximumCharge==0&&rowsMaximumCharge==0),"Actual selected outcome ring capacity or mode differs");}
    }
    private record Raw(String role,R8WindowsProtectedMapping mapping,Region region){}
    record Backing(String role,R8WindowsProtectedMapping mapping,Region region,Ref roleAssignment){
        Backing{for(Object o:List.of(role,mapping,region,roleAssignment))Objects.requireNonNull(o);}
        Allocation allocation(){return region.allocation();}
    }
    record WorkerBacking(Worker worker,Backing workerContext,Backing runtimeContext,long rootObservation,long stackGrant,long stackObservation){
        WorkerBacking{Objects.requireNonNull(worker);Objects.requireNonNull(workerContext);Objects.requireNonNull(runtimeContext);require(rootObservation>0&&stackGrant>0&&stackObservation>0&&Set.of(rootObservation,stackGrant,stackObservation).size()==3,"Actual worker root/stack observation reservation unavailable");}
    }
    record ActorBacking(int ordinal,Backing occurrences,List<Slot> slots){
        ActorBacking{Objects.requireNonNull(occurrences);slots=List.copyOf(slots);require(ordinal>=0&&!slots.isEmpty(),"Actual actor occurrence slots unavailable");}
    }
    record Preallocated(Binding binding,R8NativeBootstrapHeap heap,R8GuardSupervisor supervisor,Selection selected,Backing workers,Backing actors,
                        List<WorkerBacking> workerBackings,List<ActorBacking> actorBackings,Backing outcomeDirectory,Backing outcomeRows,long drainAuthority,
                        Ref selection,Map<Allocation,Ref> roles){
        Preallocated{
            for(Object o:List.of(binding,heap,supervisor,selected,workers,actors,selection))Objects.requireNonNull(o);
            workerBackings=List.copyOf(workerBackings);actorBackings=List.copyOf(actorBackings);roles=Map.copyOf(roles);
            require((selected.ringMode()==RingMode.NEW_SHARED_RUN)==(outcomeDirectory!=null&&outcomeRows!=null&&drainAuthority>0),"Actual preallocated outcome ring mode differs");
        }
        List<Backing> backings(){
            List<Backing> out=new ArrayList<>(List.of(workers,actors));
            for(WorkerBacking w:workerBackings){out.add(w.workerContext());out.add(w.runtimeContext());}
            for(ActorBacking a:actorBackings)out.add(a.occurrences());
            if(outcomeDirectory!=null){out.add(outcomeDirectory);out.add(outcomeRows);}
            return List.copyOf(out);
        }
    }
    /** The installed native producer owns the physical worker/actor evidence and any opaque existing roots.
     * Its read operation is scoped by this controller to the exact already-published endpoint/ring regions. */
    interface InstalledRuntimeAuthority extends R8NativeSidecars.Authority {
        void verifyWorker(Binding binding,WorkerSeed worker,R8NativeLedgerBootstrap.Frame ledgerRow)throws R8ExecutionGuard.GuardFailure;
        void verifyActor(Binding binding,ActorSeed actor)throws R8ExecutionGuard.GuardFailure;
        void verifyEndpoint(Binding binding,Sources sources,Endpoint endpoint)throws R8ExecutionGuard.GuardFailure;
        void verifyExistingOutcome(Binding binding,OutcomeRing ring)throws R8ExecutionGuard.GuardFailure;
        byte[] readPublished(Region region,long offset,int bytes)throws R8ExecutionGuard.GuardFailure;
    }
    record ActualSource(List<WorkerSeed> workers,List<ActorSeed> actors,OutcomeRing outcomes,Endpoint services,Endpoint guard,
                        Map<Allocation,Ref> installedTargetViews,InstalledRuntimeAuthority authority,Ref actualSource){
        ActualSource{workers=List.copyOf(workers);actors=List.copyOf(actors);installedTargetViews=Map.copyOf(installedTargetViews);for(Object o:List.of(outcomes,services,guard,authority,actualSource))Objects.requireNonNull(o);}
    }

    private final Preallocated local;
    private final R8WindowsGuard.NativeRootGate gate;
    private final R8ActorLedger.ActorRecord actor;
    private final R8NativeLedgerBootstrap.Result ledger;
    private final R8WindowsProtectedMapping.TargetView ledgerTarget;
    private final R8SymbolJson.Checkpoint check;
    private final Map<Allocation,Backing> backing=new LinkedHashMap<>();
    private final Map<Allocation,R8WindowsProtectedMapping.TargetView> targets=new LinkedHashMap<>();
    private final Map<Allocation,R8WindowsProtectedMapping.InitializedTargetView> initialized=new LinkedHashMap<>();
    private final Map<Allocation,Ref> targetRetirements=new LinkedHashMap<>();
    private final Map<Allocation,List<Region>> previous=new LinkedHashMap<>();
    private State state=State.LOCAL;
    private R8NativeMemoryBootstrap.Result memory;private Sources sources;private ActualSource actualSource;
    private R8WindowsServiceTerminalBootstrap productTerminal;
    private R8WindowsServiceTerminalBootstrap.Result terminalPublication;
    private R8WindowsArenaBootstrap.Published productArena;
    private Admission admission;private Claim start;private Publication publication;private Ref fullPublication;
    private Ref accounting;private long heapUsed,nextIdentity;

    /** Preallocate the exact fresh regions and reserve occurrence/root identities before initial ledger snapshot. */
    static Preallocated preallocate(R8WindowsStartupAllocator allocator,R8NativeBootstrapHeap heap,R8GuardSupervisor supervisor,Selection selected,
                                    R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        Objects.requireNonNull(allocator);Objects.requireNonNull(heap);Objects.requireNonNull(supervisor);Objects.requireNonNull(selected);Objects.requireNonNull(check);
        Binding b=heap.binding();require(allocator.local().ledger().binding().equals(b),"Actual Windows runtime allocation scope differs");
        int depth=Math.toIntExact(b.grant().profile().cap("native_stack_depth"));long limit=b.grant().profile().cap("native_heap");
        require(selected.workerCapacity()<=b.grant().profile().cap("native_threads")&&depth>0,"Actual selected worker/occurrence capacity differs");
        require(selected.workers().size()==1,"Actual Windows startup initially admits only the guard-created primary native thread");
        Set<Worker> workers=new HashSet<>();Set<Integer> actors=new HashSet<>();
        for(WorkerSelection w:selected.workers())require(workers.add(w.worker()),"Actual duplicate selected worker");
        for(ActorSelection a:selected.actors())require(a.ordinal()<selected.actorCapacity()&&actors.add(a.ordinal()),"Actual duplicate/out-of-range selected actor ordinal");
        long workerBytes=Math.multiplyExact((long)selected.workerCapacity(),stride(R8NativeActorLowering.WORKER));
        long actorBytes=Math.multiplyExact((long)selected.actorCapacity(),stride(R8NativeActorLowering.ACTOR));
        long occurrenceBytes=Math.multiplyExact((long)depth,stride(R8NativeActorLowering.BINDING));
        checkCharge(workerBytes,selected.workerMaximumCharge(),limit);checkCharge(actorBytes,selected.actorMaximumCharge(),limit);
        for(WorkerSelection w:selected.workers()){checkCharge(stride(R8NativeActorLowering.WORKER_CONTEXT),w.contextMaximumCharge(),limit);checkCharge(112,w.runtimeMaximumCharge(),limit);}
        for(ActorSelection a:selected.actors())checkCharge(occurrenceBytes,a.occurrenceMaximumCharge(),limit);
        if(selected.ringMode()==RingMode.NEW_SHARED_RUN){
            checkCharge(stride(R8NativeActorLowering.OUTCOMES),selected.directoryMaximumCharge(),limit);
            checkCharge(Math.multiplyExact((long)selected.outcomeCapacity(),stride(R8NativeActorLowering.OUTCOME)),selected.rowsMaximumCharge(),limit);
        }
        Raw workerTable=allocate(allocator,"RUNTIME_WORKER_TABLE",workerBytes,selected.workerMaximumCharge(),check);
        Raw actorTable=allocate(allocator,"RUNTIME_ACTOR_TABLE",actorBytes,selected.actorMaximumCharge(),check);
        Map<Worker,List<Raw>> workerRaw=new LinkedHashMap<>();Map<Worker,Long> observations=new LinkedHashMap<>();
        Map<Worker,Long> stackGrants=new LinkedHashMap<>(),stackObservations=new LinkedHashMap<>();
        for(WorkerSelection w:selected.workers()){
            check.check();String suffix=w.worker().id()+"_"+w.worker().generation();
            workerRaw.put(w.worker(),List.of(allocate(allocator,"RUNTIME_WORKER_CONTEXT_"+suffix,stride(R8NativeActorLowering.WORKER_CONTEXT),w.contextMaximumCharge(),check),
                    allocate(allocator,"RUNTIME_CONTEXT_"+suffix,112,w.runtimeMaximumCharge(),check)));
            observations.put(w.worker(),heap.allocateIdentity());
            stackGrants.put(w.worker(),heap.allocateIdentity());
            stackObservations.put(w.worker(),heap.allocateIdentity());
        }
        Map<Integer,Raw> actorRaw=new LinkedHashMap<>();Map<Integer,List<Long>> slotIds=new LinkedHashMap<>();
        for(ActorSelection a:selected.actors()){
            check.check();actorRaw.put(a.ordinal(),allocate(allocator,"RUNTIME_ACTOR_OCCURRENCES_"+a.ordinal(),occurrenceBytes,a.occurrenceMaximumCharge(),check));
            List<Long> ids=new ArrayList<>();for(int i=0;i<depth;i++){check.check();ids.add(heap.allocateIdentity());}slotIds.put(a.ordinal(),List.copyOf(ids));
        }
        Raw ring=null,rows=null;long drain=0;
        if(selected.ringMode()==RingMode.NEW_SHARED_RUN){
            ring=allocate(allocator,"RUNTIME_OUTCOME_DIRECTORY",stride(R8NativeActorLowering.OUTCOMES),selected.directoryMaximumCharge(),check);
            rows=allocate(allocator,"RUNTIME_OUTCOME_ROWS",Math.multiplyExact((long)selected.outcomeCapacity(),stride(R8NativeActorLowering.OUTCOME)),selected.rowsMaximumCharge(),check);
            drain=heap.allocateIdentity();
        }
        List<Map<String,Object>> workerSelection=new ArrayList<>(),actorSelection=new ArrayList<>();
        for(var item:workerRaw.entrySet())workerSelection.add(Json.obj("worker_id",Long.toString(item.getKey().id()),"worker_generation",Long.toString(item.getKey().generation()),
                "worker_context",wire(item.getValue().get(0)),"runtime_context",wire(item.getValue().get(1)),"root_observation_id",Long.toString(observations.get(item.getKey())),
                "stack_grant_id",Long.toString(stackGrants.get(item.getKey())),"stack_observation_id",Long.toString(stackObservations.get(item.getKey()))));
        for(var item:actorRaw.entrySet())actorSelection.add(Json.obj("ordinal",Integer.toString(item.getKey()),"occurrences",wire(item.getValue()),"slot_ids",slotIds.get(item.getKey()).stream().map(String::valueOf).toList()));
        Ref selection=supervisor.retainMetadata("native-runtime-local-selection",Json.obj("kind","ACTUAL_NATIVE_RUNTIME_BOOTSTRAP_SELECTION","identity",b.plan().identity(),"lease_id",heap.lease().leaseId(),
                "worker_capacity",Integer.toString(selected.workerCapacity()),"actor_capacity",Integer.toString(selected.actorCapacity()),"worker_table",wire(workerTable),"actor_table",wire(actorTable),
                "workers",workerSelection,"actors",actorSelection,"ring_mode",selected.ringMode().name(),"outcome_capacity",Integer.toString(selected.outcomeCapacity()),
                "outcome_directory",ring==null?null:wire(ring),"outcome_rows",rows==null?null:wire(rows),"drain_authority",Long.toString(drain)));
        Map<Allocation,Ref> roles=new LinkedHashMap<>();Backing workerBacking=assign(b,heap,supervisor,workerTable,selection,roles),actorBacking=assign(b,heap,supervisor,actorTable,selection,roles);
        List<WorkerBacking> workerBackings=new ArrayList<>();List<ActorBacking> actorBackings=new ArrayList<>();
        for(var item:workerRaw.entrySet())workerBackings.add(new WorkerBacking(item.getKey(),assign(b,heap,supervisor,item.getValue().get(0),selection,roles),assign(b,heap,supervisor,item.getValue().get(1),selection,roles),observations.get(item.getKey()),stackGrants.get(item.getKey()),stackObservations.get(item.getKey())));
        for(var item:actorRaw.entrySet()){
            Backing occurrences=assign(b,heap,supervisor,item.getValue(),selection,roles);List<Slot> actualSlots=new ArrayList<>();int index=0;
            for(long id:slotIds.get(item.getKey())){
                check.check();Ref slot=supervisor.retainMetadata("native-runtime-occurrence-slot-reservation",Json.obj("kind","ACTUAL_NATIVE_OCCURRENCE_SLOT_RESERVATION","identity",b.plan().identity(),"lease_id",heap.lease().leaseId(),
                        "selection_ref",selection.wire(),"actor_ordinal",Integer.toString(item.getKey()),"ordinal",Integer.toString(index++),"slot_id",Long.toString(id),"allocation_ref",occurrences.allocation().receipt().wire(),"state","NOT_STARTED"));
                actualSlots.add(new Slot(id,slot));
            }
            actorBackings.add(new ActorBacking(item.getKey(),occurrences,actualSlots));
        }
        return new Preallocated(b,heap,supervisor,selected,workerBacking,actorBacking,workerBackings,actorBackings,ring==null?null:assign(b,heap,supervisor,ring,selection,roles),rows==null?null:assign(b,heap,supervisor,rows,selection,roles),drain,selection,roles);
    }
    private static void checkCharge(long bytes,long maximum,long limit){require(bytes>0&&maximum>=bytes&&maximum<=limit,"Actual runtime startup backing exceeds selected charge allowance");}
    private static Raw allocate(R8WindowsStartupAllocator allocator,String role,long bytes,long maximum,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        R8WindowsProtectedMapping mapping=allocator.allocateAdditional(bytes,maximum,check);return new Raw(role,mapping,mapping.localRegion(0,bytes));
    }
    private static Map<String,Object> wire(Raw raw){return wire(raw.role(),raw.region());}
    private static Map<String,Object> wire(String role,Region region){
        Allocation a=region.allocation();return Json.obj("role",role,"allocation_ref",a.receipt().wire(),"mapping_identity",a.mappingIdentity(),"allocation_id",Long.toString(a.allocation()),"allocation_generation",Long.toString(a.generation()),"charge",Long.toString(a.charge()),"address",region.address().toString(),"bytes",Long.toString(region.bytes()),"mapped_bytes",Long.toString(a.mappedBytes()));
    }
    private static Backing assign(Binding b,R8NativeBootstrapHeap heap,R8GuardSupervisor supervisor,Raw raw,Ref selection,Map<Allocation,Ref> roles){
        Allocation a=raw.region().allocation();Ref role=supervisor.retainMetadata("native-runtime-backing-role",Json.obj("kind","ACTUAL_NATIVE_BOOTSTRAP_ROLE_ASSIGNMENT","identity",b.plan().identity(),"lease_id",heap.lease().leaseId(),"allocation_ref",a.receipt().wire(),"role",raw.role(),"selection_ref",selection.wire(),"backing",wire(raw)));
        heap.assignBootstrapRole(heap.reservationFor(a),role);require(roles.putIfAbsent(a,role)==null,"Actual runtime table allocation received two roles");return new Backing(raw.role(),raw.mapping(),raw.region(),role);
    }

    R8WindowsRuntimeTablesController(Preallocated local,R8NativeLedgerBootstrap.Result ledger,R8WindowsProtectedMapping.TargetView ledgerTarget,
                                     R8WindowsGuard.NativeRootGate gate,R8ActorLedger.ActorRecord actor,R8SymbolJson.Checkpoint check){
        this.local=Objects.requireNonNull(local);this.ledger=Objects.requireNonNull(ledger);this.ledgerTarget=Objects.requireNonNull(ledgerTarget);
        this.gate=Objects.requireNonNull(gate);this.actor=Objects.requireNonNull(actor);this.check=Objects.requireNonNull(check);
        for(Backing slot:local.backings())require(backing.putIfAbsent(slot.allocation(),slot)==null,"Actual runtime backing allocation repeated");
        verifyLocalAndLedger();
    }
    /** Fresh current-root target mappings can precede D08 initialization of their context registration rows. */
    Map<Allocation,R8WindowsProtectedMapping.TargetView> mapFreshTargets()throws R8ExecutionGuard.GuardFailure{
        require(state==State.LOCAL,"Actual runtime target mapping already attempted");
        try{
            return gate.withSuspendedRoot(actor,(ownedProcess,gateRef)->{
                verifyLocalAndLedger();require(gate.proof().evidence().equals(gateRef),"Actual runtime mapping gate differs");
                try{
                    for(Backing slot:backing.values()){check.check();targets.put(slot.allocation(),slot.mapping().mapFreshTarget(gate,actor,slot.roleAssignment(),check));}
                }catch(R8ExecutionGuard.GuardFailure failure){
                    if(!failure.startedUnknown()){
                        try{cancelTargets();state=State.REFUSED;}catch(RuntimeException|R8ExecutionGuard.GuardFailure close){failure.addSuppressed(close);holdAll(failure);throw guard("Actual partial runtime mapping cancellation unresolved",true,failure);}
                    }else holdAll(failure);
                    throw failure;
                }
                state=State.TARGETS;return Map.copyOf(targets);
            });
        }catch(R8ExecutionGuard.GuardFailure failure){if(failure.startedUnknown()||state!=State.REFUSED){holdAll(failure);throw guard("Actual runtime fresh target mapping unresolved",true,failure);}throw failure;}
        catch(RuntimeException failure){holdAll(failure);throw guard("Actual runtime fresh target mapping unresolved",true,failure);}
    }
    void bindProductServiceTerminal(R8WindowsServiceTerminalBootstrap controller,R8WindowsServiceTerminalBootstrap.Result actual){
        require(state==State.TARGETS&&productTerminal==null,"Actual product service terminal source unavailable or already selected");
        Objects.requireNonNull(controller).verifyPublished(actual);
        productTerminal=controller;terminalPublication=actual;
    }
    void bindProductArenaGuard(R8WindowsArenaBootstrap.Published actual){
        require(state==State.TARGETS&&productArena==null,"Actual product operation guard source unavailable or already selected");
        Objects.requireNonNull(actual).verifyGuard(gate,actual.guardEndpoint());productArena=actual;
    }
    Result initialize(R8NativeMemoryBootstrap.Result memory,Sources sources,ActualSource initial)throws R8ExecutionGuard.GuardFailure{
        Objects.requireNonNull(memory);Objects.requireNonNull(sources);Objects.requireNonNull(initial);
        require(state==State.TARGETS&&this.memory==null&&this.sources==null&&actualSource==null,"Actual mapped runtime backing not ready for initialization");
        this.memory=memory;this.sources=sources;actualSource=initial;
        try{
            return gate.withSuspendedRoot(actor,(ownedProcess,gateRef)->{
                require(gate.proof().evidence().equals(gateRef),"Actual runtime initialization gate differs");
                verifyRuntimeSource();
                return initializeWithin(0,local.backings());
            });
        }catch(R8ExecutionGuard.GuardFailure failure){if(failure.startedUnknown()||state!=State.REFUSED){holdAll(failure);throw guard("Actual protected runtime startup unresolved",true,failure);}throw failure;}
        catch(RuntimeException failure){holdAll(failure);throw guard("Actual protected runtime startup unresolved",true,failure);}
    }
    private Result initializeWithin(int index,List<Backing> all)throws R8ExecutionGuard.GuardFailure{
        if(index==all.size())return R8NativeRuntimeTablesBootstrap.initialize(local.binding(),ledger,memory,sources,this,check);
        return all.get(index).mapping().withGatedInitialization(gate,actor,()->initializeWithin(index+1,all),check);
    }
    Map<Allocation,R8WindowsProtectedMapping.InitializedTargetView> initializedTargets(){return Map.copyOf(initialized);}
    Map<Allocation,Ref> knownTargetRetirements(){return Map.copyOf(targetRetirements);}

    /** Canonical provider source population from the exact typed admitted worker/actor/endpoint records. */
    static Map<String,Object> sourcePopulation(ActualSource actual){
        List<Map<String,Object>> workers=new ArrayList<>(),actors=new ArrayList<>();
        for(WorkerSeed w:actual.workers()){
            ContextBacking c=w.context();
            workers.add(Json.obj("worker_id",Long.toString(w.worker().id()),"worker_generation",Long.toString(w.worker().generation()),"ordinal",Integer.toString(w.ordinal()),
                    "worker_context",regionWire(w.workerContext()),"context",regionWire(c.region()),"context_scope_kind",c.scopeKind(),"context_scope",Long.toString(c.scope()),"context_scope_identity",Long.toString(c.scopeIdentity()),
                    "context_lifetime",Long.toString(c.lifetime()),"context_region_contract",Long.toString(c.regionContract()),"context_receipt_id",Long.toString(c.receiptId()),"context_receipt",c.actualReceipt().wire(),
                    "worker_scope",Long.toString(w.workerScope()),"lifetime",Long.toString(w.lifetime()),"native_thread_identity",Long.toString(w.nativeThreadIdentity()),"admission_evidence_id",Long.toString(w.admissionEvidenceId()),
                    "lifetime_evidence_id",Long.toString(w.lifetimeEvidenceId()),"current_actor_ordinal",Integer.toString(w.currentActorOrdinal()),"current_actor",Long.toString(w.currentActor()),"current_actor_generation",Long.toString(w.currentActorGeneration()),
                    "physical_root_birth_ref",w.physicalProcess().birth().observation().wire(),"physical_root_prior_ref",w.physicalProcess().priorAdmission().wire(),"native_thread_observation",w.nativeThreadObservation().wire(),"worker_admission",w.workerAdmission().wire()));
        }
        for(ActorSeed a:actual.actors())actors.add(Json.obj("ordinal",Integer.toString(a.ordinal()),"actor",Long.toString(a.actor()),"generation",Long.toString(a.generation()),"owner_worker",Long.toString(a.owner().id()),"owner_worker_generation",Long.toString(a.owner().generation()),
                "scope",Long.toString(a.scope()),"lifecycle_evidence_id",Long.toString(a.lifecycleEvidenceId()),"lifecycle_observation",a.lifecycleObservation().wire(),"occurrences",regionWire(a.occurrences()),
                "slots",a.slots().stream().map(s->Json.obj("id",Long.toString(s.id()),"reservation",s.reservation().wire())).toList()));
        OutcomeRing ring=actual.outcomes();
        return Json.obj("workers",workers,"actors",actors,"outcome_ring",Json.obj("mode",ring.mode().name(),"directory",regionWire(ring.directory()),"rows",regionWire(ring.rows()),"capacity",Integer.toString(ring.capacity()),"drain_authority",Long.toString(ring.drainAuthority()),
                "actual_drain_admission",ring.actualDrainAdmission().wire(),"existing_publication",ring.existingPublication()==null?null:ring.existingPublication().wire()),"services",endpointWire(actual.services()),"guard",endpointWire(actual.guard()),
                "installed_target_views",actual.installedTargetViews().entrySet().stream().sorted(Comparator.comparingLong(e->e.getKey().charge())).map(e->Json.obj("allocation_ref",e.getKey().receipt().wire(),"actual_target_view_ref",e.getValue().wire())).toList());
    }
    private static Map<String,Object> regionWire(Region r){
        var a=r.allocation();return Json.obj("allocation_ref",a.receipt().wire(),"mapping_identity",a.mappingIdentity(),"address",r.address().toString(),"bytes",Long.toString(r.bytes()),"charge",Long.toString(r.charge()));
    }
    private static Map<String,Object> endpointWire(Endpoint e){return Json.obj("kind",e.kind().name(),"backing",regionWire(e.backing()),"layout",e.layout().wire(),"native_publication",e.nativePublication().wire(),"sha256",e.sha256(),"services",e.services().stream().map(s->Json.obj("source_site",Long.toString(s.sourceSite()),"module_key",s.module().wire(),"operation_id",s.operationId(),"service_id",s.serviceId(),"actual_plan",s.actualPlan().wire(),"actual_provider",s.actualProvider().wire(),"actual_guard",s.actualGuard().wire())).toList());}

    private void verifyLocalAndLedger(){
        Binding b=local.binding();var actualGate=gate.proof();require(actualGate.root().equals(actor),"Actual runtime native root differs");
        local.supervisor().nativeActorAuthority().verifyNativeGate(b.plan().operationId(),actualGate);
        Map<String,Object> selected=proof(local.selection(),"ACTUAL_NATIVE_RUNTIME_BOOTSTRAP_SELECTION");
        same(selected,"worker_capacity",Integer.toString(local.selected().workerCapacity()));same(selected,"actor_capacity",Integer.toString(local.selected().actorCapacity()));
        same(selected,"worker_table",wire(local.workers().role(),local.workers().region()));same(selected,"actor_table",wire(local.actors().role(),local.actors().region()));same(selected,"ring_mode",local.selected().ringMode().name());
        same(selected,"outcome_capacity",Integer.toString(local.selected().outcomeCapacity()));same(selected,"drain_authority",Long.toString(local.drainAuthority()));
        same(selected,"outcome_directory",local.outcomeDirectory()==null?null:wire(local.outcomeDirectory().role(),local.outcomeDirectory().region()));
        same(selected,"outcome_rows",local.outcomeRows()==null?null:wire(local.outcomeRows().role(),local.outcomeRows().region()));
        List<Map<String,Object>> workers=new ArrayList<>(),actors=new ArrayList<>();
        for(WorkerBacking w:local.workerBackings())workers.add(Json.obj("worker_id",Long.toString(w.worker().id()),"worker_generation",Long.toString(w.worker().generation()),"worker_context",wire(w.workerContext().role(),w.workerContext().region()),
                "runtime_context",wire(w.runtimeContext().role(),w.runtimeContext().region()),"root_observation_id",Long.toString(w.rootObservation()),
                "stack_grant_id",Long.toString(w.stackGrant()),"stack_observation_id",Long.toString(w.stackObservation())));
        for(ActorBacking a:local.actorBackings())actors.add(Json.obj("ordinal",Integer.toString(a.ordinal()),"occurrences",wire(a.occurrences().role(),a.occurrences().region()),"slot_ids",a.slots().stream().map(s->Long.toString(s.id())).toList()));
        same(selected,"workers",workers);same(selected,"actors",actors);
        require(local.roles().keySet().equals(backing.keySet()),"Actual runtime role allocation population differs");
        for(Backing slot:backing.values()){
            require(slot.roleAssignment().equals(local.roles().get(slot.allocation())),"Actual runtime role assignment ref differs");
            local.heap().verifyBootstrapRole(local.heap().reservationFor(slot.allocation()),slot.roleAssignment());
            Map<String,Object> role=proof(slot.roleAssignment(),"ACTUAL_NATIVE_BOOTSTRAP_ROLE_ASSIGNMENT");same(role,"allocation_ref",slot.allocation().receipt().wire());
            same(role,"selection_ref",local.selection().wire());same(role,"role",slot.role());same(role,"backing",wire(slot.role(),slot.region()));
        }
        local.supervisor().verifyControllerNativeProof(ledger.publication().observed());
        Allocation ledgerAllocation=ledger.admission().ledger().allocation();Map<String,Object> observed=proof(ledgerTarget.observed(),"ACTUAL_NATIVE_BOOTSTRAP_TARGET_VIEW");verifyPhysical(ledgerTarget.observed(),observed,ledgerAllocation);
        same(observed,"mapping_admission_ref",ledgerTarget.admission().wire());same(observed,"local_publication_ref",ledger.publication().observed().wire());
        Ref reserve=local.heap().localLedgerTransactionCompletion(local.heap().reservationFor(ledgerAllocation));same(observed,"actual_ledger_reservation_completion_ref",reserve.wire());
        accounting=ledger.admission().initialAccounting();Map<String,Object> budget=proof(accounting,"ACTUAL_NATIVE_BOOTSTRAP_HEAP_ACCOUNTING");
        same(budget,"reserved","0");same(budget,"unknown","0");heapUsed=Long.parseLong(Json.text(budget.get("used")));nextIdentity=Long.parseLong(Json.text(budget.get("next_identity")));
        require(heapUsed>=0&&heapUsed<=b.grant().profile().cap("native_heap")&&nextIdentity==ledger.admission().nextIdentity(),"Actual runtime preallocated ledger accounting differs");
        Set<Object> charged=new HashSet<>(Json.array(budget.get("allocation_receipts")));
        for(Backing slot:backing.values())require(charged.contains(slot.allocation().receipt().wire()),"Actual runtime backing omitted from ledger accounting");
        for(WorkerBacking w:local.workerBackings())require(w.rootObservation()<nextIdentity&&w.stackGrant()<nextIdentity&&w.stackObservation()<nextIdentity,"Actual runtime worker root/stack observation outside initial ledger namespace");
    }
    private void verifyPhysical(Ref actualView,Map<String,Object> view,Allocation a){
        local.heap().verifyWindowsTargetView(local.heap().reservationFor(a),actualView,gate.proof());
        same(view,"allocation_ref",a.receipt().wire());same(view,"actual_gate_ref",gate.proof().evidence().wire());same(view,"actual_root_birth_ref",actor.birth().observation().wire());
        same(view,"target_mapping_identity",a.mappingIdentity());same(view,"target_region_address",a.base().toString());same(view,"target_region_bytes",Long.toString(a.mappedBytes()));
        same(view,"target_current_protection","PAGE_READWRITE");same(view,"target_region_state","MEM_COMMIT");same(view,"target_region_type","MEM_MAPPED");
        same(view,"actual_exact_same_va",true);same(view,"actual_complete_target_byte_readback",true);same(view,"actual_native_payload_unstarted",true);
    }
    private void verifyRuntimeSource(){
        verifyLocalAndLedger();require(memory!=null&&sources!=null&&actualSource!=null&&targets.size()==backing.size(),"Actual runtime source or target backing absent");
        for(var target:targets.entrySet())local.heap().verifyWindowsTargetView(local.heap().reservationFor(target.getKey()),target.getValue().observed(),gate.proof());
        Map<String,Object> memoryProof=proof(memory.publication().observed(),"ACTUAL_NATIVE_MEMORY_DIRECTORY_PUBLICATION");
        same(memoryProof,"actual_gate_ref",gate.proof().evidence().wire());same(memoryProof,"actual_root_birth_ref",actor.birth().observation().wire());same(memoryProof,"actual_common_ledger_publication_ref",ledger.publication().observed().wire());
        same(memoryProof,"actual_heap_accounting_ref",accounting.wire());same(memoryProof,"directory_address",memory.publication().directoryAddress().toString());
        same(memoryProof,"directory_charge",Long.toString(memory.publication().directoryCharge()));same(memoryProof,"process_scope",Long.toString(memory.publication().processScope()));same(memoryProof,"domain_generation",Long.toString(memory.publication().domainGeneration()));
        previous.clear();addPrevious(ledger.admission().ledger());
        for(var t:List.of(ledger.admission().counters(),ledger.admission().depths(),ledger.admission().denials())){addPrevious(t.descriptor());if(t.backing()!=null)addPrevious(t.backing());}
        Map<Ref,Allocation> memoryAllocations=new LinkedHashMap<>();addMemory(memory.admission().directory(),memoryAllocations);
        for(var t:memory.admission().tables())if(t.backing()!=null)addMemory(t.backing(),memoryAllocations);
        Set<Ref> seen=new HashSet<>();
        for(Object raw:Json.array(memoryProof.get("initialized_target_views"))){
            Ref ref=Ref.read(raw);Map<String,Object> view=proof(ref,"ACTUAL_NATIVE_BOOTSTRAP_TARGET_INITIALIZED_VIEW");Ref allocation=Ref.read(view.get("allocation_ref"));Allocation a=memoryAllocations.get(allocation);
            require(a!=null&&seen.add(allocation),"Actual memory target proof allocation population differs");verifyPhysical(ref,view,a);
        }
        require(seen.equals(memoryAllocations.keySet()),"Actual initialized memory target proof population incomplete");
        Map<String,Object> source=proof(actualSource.actualSource(),"ACTUAL_NATIVE_RUNTIME_INITIAL_SOURCE");same(source,"runtime_selection_ref",local.selection().wire());
        same(source,"actual_gate_ref",gate.proof().evidence().wire());same(source,"actual_root_birth_ref",actor.birth().observation().wire());same(source,"actual_common_ledger_publication_ref",ledger.publication().observed().wire());
        same(source,"actual_memory_publication_ref",memory.publication().observed().wire());same(source,"semantic_site_catalog_ref",sources.semanticSiteCatalog().wire());same(source,"runtime_profile_ref",sources.runtimeProfile().wire());
        same(source,"service_registry_ref",sources.serviceRegistry().wire());same(source,"actual_guard_contract_ref",sources.actualGuardContract().wire());same(source,"actual_runtime_population",sourcePopulation(actualSource));
        local.supervisor().verifyControllerNativeProof(Ref.read(source.get("actual_authority_ref")));
        verifyInitialPopulation();
    }
    private void addPrevious(Region region){previous.computeIfAbsent(region.allocation(),key->new ArrayList<>()).add(region);}
    private void addMemory(Region region,Map<Ref,Allocation> allocations){addPrevious(region);allocations.put(region.allocation().receipt(),region.allocation());}
    /** Actual guarded primary thread observation for the selected initial worker. */
    static Ref retainPrimaryWorkerThread(Preallocated local,R8WindowsGuard.NativeRootGate gate,R8ActorLedger.ActorRecord actor,Worker worker)throws R8ExecutionGuard.GuardFailure{
        require(local.workerBackings().stream().anyMatch(w->w.worker().equals(worker)),"Actual primary worker has no preallocated backing");
        R8WindowsGuard.RootThreadIdentity thread=gate.primaryThread(actor);
        require(thread.processId()==actor.birth().identity().pid()&&thread.threadId()>0&&thread.gateEvidence().equals(gate.proof().evidence()),"Actual guarded primary thread identity differs");
        return local.supervisor().retainMetadata("native-runtime-primary-worker-thread",Json.obj("kind","ACTUAL_NATIVE_RUNTIME_WORKER_THREAD","identity",local.binding().plan().identity(),
                "lease_id",local.heap().lease().leaseId(),"actual_gate_ref",thread.gateEvidence().wire(),"actual_root_birth_ref",actor.birth().observation().wire(),"worker_id",Long.toString(worker.id()),
                "worker_generation",Long.toString(worker.generation()),"process_id",Long.toString(thread.processId()),"thread_id",Long.toString(thread.threadId()),"creation_ticks",Long.toUnsignedString(thread.creationTicks())));
    }
    private void verifyInitialPopulation(){
        Map<Worker,WorkerBacking> expectedWorkers=new LinkedHashMap<>();for(WorkerBacking w:local.workerBackings())expectedWorkers.put(w.worker(),w);
        Set<Worker> seenWorkers=new HashSet<>();
        require(actualSource.workers().size()==1,"Actual initial Windows root has only its observed primary native thread");
        for(WorkerSeed w:actualSource.workers()){
            WorkerBacking expected=expectedWorkers.get(w.worker());
            require(expected!=null&&seenWorkers.add(w.worker())&&w.physicalProcess().equals(actor)&&w.workerContext().equals(expected.workerContext().region())&&w.context().region().equals(expected.runtimeContext().region()),"Actual runtime worker backing or physical root differs");
        }
        require(seenWorkers.equals(expectedWorkers.keySet()),"Actual runtime worker population differs from selected backing");
        Map<Integer,ActorBacking> expectedActors=new HashMap<>();for(ActorBacking a:local.actorBackings())expectedActors.put(a.ordinal(),a);
        Set<Integer> seenActors=new HashSet<>();
        for(ActorSeed actorSeed:actualSource.actors()){
            ActorBacking expected=expectedActors.get(actorSeed.ordinal());
            require(expected!=null&&seenActors.add(actorSeed.ordinal())&&actorSeed.occurrences().equals(expected.occurrences().region())&&actorSeed.slots().equals(expected.slots())&&seenWorkers.contains(actorSeed.owner()),"Actual runtime actor occurrence population differs");
            for(int i=0;i<actorSeed.slots().size();i++){
                Slot slot=actorSeed.slots().get(i);Map<String,Object> proof=proof(slot.reservation(),"ACTUAL_NATIVE_OCCURRENCE_SLOT_RESERVATION");
                same(proof,"selection_ref",local.selection().wire());same(proof,"actor_ordinal",Integer.toString(actorSeed.ordinal()));same(proof,"ordinal",Integer.toString(i));
                same(proof,"slot_id",Long.toString(slot.id()));same(proof,"allocation_ref",expected.occurrences().allocation().receipt().wire());same(proof,"state","NOT_STARTED");
            }
        }
        require(seenActors.equals(expectedActors.keySet()),"Actual runtime actor population differs from selected backing");
        for(WorkerSeed w:actualSource.workers())require(actualSource.actors().stream().anyMatch(a->a.ordinal()==w.currentActorOrdinal()&&a.actor()==w.currentActor()&&a.generation()==w.currentActorGeneration()&&a.scope()==w.workerScope()&&a.owner().equals(w.worker())),"Actual runtime current actor and worker scope differ");
        OutcomeRing outcome=actualSource.outcomes();
        require(outcome.mode()==local.selected().ringMode()&&outcome.capacity()==local.selected().outcomeCapacity(),"Actual runtime outcome mode or capacity differs");
        if(outcome.mode()==RingMode.NEW_SHARED_RUN)require(outcome.directory().equals(local.outcomeDirectory().region())&&outcome.rows().equals(local.outcomeRows().region())&&outcome.drainAuthority()==local.drainAuthority(),"Actual selected fresh outcome backing or drain differs");
        require(actualSource.services().kind()==EndpointKind.EFFECTS_SERVICES&&actualSource.guard().kind()==EndpointKind.GUARD,"Actual runtime opaque endpoint roles differ");
        Set<Allocation> external=new HashSet<>();external.add(actualSource.services().backing().allocation());external.add(actualSource.guard().backing().allocation());
        if(outcome.mode()==RingMode.ATTACH_KNOWN_SHARED_RUN){external.add(outcome.directory().allocation());external.add(outcome.rows().allocation());}
        require(external.equals(actualSource.installedTargetViews().keySet())&&Collections.disjoint(external,backing.keySet()),"Actual installed endpoint/shared outcome target allocation population differs");
        Map<String,Object> budget=proof(accounting,"ACTUAL_NATIVE_BOOTSTRAP_HEAP_ACCOUNTING");Set<Object> charged=new HashSet<>(Json.array(budget.get("allocation_receipts")));
        for(var externalView:actualSource.installedTargetViews().entrySet()){
            Allocation a=externalView.getKey();require(charged.contains(a.receipt().wire()),"Actual installed provider backing omitted from initial ledger accounting");
            local.supervisor().verifyControllerNativeProof(externalView.getValue());Map<String,Object> view=local.supervisor().readNativeAdmissionContent(externalView.getValue());
            require(Set.of("ACTUAL_NATIVE_BOOTSTRAP_TARGET_VIEW","ACTUAL_NATIVE_BOOTSTRAP_TARGET_INITIALIZED_VIEW").contains(view.get("kind")),"Actual installed provider target observation kind differs");
            same(view,"identity",local.binding().plan().identity());same(view,"lease_id",local.heap().lease().leaseId());verifyPhysical(externalView.getValue(),view,a);
        }
    }
    @Override public Admission prepare(Binding binding,R8NativeLedgerBootstrap.Result actualLedger,R8NativeMemoryBootstrap.Result actualMemory,Sources actualSources){
        require(state==State.TARGETS&&local.binding().equals(binding)&&ledger.equals(actualLedger)&&memory.equals(actualMemory)&&sources.equals(actualSources),"Actual runtime bootstrap preparation differs");
        verifyRuntimeSource();
        Ref reservation=local.supervisor().retainMetadata("native-runtime-gated-reservation",Json.obj("kind","ACTUAL_NATIVE_RUNTIME_BOOTSTRAP_RESERVATION","identity",binding.plan().identity(),"lease_id",local.heap().lease().leaseId(),
                "runtime_selection_ref",local.selection().wire(),"actual_initial_source_ref",actualSource.actualSource().wire(),"actual_gate_ref",gate.proof().evidence().wire(),"actual_root_birth_ref",actor.birth().observation().wire(),"actual_heap_accounting_ref",accounting.wire(),
                "allocations",backing.keySet().stream().map(a->a.receipt().wire()).toList(),"target_views",targets.values().stream().map(t->t.observed().wire()).toList()));
        admission=new Admission(reservation,actualSource.actualSource(),accounting,ledgerTarget.observed(),nextIdentity,heapUsed,local.workers().region(),local.selected().workerCapacity(),local.actors().region(),local.selected().actorCapacity(),actualSource.workers(),actualSource.actors(),actualSource.outcomes(),actualSource.services(),actualSource.guard());state=State.ADMITTED;return admission;
    }
    @Override public void verifyAdmission(Binding binding,R8NativeLedgerBootstrap.Result actualLedger,R8NativeMemoryBootstrap.Result actualMemory,Sources actualSources,Admission actual){
        require(state==State.ADMITTED&&local.binding().equals(binding)&&ledger.equals(actualLedger)&&memory.equals(actualMemory)&&sources.equals(actualSources)&&actual.equals(admission),"Actual runtime bootstrap admission differs");
        verifyRuntimeSource();local.supervisor().verifyControllerNativeProof(actual.reserveReceipt());
    }
    @Override public byte[] evidence(Ref actual){local.supervisor().verifyNativeAdmissionReference(actual);return local.supervisor().readNativeAdmissionBytes(actual);}
    @Override public void verifyWorker(Binding b,WorkerSeed worker,R8NativeLedgerBootstrap.Frame frame)throws R8ExecutionGuard.GuardFailure{
        require(local.binding().equals(b)&&actualSource.workers().contains(worker)&&worker.worker().equals(frame.worker())&&worker.physicalProcess().equals(actor),"Actual runtime worker or ledger frame differs");
        R8WindowsGuard.RootThreadIdentity primary=gate.primaryThread(actor);
        require(primary.processId()==actor.birth().identity().pid()&&primary.threadId()==worker.nativeThreadIdentity()&&primary.gateEvidence().equals(gate.proof().evidence()),"Actual physical guarded worker thread differs");
        Map<String,Object> thread=proof(worker.nativeThreadObservation(),"ACTUAL_NATIVE_RUNTIME_WORKER_THREAD");
        same(thread,"actual_gate_ref",primary.gateEvidence().wire());same(thread,"actual_root_birth_ref",actor.birth().observation().wire());
        same(thread,"worker_id",Long.toString(worker.worker().id()));same(thread,"worker_generation",Long.toString(worker.worker().generation()));
        same(thread,"process_id",Long.toString(primary.processId()));same(thread,"thread_id",Long.toString(primary.threadId()));same(thread,"creation_ticks",Long.toUnsignedString(primary.creationTicks()));
        local.supervisor().verifyControllerNativeProof(frame.admission());
        local.supervisor().verifyControllerNativeProof(worker.workerAdmission());local.supervisor().verifyControllerNativeProof(worker.context().actualReceipt());
        actualSource.authority().verifyWorker(b,worker,frame);
    }
    @Override public void verifyActor(Binding b,ActorSeed seed)throws R8ExecutionGuard.GuardFailure{
        require(local.binding().equals(b)&&actualSource.actors().contains(seed),"Actual runtime actor not from admitted source");
        local.supervisor().verifyControllerNativeProof(seed.lifecycleObservation());actualSource.authority().verifyActor(b,seed);
    }
    @Override public void verifyEndpoint(Binding b,Sources actualSources,Endpoint endpoint)throws R8ExecutionGuard.GuardFailure{
        require(local.binding().equals(b)&&sources.equals(actualSources)&&(actualSource.services().equals(endpoint)||actualSource.guard().equals(endpoint)),"Actual opaque runtime endpoint differs");
        if(endpoint.kind()==EndpointKind.EFFECTS_SERVICES){
            require(productTerminal!=null&&terminalPublication.endpoint().equals(endpoint),"Actual runtime services root is not the product terminal directory");
            productTerminal.verifyPublished(terminalPublication);
        }
        if(endpoint.kind()==EndpointKind.GUARD&&productArena!=null){
            productArena.verifyGuard(gate,endpoint);
            require(productArena.guardTargetView().equals(actualSource.installedTargetViews().get(endpoint.backing().allocation())),"Actual operation guard target view differs from product publication");
        }
        actualSource.authority().verifyEndpoint(b,actualSources,endpoint);
    }
    @Override public void verifyExistingOutcome(Binding b,OutcomeRing ring)throws R8ExecutionGuard.GuardFailure{
        require(local.binding().equals(b)&&actualSource.outcomes().equals(ring)&&ring.mode()==RingMode.ATTACH_KNOWN_SHARED_RUN,"Actual existing runtime outcome ring differs");
        actualSource.authority().verifyExistingOutcome(b,ring);
    }
    @Override public Claim claim(Binding binding,Admission actual)throws R8ExecutionGuard.GuardFailure{
        verifyAdmission(binding,ledger,memory,sources,actual);
        start=local.heap().beginGatedInitialization(actual.reserveReceipt(),List.copyOf(backing.keySet()),gate.proof());state=State.CLAIMED;
        for(Backing slot:backing.values()){check.check();slot.mapping().begin(start,check);}
        return start;
    }
    @Override public void verifyClaim(Binding b,Admission actual,Claim claim){
        require(state==State.CLAIMED&&local.binding().equals(b)&&actual.equals(admission)&&claim.equals(start)&&claim.state()==ClaimState.STARTED,"Actual runtime initialization claim differs");
        local.supervisor().nativeActorAuthority().verifyNativeGate(b.plan().operationId(),gate.proof());local.supervisor().verifyControllerNativeProof(claim.evidence());
    }
    private boolean publishedRegion(Region region){
        OutcomeRing outcomes=actualSource.outcomes();return actualSource.services().backing().equals(region)||actualSource.guard().backing().equals(region)
                ||outcomes.mode()==RingMode.ATTACH_KNOWN_SHARED_RUN&&(outcomes.directory().equals(region)||outcomes.rows().equals(region));
    }
    private Backing exactRegion(Region region){Backing slot=backing.get(region.allocation());require(slot!=null&&slot.region().equals(region),"Actual fresh runtime region not admitted");return slot;}
    @Override public byte[] read(Admission actual,Region region,long offset,int bytes)throws R8ExecutionGuard.GuardFailure{
        require((state==State.ADMITTED||state==State.CLAIMED)&&actual.equals(admission)&&offset>=0&&bytes>0&&offset<=region.bytes()-bytes,"Actual runtime read extent/phase differs");
        if(publishedRegion(region)){
            check.check();local.supervisor().nativeActorAuthority().verifyNativeGate(local.binding().plan().operationId(),gate.proof());
            byte[] observed;
            if(actualSource.services().backing().equals(region)){
                require(productTerminal!=null&&terminalPublication.endpoint().backing().equals(region),"Actual product service directory readback source is missing");
                observed=productTerminal.readPublished(terminalPublication,region,offset,bytes);
            }else if(productArena!=null&&actualSource.guard().backing().equals(region)){
                observed=productArena.readGuard(gate,actor,region,offset,bytes,check);
            }else observed=actualSource.authority().readPublished(region,offset,bytes);
            require(observed!=null&&observed.length==bytes,"Actual installed runtime root readback partial");return observed;
        }
        verifyClaim(local.binding(),actual,start);return exactRegion(region).mapping().read(start,region,offset,bytes);
    }
    @Override public void write(Admission actual,Claim claim,Region region,long offset,byte[] bytes)throws R8ExecutionGuard.GuardFailure{
        verifyClaim(local.binding(),actual,claim);exactRegion(region).mapping().write(claim,region,offset,bytes);
    }
    @Override public void fence(Admission actual,Claim claim){
        verifyClaim(local.binding(),actual,claim);for(Backing slot:backing.values())slot.mapping().fence(claim);
    }
    @Override public Publication publish(Binding binding,R8NativeLedgerBootstrap.Result actualLedger,R8NativeMemoryBootstrap.Result actualMemory,Sources actualSources,Admission actual,Claim claim)throws R8ExecutionGuard.GuardFailure{
        require(ledger.equals(actualLedger)&&memory.equals(actualMemory)&&sources.equals(actualSources),"Actual runtime startup publication source differs");
        verifyClaim(binding,actual,claim);fence(actual,claim);
        List<Map<String,Object>> readbacks=new ArrayList<>();
        for(Backing slot:backing.values()){
            Allocation a=slot.allocation();Region full=new Region(a,a.base(),a.mappedBytes());MessageDigest digest=sha256();
            for(long offset=0;offset<a.mappedBytes();){
                check.check();int count=(int)Math.min(8192L,a.mappedBytes()-offset);
                digest.update(slot.mapping().read(claim,full,offset,count));offset=Math.addExact(offset,count);
            }
            readbacks.add(Json.obj("allocation_ref",a.receipt().wire(),"mapping_identity",a.mappingIdentity(),"mapped_bytes",Long.toString(a.mappedBytes()),"sha256",HexFormat.of().formatHex(digest.digest())));
        }
        fullPublication=local.supervisor().retainMetadata("native-runtime-gated-initialization-publication",Json.obj("kind","ACTUAL_NATIVE_BOOTSTRAP_GATED_INITIALIZATION_PUBLICATION",
                "identity",binding.plan().identity(),"lease_id",local.heap().lease().leaseId(),"bootstrap_reservation_ref",claim.reservation().wire(),"claim_ref",claim.evidence().wire(),
                "actual_gate_ref",gate.proof().evidence().wire(),"actual_root_birth_ref",actor.birth().observation().wire(),"allocation_readbacks",readbacks));
        for(Backing slot:backing.values())slot.mapping().finishGated(claim,fullPublication,check);
        for(Backing slot:backing.values())initialized.put(slot.allocation(),slot.mapping().observeInitializedTarget(gate,actor,check));
        Map<Worker,WorkerRoot> roots=new LinkedHashMap<>();
        for(WorkerSeed worker:actual.activeWorkers()){
            WorkerBacking selected=local.workerBackings().stream().filter(w->w.worker().equals(worker.worker())).findFirst().orElseThrow(()->unavailable("Actual worker root backing differs"));
            Ref observed=local.supervisor().retainMetadata("native-runtime-worker-root",Json.obj("kind","ACTUAL_NATIVE_RUNTIME_WORKER_ROOT","identity",binding.plan().identity(),
                    "lease_id",local.heap().lease().leaseId(),"actual_gate_ref",gate.proof().evidence().wire(),"actual_root_birth_ref",actor.birth().observation().wire(),
                    "actual_runtime_selection_ref",local.selection().wire(),"actual_initial_source_ref",actualSource.actualSource().wire(),"actual_gated_initialization_publication_ref",fullPublication.wire(),
                    "actual_common_ledger_publication_ref",ledger.publication().observed().wire(),"actual_memory_publication_ref",memory.publication().observed().wire(),
                    "root_observation_id",Long.toString(selected.rootObservation()),"worker_id",Long.toString(worker.worker().id()),"worker_generation",Long.toString(worker.worker().generation()),
                    "actor_id",Long.toString(worker.currentActor()),"actor_generation",Long.toString(worker.currentActorGeneration()),"native_thread_observation_ref",worker.nativeThreadObservation().wire(),
                    "worker_admission_ref",worker.workerAdmission().wire(),"context_registration_ref",worker.context().actualReceipt().wire(),
                    "context_address",worker.context().region().address().toString(),"worker_context_address",worker.workerContext().address().toString(),
                    "services_address",actual.services().backing().address().toString(),"outcomes_address",actual.outcomes().directory().address().toString(),"guard_address",actual.guard().backing().address().toString(),
                    "memory_directory_address",memory.publication().directoryAddress().toString(),"ledger_address",ledger.publication().ledgerAddress().toString(),
                    "actual_runtime_context_target_view_ref",initialized.get(worker.context().region().allocation()).observed().wire(),
                    "actual_worker_context_target_view_ref",initialized.get(worker.workerContext().allocation()).observed().wire(),"native_runtime_context_initialized",false));
            roots.put(worker.worker(),new WorkerRoot(worker.worker(),worker.currentActor(),worker.currentActorGeneration(),worker.context().region().address(),worker.workerContext().address(),actual.services().backing().address(),
                    actual.outcomes().directory().address(),actual.guard().backing().address(),memory.publication().directoryAddress(),ledger.publication().ledgerAddress(),
                    worker.context(),selected.rootObservation(),observed));
        }
        Ref observed=local.supervisor().retainMetadata("native-runtime-tables-publication",Json.obj("kind","ACTUAL_NATIVE_RUNTIME_TABLES_PUBLICATION","identity",binding.plan().identity(),"lease_id",local.heap().lease().leaseId(),
                "bootstrap_reservation_ref",claim.reservation().wire(),"claim_ref",claim.evidence().wire(),"runtime_selection_ref",local.selection().wire(),"actual_initial_source_ref",actualSource.actualSource().wire(),
                "actual_gated_initialization_publication_ref",fullPublication.wire(),"actual_gate_ref",gate.proof().evidence().wire(),"actual_root_birth_ref",actor.birth().observation().wire(),
                "actual_common_ledger_publication_ref",ledger.publication().observed().wire(),"actual_memory_publication_ref",memory.publication().observed().wire(),"runtime_profile_ref",sources.runtimeProfile().wire(),
                "semantic_site_catalog_ref",sources.semanticSiteCatalog().wire(),"actual_heap_accounting_ref",accounting.wire(),"initialized_target_views",initialized.values().stream().map(v->v.observed().wire()).toList(),
                "installed_target_views",actualSource.installedTargetViews().values().stream().map(Ref::wire).toList(),"worker_root_refs",roots.values().stream().map(w->w.actualObservation().wire()).toList()));
        publication=new Publication(actual.reserveReceipt(),claim.evidence(),observed,sources.runtimeProfile(),sources.semanticSiteCatalog(),actual.outcomes().directory().allocation().mappingIdentity(),actual.outcomes().rows().allocation().mappingIdentity(),roots);
        state=State.PUBLISHED;return publication;
    }
    @Override public void verifyPublication(Binding binding,Admission actual,Claim claim,Publication observed){
        require(state==State.PUBLISHED&&local.binding().equals(binding)&&actual.equals(admission)&&claim.equals(start)&&observed.equals(publication)&&initialized.size()==backing.size(),"Actual runtime table publication differs");
        local.supervisor().verifyControllerNativeProof(observed.observed());local.supervisor().verifyControllerNativeProof(fullPublication);
        for(var target:initialized.entrySet())local.heap().verifyWindowsTargetView(local.heap().reservationFor(target.getKey()),target.getValue().observed(),gate.proof());
    }
    @Override public void cancelUnstarted(Binding binding,Admission actual,Claim refusal)throws R8ExecutionGuard.GuardFailure{
        require(state==State.ADMITTED&&local.binding().equals(binding)&&actual.equals(admission)&&start==null&&refusal==null,"Actual runtime initialization may already have started");
        cancelTargets();state=State.REFUSED;
    }
    private void cancelTargets()throws R8ExecutionGuard.GuardFailure{
        for(Backing slot:backing.values()){
            var target=targets.get(slot.allocation());
            if(slot.mapping().targetRetirementObserved())targetRetirements.put(slot.allocation(),slot.mapping().actualTargetRetirement());
            else if(target!=null)targetRetirements.put(slot.allocation(),slot.mapping().unmapTargetBeforeResume(gate,actor,target,check));
            else require(slot.mapping().targetMappingUnattempted(),"Actual runtime fresh target mapping outcome unresolved");
        }
    }
    @Override public void holdUnknown(Binding binding,Admission actual,Claim possibleStart)throws R8ExecutionGuard.GuardFailure{
        require(local.binding().equals(binding)&&admission.equals(actual),"Foreign actual runtime initialization custody");
        var failure=guard("Actual runtime bootstrap unknown",true,null);holdAll(failure);if(failure.getSuppressed().length>0)throw failure;
    }
    private void holdAll(Throwable failure){
        if(state==State.UNKNOWN)return;state=State.UNKNOWN;
        for(Backing slot:backing.values())try{slot.mapping().hold();}catch(RuntimeException|R8ExecutionGuard.GuardFailure hold){failure.addSuppressed(hold);}
    }

    @Override public void identity(RecordImage image,Field field,BigInteger id){
        if("StepOccurrenceRecord".equals(image.geometry().id())){
            long slotId=image.word("slot_id").longValueExact();ActorSeed a=actualSource.actors().stream().filter(item->item.slots().stream().anyMatch(slot->slot.id()==slotId)).findFirst().orElseThrow(()->unavailable("Actual protected occurrence identity unavailable"));
            long exact=switch(field.name()){case "slot_id"->slotId;case "worker_id"->a.owner().id();case "charge_id"->a.occurrences().charge();case "owner_actor"->a.actor();default->throw unavailable("Actual occurrence identity field differs");};
            require(id.equals(BigInteger.valueOf(exact))&&image.word("worker_generation").equals(BigInteger.valueOf(a.owner().generation())),"Actual protected occurrence worker/slot/charge identity differs");
        }else actualSource.authority().identity(image,field,id);
    }
    @Override public void reference(RecordImage image,Field field,String domain,BigInteger id){actualSource.authority().reference(image,field,domain,id);}
    @Override public void pointer(RecordImage image,Field field,BigInteger address){actualSource.authority().pointer(image,field,address);}
    @Override public void protectedExtent(BigInteger address,BigInteger extent,int alignment,BigInteger charge){
        for(Backing slot:backing.values())if(charge.equals(BigInteger.valueOf(slot.region().charge()))){
            require(targets.containsKey(slot.allocation()),"Actual runtime fresh backing target view unavailable");verifyExtent(List.of(slot.region()),address,extent,alignment);return;
        }
        for(var entry:previous.entrySet())if(charge.equals(BigInteger.valueOf(entry.getKey().charge()))){
            verifyExtent(entry.getValue(),address,extent,alignment);return;
        }
        actualSource.authority().protectedExtent(address,extent,alignment,charge);
    }
    private static void verifyExtent(List<Region> regions,BigInteger address,BigInteger extent,int alignment){
        require(alignment>0&&(alignment&(alignment-1))==0&&address.mod(BigInteger.valueOf(alignment)).signum()==0&&extent.signum()>0
                &&regions.stream().anyMatch(r->address.compareTo(r.address())>=0&&address.add(extent).compareTo(r.address().add(BigInteger.valueOf(r.bytes())))<=0),"Actual runtime extent outside exact observed target region");
    }
    @Override public void processIdentity(BigInteger runtime,BigInteger generation,BigInteger scope){
        require(runtime.equals(BigInteger.valueOf(local.binding().runtime().runtimeInstance()))&&generation.equals(BigInteger.valueOf(memory.publication().domainGeneration()))&&scope.equals(BigInteger.valueOf(memory.publication().processScope())),"Actual runtime process identity differs");
        actualSource.authority().processIdentity(runtime,generation,scope);
    }
    @Override public void commonLedger(BigInteger runtime,BigInteger id,BigInteger generation,BigInteger authority){
        var actual=local.binding().runtime();
        require(runtime.equals(BigInteger.valueOf(actual.runtimeInstance()))&&id.equals(BigInteger.valueOf(actual.ledgerId()))&&generation.equals(BigInteger.valueOf(actual.generation()))&&authority.equals(BigInteger.valueOf(actual.authorityId())),"Actual runtime shared ledger identity differs");
        actualSource.authority().commonLedger(runtime,id,generation,authority);
    }
    @Override public ObservedRecord ledgerDescriptor(RecordImage image,BigInteger address,String field){return actualSource.authority().ledgerDescriptor(image,address,field);}

    private Map<String,Object> proof(Ref ref,String kind){
        local.supervisor().verifyControllerNativeProof(ref);Map<String,Object> value=local.supervisor().readNativeAdmissionContent(ref);
        same(value,"kind",kind);same(value,"identity",local.binding().plan().identity());same(value,"lease_id",local.heap().lease().leaseId());return value;
    }
    private static void same(Map<String,Object> actual,String key,Object expected){require(Objects.equals(actual.get(key),expected),"Actual Windows runtime bootstrap proof differs: "+key);}
    private static int stride(String kind){return R8NativeActorLowering.stride(kind);}
    private static MessageDigest sha256(){try{return MessageDigest.getInstance("SHA-256");}catch(NoSuchAlgorithmException impossible){throw new AssertionError(impossible);}}
    private static AicException unavailable(String detail){return new AicException("E_ENFORCEMENT_UNAVAILABLE",detail);}
    private static void require(boolean valid,String detail){if(!valid)throw unavailable(detail);}
    private static R8ExecutionGuard.GuardFailure guard(String detail,boolean uncertain,Throwable cause){var failure=new R8ExecutionGuard.GuardFailure("E_ENFORCEMENT_UNAVAILABLE",detail,uncertain);if(cause!=null)failure.addSuppressed(cause);return failure;}
}
