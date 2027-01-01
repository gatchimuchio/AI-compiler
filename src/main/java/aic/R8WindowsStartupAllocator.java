package aic;

import aic.R8GuardChannel.Ref;
import aic.R8NativeLedgerBootstrap.Allocation;
import aic.R8NativeReceiptBootstrap.Backing;
import aic.R8NativeReceiptBootstrap.EvidenceDemand;
import aic.R8NativeReceiptBootstrap.Mapped;
import aic.R8NativeReceiptBootstrap.Prepared;
import aic.R8NativeReceiptBootstrap.Role;
import aic.R8NativeReceiptRetention.SlotDemand;
import aic.R8ProtectedNativeManagedPlan.Binding;
import java.nio.file.Path;
import java.util.*;

/** Actual Windows controller-local startup allocations and their first guarded target mapping. */
final class R8WindowsStartupAllocator {
    enum State { NEW, LOCAL_PREPARING, LOCAL_PREPARED, LOCAL_INITIALIZED, TARGET_MAPPING, TARGET_MAPPED, REFUSED, TARGET_REFUSED, CLOSEOUT_PENDING, UNKNOWN, CLOSED }

    /** Optional prior physical reservations for larger receipt tables. All remain charged until actual retirement. */
    record GrowthSelection(long capacity,long maximumCharge){
        GrowthSelection{require(capacity>0&&maximumCharge>=R8NativeReceiptBootstrap.recordBytes(capacity),"Actual receipt growth selection exceeds its charge reservation");}
    }
    record ReceiptSelection(long capacity,long retentionBytes,long ledgerMaximumCharge,Map<Role,Long> receiptMaximumCharges,
                            EvidenceDemand evidence,List<SlotDemand> slots,List<GrowthSelection> growthTables){
        ReceiptSelection(long capacity,long retentionBytes,long ledgerMaximumCharge,Map<Role,Long> receiptMaximumCharges,
                         EvidenceDemand evidence,List<SlotDemand> slots){this(capacity,retentionBytes,ledgerMaximumCharge,receiptMaximumCharges,evidence,slots,List.of());}
        ReceiptSelection{
            receiptMaximumCharges=Map.copyOf(receiptMaximumCharges);slots=List.copyOf(slots);growthTables=List.copyOf(growthTables);Objects.requireNonNull(evidence);
            require(capacity>0&&retentionBytes>0&&ledgerMaximumCharge>0&&receiptMaximumCharges.keySet().equals(EnumSet.allOf(Role.class))
                    &&receiptMaximumCharges.values().stream().allMatch(n->n>0)&&!slots.isEmpty(),"Actual Windows receipt startup selection unavailable");
            long previous=capacity;
            for(GrowthSelection growth:growthTables){require(growth.capacity()>previous,"Actual receipt growth capacities must increase");previous=growth.capacity();}
        }
        long bytes(Role role){return switch(role){
            case DIRECTORY->R8NativeReceiptBootstrap.directoryBytes();
            case RECORDS->R8NativeReceiptBootstrap.recordBytes(capacity);
            case RETENTION->retentionBytes;
        };}
    }
    record LocalReceipt(Role role,R8WindowsProtectedMapping mapping,Backing backing){
        LocalReceipt{Objects.requireNonNull(role);Objects.requireNonNull(mapping);Objects.requireNonNull(backing);}
    }
    record GrowthBacking(GrowthSelection selection,R8WindowsProtectedMapping mapping,Backing backing,Ref role){
        GrowthBacking{for(Object value:List.of(selection,mapping,backing,role))Objects.requireNonNull(value);require(backing.role()==Role.RECORDS&&backing.bytes()==R8NativeReceiptBootstrap.recordBytes(selection.capacity()),"Actual receipt growth backing differs from selected capacity");}
    }
    record LocalPrepared(R8NativeMappedLedgerFactory.Mapped ledger,Map<Role,LocalReceipt> receipts,
                         R8NativeReceiptRetention retention,Prepared receiptBootstrap,List<GrowthBacking> growth){
        LocalPrepared(R8NativeMappedLedgerFactory.Mapped ledger,Map<Role,LocalReceipt> receipts,
                      R8NativeReceiptRetention retention,Prepared receiptBootstrap){this(ledger,receipts,retention,receiptBootstrap,List.of());}
        LocalPrepared{Objects.requireNonNull(ledger);receipts=Map.copyOf(receipts);Objects.requireNonNull(retention);Objects.requireNonNull(receiptBootstrap);growth=List.copyOf(growth);}
    }
    record TargetPrepared(R8WindowsProtectedMapping.TargetView ledger,Map<Role,R8WindowsProtectedMapping.TargetView> physical,
                          Map<Role,Mapped> receiptMappings,Map<Allocation,R8WindowsProtectedMapping.TargetView> growth){
        TargetPrepared(R8WindowsProtectedMapping.TargetView ledger,Map<Role,R8WindowsProtectedMapping.TargetView> physical,
                       Map<Role,Mapped> receiptMappings){this(ledger,physical,receiptMappings,Map.of());}
        TargetPrepared{Objects.requireNonNull(ledger);physical=Map.copyOf(physical);receiptMappings=Map.copyOf(receiptMappings);growth=Map.copyOf(growth);}
        List<Map<String,Object>> growthPopulation(LocalPrepared local){
            require(local.growth().size()==growth.size(),"Actual mapped receipt growth population differs");
            List<Map<String,Object>> rows=new ArrayList<>();
            for(GrowthBacking backing:local.growth()){
                var actual=growth.get(backing.backing().allocation());
                require(actual!=null,"Actual reserved receipt growth target mapping unavailable");
                rows.add(Json.obj("capacity",Long.toString(backing.selection().capacity()),"backing",backing.backing().wire(),
                        "role_ref",backing.role().wire(),"target_view_ref",actual.observed().wire()));
            }
            return List.copyOf(rows);
        }
    }
    record Closeout(List<Allocation> retired,List<Allocation> retained,boolean retentionClosed,Ref commonLedgerTargetRetirement,List<String> unresolved,boolean complete){
        Closeout{retired=List.copyOf(retired);retained=List.copyOf(retained);unresolved=List.copyOf(unresolved);}
    }

    private final R8NativeBootstrapHeap heap;private final R8GuardSupervisor supervisor;private final R8HostProviders.Bound host;
    private final Binding binding;private final Path root;private final Ref exclusiveRoot,approvedPins;
    private final R8NativeMappedLedgerFactory.Windows windows;private final R8Policy.Action action;
    private final Map<Role,LocalReceipt> receipts=new EnumMap<>(Role.class);
    private final List<GrowthBacking> receiptGrowth=new ArrayList<>();
    private final Map<Allocation,R8WindowsProtectedMapping> growthAllocations=new LinkedHashMap<>();
    private final Map<Allocation,R8WindowsProtectedMapping.TargetView> growthTargets=new LinkedHashMap<>();
    private final Map<Allocation,R8WindowsProtectedMapping> additional=new LinkedHashMap<>();
    private final Map<Allocation,R8WindowsProtectedMapping.TargetView> additionalInputTargets=new LinkedHashMap<>();
    private final Map<Role,R8WindowsProtectedMapping.TargetView> receiptTargets=new EnumMap<>(Role.class);
    private final Map<Role,Mapped> composed=new EnumMap<>(Role.class);
    private final Set<Allocation> retired=new LinkedHashSet<>();
    private final List<String> unresolved=new ArrayList<>();
    private State state=State.NEW;
    private R8NativeMappedLedgerFactory.Mapped ledger;
    private R8NativeMappedLedgerFactory.Initialized initialized;
    private Ref mappingAdmission;
    private R8WindowsProtectedMapping.Authority windowsAuthority;
    private R8NativeReceiptRetention retention;
    private Prepared receiptBootstrap;
    private R8WindowsProtectedMapping.TargetView ledgerTarget;
    private R8ProtectedActorAuthority.NativeGate actualGate;
    private Ref commonLedgerTargetRetirement;
    private boolean targetAttempted,retentionClosed,retentionUnresolved;

    R8WindowsStartupAllocator(R8NativeBootstrapHeap heap,R8GuardSupervisor supervisor,R8HostProviders.Bound host,
                              Path root,Ref actualExclusiveRoot,Ref actualApprovedPins,R8NativeMappedLedgerFactory.Windows windows){
        this.heap=Objects.requireNonNull(heap);this.supervisor=Objects.requireNonNull(supervisor);this.host=Objects.requireNonNull(host);
        this.binding=heap.binding();this.root=Objects.requireNonNull(root);exclusiveRoot=Objects.requireNonNull(actualExclusiveRoot);
        approvedPins=Objects.requireNonNull(actualApprovedPins);this.windows=Objects.requireNonNull(windows);
        require(host.grant==binding.grant()&&host.grant.host()==R8Product.Host.WINDOWS&&Set.of(R8Product.Target.T_WX,R8Product.Target.T_WA).contains(host.grant.target()),"Actual Windows startup allocation host or grant differs");
        action=switch(binding.plan().operation()){
            case EXECUTE->R8Policy.Action.EXECUTE;case VERIFY->R8Policy.Action.VERIFY;
            default->throw unavailable("Actual Windows native startup action differs");
        };
        host.grant.require(action);host.grant.require(R8Policy.Action.WRITE_STAGING);
    }
    synchronized State state(){return state;}
    synchronized LocalPrepared local(){
        require(Set.of(State.LOCAL_PREPARED,State.LOCAL_INITIALIZED,State.TARGET_MAPPING,State.TARGET_MAPPED).contains(state)&&receiptBootstrap!=null&&retention!=null&&ledger!=null&&receipts.size()==Role.values().length,"Actual complete local receipt startup backing unavailable");
        return new LocalPrepared(ledger,receipts,retention,receiptBootstrap,receiptGrowth);
    }
    synchronized Map<Allocation,R8WindowsProtectedMapping> additional(){return Map.copyOf(additional);}
    synchronized Ref commonLedgerTargetRetirement(){return commonLedgerTargetRetirement;}

    /** Allocate only from actual selected bounds. Keep this allocator instance if any preparation fails. */
    synchronized LocalPrepared prepareLocal(ReceiptSelection selection,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        Objects.requireNonNull(selection);Objects.requireNonNull(check);require(state==State.NEW,"Actual Windows startup preparation already attempted");
        validateSelection(selection);check.check();state=State.LOCAL_PREPARING;
        boolean retentionAttempted=false;
        try{
            ledger=R8NativeMappedLedgerFactory.map(heap,supervisor,host,root,exclusiveRoot,approvedPins,windows,selection.ledgerMaximumCharge(),check);
            mappingAdmission=R8NativeMappingAuthorities.retainHostAdmission(heap,supervisor,host,root,exclusiveRoot,approvedPins);
            windowsAuthority=R8NativeMappingAuthorities.windows(heap,supervisor,host);
            for(Role role:Role.values()){
                R8WindowsProtectedMapping mapping=allocate(selection.bytes(role),selection.receiptMaximumCharges().get(role),check);
                Backing backing=new Backing(role,mapping.localAllocation(),selection.bytes(role));
                receipts.put(role,new LocalReceipt(role,mapping,backing));
            }
            retentionAttempted=true;
            retention=R8NativeReceiptRetention.reserve(binding,heap,supervisor,receipts.get(Role.RETENTION).backing(),selection.capacity(),selection.evidence(),selection.slots(),check);
            receiptBootstrap=R8NativeReceiptBootstrap.prepare(binding,heap,supervisor,selection.capacity(),
                    receipts.get(Role.DIRECTORY).backing().allocation(),receipts.get(Role.RECORDS).backing().allocation(),
                    receipts.get(Role.RETENTION).backing().allocation(),selection.retentionBytes(),selection.evidence(),retention.reservation(),check);
            // A prior reservation and a distinct physical mapping are needed for each selected
            // possible replacement; their simultaneous charges enter the same initial ledger.
            for(GrowthSelection growth:selection.growthTables()){
                check.check();long bytes=R8NativeReceiptBootstrap.recordBytes(growth.capacity());
                R8WindowsProtectedMapping mapping=allocate(bytes,growth.maximumCharge(),check);
                Allocation allocation=mapping.localAllocation();
                require(growthAllocations.putIfAbsent(allocation,mapping)==null,"Actual receipt growth mapping was registered twice");
                Backing backing=new Backing(Role.RECORDS,allocation,bytes);
                Ref role=supervisor.retainMetadata("native-private-call-growth-backing-role",Json.obj(
                        "kind","ACTUAL_NATIVE_BOOTSTRAP_ROLE_ASSIGNMENT","identity",binding.plan().identity(),"lease_id",heap.lease().leaseId(),
                        "allocation_ref",allocation.receipt().wire(),"role","PRIVATE_CALL_RECORDS","selection_ref",receiptBootstrap.selection().wire(),
                        "backing",backing.wire(),"growth_capacity",Long.toString(growth.capacity())));
                heap.assignBootstrapRole(heap.reservationFor(allocation),role);
                receiptGrowth.add(new GrowthBacking(growth,mapping,backing,role));
            }
            state=State.LOCAL_PREPARED;return local();
        }catch(R8ExecutionGuard.GuardFailure failure){
            retentionUnresolved=retentionAttempted&&retention==null;
            state=failure.startedUnknown()||retentionUnresolved?State.UNKNOWN:State.REFUSED;
            if(state==State.UNKNOWN)unresolved.add("Actual Windows local allocation or reservation occurrence unresolved");
            throw failure;
        }catch(RuntimeException failure){
            retentionUnresolved=retentionAttempted&&retention==null;
            state=State.UNKNOWN;unresolved.add("Actual Windows startup receipt reservation construction unresolved");
            throw guard("Actual Windows startup receipt reservation unavailable",true,failure);
        }
    }

    /** Other actual memory/runtime table planners use this same host admission before ledger initialization. */
    synchronized R8WindowsProtectedMapping allocateAdditional(long bytes,long maximumCharge,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        require(state==State.LOCAL_PREPARED,"Actual additional startup allocation must precede ledger initialization");
        try{
            R8WindowsProtectedMapping mapping=allocate(bytes,maximumCharge,check);
            Allocation physical=mapping.localAllocation();
            require(additional.putIfAbsent(physical,mapping)==null,"Actual additional startup allocation duplicated");
            return mapping;
        }catch(R8ExecutionGuard.GuardFailure failure){
            state=failure.startedUnknown()?State.UNKNOWN:State.REFUSED;if(state==State.UNKNOWN)unresolved.add("Actual additional Windows startup allocation unresolved");throw failure;
        }catch(RuntimeException failure){
            state=State.UNKNOWN;unresolved.add("Actual additional Windows startup allocation registration unresolved");throw guard("Actual additional startup backing unavailable",true,failure);
        }
    }

    synchronized R8WindowsProtectedMapping.TargetView mapInputBank(R8WindowsProtectedMapping mapping,Ref role,R8WindowsGuard.NativeRootGate gate,
                                                                  R8ActorLedger.ActorRecord actor,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        Allocation a=mapping.localAllocation();
        require(state==State.TARGET_MAPPED&&actualGate!=null&&actualGate.equals(gate.proof())&&actualGate.root().equals(actor)
                &&additional.get(a)==mapping&&!additionalInputTargets.containsKey(a),"Actual startup-bank mapping is outside allocated Windows target custody");
        var observed=mapping.mapReadOnlyInputBank(heap,supervisor,role,gate,actor,check);additionalInputTargets.put(a,observed);return observed;
    }

    /** Entry payloads are a separate actual writable protected section, initially
     * virgin and published through the same gated initialization discipline as the
     * other D08 runtime backings. Retain the first view for known startup cancellation. */
    synchronized R8WindowsProtectedMapping.TargetView mapEntryPayload(R8WindowsProtectedMapping mapping,Ref role,R8WindowsGuard.NativeRootGate gate,
            R8ActorLedger.ActorRecord actor,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        return mapAdditionalFresh(mapping,role,gate,actor,"STARTUP_PROTECTED_ENTRY_PAYLOADS",check);
    }
    synchronized R8WindowsProtectedMapping.TargetView mapRegistryBacking(R8WindowsProtectedMapping mapping,Ref role,R8WindowsGuard.NativeRootGate gate,
            R8ActorLedger.ActorRecord actor,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        return mapAdditionalFresh(mapping,role,gate,actor,"IMMUTABLE_TYPE_IDENTITY_DATA",check);
    }
    synchronized R8WindowsProtectedMapping.TargetView mapServiceBacking(R8WindowsProtectedMapping mapping,Ref role,R8WindowsGuard.NativeRootGate gate,
            R8ActorLedger.ActorRecord actor,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        return mapAdditionalFresh(mapping,role,gate,actor,"SERVICE_CALLBACK_PROTECTED_BACKING",check);
    }
    private R8WindowsProtectedMapping.TargetView mapAdditionalFresh(R8WindowsProtectedMapping mapping,Ref role,R8WindowsGuard.NativeRootGate gate,
            R8ActorLedger.ActorRecord actor,String expectedRole,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        Allocation a=mapping.localAllocation();
        require(state==State.TARGET_MAPPED&&actualGate!=null&&actualGate.equals(gate.proof())&&actualGate.root().equals(actor)
                &&additional.get(a)==mapping&&!additionalInputTargets.containsKey(a),"Actual startup mapping is outside allocated Windows target custody");
        heap.verifyBootstrapRole(heap.reservationFor(a),role);require(expectedRole.equals(supervisor.readNativeAdmissionContent(role).get("role")),"Actual protected startup mapping role differs");
        var observed=mapping.mapFreshTarget(gate,actor,role,check);additionalInputTargets.put(a,observed);return observed;
    }

    /** All actual other startup planners must supply their already assigned role proofs here. */
    synchronized R8NativeMappedLedgerFactory.Initialized initializeLedger(Map<Allocation,Ref> exactAdditionalRoles,R8NativeBudgetBridge.Prior prior,
                    List<R8NativeLocalLedgerController.WorkerSeed> workers,long stopSignal,Ref actualStop,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        require(state==State.LOCAL_PREPARED,"Actual Windows local ledger initialization is not ready");
        Map<Allocation,Ref> roles=Map.copyOf(exactAdditionalRoles);
        require(roles.keySet().equals(additional.keySet()),"Actual additional startup role allocation population differs");
        for(var role:roles.entrySet()){check.check();heap.verifyBootstrapRole(heap.reservationFor(role.getKey()),role.getValue());}
        for(Role role:Role.values()){
            LocalReceipt item=receipts.get(role);
            heap.verifyBootstrapRole(heap.reservationFor(item.backing().allocation()),receiptBootstrap.roleAssignments().get(role.ordinal()));
        }
        require(receiptGrowth.size()==growthAllocations.size(),"Actual receipt growth reservation population is incomplete");
        for(GrowthBacking growth:receiptGrowth){check.check();heap.verifyBootstrapRole(heap.reservationFor(growth.backing().allocation()),growth.role());}
        try{
            initialized=ledger.initialize(prior,workers,stopSignal,actualStop,check);
            state=State.LOCAL_INITIALIZED;return initialized;
        }catch(R8ExecutionGuard.GuardFailure failure){
            state=failure.startedUnknown()?State.UNKNOWN:State.REFUSED;if(state==State.UNKNOWN)unresolved.add("Actual local common ledger initialization unresolved");throw failure;
        }catch(RuntimeException failure){state=State.UNKNOWN;unresolved.add("Actual local common ledger initialization unresolved");throw guard("Actual local common ledger initialization unavailable",true,failure);}
    }

    /** This batch admits only the actual common ledger and receipt target backings. */
    synchronized TargetPrepared mapTargets(R8WindowsGuard.NativeRootGate gate,R8ActorLedger.ActorRecord actor,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        Objects.requireNonNull(gate);Objects.requireNonNull(actor);Objects.requireNonNull(check);
        require(state==State.LOCAL_INITIALIZED&&initialized!=null&&!targetAttempted,"Actual local common ledger and receipt backing batch unavailable");
        heap.localLedgerTransactionCompletion(heap.reservationFor(ledger.allocation()));
        actualGate=gate.proof();require(actualGate.root().equals(actor),"Actual Windows startup root gate differs");
        supervisor.nativeActorAuthority().verifyNativeGate(binding.plan().operationId(),actualGate);
        targetAttempted=true;state=State.TARGET_MAPPING;
        try{
            TargetPrepared result=gate.withSuspendedRoot(actor,(ownedProcess,gateRef)->{
                require(actualGate.evidence().equals(gateRef)&&actualGate.root().equals(actor),"Actual Windows startup gate occurrence differs");
                ledgerTarget=ledgerWindows().mapTarget(gate,actor,check);
                for(Role role:Role.values()){
                    check.check();LocalReceipt local=receipts.get(role);Ref assignment=receiptBootstrap.roleAssignments().get(role.ordinal());
                    R8WindowsProtectedMapping.TargetView view=local.mapping().mapFreshTarget(gate,actor,assignment,check);
                    receiptTargets.put(role,view);
                    Mapped mapped=R8WindowsReceiptMapping.compose(receiptBootstrap,heap,supervisor,role,local.mapping(),view,gate,actor,check);
                    composed.put(role,mapped);
                }
                for(GrowthBacking growth:receiptGrowth){
                    check.check();var actual=growth.mapping().mapFreshTarget(gate,actor,growth.role(),check);
                    require(growthTargets.putIfAbsent(growth.backing().allocation(),actual)==null,"Actual receipt growth target backing was observed twice");
                }
                return new TargetPrepared(ledgerTarget,receiptTargets,composed,growthTargets);
            });
            state=State.TARGET_MAPPED;return result;
        }catch(R8ExecutionGuard.GuardFailure failure){
            state=failure.startedUnknown()?State.UNKNOWN:State.TARGET_REFUSED;
            if(state==State.UNKNOWN)holdRetention(failure);
            throw failure;
        }catch(RuntimeException failure){
            state=State.UNKNOWN;var unknown=guard("Actual Windows startup target mapping composition unresolved",true,failure);
            holdRetention(unknown);throw unknown;
        }
    }

    /** Close locally acquired, never-exposed objects while the actual actor ledger proves no native birth. */
    synchronized Closeout closeBeforeRoot(R8SymbolJson.Checkpoint check){
        Objects.requireNonNull(check);require(!targetAttempted&&state!=State.NEW&&state!=State.CLOSED,"Actual pre-root startup closeout unavailable");
        var snapshot=supervisor.nativeActorAuthority().ledger().snapshot();
        require(snapshot.runId().equals(heap.lease().runId())&&!snapshot.nativeDelegated()&&!snapshot.unresolved()&&snapshot.actors().stream().noneMatch(row->row.actor().admission().intent().domain()==R8ActorLedger.Domain.NATIVE&&(row.state()!=R8ActorLedger.State.RETIRED||row.actor().admission().intent().operationId().equals(heap.lease().operationId()))),"Actual pre-root no-native-birth scope unavailable");
        cancelRetention(null,check);
        for(LocalReceipt local:receipts.values())retireLocal(local.backing().allocation(),local.mapping(),null,check);
        growthAllocations.forEach((allocation,mapping)->retireLocal(allocation,mapping,null,check));
        additional.forEach((allocation,mapping)->retireLocal(allocation,mapping,null,check));
        if(ledger!=null){
            if(ledger.state()==R8NativeMappedLedgerFactory.State.RETIRED)retired.add(ledger.allocation());
            else if(ledger.state()!=R8NativeMappedLedgerFactory.State.LOCAL_INITIALIZED&&!retired.contains(ledger.allocation()))
                try{if(ledger.retireUnexposed(check))retired.add(ledger.allocation());}catch(RuntimeException|R8ExecutionGuard.GuardFailure failure){unresolved.add("Actual common ledger local retirement unresolved");}
        }
        return closeout();
    }

    /** The managed settlement owner has independently accepted the unused reservation. */
    synchronized Closeout closeSettledBeforeRoot(Ref settlement,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        Closeout prior=closeBeforeRoot(check);
        require(prior.unresolved().isEmpty()&&prior.retentionClosed()&&ledger!=null&&prior.retained().equals(List.of(ledger.allocation())),"Actual local startup backing retirement incomplete before common ledger release");
        require(ledger.retireUnexposed(check),"Actual local common ledger retirement incomplete");
        Closeout done=closeout();require(done.complete(),"Actual local startup closeout incomplete");
        heap.completeWindowsRetirement(null,settlement);return done;
    }

    /** Retire the observed shared sections only after the entire target actor population and
     * receipt retention have closed, and the actual managed settlement has been verified. */
    synchronized Closeout closeSettledTarget(Ref actualHistory,Ref settlement,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        require(state==State.TARGET_MAPPED&&actualGate!=null&&ledger!=null&&retention!=null&&retention.closed(),"Actual Windows target retention or mapping custody remains open");
        supervisor.nativeActorAuthority().verifyClosedNativeHistory(actualHistory,binding.plan().operationId(),actualGate.root());
        Map<Allocation,R8WindowsProtectedMapping> mappings=new LinkedHashMap<>();
        for(LocalReceipt local:receipts.values())mappings.put(local.backing().allocation(),local.mapping());
        growthAllocations.forEach((allocation,mapping)->require(mappings.putIfAbsent(allocation,mapping)==null,"Duplicate actual receipt growth allocation"));
        additional.forEach((allocation,mapping)->require(mappings.putIfAbsent(allocation,mapping)==null,"Duplicate actual additional allocation"));
        require(!mappings.containsKey(ledger.allocation()),"Actual common ledger appears in other mapping roles");
        Set<Allocation> all=new HashSet<>(mappings.keySet());all.add(ledger.allocation());
        require(all.equals(new HashSet<>(heap.initialAccounting().allocations())),"Actual target allocation population differs from bootstrap custody");
        retentionClosed=true;
        try{
            for(var entry:mappings.entrySet()){
                check.check();Ref proof=entry.getValue().retireTargetAfterExit(actualHistory);
                entry.getValue().retire(proof,check);retired.add(entry.getKey());
            }
            commonLedgerTargetRetirement=ledgerWindows().retireTargetAfterExit(actualHistory);
            require(ledger.retireKnown(commonLedgerTargetRetirement,check),"Actual settled common ledger retirement incomplete");
            Closeout done=closeout();require(done.complete(),"Actual Windows target physical closeout incomplete");
            heap.completeWindowsRetirement(actualHistory,settlement);return done;
        }catch(RuntimeException|R8ExecutionGuard.GuardFailure failure){
            state=State.UNKNOWN;unresolved.add("Actual Windows terminal physical closeout unresolved");throw guard("Actual Windows terminal physical closeout unresolved",true,failure);
        }
    }

    /** A known failed target batch can be unwound only under its exact still-unopened native gate. */
    synchronized Closeout cancelMappedTargetsBeforeResume(R8WindowsGuard.NativeRootGate gate,R8ActorLedger.ActorRecord rootActor,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        require(state==State.TARGET_REFUSED&&actualGate!=null&&actualGate.equals(gate.proof())&&actualGate.root().equals(rootActor),"Actual known failed Windows target mapping closeout unavailable");
        try{
            return gate.withSuspendedRoot(rootActor,(ownedProcess,gateRef)->{
                require(actualGate.evidence().equals(gateRef),"Actual startup cancellation gate differs");
                cancelRetention(actualGate,check);
                for(LocalReceipt local:receipts.values())retireGated(local.backing().allocation(),local.mapping(),receiptTargets.get(local.role()),gate,rootActor,false,check);
                for(var growth:growthAllocations.entrySet())retireGated(growth.getKey(),growth.getValue(),growthTargets.get(growth.getKey()),gate,rootActor,false,check);
                for(var extra:additional.entrySet())retireGated(extra.getKey(),extra.getValue(),additionalInputTargets.get(extra.getKey()),gate,rootActor,false,check);
                retireGated(ledger.allocation(),ledgerWindows(),ledgerTarget,gate,rootActor,true,check);
                return closeout();
            });
        }catch(RuntimeException|R8ExecutionGuard.GuardFailure failure){
            state=State.UNKNOWN;unresolved.add("Actual Windows target cancellation gate outcome unresolved");
            throw guard("Actual Windows target cancellation unresolved",true,failure);
        }
    }
    private void cancelRetention(R8ProtectedActorAuthority.NativeGate gate,R8SymbolJson.Checkpoint check){
        if(retention==null||retentionClosed||retentionUnresolved)return;
        try{
            check.check();Ref reservation=retention.reservation();supervisor.verifyControllerNativeProof(reservation);
            Map<String,Object> actual=supervisor.readNativeAdmissionContent(reservation);
            require("ACTUAL_NATIVE_PRIVATE_CALL_RETENTION_RESERVATION".equals(actual.get("kind"))&&binding.plan().identity().equals(actual.get("identity"))
                    &&heap.lease().leaseId().equals(actual.get("lease_id"))&&Boolean.FALSE.equals(actual.get("target_endpoint_admitted")),"Actual unused receipt slot reservation differs");
            List<String> slots=Json.array(actual.get("actual_reserved_evidence_slots")).stream().map(row->Json.text(Json.object(row).get("slot_artifact_id"))).toList();
            Ref unused=supervisor.retainMetadata("native-private-call-windows-proved-unused",Json.obj("kind","ACTUAL_NATIVE_PRIVATE_CALL_RETENTION_PROVED_UNUSED",
                    "identity",binding.plan().identity(),"lease_id",heap.lease().leaseId(),"retention_reservation_ref",reservation.wire(),
                    "actual_target_retention_endpoint_unpublished",true,"actual_native_receipt_effect_unstarted",true,"unused_slot_artifact_ids",slots,
                    "actual_gate_ref",gate==null?null:gate.evidence().wire()));
            retention.cancelBeforeTarget(unused);retentionClosed=true;
        }catch(RuntimeException failure){retentionUnresolved=true;unresolved.add("Actual receipt retention cancellation unresolved");try{retention.holdUnknown();}catch(RuntimeException hold){unresolved.add("Actual receipt retention unknown-custody hold unresolved");}}
    }
    private void retireLocal(Allocation allocation,R8WindowsProtectedMapping mapping,R8ProtectedActorAuthority.NativeGate gate,R8SymbolJson.Checkpoint check){
        if(retired.contains(allocation))return;
        try{
            Ref proof=gate==null?heap.localRetirement(heap.reservationFor(allocation)):heap.gatedLocalRetirement(heap.reservationFor(allocation),gate);
            mapping.retire(proof,check);retired.add(allocation);
        }catch(RuntimeException|R8ExecutionGuard.GuardFailure failure){unresolved.add("Actual local backing retirement unresolved: "+allocation.charge());}
    }
    private void retireGated(Allocation allocation,R8WindowsProtectedMapping mapping,R8WindowsProtectedMapping.TargetView view,
                             R8WindowsGuard.NativeRootGate gate,R8ActorLedger.ActorRecord actor,boolean common,R8SymbolJson.Checkpoint check){
        if(retired.contains(allocation))return;
        try{
            Ref proof;
            if(mapping.targetRetirementObserved())proof=mapping.actualTargetRetirement();
            else if(view!=null)proof=mapping.unmapTargetBeforeResume(gate,actor,view,check);
            else if(mapping.targetMappingUnattempted())proof=heap.gatedLocalRetirement(heap.reservationFor(allocation),actualGate);
            else{unresolved.add("Actual target backing reference retirement unresolved: "+allocation.charge());return;}
            if(common){
                // Target references have retired. The same local ledger remains authoritative
                // until the actual managed reservation has been independently closed.
                commonLedgerTargetRetirement=proof;
                return;
            }
            mapping.retire(proof,check);
            retired.add(allocation);
        }catch(RuntimeException|R8ExecutionGuard.GuardFailure failure){unresolved.add("Actual gated backing retirement unresolved: "+allocation.charge());}
    }
    private Closeout closeout(){
        if(ledger!=null&&ledger.state()==R8NativeMappedLedgerFactory.State.RETIRED)retired.add(ledger.allocation());
        LinkedHashSet<Allocation> total=new LinkedHashSet<>();if(ledger!=null)total.add(ledger.allocation());
        receipts.values().forEach(r->total.add(r.backing().allocation()));total.addAll(additional.keySet());
        total.addAll(growthAllocations.keySet());
        total.removeAll(retired);
        boolean retentionDone=retentionClosed||retention==null&&!retentionUnresolved;
        boolean complete=total.isEmpty()&&retentionDone&&unresolved.isEmpty();
        state=complete?State.CLOSED:retentionDone&&unresolved.isEmpty()&&ledger!=null&&total.equals(Set.of(ledger.allocation()))?State.CLOSEOUT_PENDING:State.UNKNOWN;
        return new Closeout(List.copyOf(retired),List.copyOf(total),retentionDone,commonLedgerTargetRetirement,unresolved,complete);
    }
    /** Observe the authoritative ledger's later real retirement by the managed settlement owner. */
    synchronized Closeout observeSettledLedgerCloseout(){
        require((state==State.CLOSEOUT_PENDING||state==State.UNKNOWN)&&ledger!=null&&ledger.state()==R8NativeMappedLedgerFactory.State.RETIRED,"Actual authoritative ledger remains in custody");
        return closeout();
    }

    private R8WindowsProtectedMapping allocate(long bytes,long maximumCharge,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        Objects.requireNonNull(check);require(mappingAdmission!=null&&windowsAuthority!=null&&bytes>0&&maximumCharge>=bytes&&maximumCharge<=binding.grant().profile().cap("native_heap"),"Actual Windows startup backing bounds unavailable");
        var request=new R8WindowsProtectedMapping.Request(binding,action,root,host.prepared.install.facts(),windows.systemModules(),mappingAdmission,bytes,maximumCharge);
        return R8WindowsProtectedMapping.create(request,windowsAuthority,check);
    }
    private R8WindowsProtectedMapping ledgerWindows(){return ((R8NativeMappedLedgerFactory.WindowsView)ledger.localView()).actual();}
    private void validateSelection(ReceiptSelection selection){
        var profile=binding.grant().profile();long requested=0;
        for(Role role:Role.values()){
            long bytes=selection.bytes(role),maximum=selection.receiptMaximumCharges().get(role);
            require(maximum>=bytes&&maximum<=profile.cap("native_heap"),"Actual selected receipt backing reservation differs");requested=Math.addExact(requested,bytes);
        }
        for(GrowthSelection growth:selection.growthTables()){
            require(growth.maximumCharge()<=profile.cap("native_heap"),"Actual receipt growth backing exceeds heap cap");
            requested=Math.addExact(requested,R8NativeReceiptBootstrap.recordBytes(growth.capacity()));
        }
        require(requested<=profile.cap("native_heap")&&selection.ledgerMaximumCharge()<=profile.cap("native_heap"),"Actual Windows startup selected heap demand exceeds bound");
        long bytes=0,writes=0,records=0,perFile=0;
        for(SlotDemand slot:selection.slots()){bytes=Math.addExact(bytes,slot.maximumBytes());writes=Math.addExact(writes,slot.maximumWriteBytes());records=Math.addExact(records,slot.maximumRecords());perFile=Math.max(perFile,slot.maximumBytes());}
        EvidenceDemand demand=selection.evidence();
        require(bytes==demand.totalArtifactBytes()&&writes==demand.fileWriteBytes()&&records==demand.recordCount()&&perFile==demand.perFileBytes()
                &&bytes<=profile.cap("total_artifact_bytes")&&writes<=profile.cap("filesystem_write_bytes")&&records<=profile.cap("record_count")
                &&perFile<=profile.cap("per_file_bytes")&&perFile<=profile.cap("artifact_bytes"),"Actual Windows receipt evidence slot population differs from approved demand");
    }
    private static void require(boolean condition,String reason){if(!condition)throw unavailable(reason);}
    private static AicException unavailable(String reason){return new AicException("E_ENFORCEMENT_UNAVAILABLE",reason);}
    private static R8ExecutionGuard.GuardFailure guard(String reason,boolean uncertain,Throwable cause){var error=new R8ExecutionGuard.GuardFailure("E_ENFORCEMENT_UNAVAILABLE",reason,uncertain);error.addSuppressed(cause);return error;}
    private void holdRetention(Throwable cause){retentionUnresolved=true;unresolved.add("Actual private-call target mapping or retention custody unresolved");if(retention!=null)try{retention.holdUnknown();}catch(RuntimeException hold){cause.addSuppressed(hold);}}
}
