package aic;

import aic.R8GuardChannel.Ref;
import aic.R8NativeLedgerBootstrap.Allocation;
import aic.R8NativeManagedLedgerBacking.RuntimeTransactions;
import aic.R8NativeReceiptBootstrap.Role;
import aic.R8ProtectedNativeManagedPlan.*;
import java.nio.file.Path;
import java.util.*;

/** Compose the actual Windows pre-payload startup stages for one protected native execution lease. */
final class R8WindowsStartupCoordinator implements R8NativeManagedLedgerBacking.Bootstrap {
    enum State { NEW, LOCAL_PREPARING, LOCAL_INITIALIZED, RESERVATION_OBSERVED, TARGET_INITIALIZING, TARGET_READY, CLOSED, UNKNOWN }

    record LocalPlan(R8WindowsStartupAllocator.ReceiptSelection receipts,long directoryMaximumCharge,List<R8WindowsMemoryBootstrapController.TableSelection> memoryTables,
                     R8WindowsRuntimeTablesController.Selection runtime,R8WindowsServiceTerminalBootstrap.Selection serviceTerminals,
                     List<R8NativeLocalLedgerController.WorkerSeed> workers,long stopSignal,Ref actualStop,R8WindowsArenaBootstrap.Selection arena){
        LocalPlan(R8WindowsStartupAllocator.ReceiptSelection receipts,long directoryMaximumCharge,List<R8WindowsMemoryBootstrapController.TableSelection> memoryTables,
                  R8WindowsRuntimeTablesController.Selection runtime,R8WindowsServiceTerminalBootstrap.Selection serviceTerminals,
                  List<R8NativeLocalLedgerController.WorkerSeed> workers,long stopSignal,Ref actualStop){
            this(receipts,directoryMaximumCharge,memoryTables,runtime,serviceTerminals,workers,stopSignal,actualStop,null);
        }
        LocalPlan{
            Objects.requireNonNull(receipts);Objects.requireNonNull(runtime);Objects.requireNonNull(serviceTerminals);Objects.requireNonNull(actualStop);
            memoryTables=List.copyOf(memoryTables);workers=List.copyOf(workers);
            require(directoryMaximumCharge>=1600&&stopSignal>0&&!workers.isEmpty(),"Actual native startup selection unavailable");
            Set<Worker> selected=new HashSet<>(runtime.workers().stream().map(R8WindowsRuntimeTablesController.WorkerSelection::worker).toList());
            require(workers.size()==selected.size()&&selected.equals(new HashSet<>(workers.stream().map(R8NativeLocalLedgerController.WorkerSeed::worker).toList())),"Actual initial runtime worker pre-admission population differs");
        }
    }
    record Preallocation(Binding binding,LeaseIdentity lease,R8NativeBootstrapHeap heap,R8GuardSupervisor supervisor,
                         R8WindowsStartupAllocator allocator,LocalPlan plan,R8WindowsStartupAllocator.LocalPrepared receiptBacking,
                         R8WindowsMemoryBootstrapController.Preallocated memory,R8WindowsRuntimeTablesController.Preallocated runtime,
                         R8WindowsServiceTerminalBootstrap.Preallocated serviceTerminals,R8WindowsArenaBootstrap.Prepared arena,
                         R8NativeStartupSources.Retained startupSources,Map<String,R8LinuxStartupEndpoint.Ids> loaderIds,R8WindowsStartupBank inputBank,R8WindowsEntryIssuance entryIssuance){
        Preallocation{for(Object value:List.of(binding,lease,heap,supervisor,allocator,plan,receiptBacking,memory,runtime,serviceTerminals,startupSources))Objects.requireNonNull(value);loaderIds=Map.copyOf(loaderIds);}
    }
    record Local(Preallocation preallocation,R8NativeMappedLedgerFactory.Initialized ledger){
        Local{Objects.requireNonNull(preallocation);Objects.requireNonNull(ledger);}
    }
    record TargetScope(Local local,R8WindowsGuard.NativeRootGate gate,R8ActorLedger.ActorRecord root,
                       R8WindowsStartupAllocator.TargetPrepared receiptMappings,
                       Map<Allocation,R8WindowsProtectedMapping.TargetView> runtimeTargets,R8WindowsProtectedMapping.TargetView serviceTerminalTarget,Ref actualPrimaryThread,
                       R8WindowsArenaBootstrap.Published arena){
        TargetScope{
            for(Object value:List.of(local,gate,root,receiptMappings,serviceTerminalTarget,actualPrimaryThread))Objects.requireNonNull(value);
            runtimeTargets=Map.copyOf(runtimeTargets);
        }
    }
    record RuntimeInputs(R8NativeRuntimeTablesBootstrap.Sources sources,R8WindowsRuntimeTablesController.ActualSource actual){
        RuntimeInputs{Objects.requireNonNull(sources);Objects.requireNonNull(actual);}
    }
    record TargetMaterial(TargetScope scope,R8NativeMemoryBootstrap.Result memory,R8NativeRuntimeTablesBootstrap.Result runtime,
                          R8WindowsNativeLedgerCustody.Result ledgerCustody,R8NativeReceiptBootstrap.TargetGrant receipts,
                          R8WindowsServiceTerminalBootstrap.Result serviceTerminals,Ref actualRootManagedAccounting,Ref actualPrimaryStack,Ref startupInputMapping,
                          R8WindowsRootedIdentity rootedIdentity,Ref rootedIdentityInstallation){
        TargetMaterial{for(Object value:List.of(scope,memory,runtime,ledgerCustody,receipts,serviceTerminals,actualRootManagedAccounting,actualPrimaryStack))Objects.requireNonNull(value);}
    }
    record Ready(TargetMaterial material,Ref actualNativeStartupEndpoint){
        Ready{Objects.requireNonNull(material);Objects.requireNonNull(actualNativeStartupEndpoint);}
    }

    /** Installed implementation only. Each source or endpoint must be an actual protected occurrence
     * supplied by the authorized provider. The coordinator does not manufacture opaque runtime rows. */
    interface InstalledSource {
        LocalPlan select(Binding binding,LeaseIdentity lease,R8NativeBootstrapHeap heap,R8NativeBudgetBridge.Prior prior,List<R8EffectBroker.FileAllowance> files,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure;
        Map<Allocation,Ref> allocateOtherRoles(Preallocation actual,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure;
        RuntimeTransactions runtimeTransactions(Local actual,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure;
        void prepareOpaqueTargetRoots(TargetScope actual,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure;
        R8WindowsMemoryBootstrapController.InitialRows initialMemory(TargetScope actual,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure;
        List<R8WindowsServiceTerminalBootstrap.Installed> installedServiceTerminals(TargetScope actual,R8NativeMemoryBootstrap.Result memory,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure;
        RuntimeInputs initialRuntime(TargetScope actual,R8NativeMemoryBootstrap.Result memory,R8WindowsServiceTerminalBootstrap.Result terminal,
                                     R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure;
        Ref retentionEndpoint(TargetScope actual,R8NativeMemoryBootstrap.Result memory,R8NativeRuntimeTablesBootstrap.Result runtime,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure;
        /** Bind the physically observed root conversion into the same actual native managed transaction source. */
        Ref attachRootAccounting(Local actual,RuntimeTransactions transactions,R8WindowsRootLedgerAccounting.Result rootAccounting,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure;
        default R8WindowsRootedIdentity rootedIdentity(){return null;}
        default Ref rootedIdentityInstallation(){return null;}
        /** Actually install and observe the protected startup endpoint used by generated native code. */
        default Ref publishStartup(TargetMaterial actual,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
            return R8WindowsStartupEndpoint.publish(actual,actual.startupInputMapping(),check);
        }
    }

    private final Binding binding;
    private final R8GuardSupervisor supervisor;
    private final R8HostProviders.Bound host;
    private final Path root;
    private final Ref actualExclusiveRoot,actualApprovedPins;
    private final R8NativeMappedLedgerFactory.Windows windows;
    private final InstalledSource provider;
    private final R8SymbolJson.Checkpoint baseCheck;
    private State state=State.NEW;
    private LeaseIdentity lease;
    private R8NativeBootstrapHeap heap;
    private R8WindowsStartupAllocator allocator;
    private Local local;
    private RuntimeTransactions delegate;
    private R8NativeLocalLedgerReservation.Result reservation;
    private R8WindowsMemoryBootstrapController memoryController;
    private R8WindowsRuntimeTablesController runtimeController;
    private R8WindowsServiceTerminalBootstrap terminalController;
    private TargetMaterial material;
    private Ready ready;
    private R8SymbolJson.Checkpoint check;

    R8WindowsStartupCoordinator(Binding binding,R8GuardSupervisor supervisor,R8HostProviders.Bound host,Path root,Ref actualExclusiveRoot,
                                Ref actualApprovedPins,R8NativeMappedLedgerFactory.Windows windows,InstalledSource provider,R8SymbolJson.Checkpoint check){
        this.binding=Objects.requireNonNull(binding);this.supervisor=Objects.requireNonNull(supervisor);this.host=Objects.requireNonNull(host);
        this.root=Objects.requireNonNull(root);this.actualExclusiveRoot=Objects.requireNonNull(actualExclusiveRoot);this.actualApprovedPins=Objects.requireNonNull(actualApprovedPins);
        this.windows=Objects.requireNonNull(windows);this.provider=Objects.requireNonNull(provider);baseCheck=Objects.requireNonNull(check);
        require(host.grant==binding.grant()&&host.grant.host()==R8Product.Host.WINDOWS,"Actual Windows startup coordinator grant differs");
    }
    synchronized State state(){return state;}
    synchronized Local local(){return local;}
    synchronized R8WindowsMemoryBootstrapController memoryController(){return memoryController;}
    synchronized R8WindowsRuntimeTablesController runtimeController(){return runtimeController;}
    synchronized TargetMaterial material(){return material;}
    synchronized R8WindowsRootLedgerAccounting.Result observedRootAccounting(){
        return local==null?null:heap.observedWindowsRootAccounting(local.ledger().result().admission().ledger().allocation());
    }
    synchronized Ready ready(){require(state==State.TARGET_READY&&ready!=null,"Actual Windows startup endpoint not ready");return ready;}

    /** The installed receipt-drain route consumes the exact startup-owned mappings and independently observed live root.
     * Even continuity acquisition occurs inside the retention slot's one-shot attempt. */
    synchronized R8NativeReceiptRetention.Ack drainReceipt(R8NativeReceiptRetention.Ticket ticket,String slot,Ref ticketReservation,
                                                          long selectedRecordsCharge,R8WindowsPrivateReceiptCapture.Selection selection){
        Ready actual=ready();var target=actual.material();var pre=target.scope().local().preallocation();
        return pre.receiptBacking().retention().drainWindows(ticket,slot,ticketReservation,()->{
            var live=supervisor.nativeActorAuthority().liveWindowsRoot(binding.plan().operationId());
            require(live.gate().equals(target.scope().gate().proof())&&live.startup().equals(actual.actualNativeStartupEndpoint()),"Actual receipt drain root/startup differs");
            var memory=pre.memory().directory();var memoryTarget=memoryController.initializedTargets().get(memory.allocation());
            require(memoryTarget!=null,"Actual initialized memory directory view unavailable");
            var memoryView=receiptView(memory.mapping(),memory.region(),memory.roleAssignment(),memoryTarget.observed(),live);
            var localDirectory=pre.receiptBacking().receipts().get(Role.DIRECTORY);
            var directoryView=receiptView(localDirectory.mapping(),new R8NativeLedgerBootstrap.Region(localDirectory.backing().allocation(),target.receipts().directory(),localDirectory.backing().bytes()),
                    pre.receiptBacking().receiptBootstrap().roleAssignments().get(Role.DIRECTORY.ordinal()),target.scope().receiptMappings().physical().get(Role.DIRECTORY).observed(),live);
            var localRecords=pre.receiptBacking().receipts().get(Role.RECORDS);
            R8WindowsPrivateReceiptCapture.View recordsView;
            if(localRecords.backing().allocation().charge()==selectedRecordsCharge){
                recordsView=receiptView(localRecords.mapping(),new R8NativeLedgerBootstrap.Region(localRecords.backing().allocation(),target.receipts().records(),localRecords.backing().bytes()),
                        pre.receiptBacking().receiptBootstrap().roleAssignments().get(Role.RECORDS.ordinal()),target.scope().receiptMappings().physical().get(Role.RECORDS).observed(),live);
            }else{
                List<R8WindowsStartupAllocator.GrowthBacking> candidates=pre.receiptBacking().growth().stream().filter(item->item.backing().allocation().charge()==selectedRecordsCharge).toList();
                require(candidates.size()==1,"Actual selected current receipt growth allocation unavailable");
                var grown=candidates.get(0);var mapped=target.scope().receiptMappings().growth().get(grown.backing().allocation());
                require(mapped!=null,"Actual grown receipt target view unavailable");
                recordsView=receiptView(grown.mapping(),new R8NativeLedgerBootstrap.Region(grown.backing().allocation(),mapped.actual().address(),grown.backing().bytes()),grown.role(),mapped.observed(),live);
            }
            var localRetention=pre.receiptBacking().receipts().get(Role.RETENTION);
            var retentionView=receiptView(localRetention.mapping(),new R8NativeLedgerBootstrap.Region(localRetention.backing().allocation(),target.receipts().retention(),localRetention.backing().bytes()),
                    pre.receiptBacking().receiptBootstrap().roleAssignments().get(Role.RETENTION.ordinal()),
                    target.scope().receiptMappings().physical().get(Role.RETENTION).observed(),live);
            return new R8WindowsPrivateReceiptCapture.Views(live,memoryView,directoryView,recordsView,retentionView);
        },selection);
    }
    private R8WindowsPrivateReceiptCapture.View receiptView(R8WindowsProtectedMapping mapping,R8NativeLedgerBootstrap.Region region,Ref role,Ref view,
                                                            R8ProtectedActorAuthority.LiveWindowsRoot live)throws R8ExecutionGuard.GuardFailure{
        Ref continuity=mapping.retainLiveContinuity(heap,supervisor,region,role,view,live,check);
        return new R8WindowsPrivateReceiptCapture.View(mapping,region,role,view,continuity);
    }

    @Override public synchronized R8NativeManagedLedgerBacking.Prepared prepare(LeaseIdentity actualLease,Binding requested,R8NativeBudgetBridge.Prior prior,
                                List<R8EffectBroker.FileAllowance> files,long deadlineNanos)throws R8ExecutionGuard.GuardFailure{
        require(state==State.NEW&&requested.equals(binding)&&prior.matches(actualLease)&&System.nanoTime()-deadlineNanos<0,"Actual Windows startup local preparation unavailable");
        lease=actualLease;files=List.copyOf(files);state=State.LOCAL_PREPARING;
        check=()->{baseCheck.check();require(System.nanoTime()-deadlineNanos<0,"Actual Windows startup lease deadline elapsed");};
        try{
            check.check();heap=new R8NativeBootstrapHeap(binding,lease,supervisor);
            Ref materialRef=R8LinuxStartupBank.materialRef(heap,supervisor);
            var input=R8NativeStartupBank.readMaterial(R8EvidenceStore.ContentRef.present(materialRef.artifactId(),materialRef.mediaType(),materialRef.sizeBytes(),materialRef.sha256(),materialRef.location()),supervisor.readNativeAdmissionContent(materialRef));
            if(!input.protectedArguments().isEmpty())throw new R8ExecutionGuard.GuardFailure("E_ENFORCEMENT_UNAVAILABLE","Actual Windows protected root/token entry authority unavailable",false);
            allocator=new R8WindowsStartupAllocator(heap,supervisor,host,root,actualExclusiveRoot,actualApprovedPins,windows);
            LocalPlan plan=Objects.requireNonNull(provider.select(binding,lease,heap,prior,files,check));
            if(!input.protectedArguments().isEmpty())plan=new LocalPlan(plan.receipts(),plan.directoryMaximumCharge(),R8WindowsEntryIssuance.withEntryCapacity(plan.memoryTables(),input.protectedArguments().size()),plan.runtime(),plan.serviceTerminals(),plan.workers(),plan.stopSignal(),plan.actualStop(),plan.arena());
            R8WindowsStartupAllocator.LocalPrepared receipt=allocator.prepareLocal(plan.receipts(),check);
            var memory=R8WindowsMemoryBootstrapController.preallocate(allocator,heap,supervisor,plan.directoryMaximumCharge(),plan.memoryTables(),check);
            var runtime=R8WindowsRuntimeTablesController.preallocate(allocator,heap,supervisor,plan.runtime(),check);
            var terminal=R8WindowsServiceTerminalBootstrap.preallocate(allocator,heap,supervisor,plan.serviceTerminals(),check);
            var arena=plan.arena()==null?null:R8WindowsArenaBootstrap.preallocate(allocator,heap,supervisor,plan.arena(),check);
            var bank=R8WindowsStartupBank.prepare(heap,supervisor,allocator,materialRef,input,check);
            var startupSources=R8NativeStartupSources.read(binding,supervisor,check);
            var entryIssuance=R8WindowsEntryIssuance.reserve(binding,heap,supervisor,allocator,materialRef,input,startupSources,files,check);
            Map<String,R8LinuxStartupEndpoint.Ids> loaderIds=new LinkedHashMap<>();
            for(var anchor:startupSources.loaderAnchors())require(loaderIds.putIfAbsent(anchor.key(),new R8LinuxStartupEndpoint.Ids(heap.allocateIdentity(),heap.allocateIdentity(),heap.allocateIdentity()))==null,"Actual Windows loader observation reservation repeated");
            Preallocation preallocation=new Preallocation(binding,lease,heap,supervisor,allocator,plan,receipt,memory,runtime,terminal,arena,startupSources,loaderIds,bank,entryIssuance);
            Map<Allocation,Ref> roles=new LinkedHashMap<>();addRoles(roles,memory.roles());addRoles(roles,runtime.roles());addRoles(roles,terminal.roles());
            if(arena!=null)addRoles(roles,arena.roles());
            if(bank!=null)addRoles(roles,bank.roles());
            if(entryIssuance!=null)addRoles(roles,entryIssuance.roles());
            addRoles(roles,Objects.requireNonNull(provider.allocateOtherRoles(preallocation,check)));
            var initialized=allocator.initializeLedger(roles,prior,plan.workers(),plan.stopSignal(),plan.actualStop(),check);
            local=new Local(preallocation,initialized);
            delegate=Objects.requireNonNull(provider.runtimeTransactions(local,check));state=State.LOCAL_INITIALIZED;
            return new R8NativeManagedLedgerBacking.Prepared(supervisor,heap,receipt.ledger(),initialized,new ActualTransactions(delegate),check);
        }catch(RuntimeException|R8ExecutionGuard.GuardFailure failure){
            state=State.UNKNOWN;if(failure instanceof R8ExecutionGuard.GuardFailure guard)throw guard;throw guard("Actual Windows startup local preparation unresolved",true,failure);
        }
    }
    private static void addRoles(Map<Allocation,Ref> expected,Map<Allocation,Ref> actual){
        actual.forEach((allocation,ref)->require(expected.putIfAbsent(Objects.requireNonNull(allocation),Objects.requireNonNull(ref))==null,"Actual startup allocation appears in more than one role population"));
    }
    private final class ActualTransactions implements RuntimeTransactions {
        private final RuntimeTransactions actual;
        ActualTransactions(RuntimeTransactions actual){this.actual=actual;}
        @Override public void attach(LeaseIdentity actualLease,Binding requested,R8NativeLocalLedgerReservation.Result actualReservation)throws R8ExecutionGuard.GuardFailure{
            synchronized(R8WindowsStartupCoordinator.this){
                require(state==State.LOCAL_INITIALIZED&&lease.equals(actualLease)&&binding.equals(requested)&&reservation==null,"Actual Windows startup managed reservation occurrence differs");
                actualReservation.verify(lease,binding,actualReservation.receipt(),supervisor);
                require(heap.localLedgerTransactionCompletion(heap.reservationFor(local.preallocation().receiptBacking().ledger().allocation())).equals(actualReservation.actualMutation()),"Actual Windows startup reservation mutation proof differs");
                reservation=actualReservation;state=State.RESERVATION_OBSERVED;
            }
            try{actual.attach(actualLease,requested,actualReservation);}catch(RuntimeException|R8ExecutionGuard.GuardFailure failure){synchronized(R8WindowsStartupCoordinator.this){state=State.UNKNOWN;}throw failure;}
        }
        @Override public Receipt observation(LeaseIdentity actualLease,Ref receipt,String observationId){return actual.observation(actualLease,receipt,observationId);}
        @Override public R8NativeManagedLedgerBacking.WindowsTerminal windowsTerminal(LeaseIdentity actualLease,Map<String,Object> actualOutcome,Map<String,Long> actualCommonCounters,Map<String,Long> actualFileEntries)throws R8ExecutionGuard.GuardFailure{return actual.windowsTerminal(actualLease,actualOutcome,actualCommonCounters,actualFileEntries);}
        @Override public Receipt settleKnownUnused(LeaseIdentity actualLease,String nativeReservation,String settlementId,Ref priorReceipt)throws R8ExecutionGuard.GuardFailure{return actual.settleKnownUnused(actualLease,nativeReservation,settlementId,priorReceipt);}
        @Override public Receipt holdUnknown(LeaseIdentity actualLease,String nativeReservation,String observationId,Ref priorReceipt){return actual.holdUnknown(actualLease,nativeReservation,observationId,priorReceipt);}
        @Override public void verifyPhysicalTransaction(LeaseIdentity actualLease,Binding requested,Receipt receipt){actual.verifyPhysicalTransaction(actualLease,requested,receipt);}
        @Override public NativeCapture capture(LeaseIdentity actualLease,Ref snapshot){return actual.capture(actualLease,snapshot);}
        @Override public void acceptVerifiedSettlement(LeaseIdentity actualLease,Receipt settlement)throws R8ExecutionGuard.GuardFailure{
            synchronized(R8WindowsStartupCoordinator.this){
                require(lease.equals(actualLease)&&reservation!=null&&settlement.transition()==Transition.SETTLE&&(state==State.RESERVATION_OBSERVED||state==State.TARGET_READY),"Actual Windows startup settlement occurrence unavailable");
                try{
                    if(state==State.RESERVATION_OBSERVED){
                        require(material==null&&reservation.receipt().evidence().equals(settlement.priorReceipt())&&settlement.admittedSteps()==0,"Actual unexposed Windows reservation settlement differs");
                        allocator.closeSettledBeforeRoot(settlement.evidence(),baseCheck);
                    }else{
                        Ref history=supervisor.nativeActorAuthority().closedNativeHistory(lease.operationId(),material.scope().root());
                        // The actual runtime transaction source owns its receipt retention endpoint.
                        // Keep all startup backings charged until it has closed that endpoint.
                        try{
                            verifyTerminalSettlementBytes(actual,settlement,history);
                            actual.acceptVerifiedSettlement(actualLease,settlement);
                        }
                        catch(RuntimeException|R8ExecutionGuard.GuardFailure unresolved){
                            try{retainUnresolvedTerminalReceipts(history,settlement.evidence());}
                            catch(RuntimeException|R8ExecutionGuard.GuardFailure captureFailure){unresolved.addSuppressed(captureFailure);}
                            throw unresolved;
                        }
                        if(!local.preallocation().receiptBacking().retention().closed()){
                            retainUnresolvedTerminalReceipts(history,settlement.evidence());
                            throw new R8ExecutionGuard.GuardFailure("E_ENFORCEMENT_UNAVAILABLE","Actual Windows native receipt retention still unresolved",true);
                        }
                        allocator.closeSettledTarget(history,settlement.evidence(),baseCheck);
                    }
                    state=State.CLOSED;
                }catch(RuntimeException|R8ExecutionGuard.GuardFailure failure){state=State.UNKNOWN;throw guard("Actual Windows startup settlement closeout unresolved",true,failure);}
            }
        }
    }

    /** The provider's typed settlement snapshot is also independently compared against the
     * real section still held by this coordinator after all target actors have retired. */
    private void verifyTerminalSettlementBytes(RuntimeTransactions actual,Receipt settlement,Ref history)throws R8ExecutionGuard.GuardFailure{
        NativeCapture captured=Objects.requireNonNull(actual.capture(lease,settlement.afterSnapshot()));
        require(settlement.afterSnapshot().equals(captured.snapshotRef()),"Actual Windows terminal settlement snapshot reference differs");
        captured.verifyCaptured(lease,binding.actualControllerAdmission());
        var mapping=((R8NativeMappedLedgerFactory.WindowsView)local.preallocation().receiptBacking().ledger().localView()).actual();
        var admission=local.ledger().result().admission();
        List<R8NativeLedgerBootstrap.Region> regions=new ArrayList<>();
        regions.add(admission.ledger());
        for(var table:List.of(admission.counters(),admission.depths(),admission.denials())){
            regions.add(table.descriptor());
            if(table.backing()!=null)regions.add(table.backing());
        }
        long deadline=Math.addExact(System.nanoTime(),5_000_000_000L);
        R8SymbolJson.Checkpoint terminalCheck=()->require(System.nanoTime()-deadline<0,"Actual Windows terminal section readback deadline elapsed");
        List<Map<String,Object>> observations=new ArrayList<>();
        for(var region:regions){
            byte[] retained=captured.read(region.address(),Math.toIntExact(region.bytes()),java.math.BigInteger.valueOf(region.charge()));
            require(retained.length==region.bytes(),"Actual Windows terminal settlement snapshot extent differs");
            for(long offset=0;offset<region.bytes();){
                terminalCheck.check();int count=(int)Math.min(65536L,region.bytes()-offset);
                byte[] bytes=mapping.terminalRead(heap,supervisor,material.scope().root(),history,region,offset,count,terminalCheck);
                int from=Math.toIntExact(offset);
                require(Arrays.equals(bytes,0,count,retained,from,from+count),"Actual Windows terminal settlement bytes differ from retained ledger section");
                offset+=count;
            }
            observations.add(Json.obj("address",region.address().toString(),"bytes",Long.toString(region.bytes()),"sha256",Archive.sha256(retained)));
        }
        supervisor.retainMetadata("windows-native-terminal-settlement-readback",Json.obj("kind","ACTUAL_WINDOWS_NATIVE_TERMINAL_SETTLEMENT_READBACK",
                "identity",binding.plan().identity(),"lease_id",lease.leaseId(),"actual_actor_history_ref",history.wire(),
                "actual_settlement_ref",settlement.evidence().wire(),"actual_snapshot_ref",captured.snapshotRef().wire(),
                "actual_ledger_allocation_ref",admission.ledger().allocation().receipt().wire(),"actual_regions",observations));
    }

    /** Preserve physically observed ticket, growth and phase bytes on unresolved terminal closure.
     * These observations are intentionally not durable native-ticket acknowledgements. */
    private void retainUnresolvedTerminalReceipts(Ref history,Ref settlement)throws R8ExecutionGuard.GuardFailure{
        var backing=local.preallocation().receiptBacking();
        if(backing.retention().closed())return;
        var scope=material.scope();List<Map<String,Object>> retained=new ArrayList<>();
        long deadline=Math.addExact(System.nanoTime(),5_000_000_000L);
        R8SymbolJson.Checkpoint terminalCheck=()->require(System.nanoTime()-deadline<0,"Actual Windows terminal receipt capture deadline elapsed");
        try{
            for(Role role:Role.values()){
                var selected=backing.receipts().get(role);var target=scope.receiptMappings().physical().get(role);
                retained.add(retainReceiptSection(selected.mapping(),selected.backing(),target,history,role.name(),terminalCheck));
            }
            for(var grown:backing.growth()){
                var target=scope.receiptMappings().growth().get(grown.backing().allocation());
                retained.add(retainReceiptSection(grown.mapping(),grown.backing(),target,history,"RECORDS_GROWTH",terminalCheck));
            }
        }finally{
            backing.retention().holdUnknown();
            supervisor.retainMetadata("windows-native-terminal-receipt-unresolved",Json.obj("kind","ACTUAL_WINDOWS_NATIVE_RECEIPT_CUSTODY_UNKNOWN",
                    "identity",binding.plan().identity(),"lease_id",lease.leaseId(),"actual_actor_history_ref",history.wire(),
                    "actual_settlement_ref",settlement.wire(),"actual_retained_sections",retained,"all_receipts_known_and_retained",false));
        }
    }

    private Map<String,Object> retainReceiptSection(R8WindowsProtectedMapping mapping,R8NativeReceiptBootstrap.Backing backing,
            R8WindowsProtectedMapping.TargetView target,Ref history,String role,R8SymbolJson.Checkpoint terminalCheck)throws R8ExecutionGuard.GuardFailure{
        require(target!=null&&backing.bytes()<=binding.grant().profile().cap("per_file_bytes"),"Actual terminal Windows receipt extent unavailable");
        var region=new R8NativeLedgerBootstrap.Region(backing.allocation(),target.actual().address(),backing.bytes());
        byte[] bytes=new byte[Math.toIntExact(region.bytes())];
        for(int offset=0;offset<bytes.length;){
            terminalCheck.check();int count=Math.min(65536,bytes.length-offset);
            byte[] chunk=mapping.terminalRead(heap,supervisor,material.scope().root(),history,region,offset,count,terminalCheck);
            System.arraycopy(chunk,0,bytes,offset,count);offset+=count;
        }
        Ref content=supervisor.retainNativeWitnessBytes("windows-terminal-private-receipt-partial","application/octet-stream",bytes);
        return Json.obj("role",role,"allocation_ref",backing.allocation().receipt().wire(),"target_view_ref",target.observed().wire(),
                "actual_bytes_ref",content.wire(),"sha256",Archive.sha256(bytes));
    }

    /** Invoked by the actual Windows controller only after its protected native-root birth and gate. */
    synchronized Ready initializeTarget(R8WindowsGuard.NativeRootGate gate,R8ActorLedger.ActorRecord actor)throws R8ExecutionGuard.GuardFailure{
        return initializeTarget(gate,actor,()->{});
    }
    synchronized Ready initializeTarget(R8WindowsGuard.NativeRootGate gate,R8ActorLedger.ActorRecord actor,R8SymbolJson.Checkpoint launchCheck)throws R8ExecutionGuard.GuardFailure{
        Objects.requireNonNull(gate);Objects.requireNonNull(actor);Objects.requireNonNull(launchCheck);
        require(state==State.RESERVATION_OBSERVED&&local!=null&&reservation!=null,"Actual local common ledger reservation not ready for startup");
        R8SymbolJson.Checkpoint leaseCheck=check;
        check=()->{leaseCheck.check();launchCheck.check();};
        check.check();
        var proof=gate.proof();require("SUSPENDED_NATIVE_IMAGE".equals(proof.phase())&&proof.root().equals(actor),"Actual Windows startup gate/root differs");
        supervisor.nativeActorAuthority().verifyNativeGate(binding.plan().operationId(),proof);
        require(supervisor.nativeActorAuthority().nativeGateAccess(binding.plan().operationId())==gate,"Actual Windows startup does not own the selected native gate");
        state=State.TARGET_INITIALIZING;
        try{
            Ready result=gate.withSuspendedRoot(actor,(ownedProcess,gateRef)->{
                check.check();require(gateRef.equals(proof.evidence()),"Actual startup native root gate changed");
                gate.pinAdmittedSharedImage(actor,supervisor,binding,check);
                Preallocation pre=local.preallocation();
                var receiptMappings=allocator.mapTargets(gate,actor,check);
                if(pre.inputBank()!=null&&!pre.inputBank().needsResolution())pre.inputBank().mapTarget(allocator,gate,actor,check);
                R8NativeLedgerBootstrap.Result ledger=local.ledger().result();

                // The RuntimeContext backing must be an observed target allocation before D08
                // source rows may register its actual owner, scope, lifetime and native address.
                runtimeController=new R8WindowsRuntimeTablesController(pre.runtime(),ledger,receiptMappings.ledger(),gate,actor,check);
                Map<Allocation,R8WindowsProtectedMapping.TargetView> runtimeTargets=runtimeController.mapFreshTargets();
                Worker worker=pre.runtime().workerBackings().get(0).worker();
                Ref primary=R8WindowsRuntimeTablesController.retainPrimaryWorkerThread(pre.runtime(),gate,actor,worker);
                terminalController=new R8WindowsServiceTerminalBootstrap(pre.serviceTerminals(),gate,actor,check);
                var terminalTarget=terminalController.map();
                var receiptGrant=R8NativeReceiptBootstrap.nativeGrant(pre.receiptBacking().receiptBootstrap(),receiptMappings.receiptMappings(),pre.receiptBacking().retention().reservedSlotCount());
                var arena=pre.arena()==null?null:R8WindowsArenaBootstrap.initialize(pre.arena(),ledger,gate,actor,receiptGrant,check);
                TargetScope scope=new TargetScope(local,gate,actor,receiptMappings,runtimeTargets,terminalTarget,primary,arena);
                provider.prepareOpaqueTargetRoots(scope,check);
                var memorySource=Objects.requireNonNull(provider.initialMemory(scope,check));
                if(arena!=null)memorySource=R8WindowsArenaBootstrap.memoryRows(arena,pre.memory(),memorySource,check);
                if(pre.entryIssuance()!=null)memorySource=pre.entryIssuance().augment(scope,memorySource,check);
                memoryController=new R8WindowsMemoryBootstrapController(pre.memory(),ledger,receiptMappings.ledger(),gate,actor,memorySource,check);
                R8NativeMemoryBootstrap.Result memory=memoryController.initialize();
                var serviceTerminals=terminalController.initialize(memory,Objects.requireNonNull(provider.installedServiceTerminals(scope,memory,check)));
                RuntimeInputs runtimeInputs=Objects.requireNonNull(provider.initialRuntime(scope,memory,serviceTerminals,check));
                require(serviceTerminals.endpoint().equals(runtimeInputs.actual().services()),"Actual runtime service endpoint must be the product-initialized terminal directory");
                runtimeController.bindProductServiceTerminal(terminalController,serviceTerminals);
                if(arena!=null){
                    require(arena.guardEndpoint().equals(runtimeInputs.actual().guard()),"Actual runtime guard endpoint differs from the product operation arena root");
                    runtimeController.bindProductArenaGuard(arena);
                }
                R8NativeRuntimeTablesBootstrap.Result runtime=runtimeController.initialize(memory,runtimeInputs.sources(),runtimeInputs.actual());
                require(runtime.admission().activeWorkers().size()==1&&runtime.admission().activeWorkers().get(0).worker().equals(worker)
                        &&runtime.admission().activeWorkers().get(0).nativeThreadObservation().equals(primary),"Actual runtime main worker differs from the observed primary native thread");
                if(pre.entryIssuance()!=null){
                    require(pre.inputBank()!=null&&pre.inputBank().needsResolution(),"Actual Windows protected input bank is unavailable for issued entry arguments");
                    var issued=pre.entryIssuance().observe(scope,memory,runtime,memoryController,check);
                    pre.inputBank().resolve(gate,runtime.publication().roots().get(worker),issued,check);
                    pre.inputBank().mapTarget(allocator,gate,actor,check);
                }
                Ref startupInput=pre.inputBank()==null?null:pre.inputBank().publish(gate,actor,runtime.publication().roots().get(worker),check);

                var receiptBacking=pre.receiptBacking();
                Ref retentionEndpoint=Objects.requireNonNull(provider.retentionEndpoint(scope,memory,runtime,check));
                Ref retentionAdmission=receiptBacking.retention().admit(receiptBacking.receiptBootstrap(),receiptMappings.receiptMappings().get(Role.RETENTION),actor,memory,retentionEndpoint);
                // Custody transfers only after every snapshot allocation has an actual observed
                // current-target view and each gated-initialized allocation has its new readback.
                R8WindowsNativeLedgerCustody.Result custody=R8WindowsNativeLedgerCustody.bind(binding,heap,supervisor,proof,local.ledger(),((R8NativeMappedLedgerFactory.WindowsView)receiptBacking.ledger().localView()).actual(),reservation,check);
                Ref rootManaged=Objects.requireNonNull(provider.attachRootAccounting(local,delegate,custody.rootAccounting(),check));
                supervisor.verifyControllerNativeProof(rootManaged);Map<String,Object> rootProof=supervisor.readNativeAdmissionContent(rootManaged);
                same(rootProof,"kind","ACTUAL_NATIVE_WINDOWS_ROOT_MANAGED_ACCOUNTING_ADMISSION");same(rootProof,"identity",binding.plan().identity());same(rootProof,"lease_id",lease.leaseId());
                same(rootProof,"actual_root_accounting_completion_ref",custody.rootAccounting().completion().wire());
                same(rootProof,"actual_preceding_reservation_ref",reservation.receipt().evidence().wire());
                same(rootProof,"actual_root_accounting_before_snapshot_ref",custody.rootAccounting().before().snapshotRef().wire());
                same(rootProof,"actual_root_accounting_after_snapshot_ref",custody.rootAccounting().after().snapshotRef().wire());
                R8NativeReceiptBootstrap.TargetGrant receipts=R8NativeReceiptBootstrap.bindTarget(receiptBacking.receiptBootstrap(),heap,supervisor,heap.initialAccounting(),ledger,memory,runtime,worker,
                        receiptMappings.receiptMappings().get(Role.DIRECTORY),receiptMappings.receiptMappings().get(Role.RECORDS),receiptMappings.receiptMappings().get(Role.RETENTION),
                        custody.custody(),retentionAdmission,check);
                if(arena!=null){
                    byte[] nativeGrant=arena.readGuard(gate,actor,arena.guardEndpoint().backing(),R8NativeOperationGuardRoot.RECEIPT_OFFSET,receiptGrant.length,check);
                    require(java.util.Arrays.equals(nativeGrant,receiptGrant),"Actual operation guard private receipt grant readback differs");
                }
                receiptBacking.retention().attach(receipts);
                Ref primaryStack=observePrimaryStack(scope,runtime);
                material=new TargetMaterial(scope,memory,runtime,custody,receipts,serviceTerminals,rootManaged,primaryStack,startupInput,provider.rootedIdentity(),provider.rootedIdentityInstallation());
                Ref startup=Objects.requireNonNull(provider.publishStartup(material,check));
                verifyStartupPublication(material,startup);
                supervisor.nativeActorAuthority().registerWindowsStartup(proof,startup);
                return new Ready(material,startup);
            });
            ready=result;state=State.TARGET_READY;return result;
        }catch(RuntimeException|R8ExecutionGuard.GuardFailure failure){
            state=State.UNKNOWN;
            if(local!=null)try{local.preallocation().receiptBacking().retention().holdUnknown();}catch(RuntimeException hold){failure.addSuppressed(hold);}
            throw guard("Actual Windows native startup endpoint or custody unresolved; payload must not release",true,failure);
        }
    }
    private void verifyStartupPublication(TargetMaterial actual,Ref startup){
        supervisor.verifyControllerNativeProof(startup);Map<String,Object> proof=supervisor.readNativeAdmissionContent(startup);
        var scope=actual.scope();var root=scope.gate().proof();var worker=actual.receipts().worker();var workerRoot=actual.runtime().publication().roots().get(worker);
        require(workerRoot!=null,"Actual startup root observation missing");
        same(proof,"kind","ACTUAL_NATIVE_WINDOWS_STARTUP_ENDPOINT");same(proof,"identity",binding.plan().identity());same(proof,"lease_id",lease.leaseId());
        same(proof,"actual_root_gate_ref",root.evidence().wire());same(proof,"actual_root_birth_ref",scope.root().birth().observation().wire());
        Ref loaderStop=Objects.requireNonNull(scope.gate().actualLoaderStop());supervisor.verifyControllerNativeProof(loaderStop);same(proof,"actual_loader_stop_ref",loaderStop.wire());
        same(proof,"actual_primary_thread_ref",scope.actualPrimaryThread().wire());same(proof,"actual_worker_root_ref",workerRoot.actualObservation().wire());
        same(proof,"actual_memory_publication_ref",actual.memory().publication().observed().wire());same(proof,"actual_runtime_publication_ref",actual.runtime().publication().observed().wire());
        same(proof,"actual_ledger_custody_ref",actual.ledgerCustody().custody().wire());same(proof,"actual_actor_meter_binding_ref",actual.ledgerCustody().meterBinding().wire());
        same(proof,"actual_actor_prior_ref",actual.ledgerCustody().actualActorPrior().wire());same(proof,"actual_receipt_target_grant_ref",actual.receipts().observed().wire());
        Ref sharedImagePin=scope.gate().sharedImagePinEvidence();
        if(sharedImagePin!=null){supervisor.verifyControllerNativeProof(sharedImagePin);same(proof,"actual_shared_image_pin_ref",sharedImagePin.wire());}
        var growth=scope.receiptMappings().growthPopulation(scope.local().preallocation().receiptBacking());
        if(!growth.isEmpty())same(proof,"actual_receipt_growth_backings",growth);
        same(proof,"actual_root_accounting_completion_ref",actual.ledgerCustody().rootAccounting().completion().wire());
        same(proof,"actual_root_managed_accounting_ref",actual.actualRootManagedAccounting().wire());
        same(proof,"actual_service_terminal_directory_publication_ref",actual.serviceTerminals().actualPublication().wire());
        same(proof,"actual_startup_input_mapping_ref",actual.startupInputMapping()==null?null:actual.startupInputMapping().wire());
        if(scope.arena()!=null){
            same(proof,"actual_arena_publication_ref",scope.arena().evidence().wire());
            same(proof,"actual_arena_directory_address",scope.arena().directory().address().toString());
        }
        same(proof,"actual_native_payload_unstarted",true);
        Ref endpointObservation=Ref.read(proof.get("actual_endpoint_observation_ref"));supervisor.verifyControllerNativeProof(endpointObservation);
        verifyActualLoaderDirectories(actual,endpointObservation);
        supervisor.nativeActorAuthority().verifyNativeGate(binding.plan().operationId(),root);
    }

    /** Reobserve the exact linked private loader directories while the native root is still suspended. */
    private void verifyActualLoaderDirectories(TargetMaterial actual,Ref endpointObservation){
        Map<String,Object> nativeAdmission=supervisor.readNativeAdmissionContent(binding.plan().payload());
        var exe=R8EvidenceStore.ContentRef.read(nativeAdmission.get("executable_or_loader_ref"));
        var runner=supervisor.readNativeAdmissionContent(guardRef(R8EvidenceStore.ContentRef.read(nativeAdmission.get("runner_ref"))));
        var linked=R8NativeRunnerPreparation.validateLinkEvidence(Json.object(runner.get("native_link_evidence")),exe,binding.grant().target(),binding.plan().identity(),ref->supervisor.readNativeAdmissionContent(guardRef(ref)));
        Map<String,Object> contribution=supervisor.readNativeAdmissionContent(guardRef(linked.contribution()));
        List<Object> anchors=Json.array(contribution.get("runtime_loader_admissions"));
        Map<String,Object> endpoint=supervisor.readNativeAdmissionContent(endpointObservation);
        List<Object> published=Json.array(endpoint.get("runtime_loader_admissions"));
        require(!anchors.isEmpty()&&anchors.size()==published.size(),"Actual native root loader admission population unavailable");
        var initialWorkers=actual.scope().local().preallocation().runtime().workerBackings();
        require(initialWorkers.size()==1,"Actual guarded primary physical stack population differs");
        var primary=initialWorkers.get(0);
        Ref physicalStack=actual.actualPrimaryStack();supervisor.verifyControllerNativeProof(physicalStack);
        Set<String> observed=new HashSet<>();
        for(Object item:anchors){
            Map<String,Object> anchor=Json.object(item);String symbol=Json.text(anchor.get("symbol_id"));
            require("OBSERVED".equals(anchor.get("state"))&&observed.add(symbol),"Exact linked root loader admission anchor unavailable");
            List<Map<String,Object>> matching=published.stream().map(Json::object).filter(row->symbol.equals(row.get("symbol_id"))).toList();
            require(matching.size()==1,"Actual loader anchor publication occurrence differs");Map<String,Object> actualAnchor=matching.get(0);
            require(Objects.equals(anchor.get("image_relative_address"),actualAnchor.get("image_relative_address")),"Actual loader image-relative placement differs");
            try{
                List<Object> workerObservations=bindPhysicalStack(Json.array(actualAnchor.get("worker_observations")),primary,physicalStack);
                for(Object occurrence:workerObservations){
                    Ref ref=Ref.read(Json.object(occurrence).get("observation_ref"));supervisor.verifyControllerNativeProof(ref);
                    same(supervisor.readNativeAdmissionContent(ref),"startup_input_mapping_ref",actual.startupInputMapping()==null?null:actual.startupInputMapping().wire());
                }
                long publication=R8Budget.unsigned(actualAnchor.get("publication_observation_id"));
                byte[] exact=R8NativeLoaderRoot.windowsDirectory(anchor,actual,supervisor,publication,workerObservations);
                byte[] bytes=actual.scope().gate().publishSuspendedLoaderAdmission(actual.scope().root(),new java.math.BigInteger(Json.text(actualAnchor.get("actual_address"))),R8Budget.unsigned(anchor.get("image_relative_address")),exe.sha256(),exact,baseCheck);
                R8NativeLoaderRoot.verifyWindowsDirectory(bytes,anchor,actual,supervisor,workerObservations);
                supervisor.retainMetadata("actual-sealed-loader-admission",Json.obj("kind","ACTUAL_WINDOWS_SEALED_LOADER_ADMISSION","actual_endpoint_observation_ref",endpointObservation.wire(),"actual_image_ref",exe.wire(),"symbol_id",symbol,"actual_address",actualAnchor.get("actual_address"),"image_relative_address",anchor.get("image_relative_address"),"actual_sha256",Archive.sha256(bytes),"size_bytes",Integer.toString(bytes.length),"actual_root_gate_ref",actual.scope().gate().proof().evidence().wire(),"worker_observations",workerObservations));
            }catch(R8ExecutionGuard.GuardFailure failure){throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual root loader directory cannot be independently observed: "+failure.getMessage());}
        }
    }
    /** Publish the actual guarded primary stack before invoking the installed loader source. */
    private Ref observePrimaryStack(TargetScope scope,R8NativeRuntimeTablesBootstrap.Result runtime)throws R8ExecutionGuard.GuardFailure{
        var pre=scope.local().preallocation().runtime();
        require(pre.workerBackings().size()==1,"Actual guarded primary physical stack population differs");
        var primary=pre.workerBackings().get(0);
        var observed=scope.gate().observeSuspendedStack(scope.root(),primary.stackGrant(),primary.stackObservation(),
                binding.grant().profile().cap("native_memory"),check);
        return supervisor.retainMetadata("actual-primary-native-stack-grant",Json.obj("kind","ACTUAL_WINDOWS_PRIMARY_NATIVE_STACK_GRANT",
                "identity",binding.plan().identity(),"lease_id",lease.leaseId(),
                "worker",Long.toString(primary.worker().id()),"worker_generation",Long.toString(primary.worker().generation()),
                "actual_root_gate_ref",observed.thread().gateEvidence().wire(),"actual_native_thread_ref",scope.actualPrimaryThread().wire(),
                "actual_runtime_root_ref",runtime.publication().roots().get(primary.worker()).actualObservation().wire(),
                "worker_stack_selection_ref",pre.selection().wire(),
                "stack_grant",Long.toString(observed.grantId()),"stack_observation",Long.toString(observed.observationId()),
                "stack_lower",observed.lower().toString(),"stack_extent",observed.extent().toString(),
                "actual_allocation_base",observed.allocationBase().toString(),"actual_stack_upper",observed.upper().toString(),
                "actual_suspended_stack_pointer",observed.initialSp().toString(),"actual_page_size",Long.toString(observed.pageSize()),
                "actual_regions",observed.regions(),"actual_native_thread_id",Long.toString(observed.thread().threadId()),
                "actual_thread_creation_ticks",Long.toUnsignedString(observed.thread().creationTicks())));
    }
    /** The installed loader/TLS source cannot assert a physical stack grant. Replace that
     * part of the root worker publication with the product's independently observed stack. */
    private List<Object> bindPhysicalStack(List<Object> loaderObservations,R8WindowsRuntimeTablesController.WorkerBacking primary,Ref physicalStack){
        require(loaderObservations.size()==1,"Actual initial loader worker observation population differs");
        Map<String,Object> occurrence=Json.object(loaderObservations.get(0));
        Ref loader=Ref.read(occurrence.get("observation_ref"));supervisor.verifyControllerNativeProof(loader);
        Map<String,Object> source=supervisor.readNativeAdmissionContent(loader);
        same(source,"kind","ACTUAL_WINDOWS_LOADER_WORKER_ADMISSION");
        same(source,"worker",Long.toString(primary.worker().id()));same(source,"worker_generation",Long.toString(primary.worker().generation()));
        Map<String,Object> stack=supervisor.readNativeAdmissionContent(physicalStack);
        for(String field:List.of("actual_root_gate_ref","actual_native_thread_ref","actual_runtime_root_ref"))same(source,field,stack.get(field));
        Map<String,Object> bound=new LinkedHashMap<>(source);
        for(String field:List.of("stack_grant","stack_observation","stack_lower","stack_extent"))bound.put(field,stack.get(field));
        bound.put("actual_loader_tls_source_ref",loader.wire());bound.put("actual_stack_grant_ref",physicalStack.wire());
        Ref proof=supervisor.retainMetadata("actual-native-loader-worker-stack-admission",bound);
        Map<String,Object> observed=new LinkedHashMap<>(occurrence);observed.put("observation_ref",proof.wire());return List.of(observed);
    }
    private static Ref guardRef(R8EvidenceStore.ContentRef ref){return new Ref(ref.artifactId(),ref.sha256(),ref.sizeBytes(),ref.mediaType(),ref.location());}

    /** Actual pre-root cleanup retains the authoritative ledger until managed settlement. */
    synchronized R8WindowsStartupAllocator.Closeout closeBeforeRoot(){
        require(allocator!=null&&material==null,"Actual local startup custody unavailable");
        return allocator.closeBeforeRoot(baseCheck);
    }
    private static void same(Map<String,Object> proof,String key,Object expected){require(Objects.equals(proof.get(key),expected),"Actual Windows startup endpoint proof differs: "+key);}
    private static void require(boolean condition,String reason){if(!condition)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",reason);}
    private static R8ExecutionGuard.GuardFailure guard(String reason,boolean unknown,Throwable cause){var error=new R8ExecutionGuard.GuardFailure("E_ENFORCEMENT_UNAVAILABLE",reason,unknown);error.addSuppressed(cause);return error;}
}
