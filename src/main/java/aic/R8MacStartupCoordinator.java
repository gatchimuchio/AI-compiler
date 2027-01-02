package aic;

import aic.R8GuardChannel.Ref;
import aic.R8NativeLedgerBootstrap.Region;
import aic.R8ProtectedNativeManagedPlan.Binding;
import aic.R8ProtectedNativeManagedPlan.LeaseIdentity;
import java.nio.file.Path;
import java.time.Instant;
import java.util.*;

/** Installed Darwin startup's physical producer, requiring the existing
 * independently approved host source and managed-transaction authority. */
final class R8MacStartupCoordinator implements R8NativeManagedLedgerBacking.DarwinBootstrap {
    record LocalPlan(Path approvedRoot,Ref exclusiveRoot,R8MacBootstrapPins.Material pins,int pageBytes,List<R8NativeLocalLedgerController.WorkerSeed> workers,long stopSignal,Ref actualStop){
        LocalPlan{Objects.requireNonNull(approvedRoot);Objects.requireNonNull(exclusiveRoot);Objects.requireNonNull(pins);Objects.requireNonNull(actualStop);workers=List.copyOf(workers);require(pageBytes>=4096&&(pageBytes&(pageBytes-1))==0&&workers.size()==1&&stopSignal>0,"Actual Darwin startup worker, page or stop selection unavailable");}
    }
    record Local(Binding binding,LeaseIdentity lease,R8NativeBootstrapHeap heap,R8GuardSupervisor supervisor,LocalPlan plan,
                 R8NativeMappedLedgerFactory.Mapped mapping,R8NativeMappedLedgerFactory.Initialized ledger,R8MacRuntimeBackings runtimeBackings,R8NativeStartupSources.Retained startupSources,R8MacStartupBank bank){ }
    record Target(Local local,R8NativeLocalLedgerReservation.Result reservation,R8MacProtectedMapping.TargetView ledger,R8MacRootLedgerAccounting.Result rootAccounting,
                  R8MacGuard.NativeRootGate gate,R8ActorLedger.ActorRecord root,R8MacGuard.NativeRootGate.RootThreadIdentity primary,Ref primaryObservation){ }
    interface InstalledSource {
        LocalPlan select(Binding binding,LeaseIdentity lease,R8NativeBootstrapHeap heap,R8NativeBudgetBridge.Prior prior,List<R8EffectBroker.FileAllowance> files,R8NativeStartupSources.Retained sources,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure;
        R8NativeManagedLedgerBacking.RuntimeTransactions actualTransactions(Local local,R8MacInstalledRuntimeTables tables,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure;
    }
    private final Binding binding;
    private final R8GuardSupervisor supervisor;
    private final R8HostProviders.Bound host;
    private final InstalledSource installed;
    private final R8NativeManagedAuthority.RunAdmission admission;
    private Local local;
    private Target target;
    private R8MacInstalledRuntimeTables tables;
    private R8MacInstalledRuntimeTables.Material initializedTables;
    private R8NativeManagedLedgerBacking.DarwinLoaderMaterial loaderMaterial;
    private Region scratch;
    private Map<String,R8MacGuard.NativeRootGate.LoaderIds> loaderIds;
    private boolean attempted,completionAttempted;

    R8MacStartupCoordinator(Binding binding,R8GuardSupervisor supervisor,R8HostProviders.Bound host,InstalledSource installed,R8NativeManagedAuthority.RunAdmission admission){
        this.binding=Objects.requireNonNull(binding);this.supervisor=Objects.requireNonNull(supervisor);this.host=Objects.requireNonNull(host);this.installed=Objects.requireNonNull(installed);this.admission=Objects.requireNonNull(admission);
        require(binding.grant()==host.grant&&host.grant.host()==R8Product.Host.MACOS&&Set.of(R8Product.Target.T_MX,R8Product.Target.T_MA).contains(host.grant.target()),"Actual Darwin controlled startup target unavailable");
    }

    @Override public synchronized R8NativeManagedLedgerBacking.Prepared prepare(LeaseIdentity lease,Binding requested,R8NativeBudgetBridge.Prior prior,List<R8EffectBroker.FileAllowance> files,long deadline)throws R8ExecutionGuard.GuardFailure{
        require(!attempted&&binding.equals(requested)&&prior.matches(lease)&&System.nanoTime()-deadline<0,"Actual Darwin local startup occurrence or deadline differs");attempted=true;
        R8SymbolJson.Checkpoint check=()->require(System.nanoTime()-deadline<0&&Instant.now().isBefore(binding.grant().expiry()),"Actual Darwin native startup deadline expired");
        var heap=new R8NativeBootstrapHeap(binding,lease,supervisor);var sources=R8NativeStartupSources.read(binding,supervisor,check);
        var sourceMaterial=R8MacStartupBank.selected(heap,supervisor);
        LocalPlan plan=Objects.requireNonNull(installed.select(binding,lease,heap,prior,List.copyOf(files),sources,check));
        for(Ref ref:List.of(plan.exclusiveRoot(),plan.pins().approvedPins(),plan.actualStop()))supervisor.verifyControllerNativeProof(ref);
        int depth=Math.toIntExact(binding.grant().profile().cap("native_threads"));int counters=Math.addExact(R8ManagedMeter.Metric.values().length-1,binding.nativeRootScopes().size());long bytes=R8NativeLocalLedgerController.requiredBytes(counters,depth,Math.addExact(depth,1));
        long charge=Math.multiplyExact(Math.floorDiv(Math.addExact(bytes,plan.pageBytes()-1L),plan.pageBytes()),plan.pageBytes());
        R8NativeMappedLedgerFactory.Mapped mapping=R8NativeMappedLedgerFactory.map(heap,supervisor,host,plan.approvedRoot(),plan.exclusiveRoot(),plan.pins().approvedPins(),plan.pins().inputs(),charge,check);
        R8MacRuntimeBackings physical=new R8MacRuntimeBackings(heap,supervisor,host,plan.approvedRoot(),plan.exclusiveRoot(),plan.pins().approvedPins(),plan.pins().inputs(),plan.pageBytes());
        try{
            scratch=physical.allocate("LOADER_QUERY_STACK",65536,16,check);Map<String,R8MacGuard.NativeRootGate.LoaderIds> ids=new LinkedHashMap<>();
            for(var anchor:sources.loaderAnchors())require(ids.putIfAbsent(anchor.key(),new R8MacGuard.NativeRootGate.LoaderIds(heap.allocateIdentity(),heap.allocateIdentity(),heap.allocateIdentity()))==null,"Actual Darwin loader anchor reservation repeated");loaderIds=Map.copyOf(ids);
            R8MacStartupBank bank=R8MacStartupBank.prepare(heap,supervisor,physical,sourceMaterial,check);
            tables=new R8MacInstalledRuntimeTables(binding,supervisor);tables.preallocate(plan,heap,physical,sources,bytes,check);check.check();
            var ledger=mapping.initialize(prior,plan.workers(),plan.stopSignal(),plan.actualStop(),check);local=new Local(binding,lease,heap,supervisor,plan,mapping,ledger,physical,sources,bank);
            return new R8NativeManagedLedgerBacking.Prepared(supervisor,heap,mapping,ledger,Objects.requireNonNull(installed.actualTransactions(local,tables,check)),check);
        }catch(RuntimeException|R8ExecutionGuard.GuardFailure failure){
            physical.hold();if(tables!=null)tables.holdUnknown();try{((R8NativeMappedLedgerFactory.DarwinView)mapping.localView()).actual().hold();}catch(RuntimeException|R8ExecutionGuard.GuardFailure unresolved){failure.addSuppressed(unresolved);}throw failure;
        }
    }

    @Override public synchronized R8MacRuntimeBackings runtimeBackings(){require(local!=null,"Actual Darwin local startup unavailable");return local.runtimeBackings();}

    @Override public synchronized R8NativeManagedLedgerBacking.DarwinLoaderMaterial initializeTarget(R8NativeManagedLedgerBacking.Prepared prepared,LeaseIdentity lease,R8NativeLocalLedgerReservation.Result reservation,R8MacProtectedMapping.TargetView ledger,R8MacRootLedgerAccounting.Result accounting,R8MacGuard.NativeRootGate gate,R8ActorLedger.ActorRecord root,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        require(local!=null&&target==null&&local.lease().equals(lease)&&local.mapping()==prepared.mapping()&&local.heap()==prepared.heap()&&gate.proof().root().equals(root)&&gate.proof().evidence().equals(ledger.actual().gateProof())&&gate.actualLoaderStop()!=null,"Actual Darwin post-loader target startup scope differs");
        var primary=gate.primaryThread(root);Ref actualPrimary=supervisor.retainMetadata("darwin-native-runtime-primary-thread",Json.obj("kind","ACTUAL_DARWIN_NATIVE_PRIMARY_THREAD_OBSERVATION","identity",binding.plan().identity(),"lease_id",lease.leaseId(),"actual_root_gate_ref",gate.proof().evidence().wire(),"actual_root_birth_ref",root.birth().observation().wire(),"actual_loader_stop_ref",gate.actualLoaderStop().wire(),"process_id",Long.toString(primary.processId()),"process_generation",primary.processGeneration(),"actual_primary_thread_id",Long.toUnsignedString(primary.threadId()),"actual_primary_thread_held",true));
        target=new Target(local,reservation,ledger,accounting,gate,root,primary,actualPrimary);
        initializedTables=tables.initialize(target,check);var worker=initializedTables.runtime().publication().roots().get(local.plan().workers().get(0).worker());require(worker!=null,"Actual Darwin initialized runtime worker unavailable");
        Ref input=local.bank()==null?null:local.bank().publish(gate,root,worker,check);
        loaderMaterial=new R8NativeManagedLedgerBacking.DarwinLoaderMaterial(local.startupSources(),initializedTables.memory(),initializedTables.runtime(),scratch,initializedTables.stackGrant(),initializedTables.stackObservation(),input,loaderIds);return loaderMaterial;
    }

    @Override public synchronized Ref completeTarget(R8NativeManagedLedgerBacking.Prepared prepared,LeaseIdentity lease,R8NativeLocalLedgerReservation.Result reservation,R8MacProtectedMapping.TargetView ledger,R8MacRootLedgerAccounting.Result accounting,R8MacGuard.NativeRootGate gate,R8ActorLedger.ActorRecord root,R8NativeManagedLedgerBacking.DarwinLoaderMaterial material,Ref actualAnchorPublication,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        require(!completionAttempted&&target!=null&&target.local().lease().equals(lease)&&target.local().mapping()==prepared.mapping()&&target.reservation().equals(reservation)&&target.ledger().equals(ledger)&&target.rootAccounting().equals(accounting)&&target.gate()==gate&&target.root().equals(root)&&material==loaderMaterial&&actualAnchorPublication.equals(gate.actualLoaderAnchorPublication()),"Actual Darwin startup completion differs from the held target");completionAttempted=true;
        supervisor.verifyControllerNativeProof(actualAnchorPublication);check.check();Ref actualCall=gate.installStartupCallSource(target,check);Ref liveOutcome=gate.installLiveOutcomeDrain(target,initializedTables,check);var receiptGrant=tables.bindReceiptDrain(target,initializedTables,check);
        require(target.local().startupSources().services().isEmpty(),"Actual Darwin selected service callbacks have no connected guarded effect dispatcher");
        Ref held=supervisor.retainMetadata("darwin-native-startup-held-material",Json.obj("kind","ACTUAL_DARWIN_NATIVE_STARTUP_HELD_MATERIAL","identity",binding.plan().identity(),"lease_id",lease.leaseId(),"actual_root_gate_ref",gate.proof().evidence().wire(),"actual_runtime_publication_ref",material.runtime().publication().observed().wire(),"actual_memory_publication_ref",material.memory().publication().observed().wire(),"actual_loader_anchor_publication_ref",actualAnchorPublication.wire(),"actual_receipt_preparation_ref",initializedTables.receiptPrepared().reservation().wire(),"actual_receipt_target_grant_ref",receiptGrant.observed().wire(),"actual_startup_call_source_ref",actualCall.wire(),"actual_live_outcome_drain_ref",liveOutcome.wire(),"actual_startup_input_mapping_ref",material.inputMapping()==null?null:material.inputMapping().wire(),"actual_native_payload_unstarted",true,"actual_terminal_and_call_authority_bound",true));
        var worker=initializedTables.runtime().publication().roots().get(local.plan().workers().get(0).worker());require(worker!=null,"Actual Darwin startup worker root unavailable");
        Ref endpoint=supervisor.retainMetadata("actual-darwin-native-startup-endpoint",Json.obj("kind","ACTUAL_NATIVE_DARWIN_STARTUP_ENDPOINT","identity",binding.plan().identity(),"lease_id",lease.leaseId(),"actual_root_gate_ref",gate.proof().evidence().wire(),"actual_root_birth_ref",root.birth().observation().wire(),"actual_loader_stop_ref",gate.actualLoaderStop().wire(),"actual_loader_anchor_publication_ref",actualAnchorPublication.wire(),"actual_endpoint_observation_ref",actualAnchorPublication.wire(),"actual_primary_thread_ref",target.primaryObservation().wire(),"actual_worker_root_ref",worker.actualObservation().wire(),"actual_memory_publication_ref",material.memory().publication().observed().wire(),"actual_runtime_publication_ref",material.runtime().publication().observed().wire(),"actual_ledger_custody_ref",local.runtimeBackings().custody().wire(),"actual_actor_meter_binding_ref",local.runtimeBackings().meterBinding().wire(),"actual_actor_meter_prior_ref",local.runtimeBackings().meterPrior().wire(),"actual_receipt_target_grant_ref",receiptGrant.observed().wire(),"actual_root_accounting_completion_ref",target.rootAccounting().completion().wire(),"actual_root_managed_accounting_ref",target.rootAccounting().actualTargetView().wire(),"actual_service_terminal_directory_publication_ref",initializedTables.servicePublication().wire(),"actual_startup_call_source_ref",actualCall.wire(),"actual_live_outcome_drain_ref",liveOutcome.wire(),"actual_private_receipt_endpoint_ref",held.wire(),"actual_startup_input_mapping_ref",material.inputMapping()==null?null:material.inputMapping().wire(),"actual_selected_service_sites",List.of(),"actual_native_payload_unstarted",true));
        supervisor.verifyControllerNativeProof(endpoint);check.check();return endpoint;
    }
    @Override public synchronized void settlementAccepted(LeaseIdentity lease,R8ProtectedNativeManagedPlan.Receipt settlement,R8NativeSidecars.Gate finalGate,long nextIdentity){
        require(local!=null&&local.lease().equals(lease)&&binding.plan().operationId().equals(lease.operationId()),"Actual Darwin native settlement scope unavailable");
        admission.settlementAccepted(binding,lease,settlement,finalGate,nextIdentity);
    }
    private static void require(boolean valid,String reason){if(!valid)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",reason);}
}
