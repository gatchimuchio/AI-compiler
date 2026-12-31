package aic;

import aic.R8GuardChannel.Ref;
import aic.R8ProtectedNativeManagedPlan.Binding;
import aic.R8ProtectedNativeManagedPlan.LeaseIdentity;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/** Compose the actual protected Linux common ledger and typed input placement.
 * Remaining runtime sources, live transactions and full loader publication must
 * be provided by the actual installed authority on the same protected lease. */
final class R8LinuxStartupCoordinator implements R8NativeManagedLedgerBacking.LinuxBootstrap {
    record LocalPlan(Path approvedRoot,Ref exclusiveRoot,Ref approvedPins,R8HostProviders.PinnedFile libc,List<R8NativeLocalLedgerController.WorkerSeed> workers,long stopSignal,Ref actualStop){
        LocalPlan{for(Object value:List.of(approvedRoot,exclusiveRoot,approvedPins,libc,actualStop))Objects.requireNonNull(value);workers=List.copyOf(workers);require(workers.size()==1&&stopSignal>0,"Actual Linux root worker and stop signal unavailable");}
    }
    record Local(Binding binding,LeaseIdentity lease,R8NativeBootstrapHeap heap,R8GuardSupervisor supervisor,LocalPlan plan,R8NativeMappedLedgerFactory.Mapped mapping,R8NativeMappedLedgerFactory.Initialized ledger,R8LinuxStartupBank bank,R8LinuxRuntimeBackings runtimeBackings,R8NativeStartupSources.Retained startupSources){
        Local{for(Object value:List.of(binding,lease,heap,supervisor,plan,mapping,ledger,runtimeBackings,startupSources))Objects.requireNonNull(value);}
    }
    record Target(Local local,R8NativeLocalLedgerReservation.Result reservation,R8LinuxProtectedMapping.TargetView ledger,R8LinuxRootLedgerAccounting.Result rootAccounting,R8LinuxGuard.NativeRootGate gate,R8ActorLedger.ActorRecord root,R8LinuxInitialStack.Observed initialStack){
        Target{for(Object value:List.of(local,reservation,ledger,rootAccounting,gate,root,initialStack))Objects.requireNonNull(value);}
        Ref publishInput(R8NativeRuntimeTablesBootstrap.WorkerRoot worker,List<R8LinuxEntryIssuance.Issued> issued,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{require(local.bank()!=null||issued.isEmpty(),"Actual protected entry issuance has no input-bank target");return local.bank()==null?null:local.bank().publish(gate,worker,issued,check);}
    }
    interface InstalledSource {
        LocalPlan select(Binding binding,LeaseIdentity lease,R8NativeBootstrapHeap heap,R8NativeBudgetBridge.Prior prior,List<R8EffectBroker.FileAllowance> files,R8NativeStartupSources.Retained startupSources,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure;
        /** Allocate all remaining charged protected roots before common ledger initialization. */
        void preallocate(LocalPlan plan,R8NativeBootstrapHeap heap,R8GuardSupervisor supervisor,R8LinuxRuntimeBackings runtimeBackings,R8LinuxStartupBank bank,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure;
        R8NativeManagedLedgerBacking.RuntimeTransactions actualTransactions(Local local,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure;
        /** Produce and independently observe exact runtime tables, actual physical loader/TLS/stack
         * and startup endpoint; publishInput only after selecting the actual registered worker. */
        Ref publishTarget(Target actual,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure;
        R8NativeManagedLedgerBacking.LinuxTerminal terminal(Target actual,Map<String,Object> kernelExit,Map<String,Long> counters,Map<String,Long> files)throws R8ExecutionGuard.GuardFailure;
        void settlementAccepted(LeaseIdentity lease,R8ProtectedNativeManagedPlan.Receipt settlement,R8NativeSidecars.Gate finalGate,long nextIdentity);
    }
    private final Binding binding;private final R8GuardSupervisor supervisor;private final R8HostProviders.Bound host;private final InstalledSource installed;
    private Local local;private Target target;private boolean attempted,terminalAttempted;
    R8LinuxStartupCoordinator(Binding binding,R8GuardSupervisor supervisor,R8HostProviders.Bound host,InstalledSource installed){this.binding=Objects.requireNonNull(binding);this.supervisor=Objects.requireNonNull(supervisor);this.host=Objects.requireNonNull(host);this.installed=Objects.requireNonNull(installed);require(host.grant==binding.grant()&&host.grant.host()==R8Product.Host.LINUX,"Actual Linux installed startup grant differs");}
    @Override public synchronized R8NativeManagedLedgerBacking.Prepared prepare(LeaseIdentity lease,Binding requested,R8NativeBudgetBridge.Prior prior,List<R8EffectBroker.FileAllowance> files,long deadline)throws R8ExecutionGuard.GuardFailure{
        require(!attempted&&binding.equals(requested)&&prior.matches(lease)&&System.nanoTime()-deadline<0,"Actual Linux local startup scope or deadline differs");attempted=true;
        R8SymbolJson.Checkpoint check=()->require(System.nanoTime()-deadline<0&&java.time.Instant.now().isBefore(binding.grant().expiry()),"Actual Linux startup preparation deadline expired");
        var heap=new R8NativeBootstrapHeap(binding,lease,supervisor);var startupSources=R8NativeStartupSources.read(binding,supervisor,check);LocalPlan plan=Objects.requireNonNull(installed.select(binding,lease,heap,prior,List.copyOf(files),startupSources,check));
        supervisor.verifyControllerNativeProof(plan.exclusiveRoot());supervisor.verifyControllerNativeProof(plan.approvedPins());supervisor.verifyControllerNativeProof(plan.actualStop());check.check();
        int depth=Math.toIntExact(binding.grant().profile().cap("native_threads"));int counters=Math.addExact(R8ManagedMeter.Metric.values().length-1,binding.nativeRootScopes().size());long bytes=R8NativeLocalLedgerController.requiredBytes(counters,depth,Math.addExact(depth,1));
        var mapping=R8NativeMappedLedgerFactory.map(heap,supervisor,host,plan.approvedRoot(),plan.exclusiveRoot(),plan.approvedPins(),new R8NativeMappedLedgerFactory.Linux(plan.libc()),R8LinuxProtectedMapping.roundedCharge(bytes),check);
        // The actual common-ledger controller assigns its unique role when it
        // initializes the mapping after all other startup storage is charged.
        R8LinuxStartupBank bank=R8LinuxStartupBank.prepare(heap,supervisor,host,plan.approvedRoot(),plan.exclusiveRoot(),plan.approvedPins(),plan.libc(),check);R8LinuxRuntimeBackings runtimeBackings=new R8LinuxRuntimeBackings(heap,supervisor,host,plan);installed.preallocate(plan,heap,supervisor,runtimeBackings,bank,check);check.check();
        var ledger=mapping.initialize(prior,plan.workers(),plan.stopSignal(),plan.actualStop(),check);local=new Local(binding,lease,heap,supervisor,plan,mapping,ledger,bank,runtimeBackings,startupSources);
        return new R8NativeManagedLedgerBacking.Prepared(supervisor,heap,mapping,ledger,Objects.requireNonNull(installed.actualTransactions(local,check)),check);
    }
    @Override public synchronized R8LinuxStartupBank inputBank(){require(local!=null,"Actual Linux local startup not prepared");return local.bank();}
    @Override public synchronized List<R8LinuxProtectedMapping.ManagerTransfer> runtimeTransfers(int firstDescriptor,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{require(local!=null,"Actual Linux local startup not prepared");return local.runtimeBackings().beginTransfer(firstDescriptor,check);}
    @Override public synchronized Ref completeTarget(R8NativeManagedLedgerBacking.Prepared prepared,LeaseIdentity lease,R8NativeLocalLedgerReservation.Result reservation,R8LinuxProtectedMapping.TargetView ledger,R8LinuxRootLedgerAccounting.Result accounting,R8LinuxGuard.NativeRootGate gate,R8ActorLedger.ActorRecord root,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        require(local!=null&&target==null&&local.lease().equals(lease)&&local.mapping()==prepared.mapping()&&local.heap()==prepared.heap()&&gate.proof().root().equals(root)&&gate.proof().equals(ledger.gate()),"Actual Linux target startup occurrence differs");
        local.runtimeBackings().mapTargets(gate,check);var stack=R8LinuxInitialStack.observe(local,gate,root,check);target=new Target(local,reservation,ledger,accounting,gate,root,stack);Ref endpoint=Objects.requireNonNull(installed.publishTarget(target,check));supervisor.verifyControllerNativeProof(endpoint);check.check();return endpoint;
    }
    @Override public synchronized R8NativeManagedLedgerBacking.LinuxTerminal terminal(R8NativeManagedLedgerBacking.Prepared prepared,LeaseIdentity lease,R8NativeLocalLedgerReservation.Result reservation,Map<String,Object> exit,Map<String,Long> counters,Map<String,Long> files)throws R8ExecutionGuard.GuardFailure{
        require(target!=null&&!terminalAttempted&&target.local().lease().equals(lease)&&target.reservation().equals(reservation)&&target.local().mapping()==prepared.mapping(),"Actual Linux terminal scope unavailable or already attempted");terminalAttempted=true;
        var terminal=Objects.requireNonNull(installed.terminal(target,Map.copyOf(exit),Map.copyOf(counters),Map.copyOf(files)));supervisor.verifyControllerNativeProof(terminal.actualLedger());return terminal;
    }
    @Override public synchronized void settlementAccepted(LeaseIdentity lease,R8ProtectedNativeManagedPlan.Receipt settlement,R8NativeSidecars.Gate finalGate,long nextIdentity){require(local!=null&&local.lease().equals(lease),"Actual settled Linux startup lease differs");installed.settlementAccepted(lease,settlement,finalGate,nextIdentity);}
    private static void require(boolean valid,String reason){if(!valid)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",reason);}
}
