package aic;

import aic.R8GuardChannel.Ref;
import aic.R8ManagedMeter.CounterKey;
import aic.R8ManagedMeter.Metric;
import aic.R8NativeLedgerBootstrap.Admission;
import aic.R8NativeSidecars.RecordImage;
import aic.R8ProtectedNativeManagedPlan.Binding;
import java.math.BigInteger;
import java.util.*;

/** Exact Windows pre-payload ledger handoff and physical native root meter binding. */
final class R8WindowsNativeLedgerCustody {
    record Result(Ref custody,Ref meterBinding,Ref actualActorPrior,R8ActorLedger.MeterPrior prior,R8WindowsRootLedgerAccounting.Result rootAccounting){Result{Objects.requireNonNull(custody);Objects.requireNonNull(meterBinding);Objects.requireNonNull(actualActorPrior);Objects.requireNonNull(prior);Objects.requireNonNull(rootAccounting);}}
    private R8WindowsNativeLedgerCustody(){}
    static Result bind(Binding binding,R8NativeBootstrapHeap heap,R8GuardSupervisor supervisor,R8ProtectedActorAuthority.NativeGate gate,R8NativeMappedLedgerFactory.Initialized initialized,R8WindowsProtectedMapping mapping,R8NativeLocalLedgerReservation.Result reservation,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        require(binding.equals(heap.binding())&&"SUSPENDED_NATIVE_IMAGE".equals(gate.phase()),"Actual Windows common ledger custody scope differs");R8ProtectedActorAuthority actor=supervisor.nativeActorAuthority();actor.verifyNativeGate(binding.plan().operationId(),gate);
        R8ActorLedger.NativeAdmission slice=actor.activeNativeAdmission(binding.plan().operationId());require(actor.actualNativeRoot(slice).equals(gate.root()),"Actual native root birth differs from guard-owned target");
        Object hostGate=actor.nativeGateAccess(binding.plan().operationId());
        require(hostGate instanceof R8WindowsGuard.NativeRootGate,"Actual Windows root primary thread authority unavailable");
        R8WindowsGuard.NativeRootGate windows=(R8WindowsGuard.NativeRootGate)hostGate;
        require(windows.proof().equals(gate),"Actual Windows primary thread belongs to another native gate");
        var rootThread=windows.primaryThread(gate.root());
        require(rootThread.processId()==gate.root().birth().identity().pid()&&rootThread.gateEvidence().equals(gate.evidence())&&rootThread.threadId()!=0&&rootThread.creationTicks()!=0,"Actual Windows root primary thread and gate generation differ");
        Admission admission=initialized.result().admission();
        reservation.verify(heap.lease(),binding,reservation.receipt(),supervisor);
        RecordImage process=counter(binding,admission,reservation.after(),Metric.PROCESS_TREE_LIMIT),child=counter(binding,admission,reservation.after(),Metric.CHILD_COUNT),thread=counter(binding,admission,reservation.after(),Metric.NATIVE_THREADS);
        RecordImage priorThread=counter(binding,admission,reservation.before(),Metric.NATIVE_THREADS);
        long rootProcessHold=ownedHold(binding,reservation,Metric.PROCESS_TREE_LIMIT);
        long rootChildHold=ownedHold(binding,reservation,Metric.CHILD_COUNT);
        long addedThreadHold=ownedHold(binding,reservation,Metric.NATIVE_THREADS);
        // A Windows suspended native root is created with one primary thread. The initial
        // worker reservation belongs to its bootstrap admission, independently of any
        // additional worker capacity the managed effect lease has reserved.
        require(admission.frames().size()==1&&value(priorThread,"used")==0&&value(priorThread,"reserved")==1&&value(priorThread,"unknown_hold")==0&&value(thread,"used")==0&&value(thread,"reserved")==Math.addExact(1,addedThreadHold)&&value(thread,"unknown_hold")==0,"Actual Windows primary worker does not have its exclusive pre-admitted physical thread slot");
        require(value(process,"used")==slice.priorProcessCount()&&value(child,"used")==slice.priorChildCount()&&rootProcessHold>=1&&value(process,"reserved")>=rootProcessHold&&(slice.rootCharge()!=R8ActorLedger.Charge.PROCESS_AND_CHILD||rootChildHold>=1&&value(child,"reserved")>=rootChildHold),"Actual native root process slot is not held by this exact managed lease");
        var rootAccounting=R8WindowsRootLedgerAccounting.consume(binding,heap,supervisor,initialized,mapping,reservation,windows,gate.root(),check);
        RecordImage accountedProcess=counter(binding,admission,rootAccounting.after(),Metric.PROCESS_TREE_LIMIT);
        RecordImage accountedChild=counter(binding,admission,rootAccounting.after(),Metric.CHILD_COUNT);
        RecordImage accountedThread=counter(binding,admission,rootAccounting.after(),Metric.NATIVE_THREADS);
        long childCharge=slice.rootCharge()==R8ActorLedger.Charge.PROCESS_AND_CHILD?1:0;
        require(value(accountedProcess,"used")==Math.addExact(slice.priorProcessCount(),1)&&value(accountedChild,"used")==Math.addExact(slice.priorChildCount(),childCharge)&&value(accountedThread,"used")==1,"Actual Windows native root counter consumption differs from observed birth");
        Ref custody=heap.publishWindowsCustody(heap.initialAccounting(),gate,admission.ledger().allocation(),reservation,rootAccounting);var runtime=binding.runtime();
        Ref meter=supervisor.retainMetadata("native-actor-actual-meter-binding",Json.obj("kind","ACTUAL_NATIVE_ACTOR_METER_BINDING","run_id",slice.runId(),"operation_id",slice.operationId(),"runtime_identity",Json.obj("runtime_instance",Long.toString(runtime.runtimeInstance()),"run_ledger_identity",Long.toString(runtime.ledgerId()),"ledger_generation",Long.toString(runtime.generation()),"authority_id",Long.toString(runtime.authorityId())),"actual_root_birth_ref",gate.root().birth().observation().wire(),"native_admission_ref",slice.priorAdmission().wire(),"actual_ledger_custody_ref",custody.wire(),"actual_reserved_ledger_snapshot_ref",reservation.after().snapshotRef().wire(),"actual_root_accounting_completion_ref",rootAccounting.completion().wire(),"actual_root_accounting_after_snapshot_ref",rootAccounting.after().snapshotRef().wire(),"actual_guard_root_gate_ref",gate.evidence().wire(),"actual_primary_thread_id",Long.toUnsignedString(rootThread.threadId()),"actual_primary_thread_creation_ticks",Long.toUnsignedString(rootThread.creationTicks())));
        actor.bindNativeMeter(slice,runtime,meter);R8ActorLedger.MeterPrior prior=slice.claim(binding.grant().profile().cap("process_tree_limit"),binding.grant().profile().cap("child_count"),runtime);
        Ref observed=supervisor.retainMetadata("native-actor-actual-meter-prior",Json.obj("kind","ACTUAL_NATIVE_ACTOR_METER_PRIOR","identity",binding.plan().identity(),"lease_id",heap.lease().leaseId(),"actual_meter_binding_ref",meter.wire(),"actual_ledger_custody_ref",custody.wire(),"native_admission_ref",slice.priorAdmission().wire(),"actual_root_birth_ref",gate.root().birth().observation().wire(),"prior_process_count",Integer.toString(prior.processCount()),"prior_child_count_with_root_charge",Integer.toString(prior.childCount()),"root_physical_process_reserved",true,"root_child_charge",slice.rootCharge().name(),"actual_root_accounting_completion_ref",rootAccounting.completion().wire(),"root_process_count_after",Long.toString(value(accountedProcess,"used")),"root_child_count_after",Long.toString(value(accountedChild,"used")),"primary_native_thread_count_after",Long.toString(value(accountedThread,"used")),"native_root_startup_consumption","ACTUAL_ACCOUNTED_BEFORE_PAYLOAD"));
        return new Result(custody,meter,observed,prior,rootAccounting);
    }
    private static long ownedHold(Binding b,R8NativeLocalLedgerReservation.Result reservation,Metric metric){
        var amount=reservation.receipt().counters().get(new CounterKey(metric,b.runtime().ledgerId()));
        if(amount==null)return 0;
        require(amount.spent()==0&&amount.live()==0&&amount.unknown()==0,"Actual initial native actor resource reservation has already been consumed or held unknown");
        return amount.held();
    }
    private static RecordImage counter(Binding binding,Admission a,R8NativeInitialLedgerCapture capture,Metric metric){
        List<CounterKey> keys=a.initialCounters().keySet().stream().sorted(Comparator.comparingInt((CounterKey k)->k.metric().code).thenComparingLong(CounterKey::scopeIdentity)).toList();int ordinal=keys.indexOf(new CounterKey(metric,binding.runtime().ledgerId()));require(ordinal>=0,"Actual native actor counter absent");var backing=a.counters().backing();byte[] bytes=capture.read(backing.address(),Math.toIntExact(backing.bytes()),BigInteger.valueOf(backing.charge()));RecordImage row=R8NativeSidecars.decode("BudgetCounterRecord",bytes,Math.multiplyExact(ordinal,R8NativeSidecars.stride("BudgetCounterRecord")));R8NativeSidecars.verifyBudgetCounter(row,capture);require(value(row,"metric_code")==metric.code&&value(row,"scope_identity")==binding.runtime().ledgerId(),"Actual native actor counter identity differs");return row;
    }
    private static long value(RecordImage row,String field){return row.word(field).longValueExact();}
    private static void require(boolean ok,String message){if(!ok)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",message);}
}
