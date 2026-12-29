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
    record Result(Ref custody,Ref meterBinding,Ref actualActorPrior,R8ActorLedger.MeterPrior prior){Result{Objects.requireNonNull(custody);Objects.requireNonNull(meterBinding);Objects.requireNonNull(actualActorPrior);Objects.requireNonNull(prior);}}
    private R8WindowsNativeLedgerCustody(){}
    static Result bind(Binding binding,R8NativeBootstrapHeap heap,R8GuardSupervisor supervisor,R8ProtectedActorAuthority.NativeGate gate,R8NativeLedgerBootstrap.Result ledger,R8NativeLocalLedgerReservation.Result reservation)throws R8ExecutionGuard.GuardFailure{
        require(binding.equals(heap.binding())&&"SUSPENDED_NATIVE_IMAGE".equals(gate.phase()),"Actual Windows common ledger custody scope differs");R8ProtectedActorAuthority actor=supervisor.nativeActorAuthority();actor.verifyNativeGate(binding.plan().operationId(),gate);
        R8ActorLedger.NativeAdmission slice=actor.activeNativeAdmission(binding.plan().operationId());require(actor.actualNativeRoot(slice).equals(gate.root()),"Actual native root birth differs from guard-owned target");
        Object hostGate=actor.nativeGateAccess(binding.plan().operationId());
        require(hostGate instanceof R8WindowsGuard.NativeRootGate,"Actual Windows root primary thread authority unavailable");
        R8WindowsGuard.NativeRootGate windows=(R8WindowsGuard.NativeRootGate)hostGate;
        require(windows.proof().equals(gate),"Actual Windows primary thread belongs to another native gate");
        var rootThread=windows.primaryThread(gate.root());
        require(rootThread.processId()==gate.root().birth().identity().pid()&&rootThread.gateEvidence().equals(gate.evidence())&&rootThread.threadId()!=0&&rootThread.creationTicks()!=0,"Actual Windows root primary thread and gate generation differ");
        Admission admission=ledger.admission();RecordImage process=counter(binding,admission,reservation.after(),Metric.PROCESS_TREE_LIMIT),child=counter(binding,admission,reservation.after(),Metric.CHILD_COUNT),thread=counter(binding,admission,reservation.after(),Metric.NATIVE_THREADS);
        require(value(process,"used")==slice.priorProcessCount()&&value(child,"used")==slice.priorChildCount()&&value(process,"reserved")>=1&&value(thread,"reserved")>=1&&(slice.rootCharge()!=R8ActorLedger.Charge.PROCESS_AND_CHILD||value(child,"reserved")>=1),"Actual physically reserved ledger does not admit the observed native root and main thread");
        Ref custody=heap.publishWindowsCustody(heap.initialAccounting(),gate,admission.ledger().allocation(),reservation);var runtime=binding.runtime();
        Ref meter=supervisor.retainMetadata("native-actor-actual-meter-binding",Json.obj("kind","ACTUAL_NATIVE_ACTOR_METER_BINDING","run_id",slice.runId(),"operation_id",slice.operationId(),"runtime_identity",Json.obj("runtime_instance",Long.toString(runtime.runtimeInstance()),"run_ledger_identity",Long.toString(runtime.ledgerId()),"ledger_generation",Long.toString(runtime.generation()),"authority_id",Long.toString(runtime.authorityId())),"actual_root_birth_ref",gate.root().birth().observation().wire(),"native_admission_ref",slice.priorAdmission().wire(),"actual_ledger_custody_ref",custody.wire(),"actual_reserved_ledger_snapshot_ref",reservation.after().snapshotRef().wire(),"actual_guard_root_gate_ref",gate.evidence().wire(),"actual_primary_thread_id",Long.toUnsignedString(rootThread.threadId()),"actual_primary_thread_creation_ticks",Long.toUnsignedString(rootThread.creationTicks())));
        actor.bindNativeMeter(slice,runtime,meter);R8ActorLedger.MeterPrior prior=slice.claim(binding.grant().profile().cap("process_tree_limit"),binding.grant().profile().cap("child_count"),runtime);
        Ref observed=supervisor.retainMetadata("native-actor-actual-meter-prior",Json.obj("kind","ACTUAL_NATIVE_ACTOR_METER_PRIOR","identity",binding.plan().identity(),"lease_id",heap.lease().leaseId(),"actual_meter_binding_ref",meter.wire(),"actual_ledger_custody_ref",custody.wire(),"native_admission_ref",slice.priorAdmission().wire(),"actual_root_birth_ref",gate.root().birth().observation().wire(),"prior_process_count",Integer.toString(prior.processCount()),"prior_child_count_with_root_charge",Integer.toString(prior.childCount()),"root_physical_process_reserved",true,"root_child_charge",slice.rootCharge().name(),"native_root_startup_consumption","PENDING_TRUSTED_STARTUP"));
        return new Result(custody,meter,observed,prior);
    }
    private static RecordImage counter(Binding binding,Admission a,R8NativeInitialLedgerCapture capture,Metric metric){
        List<CounterKey> keys=a.initialCounters().keySet().stream().sorted(Comparator.comparingInt((CounterKey k)->k.metric().code).thenComparingLong(CounterKey::scopeIdentity)).toList();int ordinal=keys.indexOf(new CounterKey(metric,binding.runtime().ledgerId()));require(ordinal>=0,"Actual native actor counter absent");var backing=a.counters().backing();byte[] bytes=capture.read(backing.address(),Math.toIntExact(backing.bytes()),BigInteger.valueOf(backing.charge()));RecordImage row=R8NativeSidecars.decode("BudgetCounterRecord",bytes,Math.multiplyExact(ordinal,R8NativeSidecars.stride("BudgetCounterRecord")));R8NativeSidecars.verifyBudgetCounter(row,capture);require(value(row,"metric_code")==metric.code&&value(row,"scope_identity")==binding.runtime().ledgerId(),"Actual native actor counter identity differs");return row;
    }
    private static long value(RecordImage row,String field){return row.word(field).longValueExact();}
    private static void require(boolean ok,String message){if(!ok)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",message);}
}
