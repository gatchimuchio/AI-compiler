package aic;

import aic.R8GuardChannel.Ref;
import aic.R8ManagedMeter.CounterKey;
import aic.R8NativeBootstrapHeap.RootCounterSource;
import aic.R8ProtectedNativeManagedPlan.Binding;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/** One physical conversion of the Darwin native process and its kernel-stopped primary thread. */
final class R8MacRootLedgerAccounting {
    private R8MacRootLedgerAccounting(){}
    record Result(Ref completion,Ref actualTargetView,R8NativeInitialLedgerCapture before,R8NativeInitialLedgerCapture after,Map<CounterKey,Long> leaseConsumed,long bootstrapPrimaryThreadConsumed,String beforeFullSha256,String afterFullSha256) implements R8NativeBootstrapHeap.RootAccountingResult{
        Result{for(Object actual:List.of(completion,actualTargetView,before,after,beforeFullSha256,afterFullSha256))Objects.requireNonNull(actual);leaseConsumed=Map.copyOf(leaseConsumed);require(bootstrapPrimaryThreadConsumed==1&&leaseConsumed.values().stream().allMatch(n->n==1L)&&beforeFullSha256.matches("[0-9a-f]{64}")&&afterFullSha256.matches("[0-9a-f]{64}"),"Actual Darwin root conversion result differs");}
    }
    static Result consume(Binding binding,R8NativeBootstrapHeap heap,R8GuardSupervisor supervisor,R8NativeMappedLedgerFactory.Initialized initialized,R8MacProtectedMapping mapping,R8NativeLocalLedgerReservation.Result reservation,R8MacGuard.NativeRootGate gate,R8ActorLedger.ActorRecord root,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        var admission=initialized.result().admission();require(binding.equals(heap.binding())&&admission.ledger().allocation().equals(mapping.localAllocation())&&gate.proof().root().equals(root),"Actual Darwin common ledger root accounting scope differs");reservation.verify(heap.lease(),binding,reservation.receipt(),supervisor);
        try{return gate.withGatedRoot(root,(task,proof)->{
            check.check();var primary=gate.primaryThread(root);var allocated=heap.reservationFor(admission.ledger().allocation());
            var transaction=heap.beginDarwinRootAccounting(allocated,admission,initialized.result().publication(),reservation,gate,primary);
            var observed=mapping.mutateRootLedger(transaction,gate,root,access->R8WindowsRootLedgerAccounting.mutate(binding,heap,supervisor,initialized,reservation,transaction,access,check),check);
            var capture=observed.value();Map<CounterKey,Long> consumed=new LinkedHashMap<>();for(var delta:transaction.deltas())if(delta.source()!=RootCounterSource.BOOTSTRAP_PRIMARY_THREAD)consumed.put(delta.key(),1L);
            Map<String,Object> wire=new LinkedHashMap<>();consumed.forEach((key,value)->wire.put(key.metric().field+"/"+key.scopeIdentity(),Long.toString(value)));
            Ref completion=supervisor.retainMetadata("native-darwin-root-ledger-accounting-complete",Json.obj("kind","ACTUAL_NATIVE_DARWIN_ROOT_LEDGER_ACCOUNTING_COMPLETE","identity",binding.plan().identity(),"lease_id",heap.lease().leaseId(),"allocation_ref",transaction.allocation().receipt().wire(),"transaction_ref",transaction.evidence().wire(),"actual_ledger_reservation_completion_ref",transaction.reserveCompletion().wire(),"actual_reservation_receipt_ref",reservation.receipt().evidence().wire(),"initial_target_view_ref",transaction.originalTargetView().wire(),"actual_root_accounted_target_view_ref",observed.actualTargetView().wire(),"actual_root_gate_ref",proof.evidence().wire(),"actual_root_birth_ref",root.birth().observation().wire(),"actual_primary_thread_id",Long.toUnsignedString(primary.threadId()),"actual_process_generation",primary.processGeneration(),"actual_primary_thread_pre_admission_ref",admission.frames().get(0).admission().wire(),"before_snapshot_ref",capture.before().snapshotRef().wire(),"after_snapshot_ref",capture.after().snapshotRef().wire(),"before_full_backing_sha256",observed.beforeFullSha256(),"actual_full_backing_sha256",observed.afterFullSha256(),"counter_deltas",transaction.deltas().stream().map(R8NativeBootstrapHeap.RootCounterDelta::wire).toList(),"lease_owned_consumed_counters",wire,"bootstrap_primary_thread_consumed","1","all_other_ledger_bytes_verified_preserved",true,"actual_native_payload_unstarted",true));
            Result result=new Result(completion,observed.actualTargetView(),capture.before(),capture.after(),consumed,1,observed.beforeFullSha256(),observed.afterFullSha256());heap.finishDarwinRootAccounting(allocated,transaction,result);return result;
        });}catch(RuntimeException|LinkageError|R8ExecutionGuard.GuardFailure failure){try{mapping.hold();}catch(RuntimeException|R8ExecutionGuard.GuardFailure suppressed){failure.addSuppressed(suppressed);}var unknown=new R8ExecutionGuard.GuardFailure("E_ENFORCEMENT_UNAVAILABLE","Actual Darwin root ledger accounting unresolved",true);unknown.addSuppressed(failure);throw unknown;}
    }
    private static void require(boolean condition,String reason){if(!condition)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",reason);}
}
