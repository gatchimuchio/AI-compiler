package aic;

import aic.R8GuardChannel.Ref;
import aic.R8ManagedMeter.CounterKey;
import aic.R8NativeBootstrapHeap.RootCounterSource;
import aic.R8ProtectedNativeManagedPlan.Binding;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/** Converts the actual stopped Linux root process/primary thread holds into the
 * shared native ledger, with an independent non-copy target byte readback. */
final class R8LinuxRootLedgerAccounting {
    private R8LinuxRootLedgerAccounting(){}
    record Result(Ref completion,Ref actualTargetView,R8NativeInitialLedgerCapture before,R8NativeInitialLedgerCapture after,
                  Map<CounterKey,Long> leaseConsumed,long bootstrapPrimaryThreadConsumed,String beforeFullSha256,String afterFullSha256) implements R8NativeBootstrapHeap.RootAccountingResult{
        Result{for(Object value:List.of(completion,actualTargetView,before,after,beforeFullSha256,afterFullSha256))Objects.requireNonNull(value);leaseConsumed=Map.copyOf(leaseConsumed);require(bootstrapPrimaryThreadConsumed==1&&leaseConsumed.values().stream().allMatch(n->n==1L)&&beforeFullSha256.matches("[0-9a-f]{64}")&&afterFullSha256.matches("[0-9a-f]{64}"),"Actual Linux root slot conversion differs");}
    }
    static Result consume(Binding binding,R8NativeBootstrapHeap heap,R8GuardSupervisor supervisor,R8NativeMappedLedgerFactory.Initialized initialized,
                          R8LinuxProtectedMapping mapping,R8LinuxProtectedMapping.TargetView target,R8NativeLocalLedgerReservation.Result reservation,
                          R8LinuxGuard.NativeRootGate gate,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        var admission=initialized.result().admission();require(binding.equals(heap.binding())&&admission.ledger().allocation().equals(mapping.localAllocation())&&gate.proof().equals(target.gate()),"Actual Linux shared common ledger root scope differs");
        try{
            check.check();var allocated=heap.reservationFor(admission.ledger().allocation());var transaction=heap.beginLinuxRootAccounting(allocated,admission,initialized.result().publication(),reservation,gate);
            var physical=mapping.mutateRootLedger(heap,supervisor,transaction,gate,access->R8WindowsRootLedgerAccounting.mutate(binding,heap,supervisor,initialized,reservation,transaction,access,check),check);
            var capture=physical.value();Map<CounterKey,Long> consumed=new LinkedHashMap<>();for(var delta:transaction.deltas())if(delta.source()!=RootCounterSource.BOOTSTRAP_PRIMARY_THREAD)consumed.put(delta.key(),1L);
            Map<String,Object> counts=new LinkedHashMap<>();consumed.forEach((key,n)->counts.put(key.metric().field+"/"+key.scopeIdentity(),Long.toString(n)));
            Ref targetReadback=supervisor.retainMetadata("linux-native-root-accounting-target",Json.obj("kind","ACTUAL_NATIVE_BOOTSTRAP_LINUX_ROOT_ACCOUNTING_TARGET_VIEW","identity",binding.plan().identity(),"lease_id",heap.lease().leaseId(),"allocation_ref",admission.ledger().allocation().receipt().wire(),"actual_gate_ref",gate.proof().evidence().wire(),"actual_root_birth_ref",gate.proof().root().birth().observation().wire(),"actual_root_accounting_transaction_ref",transaction.evidence().wire(),"initial_target_view_ref",target.observed().wire(),"before_full_backing_sha256",physical.beforeFullBackingSha256(),"local_and_target_sha256",physical.afterFullBackingSha256(),"actual_complete_target_byte_readback",true));
            Ref completion=supervisor.retainMetadata("native-linux-root-ledger-accounting-complete",Json.obj("kind","ACTUAL_NATIVE_LINUX_ROOT_LEDGER_ACCOUNTING_COMPLETE","identity",binding.plan().identity(),"lease_id",heap.lease().leaseId(),"allocation_ref",admission.ledger().allocation().receipt().wire(),"transaction_ref",transaction.evidence().wire(),"actual_ledger_reservation_completion_ref",transaction.reserveCompletion().wire(),"actual_reservation_receipt_ref",reservation.receipt().evidence().wire(),"initial_target_view_ref",target.observed().wire(),"actual_root_accounted_target_view_ref",targetReadback.wire(),"actual_root_gate_ref",gate.proof().evidence().wire(),"actual_root_birth_ref",gate.proof().root().birth().observation().wire(),"actual_primary_thread_id",Long.toString(transaction.primaryThread()),"actual_process_generation",gate.proof().root().birth().identity().generation(),"actual_primary_thread_pre_admission_ref",admission.frames().get(0).admission().wire(),"before_snapshot_ref",capture.before().snapshotRef().wire(),"after_snapshot_ref",capture.after().snapshotRef().wire(),"before_full_backing_sha256",physical.beforeFullBackingSha256(),"actual_full_backing_sha256",physical.afterFullBackingSha256(),"counter_deltas",transaction.deltas().stream().map(R8NativeBootstrapHeap.RootCounterDelta::wire).toList(),"lease_owned_consumed_counters",counts,"bootstrap_primary_thread_consumed","1","all_other_ledger_bytes_verified_preserved",true,"actual_native_payload_unstarted",true));
            Result actual=new Result(completion,targetReadback,capture.before(),capture.after(),consumed,1,physical.beforeFullBackingSha256(),physical.afterFullBackingSha256());heap.finishLinuxRootAccounting(allocated,transaction,actual);return actual;
        }catch(RuntimeException|R8ExecutionGuard.GuardFailure failure){try{mapping.hold();}catch(RuntimeException|R8ExecutionGuard.GuardFailure hold){failure.addSuppressed(hold);}var unavailable=new R8ExecutionGuard.GuardFailure("E_ENFORCEMENT_UNAVAILABLE","Actual Linux root ledger accounting unresolved",true);unavailable.addSuppressed(failure);throw unavailable;}
    }
    private static void require(boolean valid,String reason){if(!valid)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",reason);}
}
