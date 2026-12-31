package aic;

import aic.R8GuardChannel.Ref;
import aic.R8ManagedMeter.CounterKey;
import aic.R8NativeBootstrapHeap.RootCounterDelta;
import aic.R8NativeBootstrapHeap.RootCounterSource;
import aic.R8NativeBootstrapHeap.RootLedgerTransaction;
import aic.R8NativeLedgerBootstrap.Admission;
import aic.R8NativeLedgerBootstrap.Region;
import aic.R8NativeLedgerReservationAccess.Access;
import aic.R8NativeLedgerReservationAccess.Span;
import aic.R8NativeSidecars.RecordImage;
import aic.R8ProtectedNativeManagedPlan.Binding;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.*;

/** Actual single conversion of the observed suspended Windows native root and its primary thread. */
final class R8WindowsRootLedgerAccounting {
    private R8WindowsRootLedgerAccounting(){}
    record Result(Ref completion,Ref actualTargetView,R8NativeInitialLedgerCapture before,R8NativeInitialLedgerCapture after,
                  Map<CounterKey,Long> leaseConsumed,long bootstrapPrimaryThreadConsumed,String beforeFullSha256,String afterFullSha256) implements R8NativeBootstrapHeap.RootAccountingResult{
        Result{
            for(Object value:List.of(completion,actualTargetView,before,after,beforeFullSha256,afterFullSha256))Objects.requireNonNull(value);
            leaseConsumed=Map.copyOf(leaseConsumed);require(bootstrapPrimaryThreadConsumed==1&&leaseConsumed.values().stream().allMatch(n->n==1L)
                    &&beforeFullSha256.matches("[0-9a-f]{64}")&&afterFullSha256.matches("[0-9a-f]{64}"),"Actual Windows root counter conversion result unavailable");
        }
    }
    record Observation(R8NativeInitialLedgerCapture before,R8NativeInitialLedgerCapture after){}

    static Result consume(Binding binding,R8NativeBootstrapHeap heap,R8GuardSupervisor supervisor,R8NativeMappedLedgerFactory.Initialized initialized,
                          R8WindowsProtectedMapping mapping,R8NativeLocalLedgerReservation.Result reservation,R8WindowsGuard.NativeRootGate gate,
                          R8ActorLedger.ActorRecord root,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        Objects.requireNonNull(binding);Objects.requireNonNull(heap);Objects.requireNonNull(supervisor);Objects.requireNonNull(initialized);
        Objects.requireNonNull(mapping);Objects.requireNonNull(reservation);Objects.requireNonNull(gate);Objects.requireNonNull(root);Objects.requireNonNull(check);
        Admission admission=initialized.result().admission();
        require(binding.equals(heap.binding())&&admission.ledger().allocation().equals(mapping.localAllocation())&&gate.proof().root().equals(root),"Actual common ledger root accounting scope differs");
        reservation.verify(heap.lease(),binding,reservation.receipt(),supervisor);
        try{
            return gate.withSuspendedRoot(root,(ownedProcess,gateRef)->{
                check.check();require(gateRef.equals(gate.proof().evidence()),"Actual Windows native root accounting gate differs");
                var thread=gate.primaryThread(root);var allocated=heap.reservationFor(admission.ledger().allocation());
                RootLedgerTransaction transaction=heap.beginWindowsRootAccounting(allocated,admission,initialized.result().publication(),reservation,gate.proof(),thread);
                R8WindowsProtectedMapping.RootLedgerView<Observation> observed=mapping.mutateRootLedger(transaction,gate,root,
                        access->mutate(binding,heap,supervisor,initialized,reservation,transaction,access,check),check);
                Observation capture=observed.value();Map<CounterKey,Long> leaseConsumed=new LinkedHashMap<>();
                for(RootCounterDelta delta:transaction.deltas())if(delta.source()!=RootCounterSource.BOOTSTRAP_PRIMARY_THREAD)leaseConsumed.put(delta.key(),1L);
                Ref completion=supervisor.retainMetadata("native-windows-root-ledger-accounting-complete",Json.obj("kind","ACTUAL_NATIVE_WINDOWS_ROOT_LEDGER_ACCOUNTING_COMPLETE",
                        "identity",binding.plan().identity(),"lease_id",heap.lease().leaseId(),"allocation_ref",transaction.allocation().receipt().wire(),
                        "transaction_ref",transaction.evidence().wire(),"actual_ledger_reservation_completion_ref",transaction.reserveCompletion().wire(),"actual_reservation_receipt_ref",reservation.receipt().evidence().wire(),"initial_target_view_ref",transaction.originalTargetView().wire(),
                        "actual_root_accounted_target_view_ref",observed.actualTargetView().wire(),"actual_root_gate_ref",gateRef.wire(),"actual_root_birth_ref",root.birth().observation().wire(),
                        "actual_primary_thread_id",Long.toUnsignedString(thread.threadId()),"actual_primary_thread_creation_ticks",Long.toUnsignedString(thread.creationTicks()),
                        "actual_primary_thread_pre_admission_ref",admission.frames().get(0).admission().wire(),
                        "before_snapshot_ref",capture.before().snapshotRef().wire(),"after_snapshot_ref",capture.after().snapshotRef().wire(),
                        "before_full_backing_sha256",observed.beforeFullSha256(),"actual_full_backing_sha256",observed.afterFullSha256(),
                        "counter_deltas",transaction.deltas().stream().map(RootCounterDelta::wire).toList(),"lease_owned_consumed_counters",wire(leaseConsumed),"bootstrap_primary_thread_consumed","1",
                        "all_other_ledger_bytes_verified_preserved",true,"actual_native_payload_unstarted",true));
                Result result=new Result(completion,observed.actualTargetView(),capture.before(),capture.after(),leaseConsumed,1,observed.beforeFullSha256(),observed.afterFullSha256());
                heap.finishWindowsRootAccounting(allocated,transaction,result);
                return result;
            });
        }catch(RuntimeException|LinkageError|R8ExecutionGuard.GuardFailure failure){
            try{mapping.hold();}catch(RuntimeException|R8ExecutionGuard.GuardFailure hold){failure.addSuppressed(hold);}
            var unresolved=new R8ExecutionGuard.GuardFailure("E_ENFORCEMENT_UNAVAILABLE","Actual Windows root ledger accounting unresolved",true);unresolved.addSuppressed(failure);throw unresolved;
        }
    }
    static Observation mutate(Binding binding,R8NativeBootstrapHeap heap,R8GuardSupervisor supervisor,R8NativeMappedLedgerFactory.Initialized initialized,
                                      R8NativeLocalLedgerReservation.Result reservation,R8NativeBootstrapHeap.RootAccountingTransaction transaction,Access access,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        Admission admission=initialized.result().admission();R8NativeLocalLedgerController controller=initialized.controller();
        var before=R8NativeInitialLedgerCapture.captureRootAccounting(binding,heap.lease(),supervisor,controller,admission,transaction,access,"BEFORE_ROOT_ACCOUNTING",check);
        Map<Region,byte[]> expected=new LinkedHashMap<>();
        for(Region region:transaction.readRegions()){
            check.check();byte[] prior=bytes(reservation.after(),region),actual=bytes(before,region);
            require(Arrays.equals(prior,actual),"Actual root ledger capture differs from completed reservation");expected.put(region,actual);
        }
        for(RootCounterDelta delta:transaction.deltas()){
            check.check();write(access,expected,delta.used(),delta.usedBefore(),delta.usedAfter());
            write(access,expected,delta.reserved(),delta.reservedBefore(),delta.reservedAfter());
        }
        access.fence();
        var after=R8NativeInitialLedgerCapture.captureRootAccounting(binding,heap.lease(),supervisor,controller,admission,transaction,access,"AFTER_ROOT_ACCOUNTING",check);
        for(var region:expected.entrySet()){
            check.check();require(Arrays.equals(region.getValue(),bytes(after,region.getKey())),"Actual root ledger record bytes changed outside exact conversion");
        }
        Region counterTable=admission.counters().backing();
        byte[] counters=bytes(after,counterTable);
        for(RootCounterDelta delta:transaction.deltas()){
            int row=Math.toIntExact(delta.used().offset()-R8NativeSidecars.fieldOffset("BudgetCounterRecord","used"));
            RecordImage actual=R8NativeSidecars.decode("BudgetCounterRecord",counters,row);
            R8NativeSidecars.verifyBudgetCounter(actual,after);
            require(actual.word("metric_code").equals(BigInteger.valueOf(delta.key().metric().code))&&actual.word("scope_identity").equals(BigInteger.valueOf(delta.key().scopeIdentity()))
                    &&actual.word("used").equals(BigInteger.valueOf(delta.usedAfter()))&&actual.word("reserved").equals(BigInteger.valueOf(delta.reservedAfter())),"Actual converted root counter identity or quantity differs");
        }
        return new Observation(before,after);
    }
    private static void write(Access access,Map<Region,byte[]> expected,Span span,long previous,long value)throws R8ExecutionGuard.GuardFailure{
        byte[] region=Objects.requireNonNull(expected.get(span.region()));int offset=Math.toIntExact(span.offset());
        ByteBuffer words=ByteBuffer.wrap(region).order(ByteOrder.LITTLE_ENDIAN);
        require(span.bytes()==8&&words.getLong(offset)==previous,"Actual root counter previous U64 differs");
        byte[] encoded=ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putLong(value).array();
        access.write(span,encoded);words.putLong(offset,value);
    }
    private static byte[] bytes(R8NativeInitialLedgerCapture capture,Region region){return capture.read(region.address(),Math.toIntExact(region.bytes()),BigInteger.valueOf(region.charge()));}
    private static Map<String,Object> wire(Map<CounterKey,Long> consumed){Map<String,Object> result=new LinkedHashMap<>();consumed.forEach((key,value)->result.put(key.metric().field+"/"+key.scopeIdentity(),Long.toString(value)));return result;}
    private static void require(boolean valid,String reason){if(!valid)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",reason);}
}
