package aic;

import aic.R8GuardChannel.Ref;
import aic.R8ManagedMeter.CounterKey;
import aic.R8NativeBootstrapHeap.LocalLedgerTransaction;
import aic.R8NativeLedgerBootstrap.Admission;
import aic.R8NativeLedgerBootstrap.Region;
import aic.R8NativeLedgerReservationAccess.Access;
import aic.R8NativeLedgerReservationAccess.Span;
import aic.R8NativeSidecars.RecordImage;
import aic.R8ProtectedNativeManagedPlan.*;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.*;

/** Actual first lease reservation in the physically mapped, exclusively owned native ledger. */
final class R8NativeLocalLedgerReservation {
    record Result(Receipt receipt,R8NativeInitialLedgerCapture before,R8NativeInitialLedgerCapture after,Ref actualMutation){
        Result{Objects.requireNonNull(receipt);Objects.requireNonNull(before);Objects.requireNonNull(after);Objects.requireNonNull(actualMutation);}
        void verify(LeaseIdentity lease,Binding binding,Receipt actual,R8GuardSupervisor supervisor){require(receipt.equals(actual)&&receipt.beforeSnapshot().equals(before.snapshotRef())&&receipt.afterSnapshot().equals(after.snapshotRef()),"Actual native pre-payload reservation receipt differs");supervisor.verifyControllerNativeProof(actualMutation);supervisor.verifyControllerNativeProof(receipt.evidence());before.verifyCaptured(lease,binding.actualControllerAdmission());after.verifyCaptured(lease,binding.actualControllerAdmission());}
    }
    private record Write(Span span,long prior,long value){}
    private record Observed(R8NativeInitialLedgerCapture before,R8NativeInitialLedgerCapture after,List<Write> writes){}

    static Result reserve(Binding binding,LeaseIdentity lease,R8NativeBootstrapHeap heap,R8GuardSupervisor supervisor,R8NativeMappedLedgerFactory.Mapped mapped,R8NativeMappedLedgerFactory.Initialized initialized,List<R8EffectBroker.FileAllowance> actualFiles,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        require(heap.binding().equals(binding)&&heap.lease().equals(lease)&&mapped.binding().equals(binding),"Actual native local ledger reservation belongs to another lease");
        Admission admission=initialized.result().admission();var publication=initialized.result().publication();require(mapped.allocation().equals(admission.ledger().allocation()),"Actual native reservation mapping differs from initialized common ledger");
        Map<CounterKey,Amount> counters=new LinkedHashMap<>();binding.demand().forEach((key,value)->counters.put(key,new Amount(value,0,0,0)));
        Map<Worker,Amount> frames=new LinkedHashMap<>();binding.frameDemand().forEach((key,value)->frames.put(key,new Amount(value,0,0,0)));
        Map<String,Long> files=new LinkedHashMap<>();if(binding.demand().containsKey(new CounterKey(R8ManagedMeter.Metric.TOTAL_FILE_COUNT,binding.runtime().ledgerId())))for(var file:actualFiles)require(files.putIfAbsent(file.slotId(),0L)==null,"Duplicate actual native reservation file slot");
        var reservation=heap.reservationFor(mapped.allocation());LocalLedgerTransaction tx=heap.beginLocalLedgerTransaction(reservation,admission,publication);
        try{
            var mutation=mapped.mutateLedger(tx,access->mutate(binding,lease,supervisor,initialized,tx,access,check),check);Observed actual=mutation.value();String fullDigest=mutation.actualFullBackingSha256();
            Ref completed=supervisor.retainMetadata("native-ledger-reservation-complete",Json.obj("kind","ACTUAL_NATIVE_LEDGER_PREPAYLOAD_RESERVATION_COMPLETE","identity",binding.plan().identity(),"lease_id",lease.leaseId(),"allocation_ref",mapped.allocation().receipt().wire(),"transaction_ref",tx.evidence().wire(),"before_snapshot_ref",actual.before().snapshotRef().wire(),"after_snapshot_ref",actual.after().snapshotRef().wire(),"actual_written_fields",actual.writes().stream().map(w->Json.obj("region",w.span().region().address().toString(),"offset",Long.toString(w.span().offset()),"previous",Long.toString(w.prior()),"observed",Long.toString(w.value()))).toList(),"actual_full_backing_sha256",fullDigest,"all_other_ledger_bytes_verified_preserved",true));
            heap.finishLocalLedgerTransaction(reservation,tx,completed);
            return retainReceipt(binding,lease,supervisor,actual,completed,counters,frames,files);
        }catch(RuntimeException|R8ExecutionGuard.GuardFailure failure){
            try{mapped.holdReservationUnknown();}catch(RuntimeException|R8ExecutionGuard.GuardFailure hold){failure.addSuppressed(hold);}
            var unresolved=new R8ExecutionGuard.GuardFailure("E_ENFORCEMENT_UNAVAILABLE","Actual native ledger pre-payload reservation unresolved",true);unresolved.addSuppressed(failure);throw unresolved;
        }
    }

    private static Result retainReceipt(Binding binding,LeaseIdentity lease,R8GuardSupervisor supervisor,Observed actual,Ref completed,Map<CounterKey,Amount> counters,Map<Worker,Amount> frames,Map<String,Long> files){
        String observation=completed.artifactId()+"-RESERVE",nativeReservation=completed.artifactId();
        Ref step=supervisor.retainMetadata("native-ledger-reservation-step",Json.obj("schema","AIC.ProtectedNativeStepReceipt/1","lease",lease.wire(),"runtime_identity",runtime(binding),"observation_id",observation,"native_reservation",nativeReservation,"transition","RESERVE","before_snapshot_ref",actual.before().snapshotRef().wire(),"after_snapshot_ref",actual.after().snapshotRef().wire(),"admitted_steps","0","actual_transaction_completion_ref",completed.wire()));
        Ref receipt=supervisor.retainMetadata("native-ledger-reservation-receipt",Json.obj("schema","AIC.ProtectedNativeManagedReceipt/1","lease",lease.wire(),"actual_controller_admission_ref",binding.actualControllerAdmission().wire(),"runtime_identity",runtime(binding),"transition","RESERVE","observation_id",observation,"native_reservation",nativeReservation,"prior_receipt_ref",null,"before_snapshot_ref",actual.before().snapshotRef().wire(),"after_snapshot_ref",actual.after().snapshotRef().wire(),"lease_counters",amounts(counters),"lease_frames",frameAmounts(frames),"file_entries",decimal(files),"admitted_steps","0","actual_step_evidence_ref",step.wire(),"unused_proved",false));
        return new Result(new Receipt(receipt,Transition.RESERVE,observation,nativeReservation,null,actual.before().snapshotRef(),actual.after().snapshotRef(),counters,frames,files,0,step,false),actual.before(),actual.after(),completed);
    }
    static Result settleUnused(Binding binding,LeaseIdentity lease,R8NativeBootstrapHeap heap,R8GuardSupervisor supervisor,R8NativeMappedLedgerFactory.Mapped mapped,R8NativeMappedLedgerFactory.Initialized initialized,Result prior,String settlementId,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        prior.verify(lease,binding,prior.receipt(),supervisor);var reservation=heap.reservationFor(mapped.allocation());LocalLedgerTransaction tx=heap.beginLocalLedgerSettlement(reservation,prior.receipt().evidence());
        try{
            var mutation=mapped.mutateLedger(tx,access->reverse(binding,lease,supervisor,initialized,prior,tx,access,check),check);Observed actual=mutation.value();
            Ref completed=supervisor.retainMetadata("native-ledger-local-settlement-complete",Json.obj("kind","ACTUAL_NATIVE_LEDGER_LOCAL_UNUSED_SETTLEMENT_COMPLETE","identity",binding.plan().identity(),"lease_id",lease.leaseId(),"allocation_ref",mapped.allocation().receipt().wire(),"transaction_ref",tx.evidence().wire(),"prior_receipt_ref",prior.receipt().evidence().wire(),"before_snapshot_ref",actual.before().snapshotRef().wire(),"after_snapshot_ref",actual.after().snapshotRef().wire(),"actual_full_backing_sha256",mutation.actualFullBackingSha256(),"exact_prior_initial_bytes_restored",true));heap.finishLocalLedgerTransaction(reservation,tx,completed);
            Map<CounterKey,Amount> counters=new LinkedHashMap<>();prior.receipt().counters().forEach((k,v)->counters.put(k,new Amount(0,v.spent(),v.live(),v.unknown())));Map<Worker,Amount> frames=new LinkedHashMap<>();prior.receipt().frames().forEach((k,v)->frames.put(k,new Amount(0,v.spent(),v.live(),v.unknown())));
            Ref step=supervisor.retainMetadata("native-ledger-local-settlement-step",Json.obj("schema","AIC.ProtectedNativeStepReceipt/1","lease",lease.wire(),"runtime_identity",runtime(binding),"observation_id",settlementId,"native_reservation",prior.receipt().nativeReservation(),"transition","SETTLE","before_snapshot_ref",actual.before().snapshotRef().wire(),"after_snapshot_ref",actual.after().snapshotRef().wire(),"admitted_steps","0","actual_transaction_completion_ref",completed.wire()));
            Ref receipt=supervisor.retainMetadata("native-ledger-local-settlement-receipt",Json.obj("schema","AIC.ProtectedNativeManagedReceipt/1","lease",lease.wire(),"actual_controller_admission_ref",binding.actualControllerAdmission().wire(),"runtime_identity",runtime(binding),"transition","SETTLE","observation_id",settlementId,"native_reservation",prior.receipt().nativeReservation(),"prior_receipt_ref",prior.receipt().evidence().wire(),"before_snapshot_ref",actual.before().snapshotRef().wire(),"after_snapshot_ref",actual.after().snapshotRef().wire(),"lease_counters",amounts(counters),"lease_frames",frameAmounts(frames),"file_entries",decimal(prior.receipt().fileEntries()),"admitted_steps","0","actual_step_evidence_ref",step.wire(),"unused_proved",true));
            return new Result(new Receipt(receipt,Transition.SETTLE,settlementId,prior.receipt().nativeReservation(),prior.receipt().evidence(),actual.before().snapshotRef(),actual.after().snapshotRef(),counters,frames,prior.receipt().fileEntries(),0,step,true),actual.before(),actual.after(),completed);
        }catch(RuntimeException|R8ExecutionGuard.GuardFailure failure){try{mapped.holdReservationUnknown();}catch(RuntimeException|R8ExecutionGuard.GuardFailure hold){failure.addSuppressed(hold);}var unresolved=new R8ExecutionGuard.GuardFailure("E_ENFORCEMENT_UNAVAILABLE","Actual pre-payload native unused settlement unresolved",true);unresolved.addSuppressed(failure);throw unresolved;}
    }
    private static Observed mutate(Binding b,LeaseIdentity lease,R8GuardSupervisor s,R8NativeMappedLedgerFactory.Initialized initialized,LocalLedgerTransaction tx,Access access,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        Admission a=initialized.result().admission();R8NativeLocalLedgerController controller=initialized.controller();var before=R8NativeInitialLedgerCapture.captureReservation(b,lease,s,controller,a,tx,access,"BEFORE_RESERVE",check);var initial=controller.initialCapture();initial.verifyCaptured(lease,b.actualControllerAdmission());
        Map<Region,byte[]> expected=new LinkedHashMap<>();for(Region region:tx.readRegions()){byte[] bytes=observed(before,region);require(Arrays.equals(bytes,observed(initial,region)),"Actual common ledger changed before first lease reservation");expected.put(region,bytes);}
        RecordImage ledger=R8NativeSidecars.decode("LedgerDirectoryPrefix",expected.get(a.ledger()),0);R8NativeSidecars.Gate gate=R8NativeSidecars.verifyLedger(ledger,a.ledger().address(),R8ManagedMeter.Limits.fromCaps(b.grant().profile()::cap),before);
        require(!gate.closed()&&gate.remaining()>=b.stepAllowance(),"Actual native step gate cannot admit this lease");
        List<Write> writes=planWrites(b,a,before,expected);
        require(new HashSet<>(writes.stream().map(Write::span).toList()).equals(Set.copyOf(tx.writeSpans()))&&writes.size()==tx.writeSpans().size(),"Actual native reservation write population differs");
        for(Write write:writes){check.check();byte[] encoded=ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putLong(write.value()).array();access.write(write.span(),encoded);System.arraycopy(encoded,0,expected.get(write.span().region()),Math.toIntExact(write.span().offset()),encoded.length);}
        access.fence();var after=R8NativeInitialLedgerCapture.captureReservation(b,lease,s,controller,a,tx,access,"AFTER_RESERVE",check);
        for(var region:expected.entrySet())require(Arrays.equals(region.getValue(),observed(after,region.getKey())),"Actual native ledger reservation mutation or untouched region differs");return new Observed(before,after,List.copyOf(writes));
    }
    private static Observed reverse(Binding b,LeaseIdentity lease,R8GuardSupervisor s,R8NativeMappedLedgerFactory.Initialized initialized,Result prior,LocalLedgerTransaction tx,Access access,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        Admission a=initialized.result().admission();var controller=initialized.controller();var before=R8NativeInitialLedgerCapture.captureReservation(b,lease,s,controller,a,tx,access,"BEFORE_SETTLE",check);
        Map<Region,byte[]> reserved=new LinkedHashMap<>(),initial=new LinkedHashMap<>();for(Region region:tx.readRegions()){byte[] now=observed(before,region);require(Arrays.equals(now,observed(prior.after(),region)),"Actual unused local ledger changed after first reservation");reserved.put(region,now);initial.put(region,observed(prior.before(),region));}
        List<Write> writes=new ArrayList<>();for(Span span:tx.writeSpans()){int at=Math.toIntExact(span.offset());long current=ByteBuffer.wrap(reserved.get(span.region())).order(ByteOrder.LITTLE_ENDIAN).getLong(at),original=ByteBuffer.wrap(initial.get(span.region())).order(ByteOrder.LITTLE_ENDIAN).getLong(at);require(current>=original,"Actual unused native hold regressed");writes.add(new Write(span,current,original));}
        for(Write write:writes){check.check();byte[] value=ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putLong(write.value()).array();access.write(write.span(),value);}
        access.fence();var after=R8NativeInitialLedgerCapture.captureReservation(b,lease,s,controller,a,tx,access,"AFTER_SETTLE",check);for(var expected:initial.entrySet())require(Arrays.equals(expected.getValue(),observed(after,expected.getKey())),"Actual unused native settlement did not restore only the held reservation");return new Observed(before,after,List.copyOf(writes));
    }
    private static List<Write> planWrites(Binding b,Admission a,R8NativeInitialLedgerCapture before,Map<Region,byte[]> expected){
        List<Write> writes=new ArrayList<>();List<CounterKey> keys=a.initialCounters().keySet().stream().sorted(Comparator.comparingInt((CounterKey k)->k.metric().code).thenComparingLong(CounterKey::scopeIdentity)).toList();
        Region backing=a.counters().backing();for(int i=0;i<keys.size();i++){
            CounterKey key=keys.get(i);int offset=Math.multiplyExact(i,R8NativeSidecars.stride("BudgetCounterRecord"));RecordImage row=R8NativeSidecars.decode("BudgetCounterRecord",expected.get(backing),offset);R8NativeSidecars.verifyBudgetCounter(row,before);require(word(row,"metric_code")==key.metric().code&&word(row,"scope_identity")==key.scopeIdentity(),"Actual native counter ordinal differs");
            append(writes,backing,offset,"BudgetCounterRecord","reserved",row,word(row,"used"),word(row,"unknown_hold"),word(row,"limit"),b.demand().getOrDefault(key,0L));
        }
        if(a.depths().backing()!=null)for(var frame:a.frames()){
            Region depth=a.depths().backing();int offset=Math.multiplyExact(frame.ordinal(),R8NativeSidecars.stride("FrameDepthRecord"));RecordImage row=R8NativeSidecars.decode("FrameDepthRecord",expected.get(depth),offset);R8NativeSidecars.verify(row,before);require(word(row,"worker_id")==frame.worker().id()&&word(row,"worker_generation")==frame.worker().generation(),"Actual native frame ordinal differs");
            append(writes,depth,offset,"FrameDepthRecord","reserved_depth",row,word(row,"current_depth"),word(row,"unknown_hold"),word(row,"limit"),b.frameDemand().getOrDefault(frame.worker(),0L));
        }
        return writes;
    }
    private static void append(List<Write> writes,Region backing,int rowOffset,String kind,String field,RecordImage row,long used,long unknown,long limit,long demand){long reserved=word(row,field);require(used<=limit&&unknown<=limit-used&&reserved<=limit-used-unknown&&demand<=limit-used-unknown-reserved,"Actual native pre-payload reservation exceeds selected resource cap");if(demand>0)writes.add(new Write(new Span(backing,Math.addExact(rowOffset,R8NativeSidecars.fieldOffset(kind,field)),8),reserved,Math.addExact(reserved,demand)));}
    private static Map<String,Object> runtime(Binding b){var r=b.runtime();return Json.obj("runtime_instance",Long.toString(r.runtimeInstance()),"run_ledger_identity",Long.toString(r.ledgerId()),"ledger_generation",Long.toString(r.generation()),"authority_id",Long.toString(r.authorityId()));}
    private static Map<String,Object> amounts(Map<CounterKey,Amount> source){Map<String,Object> wire=new LinkedHashMap<>();source.forEach((k,v)->wire.put(k.metric().field+"/"+k.scopeIdentity(),amount(v)));return wire;}
    private static Map<String,Object> frameAmounts(Map<Worker,Amount> source){Map<String,Object> wire=new LinkedHashMap<>();source.forEach((k,v)->wire.put(k.id()+"/"+k.generation(),amount(v)));return wire;}
    private static Map<String,Object> amount(Amount a){return Json.obj("held",Long.toString(a.held()),"spent",Long.toString(a.spent()),"live",Long.toString(a.live()),"unknown",Long.toString(a.unknown()));}
    private static Map<String,Object> decimal(Map<String,Long> source){Map<String,Object> result=new LinkedHashMap<>();source.forEach((k,v)->result.put(k,Long.toString(v)));return result;}
    private static long word(RecordImage row,String name){return row.word(name).longValueExact();}
    private static byte[] observed(R8NativeInitialLedgerCapture capture,Region region){return capture.read(region.address(),Math.toIntExact(region.bytes()),BigInteger.valueOf(region.charge()));}
    private static void require(boolean ok,String message){if(!ok)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",message);}
}
