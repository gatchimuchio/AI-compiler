package aic;

import aic.R8GuardChannel.Ref;
import aic.R8ProtectedNativeManagedPlan.*;
import java.util.*;

/** The product's protected managed-plan backend; local admission uses actual mapped ledger mutation. */
final class R8NativeManagedLedgerBacking implements NativeBacking {
    @FunctionalInterface interface Bootstrap {
        Prepared prepare(LeaseIdentity lease,Binding binding,R8NativeBudgetBridge.Prior actualCommonPrior,List<R8EffectBroker.FileAllowance> files,long deadlineNanos)throws R8ExecutionGuard.GuardFailure;
    }
    /** Actual installed native transaction and snapshot producer once the local reservation has been established. */
    interface RuntimeTransactions {
        void attach(LeaseIdentity lease,Binding binding,R8NativeLocalLedgerReservation.Result reservation)throws R8ExecutionGuard.GuardFailure;
        Receipt observation(LeaseIdentity lease,Ref actualReceipt,String observationId);
        Receipt settleKnownUnused(LeaseIdentity lease,String nativeReservation,String settlementId,Ref priorReceipt);
        Receipt holdUnknown(LeaseIdentity lease,String nativeReservation,String observationId,Ref priorReceipt);
        void verifyPhysicalTransaction(LeaseIdentity lease,Binding binding,Receipt actual);
        NativeCapture capture(LeaseIdentity lease,Ref actualSnapshot);
    }
    record Prepared(R8GuardSupervisor supervisor,R8NativeBootstrapHeap heap,R8NativeMappedLedgerFactory.Mapped mapping,R8NativeMappedLedgerFactory.Initialized ledger,RuntimeTransactions runtime,R8SymbolJson.Checkpoint check){
        Prepared{Objects.requireNonNull(supervisor);Objects.requireNonNull(heap);Objects.requireNonNull(mapping);Objects.requireNonNull(ledger);Objects.requireNonNull(runtime);Objects.requireNonNull(check);}
    }
    private final Binding binding;private final Bootstrap bootstrap;
    private Prepared prepared;private LeaseIdentity lease;private R8NativeLocalLedgerReservation.Result local,localSettlement;
    private final Set<Ref> observedReceipts=new HashSet<>();private final Map<Ref,Receipt> verified=new LinkedHashMap<>();private boolean attempted,uncertain,settlementAttempted,unknownAttempted;
    R8NativeManagedLedgerBacking(Binding binding,Bootstrap bootstrap){this.binding=Objects.requireNonNull(binding);this.bootstrap=Objects.requireNonNull(bootstrap);}

    @Override public synchronized Receipt reserve(LeaseIdentity actual,Binding requested,R8NativeBudgetBridge.Prior prior,List<R8EffectBroker.FileAllowance> files,long deadline){
        require(!attempted&&binding.equals(requested)&&prior.matches(actual)&&System.nanoTime()-deadline<0,"Actual protected local native reservation unavailable or attempted");attempted=true;lease=actual;
        try{prepared=Objects.requireNonNull(bootstrap.prepare(actual,binding,prior,files,deadline));require(prepared.heap().binding().equals(binding)&&prepared.heap().lease().equals(actual)&&prepared.mapping().binding().equals(binding),"Actual prepared native ledger custody differs");prepared.check().check();
            local=R8NativeLocalLedgerReservation.reserve(binding,actual,prepared.heap(),prepared.supervisor(),prepared.mapping(),prepared.ledger(),files,prepared.check());prepared.runtime().attach(actual,binding,local);verified.put(local.receipt().evidence(),local.receipt());return local.receipt();
        }catch(RuntimeException|R8ExecutionGuard.GuardFailure failure){uncertain=true;if(prepared!=null)try{prepared.mapping().holdReservationUnknown();}catch(RuntimeException|R8ExecutionGuard.GuardFailure hold){failure.addSuppressed(hold);}AicException unresolved=new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual protected local native reservation or runtime binding unresolved");unresolved.addSuppressed(failure);throw unresolved;}
    }
    @Override public synchronized Receipt observation(LeaseIdentity actual,Ref receipt,String observationId){
        own(actual);require(!uncertain&&!settlementAttempted&&observedReceipts.add(receipt),"Actual native observation already attempted or custody unavailable");
        try{Receipt observed=prepared.runtime().observation(actual,receipt,observationId);require(receipt.equals(observed.evidence())&&observationId.equals(observed.observationId())&&observed.transition()==Transition.OBSERVE,"Actual native runtime observation identity differs");return register(observed);}catch(RuntimeException failure){uncertain=true;throw failure;}
    }
    @Override public synchronized Receipt settleKnownUnused(LeaseIdentity actual,String nativeReservation,String settlementId,Ref prior){
        own(actual);require(!uncertain&&!settlementAttempted&&verified.containsKey(prior),"Actual native settlement unavailable or already attempted");settlementAttempted=true;
        try{
            if(prior.equals(local.receipt().evidence())&&nativeReservation.equals(local.receipt().nativeReservation())&&prepared.heap().canSettleLocal(prepared.heap().reservationFor(prepared.mapping().allocation()))){localSettlement=R8NativeLocalLedgerReservation.settleUnused(binding,actual,prepared.heap(),prepared.supervisor(),prepared.mapping(),prepared.ledger(),local,settlementId,prepared.check());Receipt settled=localSettlement.receipt();verified.put(settled.evidence(),settled);return settled;}
            Receipt settled=prepared.runtime().settleKnownUnused(actual,nativeReservation,settlementId,prior);require(settled.transition()==Transition.SETTLE&&prior.equals(settled.priorReceipt())&&settlementId.equals(settled.observationId())&&nativeReservation.equals(settled.nativeReservation()),"Actual native runtime settlement identity differs");return register(settled);
        }catch(R8ExecutionGuard.GuardFailure failure){uncertain=true;AicException unresolved=new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual local native unused settlement unresolved");unresolved.addSuppressed(failure);throw unresolved;}catch(RuntimeException failure){uncertain=true;throw failure;}
    }
    @Override public synchronized Receipt holdUnknown(LeaseIdentity actual,String nativeReservation,String observationId,Ref prior){
        own(actual);require(verified.containsKey(prior)&&!unknownAttempted,"Actual native unknown custody already retained or prior differs");uncertain=true;unknownAttempted=true;
        Receipt result=prepared.runtime().holdUnknown(actual,nativeReservation,observationId,prior);require(result.transition()==Transition.UNKNOWN&&observationId.equals(result.observationId())&&prior.equals(result.priorReceipt()),"Actual native runtime unknown custody identity differs");return register(result);
    }
    private Receipt register(Receipt actual){prepared.supervisor().verifyControllerNativeProof(actual.evidence());prepared.runtime().verifyPhysicalTransaction(lease,binding,actual);require(verified.putIfAbsent(actual.evidence(),actual)==null,"Repeated actual native managed receipt occurrence");return actual;}
    @Override public synchronized void verifyReceipt(LeaseIdentity actual,Binding requested,Receipt receipt){
        own(actual);require(binding.equals(requested)&&receipt.equals(verified.get(receipt.evidence())),"Actual protected native receipt not from this backend occurrence");if(receipt.transition()==Transition.RESERVE)local.verify(actual,binding,receipt,prepared.supervisor());else if(localSettlement!=null&&localSettlement.receipt().equals(receipt))localSettlement.verify(actual,binding,receipt,prepared.supervisor());else prepared.runtime().verifyPhysicalTransaction(actual,binding,receipt);
    }
    @Override public synchronized NativeCapture capture(LeaseIdentity actual,Ref snapshot){
        own(actual);if(snapshot.equals(local.before().snapshotRef()))return local.before();if(snapshot.equals(local.after().snapshotRef()))return local.after();if(localSettlement!=null){if(snapshot.equals(localSettlement.before().snapshotRef()))return localSettlement.before();if(snapshot.equals(localSettlement.after().snapshotRef()))return localSettlement.after();}require(verified.values().stream().anyMatch(r->snapshot.equals(r.beforeSnapshot())||snapshot.equals(r.afterSnapshot())),"Actual native capture not bound to a registered protected receipt");NativeCapture captured=Objects.requireNonNull(prepared.runtime().capture(actual,snapshot));require(snapshot.equals(captured.snapshotRef()),"Actual native runtime capture identity differs");return captured;
    }
    @Override public synchronized void acceptVerifiedSettlement(LeaseIdentity actual,Binding requested,Receipt settlement){own(actual);require(binding.equals(requested)&&settlementAttempted&&settlement.transition()==Transition.SETTLE&&settlement.equals(verified.get(settlement.evidence())),"Actual verified native settlement occurrence unavailable");prepared.heap().acceptVerifiedManagedSettlement(settlement.evidence());}
    private void own(LeaseIdentity actual){require(lease!=null&&lease.equals(actual)&&prepared!=null&&local!=null,"Actual native managed ledger lease unavailable");}
    private static void require(boolean ok,String message){if(!ok)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",message);}
}
