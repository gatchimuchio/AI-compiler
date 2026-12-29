package aic;

import java.util.Map;

/** Direct supervisor-owned actor admission before actual suspended child creation. */
final class R8GuardActorActivation {
    private final R8ProtectedActorAuthority authority;private final R8ActorLedger.Reservation reservation;private final R8ActorLedger.NativeAdmission nativeSlice;private final String operationId;
    private R8ActorLedger.Identity identity;private boolean settled,nativeUncertain;
    private R8GuardActorActivation(R8ProtectedActorAuthority authority,R8ActorLedger.Reservation reservation,R8ActorLedger.NativeAdmission nativeSlice,String operationId){this.authority=authority;this.reservation=reservation;this.nativeSlice=nativeSlice;this.operationId=operationId;}
    static R8GuardActorActivation beginCompiler(R8ExecutionGuard.Spec spec,R8ExecutionGuard.Preflight preflight){
        if(spec.domain()!=R8ExecutionGuard.Domain.COMPILER)return null;
        if(!(spec.control().get("actualActorAuthority") instanceof R8ProtectedActorAuthority authority))throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual common compiler actor pre-admission unavailable");
        R8ActorLedger.Role role=Boolean.TRUE.equals(spec.control().get("guardWorker"))?R8ActorLedger.Role.WORKER:"LINK".equals(spec.control().get("action"))?R8ActorLedger.Role.LINKER:R8ActorLedger.Role.OTHER_HELPER;
        R8ActorLedger.LaunchIntent intent=new R8ActorLedger.LaunchIntent(spec.operationId(),R8ActorLedger.Domain.COMPILER,role,authority.supervisor(),null,R8ActorLedger.Charge.PROCESS_AND_CHILD);
        R8GuardChannel.Ref prior=authority.preAdmission(spec,intent,preflight);return new R8GuardActorActivation(authority,authority.reserve(intent,prior),null,spec.operationId());
    }
    static R8GuardActorActivation beginRootOrCompiler(R8ExecutionGuard.Spec spec,R8ExecutionGuard.Preflight preflight){
        if(spec.domain()==R8ExecutionGuard.Domain.COMPILER)return beginCompiler(spec,preflight);
        if(!(spec.control().get("actualActorAuthority") instanceof R8ProtectedActorAuthority authority)||!(spec.control().get("actualNativeEffectLease") instanceof R8EffectBroker.Lease lease)
                ||!java.util.Set.of(R8EffectBroker.Operation.EXECUTE,R8EffectBroker.Operation.VERIFY).contains(lease.plan.operation())||!spec.runId().equals(lease.plan.identity().get("run_id"))||!spec.operationId().equals(lease.plan.operationId())||lease.reservation.managed()==null||lease.reservation.managed().mode()!=R8EffectBroker.ManagedMode.PROTECTED_NATIVE)
            throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual guarded native-root actor and managed lease pre-admission unavailable");
        R8ActorLedger.Charge charge=R8ActorLedger.Charge.PROCESS_AND_CHILD;
        R8ActorLedger.LaunchIntent intent=new R8ActorLedger.LaunchIntent(spec.operationId(),R8ActorLedger.Domain.NATIVE,R8ActorLedger.Role.NATIVE_ROOT,authority.supervisor(),null,charge);
        R8GuardChannel.Ref prior=authority.preAdmission(spec,intent,preflight);return new R8GuardActorActivation(authority,null,authority.delegateNative(spec.operationId(),authority.supervisor(),charge,prior),spec.operationId());
    }
    synchronized void born(long pid,String generation,Map<String,Object> proof){
        if(identity!=null||settled)throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actor birth already observed or closed");
        R8ActorLedger.Identity actual=authority.liveIdentity(pid,generation),parent=authority.observedPhysicalParent(pid);
        var observed=new R8ProtectedActorAuthority.BirthObservation(operationId,actual,parent,true,proof);
        identity=nativeSlice==null?authority.birth(reservation,observed):authority.nativeRoot(nativeSlice,observed);
    }
    boolean isNativeRoot(){return nativeSlice!=null;}
    synchronized R8ProtectedActorAuthority.NativeGate gated(String phase,Map<String,Object> actualGuard){if(nativeSlice==null)throw new IllegalStateException("Compiler actor has no native payload gate");return authority.recordNativeGate(nativeSlice,phase,actualGuard);}
    synchronized void beginNativeRelease(){if(nativeSlice!=null)authority.beginNativePayloadRelease(nativeSlice);}
    synchronized void observeWindowsNativeResume(R8ProtectedActorAuthority.NativeGate gate,long pid,long tid,int previousSuspendCount){
        if(nativeSlice==null)throw new IllegalStateException("Compiler has no native root resume");
        authority.observeWindowsNativeResume(nativeSlice,gate,pid,tid,previousSuspendCount);
    }
    synchronized boolean terminate(boolean exitObserved,boolean creationInvoked,Map<String,Object> proof){
        if(settled)return true;
        if(nativeUncertain)return false;
        try{
            if(identity!=null){if(exitObserved){var terminal=new R8ProtectedActorAuthority.TerminalObservation(operationId,identity,true,proof);if(nativeSlice==null)authority.retire(identity,terminal);else authority.nativeRetire(nativeSlice,identity,terminal);}else{unknown();return false;}}
            else if(!creationInvoked){var absent=new R8ProtectedActorAuthority.NoCreationObservation(operationId,true,proof);if(nativeSlice==null)authority.notStarted(reservation,absent);else authority.nativeUnstarted(nativeSlice,absent);}
            else{unknown();return false;}
            settled=true;return true;
        }catch(RuntimeException incomplete){if(nativeSlice!=null){nativeUncertain=true;try{authority.nativeUnknown(nativeSlice,null);}catch(RuntimeException ignored){}}return false;}
    }
    private void unknown(){if(nativeSlice!=null){nativeUncertain=true;authority.nativeUnknown(nativeSlice,null);}else if(identity!=null)authority.terminationUnknown(identity);else authority.unknown(reservation,null);}
}
