package aic;

import java.util.Map;

/** Direct supervisor-owned compiler actor admission, before suspended child creation. */
final class R8GuardActorActivation {
    private final R8ProtectedActorAuthority authority;private final R8ActorLedger.Reservation reservation;private final String operationId;
    private R8ActorLedger.Identity identity;private boolean settled;
    private R8GuardActorActivation(R8ProtectedActorAuthority authority,R8ActorLedger.Reservation reservation,String operationId){this.authority=authority;this.reservation=reservation;this.operationId=operationId;}
    static R8GuardActorActivation beginCompiler(R8ExecutionGuard.Spec spec,R8ExecutionGuard.Preflight preflight){
        if(spec.domain()!=R8ExecutionGuard.Domain.COMPILER)return null;
        if(!(spec.control().get("actualActorAuthority") instanceof R8ProtectedActorAuthority authority))throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual common compiler actor pre-admission unavailable");
        R8ActorLedger.Role role=Boolean.TRUE.equals(spec.control().get("guardWorker"))?R8ActorLedger.Role.WORKER:"LINK".equals(spec.control().get("action"))?R8ActorLedger.Role.LINKER:R8ActorLedger.Role.OTHER_HELPER;
        R8ActorLedger.LaunchIntent intent=new R8ActorLedger.LaunchIntent(spec.operationId(),R8ActorLedger.Domain.COMPILER,role,authority.supervisor(),null,R8ActorLedger.Charge.PROCESS_AND_CHILD);
        R8GuardChannel.Ref prior=authority.preAdmission(spec,intent,preflight);return new R8GuardActorActivation(authority,authority.reserve(intent,prior),spec.operationId());
    }
    synchronized void born(long pid,String generation,Map<String,Object> proof){
        if(identity!=null||settled)throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actor birth already observed or closed");
        R8ActorLedger.Identity actual=authority.liveIdentity(pid,generation),parent=authority.observedPhysicalParent(pid);
        identity=authority.birth(reservation,new R8ProtectedActorAuthority.BirthObservation(operationId,actual,parent,true,proof));
    }
    synchronized boolean terminate(boolean exitObserved,boolean creationInvoked,Map<String,Object> proof){
        if(settled)return true;
        try{
            if(identity!=null){if(exitObserved)authority.retire(identity,new R8ProtectedActorAuthority.TerminalObservation(operationId,identity,true,proof));else{authority.terminationUnknown(identity);return false;}}
            else if(!creationInvoked)authority.notStarted(reservation,new R8ProtectedActorAuthority.NoCreationObservation(operationId,true,proof));
            else{authority.unknown(reservation,null);return false;}
            settled=true;return true;
        }catch(RuntimeException incomplete){return false;}
    }
}
