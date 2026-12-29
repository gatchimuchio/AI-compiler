package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeActorLowering.ServiceReservation;
import aic.R8NativeFrameAdmission.Root;
import aic.R8NativeGuardLowering.NativeContext;
import aic.R8NativeServiceResultAssembler.Facts;
import static aic.R8NativeGuardLowering.*;

/** Independent read-only provenance checks using the adopted native occurrence ring and token sidecars. */
final class R8NativeServiceTerminalReceipt {
    private static final String DESCRIPTOR="DescriptorHeader",TOKEN="EffectTokenPayload";
    private R8NativeServiceTerminalReceipt(){}

    record Snapshot(ServiceReservation semanticReservation,Reg token,Reg typeIndex,Reg ownerActor,Reg ownerScope,
                    Reg domain,Reg sequence,Reg predecessor,Reg sourceSite,R8NativeServiceTerminalRegistry.Ticket terminalTicket){
        Snapshot withTicket(R8NativeServiceTerminalRegistry.Ticket actual){if(terminalTicket!=null||actual==null)throw invalid("Actual service terminal ticket already attached or unavailable");return new Snapshot(semanticReservation,token,typeIndex,ownerActor,ownerScope,domain,sequence,predecessor,sourceSite,actual);}
    }

    static Snapshot capture(R8WordBuilder b,NativeContext caller,Root root,R8NativeSelector.Admission admission,Reg token,long typeIndex,Label unavailable){
        ServiceReservation source=R8NativeActorLowering.activeServiceReservation(b,caller,admission,unavailable);
        var current=R8NativeActorLowering.currentIdentity(b,caller,unavailable);
        equal(b,current.runLedgerIdentity(),root.run(),unavailable);equal(b,current.ledgerGeneration(),root.generation(),unavailable);equal(b,current.authority(),root.authority(),unavailable);equal(b,current.actorId(),root.actor(),unavailable);equal(b,current.actorGeneration(),root.actorGeneration(),unavailable);equal(b,current.workerId(),root.worker(),unavailable);equal(b,current.workerGeneration(),root.workerGeneration(),unavailable);
        Reg directory=directory(b,caller,unavailable);equal(b,directory,root.directory(),unavailable);Reg gate=directoryLock(b,directory),expectedType=b.literal(typeIndex);
        Label bad=b.label("service-token-snapshot-unavailable"),done=b.label("service-token-snapshot-retained");acquire(b,gate);
        Reg descriptor=valueDescriptor(b,directory,token,"effect_token",expectedType,bad),payload=fixedPayload(b,directory,descriptor,"EFFECT_TOKEN_PAYLOAD",bad);
        Reg actor=field(b,descriptor,DESCRIPTOR,"owner_actor_id"),scope=field(b,descriptor,DESCRIPTOR,"scope_id"),domain=field(b,payload,TOKEN,"domain"),sequence=field(b,payload,TOKEN,"sequence"),predecessor=field(b,payload,TOKEN,"predecessor");
        equal(b,actor,root.actor(),bad);equal(b,scope,current.actorScope(),bad);nonzero(b,domain,bad);release(b,gate);b.jump(done);b.mark(bad);release(b,gate);b.jump(unavailable);b.mark(done);
        Reg sourceSite=field(b,admission.slot().occurrenceRecord(),"StepOccurrenceRecord","semantic_site");
        nonzero(b,sourceSite,unavailable);
        return new Snapshot(source,token,expectedType,actor,scope,domain,sequence,predecessor,sourceSite,null);
    }

    static void verify(R8WordBuilder b,NativeContext caller,Root root,R8NativeSelector.Admission admission,Snapshot before,Facts observed,Label unresolved){
        ServiceReservation actual=R8NativeActorLowering.activeServiceReservation(b,caller,admission,unresolved);
        equal(b,actual.identity(),before.semanticReservation().identity(),unresolved);equal(b,actual.sequence(),before.semanticReservation().sequence(),unresolved);
        equal(b,actual.identity(),observed.semanticOutcomeReservation(),unresolved);equal(b,actual.sequence(),observed.semanticOutcomeSequence(),unresolved);
        equal(b,before.token(),observed.originalToken(),unresolved);equal(b,before.domain(),observed.domain(),unresolved);equal(b,before.sequence(),observed.originalSequence(),unresolved);equal(b,before.predecessor(),observed.originalPredecessor(),unresolved);equal(b,before.ownerActor(),observed.actor(),unresolved);equal(b,before.ownerScope(),observed.actorScope(),unresolved);

        Reg directory=directory(b,caller,unresolved);equal(b,directory,root.directory(),unresolved);Reg gate=directoryLock(b,directory);
        Label bad=b.label("service-token-retirement-unresolved"),retired=b.label("service-original-token-retired"),checked=b.label("service-original-token-state-read");acquire(b,gate);
        Reg descriptor=lookup(b,table(b,directory,DESCRIPTOR,bad),before.token(),bad);
        expectedField(b,descriptor,DESCRIPTOR,"value_kind",R8NativeSidecars.enumCode("TYPE_KIND_CODE","effect_token"),bad);equal(b,field(b,descriptor,DESCRIPTOR,"type_registry_index"),before.typeIndex(),bad);
        Reg state=field(b,descriptor,DESCRIPTOR,"state");equal(b,state,observed.originalState(),bad);
        b.branchZero(eq(b,state,b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","LIVE"))),retired);
        Reg payload=fixedPayload(b,directory,descriptor,"EFFECT_TOKEN_PAYLOAD",bad);equal(b,field(b,descriptor,DESCRIPTOR,"owner_actor_id"),before.ownerActor(),bad);equal(b,field(b,descriptor,DESCRIPTOR,"scope_id"),before.ownerScope(),bad);
        equal(b,field(b,payload,TOKEN,"domain"),before.domain(),bad);equal(b,field(b,payload,TOKEN,"sequence"),before.sequence(),bad);equal(b,field(b,payload,TOKEN,"predecessor"),before.predecessor(),bad);
        // A retired token's backing may already be reclaimed; never dereference a retired payload.
        b.mark(retired);release(b,gate);b.jump(checked);b.mark(bad);release(b,gate);b.jump(unresolved);b.mark(checked);
    }
}
