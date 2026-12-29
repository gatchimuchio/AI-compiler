package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeArenaAllocator.Runtime;
import aic.R8NativeArenaAllocator.SharedTransportGrant;
import aic.R8NativeArenaAllocator.SharedViewTransition;
import aic.R8NativeManagedLowering.Environment;
import aic.R8NativeManagedLowering.ValueShape;
import aic.R8TypedCore.Type;
import java.util.Objects;
import static aic.R8NativeGuardLowering.*;

/** Product-owned D09/D11 reference handoff after an actual admitted synchronized boundary. */
final class R8NativeSharedTransport {
    private R8NativeSharedTransport(){}
    interface Authority {
        /** Bind the actual source and destination scope, with independently observed handoff and clock evidence. */
        SharedTransportGrant admit(R8WordBuilder b,Runtime runtime,ValueShape source,Type destination,Label unavailable,Label unknown);
        Reg committed(R8WordBuilder b,SharedTransportGrant grant,SharedViewTransition actual,Label unknown);
        Reg notStarted(R8WordBuilder b,SharedTransportGrant grant,Label unknown);
        /** Real protected directory/arena reservation growth; return only after observed success or branch to failure. */
        void grow(R8WordBuilder b,Runtime runtime,SharedTransportGrant refused,Reg notStarted,Label unavailable,Label unknown);
    }
    record Result(SharedViewTransition actual,Reg observation){}
    /** A trusted provider has reserved these bytes, slots and exact source/recipient grant before native creation. */
    record SpawnReservation(Runtime runtime,SharedTransportGrant grant,Reg spawnReservation,Reg reservationEvidence){}
    record SpawnArgument(int ordinal,R8NativeValueLowering.Slot source,R8TypedCore.ParamSpec parameter){
        SpawnArgument{if(ordinal<0||!source.type().equals(parameter.type())||!java.util.Set.of("BORROW","SHARE_SYNC").contains(parameter.passMode()))
            throw invalid("Spawn shared argument must preserve the exact scoped parameter");}
        Type target(){return parameter.type();}
    }
    record PendingStart(SpawnArgument argument,SpawnReservation reservation,R8NativeArenaAllocator.IdentityRange identities){}
    record PublishedStart(PendingStart pending,SharedViewTransition actual){}
    private static void bindSpawn(R8WordBuilder b,Environment env,R8NativeActorServices.Spawn spawn,SpawnReservation actual,Label unknown){
        Runtime runtime=actual.runtime();SharedTransportGrant grant=actual.grant();
        if(!Objects.equals(runtime.context(),env.context())||!Objects.equals(runtime.actor(),env.actor())||!Objects.equals(runtime.scope(),env.scope()))
            throw invalid("Spawn transport context differs from actual sender");
        var sender=spawn.admission();equal(b,sender.actor(),runtime.actor(),unknown);equal(b,sender.actorScope(),runtime.scope(),unknown);
        equal(b,grant.sourceUse().actorGeneration(),sender.actorGeneration(),unknown);
        equal(b,grant.recipientActor(),spawn.actorId(),unknown);equal(b,grant.recipientActorGeneration(),spawn.actorGeneration(),unknown);
        equal(b,grant.recipientScope(),spawn.actorScope(),unknown);equal(b,grant.recipientLifetime(),spawn.actorLifetime(),unknown);
        equal(b,actual.spawnReservation(),spawn.resourceReservation(),unknown);nonzero(b,actual.reservationEvidence(),unknown);
    }
    static PendingStart stageSpawn(R8WordBuilder b,Environment env,R8NativeActorServices.Spawn spawn,SpawnArgument argument,SpawnReservation actual,
                                  Label denied,Label unknown){
        bindSpawn(b,env,spawn,actual,unknown);var runtime=actual.runtime();var grant=actual.grant();
        var ids=R8NativeArenaAllocator.reserveIdentityRange(b,runtime,b.literal(15),unknown);
        Reg directory=directory(b,runtime.context(),unknown),gate=directoryLock(b,directory),atomic=grant.sourceUse().atomicGate();pointer(b,atomic,4,unknown);
        Label refused=b.label("shared-spawn-stage-refused"),invalid=b.label("shared-spawn-stage-unknown"),done=b.label("shared-spawn-stage-ready");
        acquire(b,atomic);acquire(b,gate);
        R8NativeArenaAllocator.stageSharedSpawnLocked(b,runtime,directory,env,argument.source().managed(),argument.target(),grant,refused,refused,invalid);
        release(b,gate);release(b,atomic);b.jump(done);
        b.mark(refused);release(b,gate);release(b,atomic);b.jump(denied);
        b.mark(invalid);release(b,gate);release(b,atomic);b.jump(unknown);b.mark(done);
        return new PendingStart(argument,actual,ids);
    }
    /** No receiver clock is manufactured; share membership is materialized only after the actual parent start event. */
    static PublishedStart completeSpawn(R8WordBuilder b,Environment env,R8NativeActorServices.Spawn spawn,PendingStart pending,
                                        R8NativeActorServices.StartProof start,Label unknown){
        SpawnReservation actual=pending.reservation();bindSpawn(b,env,spawn,actual,unknown);var runtime=actual.runtime();var grant=actual.grant();
        Reg directory=directory(b,runtime.context(),unknown),gate=directoryLock(b,directory),atomic=grant.sourceUse().atomicGate();pointer(b,atomic,4,unknown);
        Label heldUnknown=b.label("shared-spawn-handoff-unresolved"),done=b.label("shared-spawn-handoff-committed");
        acquire(b,atomic);acquire(b,gate);
        SharedViewTransition view=R8NativeArenaAllocator.sharedSpawnLocked(b,runtime,directory,env,pending.argument().source().managed(),pending.argument().target(),
                grant,start,pending.identities(),heldUnknown,heldUnknown,heldUnknown,heldUnknown);
        release(b,gate);release(b,atomic);b.jump(done);
        // Physical birth already occurred. Never retry a partially finished batch or publish an ordinary handle.
        b.mark(heldUnknown);release(b,gate);release(b,atomic);b.jump(unknown);b.mark(done);
        return new PublishedStart(pending,view);
    }

    /** Caller owns the surrounding semantic occurrence. The receiver stays gated until the retained receipt is bound. */
    static Result emit(R8WordBuilder b,Runtime runtime,Environment env,ValueShape source,Type target,Authority authority,
                       Label unavailable,Label denied,Label unknown){
        Objects.requireNonNull(authority,"Actual shared transport authority required");
        if(!Objects.equals(runtime.context(),env.context())||!Objects.equals(runtime.actor(),env.actor())||!Objects.equals(runtime.scope(),env.scope()))
            throw invalid("Exact current transport context and source scope required");
        Label retry=b.label("shared-transport-attempt"),growth=b.label("shared-transport-growth"),refused=b.label("shared-transport-denied"),
                stale=b.label("shared-transport-stale"),unresolved=b.label("shared-transport-unresolved"),done=b.label("shared-transport-committed");
        b.mark(retry);SharedTransportGrant grant=Objects.requireNonNull(authority.admit(b,runtime,source,target,unavailable,unknown));
        var ids=R8NativeArenaAllocator.reserveIdentityRange(b,runtime,b.literal(15),unknown);
        Reg directory=directory(b,runtime.context(),unknown),directoryGate=directoryLock(b,directory),atomicGate=grant.sourceUse().atomicGate();
        pointer(b,atomicGate,4,unknown);acquire(b,atomicGate);acquire(b,directoryGate);
        SharedViewTransition actual=R8NativeArenaAllocator.sharedTransportLocked(b,runtime,directory,env,source,target,grant,ids,growth,refused,stale,unresolved);
        release(b,directoryGate);release(b,atomicGate);Reg observation=authority.committed(b,grant,actual,unknown);nonzero(b,observation,unknown);b.jump(done);
        b.mark(growth);release(b,directoryGate);release(b,atomicGate);Reg stopped=authority.notStarted(b,grant,unknown);nonzero(b,stopped,unknown);
        authority.grow(b,runtime,grant,stopped,unavailable,unknown);b.jump(retry);
        b.mark(refused);b.mark(stale);release(b,directoryGate);release(b,atomicGate);nonzero(b,authority.notStarted(b,grant,unknown),unknown);b.jump(denied);
        b.mark(unresolved);release(b,directoryGate);release(b,atomicGate);b.jump(unknown);b.mark(done);
        return new Result(actual,observation);
    }
}
