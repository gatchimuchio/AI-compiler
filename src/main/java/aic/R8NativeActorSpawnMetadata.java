package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeArenaAllocator.Runtime;
import aic.R8NativeManagedLowering.Environment;
import java.util.List;
import java.util.Objects;
import static aic.R8NativeGuardLowering.*;

/** Actual argument metadata reservations for the gated actor START transaction. */
final class R8NativeActorSpawnMetadata {
    private R8NativeActorSpawnMetadata(){}

    record Reservation(Runtime runtime,Reg atomicGate,Reg spawnReservation,Reg evidence,R8NativeActorMetadataPrefix.Material material){
        Reservation{for(Object field:List.of(runtime,atomicGate,spawnReservation,evidence,material))Objects.requireNonNull(field);}
    }
    record Prepared(Reservation reservation,R8NativeActorMetadataPrefix.Snapshot prefix){}
    record Observed(R8NativeActorMetadataPrefix.Snapshot prefix,R8NativeActorOwnerTransport.StartObservation owner){}

    static boolean required(R8NativeSharedBoundary.SpawnBatch shares,R8NativeActorOwnerTransport.Pending owners,R8NativeActorLoanTransport.Pending loans){
        return !shares.pending().isEmpty()||owners!=null||loans!=null;
    }
    private static void binding(R8WordBuilder b,Environment env,R8NativeActorServices.Spawn spawn,Reservation reservation,Reg directory,
                                R8NativeSharedBoundary.SpawnBatch shares,R8NativeActorOwnerTransport.Pending owners,R8NativeActorLoanTransport.Pending loans,Label unknown){
        Runtime rt=reservation.runtime();if(!rt.context().equals(env.context()))throw invalid("Exact actor START metadata directory context required");
        equal(b,rt.actor(),env.actor(),unknown);equal(b,rt.scope(),env.scope(),unknown);equal(b,reservation.spawnReservation(),spawn.resourceReservation(),unknown);nonzero(b,reservation.evidence(),unknown);
        pointer(b,reservation.atomicGate(),4,unknown);constant(b,eq(b,reservation.atomicGate(),directoryLock(b,directory)),0,unknown);
        for(var share:shares.pending()){
            Label inactive=b.label("spawn-prefix-share-reservation-inactive");b.branchZero(share.argument().leaf().active(),inactive);
            equal(b,share.reservation().runtime().arenaDirectory(),rt.arenaDirectory(),unknown);equal(b,share.reservation().grant().sourceUse().atomicGate(),reservation.atomicGate(),unknown);b.mark(inactive);
        }
        if(owners!=null){var actual=owners.reservation();equal(b,actual.runtime().arenaDirectory(),rt.arenaDirectory(),unknown);equal(b,actual.atomicGate(),reservation.atomicGate(),unknown);
            var forest=actual.pending().forest();for(var region:List.of(forest.owners(),forest.aliases(),forest.rewrites(),forest.permissions(),actual.cellReceipts()))R8NativeActorMetadataPrefix.excludeScratch(b,reservation.material(),region,unknown);
            if(forest.rawMaterial()!=null)R8NativeActorMetadataPrefix.excludeScratch(b,reservation.material(),forest.rawMaterial().receipts(),unknown);
            if(forest.linearMaterial()!=null){R8NativeActorMetadataPrefix.excludeScratch(b,reservation.material(),forest.linearMaterial().receipts(),unknown);var group=forest.linearMaterial().group();if(group!=null){R8NativeActorMetadataPrefix.excludeScratch(b,reservation.material(),group.rows(),unknown);R8NativeActorMetadataPrefix.excludeScratch(b,reservation.material(),group.freeScratch(),unknown);}}
        }
        if(loans!=null){var actual=loans.reservation();equal(b,actual.runtime().arenaDirectory(),rt.arenaDirectory(),unknown);equal(b,actual.atomicGate(),reservation.atomicGate(),unknown);R8NativeActorLoanTransport.excludeMetadataScratch(b,reservation.material(),loans,unknown);}
    }

    /** The prefix follows the exact normal publisher order: top shared, owner group/forest, fixed group, independent new loans. */
    private static R8NativeActorOwnerTransport.StartObservation preview(R8WordBuilder b,R8NativeActorServices.Request request,R8NativeActorServices.Spawn spawn,
             R8NativeActorServices.Runtime authority,Reservation reservation,Reg directory,R8NativeActorMetadataPrefix.State state,
             R8NativeSharedBoundary.SpawnBatch shares,R8NativeActorOwnerTransport.Pending owners,R8NativeActorLoanTransport.Pending loans,
             R8NativeActorServices.StartProof start,Reg event,Reg clock,Label grow,Label unknown){
        Environment env=request.environment();Runtime rt=reservation.runtime();
        for(var share:shares.pending()){
            var argument=share.argument();Label inactive=b.label("spawn-prefix-share-inactive");b.branchZero(argument.leaf().active(),inactive);
            if(start!=null)R8NativeSharedTransport.reobserveSpawnLocked(b,env,spawn,share,start,directory,unknown);
            if(!argument.controlMove())R8NativeActorMetadataPrefix.preview(b,state,rt,directory,argument.target(),argument.value().single(),env.index(b,argument.target()),spawn.actorId(),spawn.actorScope(),b.literal(0),share.identities(),grow,unknown);
            b.mark(inactive);
        }
        var owner=R8NativeActorOwnerTransport.previewMetadataLocked(b,request,spawn,authority,owners,loans,rt,directory,state,start,event,clock,grow,unknown);
        R8NativeActorLoanTransport.previewMetadataLocked(b,request,spawn,authority,loans,rt,directory,state,start,event,clock,grow,unknown);
        return owner;
    }

    static Prepared stageLocked(R8WordBuilder b,R8NativeActorServices.Request request,R8NativeActorServices.Spawn spawn,R8NativeActorServices.Runtime authority,
                                Reservation reservation,Reg directory,R8NativeSharedBoundary.SpawnBatch shares,R8NativeActorOwnerTransport.Pending owners,
                                R8NativeActorLoanTransport.Pending loans,Label grow,Label unknown){
        binding(b,request.environment(),spawn,reservation,directory,shares,owners,loans,unknown);
        var state=R8NativeActorMetadataPrefix.begin(b,reservation.runtime(),directory,reservation.material(),null,grow,unknown);
        preview(b,request,spawn,authority,reservation,directory,state,shares,owners,loans,null,null,null,grow,unknown);
        return new Prepared(reservation,R8NativeActorMetadataPrefix.finish(b,state,unknown));
    }
    static Observed reobserveLocked(R8WordBuilder b,R8NativeActorServices.Request request,R8NativeActorServices.Spawn spawn,R8NativeActorServices.Runtime authority,
                                    Prepared prepared,Reg directory,R8NativeSharedBoundary.SpawnBatch shares,R8NativeActorOwnerTransport.Pending owners,
                                    R8NativeActorLoanTransport.Pending loans,R8NativeActorServices.StartProof start,Reg event,Reg clock,Label unknown){
        if(prepared==null){if(required(shares,owners,loans))throw invalid("Actor START metadata reservation disappeared");return new Observed(null,null);}
        var reservation=prepared.reservation();binding(b,request.environment(),spawn,reservation,directory,shares,owners,loans,unknown);
        var state=R8NativeActorMetadataPrefix.begin(b,reservation.runtime(),directory,reservation.material(),prepared.prefix(),unknown,unknown);
        var owner=preview(b,request,spawn,authority,reservation,directory,state,shares,owners,loans,start,event,clock,unknown,unknown);
        return new Observed(R8NativeActorMetadataPrefix.finish(b,state,unknown),owner);
    }
}
