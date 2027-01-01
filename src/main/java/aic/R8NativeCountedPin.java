package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeArenaAllocator.CountedLease;
import aic.R8NativeArenaAllocator.CountedLeaseRows;
import aic.R8NativeArenaAllocator.Runtime;
import aic.R8NativeManagedLowering.Environment;
import aic.R8NativeManagedLowering.ValueShape;
import aic.R8NativeOperationEvents.MemoryRun;
import aic.R8NativeOperationEvents.Roots;
import java.util.List;
import static aic.R8NativeGuardLowering.*;

/** A counted native service keeps its actual ordinary buffer pinned from admission
 * through known terminal settlement. An uncertain endpoint never releases it. */
final class R8NativeCountedPin {
    record Held(Runtime runtime, Roots roots, MemoryRun events, CountedLease pin, Reg observation, Reg releaseObservation, Reg state) {
        Reg address(){return pin.address();}
        Reg extent(){return pin.extent();}
        Reg allocationId(){return pin.allocationId();}
        Reg generation(){return pin.generation();}
        Reg offset(){return pin.offset();}
        Reg lease(){return pin.lease();}
        Reg charge(){return pin.charge();}
    }
    private R8NativeCountedPin(){}

    /** State 0: no pin, 1: actual held pin, 2: proven release, 3: unresolved pin. */
    static Held acquire(R8WordBuilder b,Environment env,ValueShape buffer,Reg requested,Reg sourceSite,boolean receivingIntoBuffer,Label refused,Label unknown){
        env.actualContext();
        // These registers dominate all emitted rejection and unknown branches,
        // including a zero-byte operation which needs no physical pin.
        var pin=new CountedLease(b.literal(0),b.literal(0),b.literal(0),b.literal(0),b.literal(0),b.literal(0),b.literal(0),b.literal(0),b.literal(0),b.literal(0));
        Reg state=b.literal(0),observation=b.literal(0),releaseObservation=b.literal(0);
        Label ready=b.label("counted-pin-admission-ready");b.branchZero(requested,ready);
        Runtime runtime=R8NativeOperationGuardRoot.arena(b,env.context(),env,unknown);
        Roots roots=R8NativeOperationEvents.roots(b,env.context(),unknown);
        var current=R8NativeActorLowering.currentIdentity(b,env.context(),unknown);
        Reg occurrence=R8NativeActorLowering.privateFrameOccurrence(b,env.context(),current.frameDepth(),unknown);
        equal(b,field(b,occurrence,"StepOccurrenceRecord","semantic_site"),sourceSite,unknown);
        equal(b,current.actorId(),env.actor(),unknown);equal(b,current.actorScope(),env.scope(),unknown);
        var ids=R8NativeArenaAllocator.reserveIdentityRange(b,runtime,b.literal(3),unknown);
        MemoryRun events=R8NativeOperationEvents.reserveMemory(b,runtime,roots,current,sourceSite,2,refused,unknown);
        Reg directory=directory(b,env.context(),unknown),gate=directoryLock(b,directory);
        constant(b,eq(b,gate,roots.atomicGate()),0,unknown);
        Label deniedLocked=b.label("counted-pin-refused-under-gates"),badLocked=b.label("counted-pin-admission-unresolved"),commitBad=b.label("counted-pin-commit-unresolved"),holdFailed=b.label("counted-pin-hold-unresolved");
        R8NativeGuardLowering.acquire(b,roots.atomicGate());R8NativeGuardLowering.acquire(b,gate);
        Reg row=R8NativeOperationEvents.memoryRow(b,events,badLocked),id=loadWord(b,row,0);nonzero(b,id,badLocked);
        CountedLease actual=R8NativeArenaAllocator.createCountedLeaseLocked(b,runtime,env,directory,buffer,requested,receivingIntoBuffer,ids,deniedLocked,badLocked);
        // All insertion and extent checks have completed; the actual ACTIVE
        // row, pin count and charged index are now published in the ledger.
        copy(b,pin,actual);b.literal(state,1);
        R8NativeArenaAllocator.observeCountedLeaseLocked(b,runtime,directory,pin,commitBad);
        R8NativeOperationEvents.publishMemory(b,events,row,R8NativeOperationEvents.LEASE,fields(b,pin,env.scope(),false,b.literal(0),commitBad),commitBad);
        b.move(observation,id);release(b,gate);release(b,roots.atomicGate());b.jump(ready);
        b.mark(deniedLocked);R8NativeOperationEvents.finishMemory(b,events,badLocked);release(b,gate);release(b,roots.atomicGate());b.jump(refused);
        b.mark(commitBad);
        CountedLeaseRows unresolved=R8NativeArenaAllocator.observeCountedLeaseLocked(b,runtime,directory,pin,holdFailed);R8NativeArenaAllocator.holdCountedLeaseLocked(b,unresolved);
        b.mark(holdFailed);b.literal(state,3);release(b,gate);release(b,roots.atomicGate());b.jump(unknown);
        b.mark(badLocked);release(b,gate);release(b,roots.atomicGate());b.jump(unknown);
        b.mark(ready);return new Held(runtime,roots,events,pin,observation,releaseObservation,state);
    }

    /** Called only after the controller has retained affirmative terminal or
     * proved-no-start evidence. Return the separate real lease-release event ID. */
    static Reg releaseKnown(R8WordBuilder b,Held held,Reg actualTerminal,Label unknown){
        Label ready=b.label("counted-pin-release-ready");b.branchZero(held.state(),ready);constant(b,held.state(),1,unknown);nonzero(b,actualTerminal,unknown);
        verifyCurrent(b,held,unknown);Reg directory=directory(b,held.runtime().context(),unknown),gate=directoryLock(b,directory);
        Label bad=b.label("counted-pin-release-unresolved"),commitBad=b.label("counted-pin-release-publication-unresolved");
        R8NativeGuardLowering.acquire(b,held.roots().atomicGate());R8NativeGuardLowering.acquire(b,gate);
        CountedLeaseRows rows=R8NativeArenaAllocator.observeCountedLeaseLocked(b,held.runtime(),directory,held.pin(),bad);
        Reg row=R8NativeOperationEvents.memoryRow(b,held.events(),bad),id=loadWord(b,row,0);nonzero(b,id,bad);
        List<Reg> evidence=fields(b,held.pin(),held.runtime().scope(),true,actualTerminal,bad);
        R8NativeArenaAllocator.releaseCountedLeaseLocked(b,rows);
        R8NativeOperationEvents.publishMemory(b,held.events(),row,R8NativeOperationEvents.LEASE,evidence,commitBad);
        b.move(held.releaseObservation(),id);b.literal(held.state(),2);release(b,gate);release(b,held.roots().atomicGate());b.jump(ready);
        b.mark(commitBad);R8NativeArenaAllocator.holdCountedLeaseLocked(b,rows);b.literal(held.state(),3);b.jump(bad);
        b.mark(bad);release(b,gate);release(b,held.roots().atomicGate());b.jump(unknown);b.mark(ready);return held.releaseObservation();
    }

    /** An unresolved service holds the actual allocation and lease, preserving
     * pin custody and the prepared release evidence for later reconciliation. */
    static void holdUnknown(R8WordBuilder b,Held held,Label unknown){
        Label ready=b.label("counted-pin-unknown-held");b.branchZero(eq(b,held.state(),b.literal(1)),ready);
        verifyCurrent(b,held,unknown);Reg directory=directory(b,held.runtime().context(),unknown),gate=directoryLock(b,directory);Label bad=b.label("counted-pin-unknown-observation-unavailable");
        R8NativeGuardLowering.acquire(b,held.roots().atomicGate());R8NativeGuardLowering.acquire(b,gate);
        CountedLeaseRows rows=R8NativeArenaAllocator.observeCountedLeaseLocked(b,held.runtime(),directory,held.pin(),bad);
        R8NativeArenaAllocator.holdCountedLeaseLocked(b,rows);b.literal(held.state(),3);
        R8NativeOperationEvents.unknownMemory(b,held.events(),bad);release(b,gate);release(b,held.roots().atomicGate());b.jump(ready);
        b.mark(bad);release(b,gate);release(b,held.roots().atomicGate());b.jump(unknown);b.mark(ready);
    }

    private static void verifyCurrent(R8WordBuilder b,Held held,Label unknown){
        var current=R8NativeActorLowering.currentIdentity(b,held.runtime().context(),unknown);var original=held.events().source();
        equal(b,current.actorId(),original.actorId(),unknown);equal(b,current.actorGeneration(),original.actorGeneration(),unknown);equal(b,current.actorScope(),original.actorScope(),unknown);
        equal(b,current.workerId(),original.workerId(),unknown);equal(b,current.workerGeneration(),original.workerGeneration(),unknown);
        equal(b,current.frameSlot(),original.frameSlot(),unknown);equal(b,current.frameDepth(),original.frameDepth(),unknown);equal(b,current.occurrenceSequence(),original.occurrenceSequence(),unknown);equal(b,current.admissionOrdinal(),original.admissionOrdinal(),unknown);
    }

    private static List<Reg> fields(R8WordBuilder b,CountedLease pin,Reg scope,boolean released,Reg terminal,Label unknown){
        return List.of(pin.descriptor(),pin.lease(),pin.allocationId(),pin.generation(),scope,pin.offset(),checkedAdd(b,pin.offset(),pin.extent(),unknown),pin.access(),b.literal(released?1:0),terminal);
    }
    private static void copy(R8WordBuilder b,CountedLease dest,CountedLease src){
        List<Reg> targets=List.of(dest.descriptor(),dest.address(),dest.extent(),dest.allocationId(),dest.generation(),dest.offset(),dest.lease(),dest.charge(),dest.parent(),dest.access());
        List<Reg> values=List.of(src.descriptor(),src.address(),src.extent(),src.allocationId(),src.generation(),src.offset(),src.lease(),src.charge(),src.parent(),src.access());
        for(int i=0;i<targets.size();i++)b.move(targets.get(i),values.get(i));
    }
}
