package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeGuardLowering.NativeContext;
import aic.R8NativeManagedLowering.Environment;
import aic.R8ManagedMeter.RunIdentity;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import static aic.R8NativeGuardLowering.*;

/** Concrete product-private layout behind the existing RuntimeContext.guard pointer.
 * The published arena address is never encoded into generated code or selected from user arguments. */
final class R8NativeOperationGuardRoot {
    static final int BYTES=80;
    private static final long MAGIC=ByteBuffer.wrap("AICGOP1\0".getBytes(StandardCharsets.US_ASCII)).order(ByteOrder.LITTLE_ENDIAN).getLong();
    private R8NativeOperationGuardRoot(){}

    static byte[] image(RunIdentity run,BigInteger arena,long arenaCharge,long rootCharge){
        if(arena.signum()<=0||arena.bitLength()>64||arena.mod(BigInteger.valueOf(8)).signum()!=0||arenaCharge<=0||rootCharge<=0||arenaCharge==rootCharge)
            throw invalid("Actual operation guard root or arena mapping identity differs");
        return ByteBuffer.allocate(BYTES).order(ByteOrder.LITTLE_ENDIAN).putLong(MAGIC).putLong(1).putLong(BYTES)
                .putLong(run.runtimeInstance()).putLong(run.ledgerId()).putLong(run.generation()).putLong(run.authorityId())
                .putLong(arena.longValue()).putLong(arenaCharge).putLong(rootCharge).array();
    }

    /** The established loader publishes this root as the GUARD endpoint; the DP15 context prefix remains untouched. */
    static R8NativeArenaAllocator.Runtime arena(R8WordBuilder b,NativeContext context,Environment managed,Label unknown){
        if(!context.equals(managed.context()))throw invalid("Actual managed operation context differs");
        Reg protectedLedger=ledger(b,context,unknown),root=loadWord(b,context.context(),104);
        pointer(b,root,8,unknown);checkedAdd(b,root,b.literal(BYTES),unknown);b.pointer(root,"HEAP");
        constant(b,loadWord(b,root,0),MAGIC,unknown);constant(b,loadWord(b,root,8),1,unknown);constant(b,loadWord(b,root,16),BYTES,unknown);
        equal(b,loadWord(b,root,24),loadWord(b,context.context(),48),unknown);
        equal(b,loadWord(b,root,32),field(b,protectedLedger,"LedgerDirectoryPrefix","run_ledger_identity"),unknown);
        equal(b,loadWord(b,root,40),field(b,protectedLedger,"LedgerDirectoryPrefix","ledger_generation"),unknown);
        equal(b,loadWord(b,root,48),field(b,protectedLedger,"LedgerDirectoryPrefix","authority_id"),unknown);
        Reg directory=loadWord(b,root,56),directoryCharge=loadWord(b,root,64),rootCharge=loadWord(b,root,72);
        nonzero(b,directoryCharge,unknown);nonzero(b,rootCharge,unknown);constant(b,eq(b,directoryCharge,rootCharge),0,unknown);
        var current=R8NativeActorLowering.currentIdentity(b,context,unknown);
        equal(b,current.actorId(),managed.actor(),unknown);equal(b,current.actorScope(),managed.scope(),unknown);
        R8NativeArenaAllocator.Runtime runtime=new R8NativeArenaAllocator.Runtime(context,directory,managed.actor(),managed.scope());
        R8NativeArenaAllocator.validatedDirectory(b,runtime,unknown);equal(b,loadWord(b,directory,104),directoryCharge,unknown);
        return runtime;
    }
}
