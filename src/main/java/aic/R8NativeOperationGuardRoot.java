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
    static final int RECEIPT_OFFSET=176;
    static final int BYTES=RECEIPT_OFFSET+120;
    static final int MEMORY_EVENT_BYTES=224;
    private static final long MAGIC=ByteBuffer.wrap("AICGOP1\0".getBytes(StandardCharsets.US_ASCII)).order(ByteOrder.LITTLE_ENDIAN).getLong();
    private R8NativeOperationGuardRoot(){}

    record EventLayout(long atomics,long actors,long clocks,long entries,long memoryEvents){
        EventLayout{if(atomics<=0||actors<=0||clocks<=0||entries<=0||memoryEvents<=0)throw invalid("Actual selected operation event capacity unavailable");}
        long atomicRows(){return 120;}
        long actorBase(){return Math.addExact(atomicRows(),Math.multiplyExact(atomics,280));}
        long clockBase(){return Math.addExact(actorBase(),Math.multiplyExact(actors,96));}
        long memoryBase(){return Math.addExact(clockBase(),Math.multiplyExact(Math.multiplyExact(clocks,entries),24));}
        long bytes(){return Math.addExact(memoryBase(),Math.multiplyExact(memoryEvents,MEMORY_EVENT_BYTES));}
    }
    record ReceiptGrant(R8NativePrivateReceipts.DirectoryGrant directory,Reg retention,Reg retentionBytes,Reg slots){}
    static byte[] image(RunIdentity run,BigInteger arena,long arenaCharge,long rootCharge,BigInteger eventBase,long eventCharge,EventLayout events,byte[] receiptGrant){
        if(arena.signum()<=0||arena.bitLength()>64||arena.mod(BigInteger.valueOf(8)).signum()!=0||arenaCharge<=0||rootCharge<=0||arenaCharge==rootCharge)
            throw invalid("Actual operation guard root or arena mapping identity differs");
        ByteBuffer out=ByteBuffer.allocate(BYTES).order(ByteOrder.LITTLE_ENDIAN).putLong(MAGIC).putLong(4).putLong(BYTES)
                .putLong(run.runtimeInstance()).putLong(run.ledgerId()).putLong(run.generation()).putLong(run.authorityId())
                .putLong(arena.longValue()).putLong(arenaCharge).putLong(rootCharge);
        if(events!=null){
            if(eventBase==null||eventBase.signum()<=0||eventBase.add(BigInteger.valueOf(events.bytes())).bitLength()>64||eventCharge<=0||eventCharge==arenaCharge||eventCharge==rootCharge)throw invalid("Actual operation event extent or charge differs");
            out.putLong(eventBase.longValue()).putLong(eventBase.add(BigInteger.valueOf(events.actorBase())).longValue()).putLong(events.actors())
                    .putLong(eventBase.add(BigInteger.valueOf(events.memoryBase())).longValue()).putLong(events.memoryEvents()).putLong(eventCharge)
                    .putLong(eventBase.add(BigInteger.valueOf(events.clockBase())).longValue()).putLong(events.clocks()).putLong(events.entries()).putLong(0).putLong(0).putLong(events.bytes());
        }
        if(receiptGrant!=null){
            if(receiptGrant.length!=BYTES-RECEIPT_OFFSET)throw invalid("Actual private receipt grant geometry differs");
            out.position(RECEIPT_OFFSET);out.put(receiptGrant);
        }
        return out.array();
    }

    static byte[] atomicDirectoryImage(RunIdentity run,BigInteger eventBase,long charge,EventLayout events){
        long magic=ByteBuffer.wrap("AICATO1\0".getBytes(StandardCharsets.US_ASCII)).order(ByteOrder.LITTLE_ENDIAN).getLong();
        return ByteBuffer.allocate(112).order(ByteOrder.LITTLE_ENDIAN).putLong(magic).putLong(1).putLong(112)
                .putLong(run.runtimeInstance()).putLong(run.ledgerId()).putLong(run.generation()).putLong(run.authorityId())
                .putLong(eventBase.add(BigInteger.valueOf(events.atomicRows())).longValue()).putLong(0).putLong(events.atomics())
                .putLong(Math.multiplyExact(events.atomics(),280)).putLong(charge).putLong(0).putLong(eventBase.add(BigInteger.valueOf(112)).longValue()).array();
    }

    /** The established loader publishes this root as the GUARD endpoint; the DP15 context prefix remains untouched. */
    static R8NativeArenaAllocator.Runtime arena(R8WordBuilder b,NativeContext context,Environment managed,Label unknown){
        if(!context.equals(managed.context()))throw invalid("Actual managed operation context differs");
        Reg directory=validatedArenaDirectory(b,context,unknown);
        var current=R8NativeActorLowering.currentIdentity(b,context,unknown);
        equal(b,current.actorId(),managed.actor(),unknown);equal(b,current.actorScope(),managed.scope(),unknown);
        R8NativeArenaAllocator.Runtime runtime=new R8NativeArenaAllocator.Runtime(context,directory,managed.actor(),managed.scope());
        R8NativeArenaAllocator.validatedDirectory(b,runtime,unknown);return runtime;
    }
    static Reg root(R8WordBuilder b,NativeContext context,Label unknown){
        Reg protectedLedger=ledger(b,context,unknown),root=loadWord(b,context.context(),104);
        pointer(b,root,8,unknown);checkedAdd(b,root,b.literal(BYTES),unknown);b.pointer(root,"HEAP");
        constant(b,loadWord(b,root,0),MAGIC,unknown);constant(b,loadWord(b,root,8),4,unknown);constant(b,loadWord(b,root,16),BYTES,unknown);
        equal(b,loadWord(b,root,24),loadWord(b,context.context(),48),unknown);
        equal(b,loadWord(b,root,32),field(b,protectedLedger,"LedgerDirectoryPrefix","run_ledger_identity"),unknown);
        equal(b,loadWord(b,root,40),field(b,protectedLedger,"LedgerDirectoryPrefix","ledger_generation"),unknown);
        equal(b,loadWord(b,root,48),field(b,protectedLedger,"LedgerDirectoryPrefix","authority_id"),unknown);
        return root;
    }
    static Reg validatedArenaDirectory(R8WordBuilder b,NativeContext context,Label unknown){
        Reg root=root(b,context,unknown),directory=loadWord(b,root,56),directoryCharge=loadWord(b,root,64),rootCharge=loadWord(b,root,72);
        nonzero(b,directoryCharge,unknown);nonzero(b,rootCharge,unknown);constant(b,eq(b,directoryCharge,rootCharge),0,unknown);
        pointer(b,directory,8,unknown);checkedAdd(b,directory,b.literal(112),unknown);b.pointer(directory,"HEAP");
        equal(b,loadWord(b,directory,104),directoryCharge,unknown);return directory;
    }

    /** The receipt pointer and geometry are independent of the companion TLS cell. */
    static ReceiptGrant privateReceipts(R8WordBuilder b,R8NativeFrameAdmission.Root owner,Label unknown){
        Reg zero=b.literal(0);NativeContext context=new NativeContext(owner.context(),zero,zero,zero);
        R8NativeFrameAdmission.verifyRoot(b,context,owner,unknown);
        Reg guard=root(b,context,unknown);equal(b,guard,owner.guard(),unknown);
        Reg directory=loadWord(b,guard,176),directoryBytes=loadWord(b,guard,184),directoryId=loadWord(b,guard,192),directoryCharge=loadWord(b,guard,200);
        Reg tableId=loadWord(b,guard,208),records=loadWord(b,guard,216),capacity=loadWord(b,guard,224),recordsBytes=loadWord(b,guard,232),recordsCharge=loadWord(b,guard,240);
        Reg retentionId=loadWord(b,guard,248),retention=loadWord(b,guard,256),retentionBytes=loadWord(b,guard,264),retentionCharge=loadWord(b,guard,272),observation=loadWord(b,guard,280),slots=loadWord(b,guard,288);
        for(Reg value:java.util.List.of(directoryId,directoryCharge,tableId,capacity,recordsCharge,retentionId,retentionBytes,retentionCharge,observation,slots))nonzero(b,value,unknown);
        for(Reg address:java.util.List.of(directory,records,retention)){pointer(b,address,8,unknown);b.pointer(address,"HEAP");}
        constant(b,directoryBytes,R8NativePrivateReceipts.directoryBytes(),unknown);
        equal(b,recordsBytes,checkedMultiply(b,capacity,R8NativePrivateReceipts.recordBytes(1),unknown),unknown);
        Reg end=checkedAdd(b,retention,retentionBytes,unknown),directoryEnd=checkedAdd(b,directory,directoryBytes,unknown),recordsEnd=checkedAdd(b,records,recordsBytes,unknown);
        require(b,not(b,and(b,ult(b,retention,directoryEnd),ult(b,directory,end))),unknown);
        require(b,not(b,and(b,ult(b,retention,recordsEnd),ult(b,records,end))),unknown);
        require(b,not(b,and(b,ult(b,directory,recordsEnd),ult(b,records,directoryEnd))),unknown);
        for(Reg[] pair:java.util.List.of(new Reg[]{directoryCharge,recordsCharge},new Reg[]{directoryCharge,retentionCharge},new Reg[]{recordsCharge,retentionCharge}))constant(b,eq(b,pair[0],pair[1]),0,unknown);
        var grant=new R8NativePrivateReceipts.DirectoryGrant(directory,directoryBytes,directoryId,b.literal(1),directoryCharge,tableId,b.literal(1),records,capacity,recordsBytes,recordsCharge,retentionId,retentionCharge,field(b,owner.directory(),"MemoryDirectoryPrefix","domain_generation"),observation);
        return new ReceiptGrant(grant,retention,retentionBytes,slots);
    }
}
