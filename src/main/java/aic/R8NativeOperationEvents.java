package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeActorLowering.IdentityCurrent;
import aic.R8NativeArenaAllocator.IdentityRange;
import aic.R8NativeArenaAllocator.Runtime;
import aic.R8NativeGuardLowering.NativeContext;
import aic.R8NativeGuardLowering.Table;
import java.util.*;
import static aic.R8NativeGuardLowering.*;

/** Product-owned reservation of actual precharged native operation receipts and immutable clock backing. */
final class R8NativeOperationEvents {
    private static final String AD="NativeAtomicObservationDirectory",AE="NativeAtomicObservation",AC="NativeActorClockState";
    static final long PREPARED=1,STARTED=2,KNOWN=3,UNKNOWN=4,NOT_STARTED=5;
    static final long ALLOC=1,FREE=2,DERIVE=3,LEASE=4,DYNAMIC=5,ORDINARY=6,PRIVATE_PACKET_ALLOC=7,PRIVATE_PACKET_RELEASE=8,EMPTY_SCOPE_RETIRE=9,ADDRESS=10,TASK_CHECKPOINT=11,CLEANUP_EXIT=12,PRIVATE_HELPER_RETURN=13,PRIVATE_CALL_ADMISSION=14,PRIVATE_ADAPTER_ADMISSION=17,PRIVATE_ADAPTER_RECONCILIATION=18;
    static final int MEMORY_PAYLOAD=144;
    record Roots(Reg guard,Reg atomic,Reg atomicGate,Reg actorBase,Reg actorCapacity,Reg memoryBase,Reg memoryCapacity,
                 Reg charge,Reg clockBase,Reg clockSlots,Reg clockEntries,Reg atomicCapacity){}
    record MemorySource(Reg runtimeInstance,Reg ledgerGeneration,Reg actorId,Reg actorGeneration,Reg occurrenceSequence,
                        Reg admissionOrdinal,Reg actorScope,Reg frameSlot,Reg frameDepth,Reg workerId,Reg workerGeneration){}
    record MemoryRun(Roots roots,Reg first,Reg count,Reg cursor,IdentityCurrent current,MemorySource source,Reg site){}
    record ClockReservation(R8NativeClockLowering.Storage storage,Reg tick,Reg prior){}
    record AtomicRun(R8NativeAtomicLowering.Binding geometry,R8NativeAtomicWitness trace){}
    private R8NativeOperationEvents(){}
    static Reg get(R8WordBuilder b,Reg row,String kind,String field){return loadWord(b,row,R8NativeAtomicWitness.offset(kind,field));}
    private static void set(R8WordBuilder b,Reg row,String kind,String field,Reg value){b.storeWord(row,R8NativeAtomicWitness.offset(kind,field),value);}
    private static void code(R8WordBuilder b,Reg row,String kind,String field,long value){set(b,row,kind,field,b.literal(value));}
    /** Each factor is a dimension of the precharged native heap backing (adopted maximum is 256 MiB). */
    private static Reg multiplyDimensions(R8WordBuilder b,Reg left,Reg right,Label unknown){
        atMost(b,left,b.literal(0xffff_ffffL),unknown);atMost(b,right,b.literal(0xffff_ffffL),unknown);return binary(b,"MULLO",left,right);
    }

    static Roots roots(R8WordBuilder b,NativeContext context,Label unknown){
        Reg guard=R8NativeOperationGuardRoot.root(b,context,unknown),atomic=loadWord(b,guard,80),actors=loadWord(b,guard,88),actorCount=loadWord(b,guard,96),memory=loadWord(b,guard,104),memoryCount=loadWord(b,guard,112),charge=loadWord(b,guard,120),clocks=loadWord(b,guard,128),clockSlots=loadWord(b,guard,136),clockEntries=loadWord(b,guard,144),extent=loadWord(b,guard,168);
        for(Reg p:List.of(atomic,actors,memory,clocks))pointer(b,p,8,unknown);
        for(Reg n:List.of(actorCount,memoryCount,charge,clockSlots,clockEntries,extent))nonzero(b,n,unknown);
        Reg atomicCapacity=get(b,atomic,AD,"capacity_count"),atomicBytes=get(b,atomic,AD,"backing_extent");nonzero(b,atomicCapacity,unknown);
        byte[] magic="AICATO1\0".getBytes(java.nio.charset.StandardCharsets.US_ASCII);constant(b,get(b,atomic,AD,"magic"),java.nio.ByteBuffer.wrap(magic).order(java.nio.ByteOrder.LITTLE_ENDIAN).getLong(),unknown);
        constant(b,get(b,atomic,AD,"version"),1,unknown);constant(b,get(b,atomic,AD,"header_bytes"),112,unknown);
        long[] offsets={24,32,40,48};String[] fields={"runtime_instance","run_ledger_identity","ledger_generation","authority_id"};
        for(int i=0;i<fields.length;i++)equal(b,get(b,atomic,AD,fields[i]),loadWord(b,guard,offsets[i]),unknown);
        equal(b,get(b,atomic,AD,"charge_id"),charge,unknown);equal(b,atomicBytes,checkedMultiply(b,atomicCapacity,280,unknown),unknown);
        Reg gate=checkedAdd(b,atomic,b.literal(112),unknown),rows=checkedAdd(b,atomic,b.literal(120),unknown);
        equal(b,get(b,atomic,AD,"managed_gate"),gate,unknown);equal(b,get(b,atomic,AD,"base"),rows,unknown);equal(b,actors,checkedAdd(b,rows,atomicBytes,unknown),unknown);
        equal(b,clocks,checkedAdd(b,actors,checkedMultiply(b,actorCount,96,unknown),unknown),unknown);
        equal(b,memory,checkedAdd(b,clocks,checkedMultiply(b,multiplyDimensions(b,clockSlots,clockEntries,unknown),24,unknown),unknown),unknown);
        equal(b,checkedAdd(b,atomic,extent,unknown),checkedAdd(b,memory,checkedMultiply(b,memoryCount,R8NativeOperationGuardRoot.MEMORY_EVENT_BYTES,unknown),unknown),unknown);
        atMost(b,get(b,atomic,AD,"used_count"),atomicCapacity,unknown);atMost(b,loadWord(b,guard,152),clockSlots,unknown);atMost(b,loadWord(b,guard,160),memoryCount,unknown);
        return new Roots(guard,atomic,gate,actors,actorCount,memory,memoryCount,charge,clocks,clockSlots,clockEntries,atomicCapacity);
    }

    /** Memory receipt rows are reserved before the source effect and become KNOWN only after its actual observation. */
    static MemoryRun reserveMemory(R8WordBuilder b,Runtime runtime,Roots roots,IdentityCurrent current,Reg sourceSite,int population,Label unavailable,Label unknown){
        MemorySource source=new MemorySource(current.runtimeInstance(),current.ledgerGeneration(),current.actorId(),current.actorGeneration(),
                current.occurrenceSequence(),current.admissionOrdinal(),current.actorScope(),current.frameSlot(),current.frameDepth(),current.workerId(),current.workerGeneration());
        return reserveMemory(b,runtime,roots,current,source,sourceSite,population,unavailable,unknown);
    }

    /** The adapter is an admitted native boundary, not a semantic instruction. */
    static MemoryRun reserveAdapterMemory(R8WordBuilder b,Runtime runtime,Roots roots,R8NativeFrameAdmission.Root root,
                                          Reg sourceSite,int population,Label unavailable,Label unknown){
        R8NativeFrameAdmission.verifyRoot(b,runtime.context(),root,unknown);nonzero(b,sourceSite,unknown);
        var rows=R8NativeActorLowering.privateFrameRows(b,runtime.context(),unknown);
        Reg d=rows.depthRow();constant(b,field(b,d,"FrameDepthRecord","current_depth"),0,unknown);
        constant(b,field(b,d,"FrameDepthRecord","reserved_depth"),0,unknown);constant(b,field(b,d,"FrameDepthRecord","unknown_hold"),0,unknown);
        var current=R8NativeActorLowering.closingIdentity(b,runtime.context(),false,unknown);
        equal(b,current.actor(),root.actor(),unknown);equal(b,current.actorGeneration(),root.actorGeneration(),unknown);
        equal(b,current.worker(),root.worker(),unknown);equal(b,current.workerGeneration(),root.workerGeneration(),unknown);
        equal(b,current.runtimeInstance(),root.instance(),unknown);equal(b,current.runLedger(),root.run(),unknown);
        equal(b,current.ledgerGeneration(),root.generation(),unknown);equal(b,current.authority(),root.authority(),unknown);
        equal(b,current.workerScope(),current.actorScope(),unknown);equal(b,rows.activeScope(),current.actorScope(),unknown);
        equal(b,runtime.actor(),root.actor(),unknown);equal(b,runtime.scope(),rows.activeScope(),unknown);
        Reg zero=b.literal(0);MemorySource source=new MemorySource(current.runtimeInstance(),current.ledgerGeneration(),current.actor(),
                current.actorGeneration(),zero,zero,current.actorScope(),zero,zero,current.worker(),current.workerGeneration());
        return reserveMemory(b,runtime,roots,null,source,sourceSite,population,unavailable,unknown);
    }
    private static MemoryRun reserveMemory(R8WordBuilder b,Runtime runtime,Roots roots,IdentityCurrent current,MemorySource source,
                                           Reg sourceSite,int population,Label unavailable,Label unknown){
        if(population<=0)throw invalid("Actual source effect reservation population required");
        IdentityRange ids=R8NativeArenaAllocator.reserveIdentityRange(b,runtime,b.literal(Math.multiplyExact(3L,population)),unknown);
        Reg directory=directory(b,runtime.context(),unknown),lock=directoryLock(b,directory);acquire(b,lock);
        Label full=b.label("memory-event-capacity"),bad=b.label("memory-event-reservation-invalid"),done=b.label("memory-event-reservation-ready");
        Reg used=loadWord(b,roots.guard(),160),count=b.literal(population),upper=checkedAdd(b,used,count,bad);atMost(b,upper,roots.memoryCapacity(),full);
        Reg first=checkedAdd(b,roots.memoryBase(),checkedMultiply(b,used,R8NativeOperationGuardRoot.MEMORY_EVENT_BYTES,bad),bad);
        for(int i=0;i<population;i++){
            Reg row=add(b,first,b.literal((long)i*R8NativeOperationGuardRoot.MEMORY_EVENT_BYTES));
            for(int off=0;off<R8NativeOperationGuardRoot.MEMORY_EVENT_BYTES;off+=8)constant(b,loadWord(b,row,off),0,bad);
            b.storeWord(row,0,ids.next(b,bad));b.storeWord(row,8,ids.next(b,bad));b.storeWord(row,16,source.runtimeInstance());b.storeWord(row,24,source.ledgerGeneration());
            b.storeWord(row,32,sourceSite);b.storeWord(row,40,source.actorId());b.storeWord(row,48,source.actorGeneration());b.storeWord(row,56,source.occurrenceSequence());b.storeWord(row,64,source.admissionOrdinal());b.storeWord(row,80,b.literal(PREPARED));b.storeWord(row,88,roots.charge());
            b.storeWord(row,96,ids.next(b,bad));b.storeWord(row,104,source.actorScope());b.storeWord(row,112,source.frameSlot());b.storeWord(row,120,source.frameDepth());b.storeWord(row,128,source.workerId());b.storeWord(row,136,source.workerGeneration());
        }
        physicalFence(b);b.storeWord(roots.guard(),160,upper);release(b,lock);b.jump(done);
        b.mark(full);release(b,lock);b.jump(unavailable);b.mark(bad);release(b,lock);b.jump(unknown);b.mark(done);
        Reg cursor=b.fresh("memory-operation-event-cursor");b.literal(cursor,0);return new MemoryRun(roots,first,count,cursor,current,source,sourceSite);
    }
    static Reg memoryRow(R8WordBuilder b,MemoryRun reservation,Label unknown){
        require(b,ult(b,reservation.cursor(),reservation.count()),unknown);Reg row=checkedAdd(b,reservation.first(),checkedMultiply(b,reservation.cursor(),R8NativeOperationGuardRoot.MEMORY_EVENT_BYTES,unknown),unknown);
        constant(b,loadWord(b,row,80),PREPARED,unknown);equal(b,loadWord(b,row,32),reservation.site(),unknown);
        equal(b,loadWord(b,row,40),reservation.source().actorId(),unknown);equal(b,loadWord(b,row,48),reservation.source().actorGeneration(),unknown);
        equal(b,loadWord(b,row,56),reservation.source().occurrenceSequence(),unknown);equal(b,loadWord(b,row,64),reservation.source().admissionOrdinal(),unknown);equal(b,loadWord(b,row,88),reservation.roots().charge(),unknown);
        nonzero(b,loadWord(b,row,96),unknown);equal(b,loadWord(b,row,104),reservation.source().actorScope(),unknown);equal(b,loadWord(b,row,112),reservation.source().frameSlot(),unknown);equal(b,loadWord(b,row,120),reservation.source().frameDepth(),unknown);equal(b,loadWord(b,row,128),reservation.source().workerId(),unknown);equal(b,loadWord(b,row,136),reservation.source().workerGeneration(),unknown);return row;
    }
    /** Caller has verified the actual new or retired protected objects. */
    static void publishMemory(R8WordBuilder b,MemoryRun reservation,Reg row,long kind,List<Reg> values,Label unknown){
        if(values.size()>10)throw invalid("Actual native memory event payload extent differs");
        equal(b,row,memoryRow(b,reservation,unknown),unknown);b.storeWord(row,72,b.literal(kind));
        for(int i=0;i<values.size();i++)b.storeWord(row,MEMORY_PAYLOAD+8L*i,values.get(i));physicalFence(b);b.storeWord(row,80,b.literal(KNOWN));b.move(reservation.cursor(),add(b,reservation.cursor(),b.literal(1)));
    }
    static void finishMemory(R8WordBuilder b,MemoryRun reservation,Label unknown){
        atMost(b,reservation.cursor(),reservation.count(),unknown);Label loop=b.label("memory-event-unused-scan"),done=b.label("memory-events-observed");
        b.mark(loop);b.branchZero(ult(b,reservation.cursor(),reservation.count()),done);Reg row=memoryRow(b,reservation,unknown);b.storeWord(row,80,b.literal(NOT_STARTED));b.move(reservation.cursor(),add(b,reservation.cursor(),b.literal(1)));b.jump(loop);b.mark(done);
    }
    static void unknownMemory(R8WordBuilder b,MemoryRun reservation,Label unknown){Reg row=memoryRow(b,reservation,unknown);physicalFence(b);b.storeWord(row,80,b.literal(UNKNOWN));}

    /** Called under the actual memory directory gate; the precharged clock slot is never reused. */
    private static ClockReservation clock(R8WordBuilder b,Runtime runtime,Roots roots,Reg directory,IdentityCurrent actor,Reg event,IdentityRange ids,Label unavailable,Label unknown){
        Reg slots=loadWord(b,roots.guard(),152);require(b,ult(b,slots,roots.clockSlots()),unavailable);
        Reg bytes=checkedMultiply(b,roots.clockEntries(),24,unknown),base=checkedAdd(b,roots.clockBase(),multiplyDimensions(b,slots,bytes,unknown),unknown);
        Reg selected=b.fresh("actor-clock-state"),empty=b.fresh("actor-clock-empty"),i=b.fresh();for(Reg r:List.of(selected,empty,i))b.literal(r,0);
        Label scan=b.label("actor-clock-population"),next=b.label("actor-clock-next"),free=b.label("actor-clock-free"),end=b.label("actor-clock-selected");b.mark(scan);b.branchZero(ult(b,i,roots.actorCapacity()),end);
        Reg row=add(b,roots.actorBase(),checkedMultiply(b,i,96,unknown)),id=get(b,row,AC,"actor_id");b.branchZero(id,free);
        b.branchZero(and(b,eq(b,id,actor.actorId()),eq(b,get(b,row,AC,"actor_generation"),actor.actorGeneration())),next);constant(b,selected,0,unknown);b.move(selected,row);b.jump(next);
        b.mark(free);Label skip=b.label("actor-clock-empty-retained");b.branchZero(eq(b,empty,b.literal(0)),skip);b.move(empty,row);b.mark(skip);
        b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(end);
        Label existing=b.label("actor-clock-existing"),ready=b.label("actor-clock-ready");b.branchZero(eq(b,selected,b.literal(0)),existing);nonzero(b,empty,unavailable);
        Reg emptyClock=ids.next(b,unknown),emptySlice=ids.next(b,unknown),zero=b.literal(0);
        Table sliceTable=table(b,directory,"SliceDescriptor",unknown),clockTable=table(b,directory,"ClockRecord",unknown);
        require(b,ult(b,sliceTable.used(),sliceTable.capacity()),unavailable);require(b,ult(b,clockTable.used(),clockTable.capacity()),unavailable);
        var sliceRecord=new R8NativeMemoryTransaction.NewRecord("SliceDescriptor",Map.of("slice_id",emptySlice,"generation",b.literal(1),"element_kind",b.literal(R8NativeSidecars.enumCode("ENUM_SLICE_KIND","CLOCK_ENTRY")),"element_stride",b.literal(24),"used_count",zero,"capacity_count",zero,"base",zero,"backing_extent",zero,"charge_id",zero,"state",b.literal(R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","LIVE"))));
        var clockRecord=new R8NativeMemoryTransaction.NewRecord("ClockRecord",Map.of("clock_id",emptyClock,"clock_entries",emptySlice,"entry_count",zero,"charge_id",zero));
        var si=R8NativeMemoryTransaction.prepareInsertion(b,sliceTable,List.of("slice_id"),List.of(sliceRecord),unknown);var ci=R8NativeMemoryTransaction.prepareInsertion(b,clockTable,List.of("clock_id"),List.of(clockRecord),unknown);
        for(int off=0;off<96;off+=8)constant(b,loadWord(b,empty,off),0,unknown);
        R8NativeMemoryTransaction.applyInsertion(b,si);R8NativeMemoryTransaction.applyInsertion(b,ci);
        set(b,empty,AC,"runtime_instance",actor.runtimeInstance());set(b,empty,AC,"domain_generation",field(b,directory,"MemoryDirectoryPrefix","domain_generation"));set(b,empty,AC,"run_ledger_identity",actor.runLedgerIdentity());set(b,empty,AC,"ledger_generation",actor.ledgerGeneration());set(b,empty,AC,"authority_id",actor.authority());
        set(b,empty,AC,"actor_generation",actor.actorGeneration());set(b,empty,AC,"current_clock",emptyClock);set(b,empty,AC,"charge_id",roots.charge());code(b,empty,AC,"state",R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","LIVE"));physicalFence(b);set(b,empty,AC,"actor_id",actor.actorId());b.move(selected,empty);b.jump(ready);
        b.mark(existing);b.mark(ready);
        equal(b,get(b,selected,AC,"runtime_instance"),actor.runtimeInstance(),unknown);equal(b,get(b,selected,AC,"domain_generation"),field(b,directory,"MemoryDirectoryPrefix","domain_generation"),unknown);equal(b,get(b,selected,AC,"run_ledger_identity"),actor.runLedgerIdentity(),unknown);equal(b,get(b,selected,AC,"ledger_generation"),actor.ledgerGeneration(),unknown);equal(b,get(b,selected,AC,"authority_id"),actor.authority(),unknown);equal(b,get(b,selected,AC,"actor_id"),actor.actorId(),unknown);equal(b,get(b,selected,AC,"actor_generation"),actor.actorGeneration(),unknown);equal(b,get(b,selected,AC,"charge_id"),roots.charge(),unknown);constant(b,get(b,selected,AC,"state"),R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","LIVE"),unknown);
        Reg original=get(b,selected,AC,"current_clock"),prior=get(b,selected,AC,"last_event"),tick=checkedAdd(b,get(b,selected,AC,"last_tick"),b.literal(1),unknown),clockId=ids.next(b,unknown),sliceId=ids.next(b,unknown);
        R8NativeClockLowering.Storage storage=new R8NativeClockLowering.Storage(base,roots.clockEntries(),bytes,roots.charge(),clockId,sliceId,b.literal(1),selected,original,event,prior);
        b.storeWord(roots.guard(),152,add(b,slots,b.literal(1)));return new ClockReservation(storage,tick,prior);
    }

    /** The caller holds the memory gate and separately reserved the identity range before taking it. */
    static R8NativeClockLowering.Prepared prepareOrdinaryClock(R8WordBuilder b,Runtime runtime,MemoryRun actual,Reg directory,Reg event,IdentityRange ids,Label unavailable,Label unknown){
        var reservation=clock(b,runtime,actual.roots(),directory,actual.current(),event,ids,unavailable,unknown);
        return R8NativeClockLowering.prepare(b,directory,reservation.storage(),actual.current().actorId(),actual.current().actorGeneration(),reservation.tick(),List.of(),unknown);
    }

    /** Actual append of a PREPARED atomic event before R8NativeAtomicLowering takes its operation gates. */
    static AtomicRun atomic(R8WordBuilder b,Runtime runtime,Roots roots,IdentityCurrent actor,Reg site,
                            String opcode,int width,long alignment,String order,String failureOrder,Reg referenceType,Reg pointeeType,Reg locationScope,
                            Label unavailable,Label unknown){
        Label retry=b.label("atomic-event-unstarted-id-retry"),stale=b.label("atomic-event-id-passed-by-other-actor"),full=b.label("atomic-event-capacity"),bad=b.label("atomic-event-reservation-invalid"),done=b.label("atomic-event-reserved");
        b.mark(retry);IdentityRange ids=R8NativeArenaAllocator.reserveIdentityRange(b,runtime,b.literal(6),unknown);Reg event=ids.next(b,unknown),reservation=ids.next(b,unknown);
        Reg directory=directory(b,runtime.context(),unknown),gate=directoryLock(b,directory);acquire(b,roots.atomicGate());acquire(b,gate);
        Reg used=get(b,roots.atomic(),AD,"used_count");require(b,ult(b,used,roots.atomicCapacity()),full);
        Reg row=checkedAdd(b,get(b,roots.atomic(),AD,"base"),checkedMultiply(b,used,280,bad),bad);
        for(int off=0;off<280;off+=8)constant(b,loadWord(b,row,off),0,bad);
        Label first=b.label("first-reserved-atomic-event");b.branchZero(used,first);Reg preceding=sub(b,row,b.literal(280));require(b,ult(b,get(b,preceding,AE,"event_id"),event),stale);b.mark(first);
        ClockReservation clock=clock(b,runtime,roots,directory,actor,event,ids,full,bad);
        set(b,row,AE,"event_id",event);set(b,row,AE,"runtime_instance",actor.runtimeInstance());set(b,row,AE,"ledger_generation",actor.ledgerGeneration());set(b,row,AE,"semantic_site",site);set(b,row,AE,"actor_id",actor.actorId());set(b,row,AE,"actor_generation",actor.actorGeneration());set(b,row,AE,"semantic_sequence",actor.occurrenceSequence());set(b,row,AE,"step_ordinal",actor.admissionOrdinal());set(b,row,AE,"charge_id",roots.charge());set(b,row,AE,"reservation_id",reservation);code(b,row,AE,"operation_code",R8NativeAtomicWitness.operation(opcode));code(b,row,AE,"carrier_mode",1);code(b,row,AE,"state",PREPARED);physicalFence(b);set(b,roots.atomic(),AD,"used_count",add(b,used,b.literal(1)));
        release(b,gate);release(b,roots.atomicGate());b.jump(done);b.mark(stale);release(b,gate);release(b,roots.atomicGate());b.jump(retry);b.mark(full);release(b,gate);release(b,roots.atomicGate());b.jump(unavailable);b.mark(bad);release(b,gate);release(b,roots.atomicGate());b.jump(unknown);b.mark(done);
        var witness=new R8NativeAtomicWitness(new R8NativeAtomicWitness.Reservation(roots.atomic(),row,event,reservation,site,actor.actorGeneration(),actor.occurrenceSequence(),actor.admissionOrdinal(),roots.charge(),clock.prior(),clock.tick(),clock.storage()));
        return new AtomicRun(new R8NativeAtomicLowering.Binding(runtime.context(),roots.atomicGate(),runtime.actor(),runtime.scope(),referenceType,pointeeType,locationScope,width,alignment,order,failureOrder),witness);
    }
}
