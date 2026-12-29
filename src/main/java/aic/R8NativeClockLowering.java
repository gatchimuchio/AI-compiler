package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeGuardLowering.Table;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import static aic.R8NativeGuardLowering.*;

/** Native sparse-clock staging using the adopted ClockRecord and immutable CLOCK_ENTRY slice. */
final class R8NativeClockLowering {
    private static final String CLOCK="ClockRecord",ENTRY="ClockEntryRecord",SLICE="SliceDescriptor",ACTOR_CLOCK="NativeActorClockState";
    record Storage(Reg base,Reg capacity,Reg extent,Reg charge,Reg clockId,Reg sliceId,Reg sliceGeneration,Reg actorClockState,Reg originalClock,Reg eventId,Reg priorEvent){
        Storage{for(Reg reg:List.of(base,capacity,extent,charge,clockId,sliceId,sliceGeneration,actorClockState,originalClock,eventId,priorEvent))Objects.requireNonNull(reg);}
    }
    static final class Prepared {
        private final Storage storage;private final Table entries;private final Reg tick,actorId,actorGeneration;private boolean committed;
        private Prepared(Storage storage,Table entries,Reg tick,Reg actorId,Reg actorGeneration){this.storage=storage;this.entries=entries;this.tick=tick;this.actorId=actorId;this.actorGeneration=actorGeneration;}
        Table entries(){return entries;}Reg clockId(){return storage.clockId();}Reg originalClock(){return storage.originalClock();}Reg eventId(){return storage.eventId();}Reg priorEvent(){return storage.priorEvent();}Reg actorId(){return actorId;}Reg actorGeneration(){return actorGeneration;}
    }
    private R8NativeClockLowering(){}
    @FunctionalInterface interface Sources {void emit(java.util.function.Consumer<Reg> merge);}
    /** Emit under the owned directory gate. The backing and IDs must have been actually reserved by the runtime. */
    static Prepared prepare(R8WordBuilder b,Reg directory,Storage actual,Reg actorId,Reg actorGeneration,Reg nextTick,List<Reg> synchronizationClocks,Label refused){
        return prepare(b,directory,actual,actorId,actorGeneration,nextTick,merge->{for(Reg source:synchronizationClocks)merge.accept(source);},refused);
    }
    static Prepared prepare(R8WordBuilder b,Reg directory,Storage actual,Reg actorId,Reg actorGeneration,Reg nextTick,Sources synchronizationClocks,Label refused){
        int stride=R8NativeSidecars.stride(ENTRY);pointer(b,actual.base(),8,refused);pointer(b,actual.actorClockState(),8,refused);nonzero(b,actual.capacity(),refused);nonzero(b,actual.charge(),refused);
        equal(b,actual.extent(),checkedMultiply(b,actual.capacity(),stride,refused),refused);checkedAdd(b,actual.base(),actual.extent(),refused);
        nonzero(b,actual.clockId(),refused);nonzero(b,actual.sliceId(),refused);nonzero(b,actual.sliceGeneration(),refused);nonzero(b,actual.originalClock(),refused);
        nonzero(b,actorId,refused);nonzero(b,actorGeneration,refused);nonzero(b,nextTick,refused);nonzero(b,actual.eventId(),refused);
        Reg actorState=actual.actorClockState(),ledger=field(b,directory,"MemoryDirectoryPrefix","shared_ledger_ptr");pointer(b,ledger,8,refused);
        for(String name:List.of("runtime_instance","domain_generation"))equal(b,actorField(b,actorState,name),field(b,directory,"MemoryDirectoryPrefix",name),refused);
        for(String name:List.of("run_ledger_identity","ledger_generation","authority_id"))equal(b,actorField(b,actorState,name),field(b,ledger,"LedgerDirectoryPrefix",name),refused);
        equal(b,actorField(b,actorState,"actor_id"),actorId,refused);equal(b,actorField(b,actorState,"actor_generation"),actorGeneration,refused);
        equal(b,actorField(b,actorState,"current_clock"),actual.originalClock(),refused);equal(b,actorField(b,actorState,"last_event"),actual.priorEvent(),refused);nonzero(b,actorField(b,actorState,"charge_id"),refused);
        constant(b,actorField(b,actorState,"state"),R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","LIVE"),refused);
        Reg priorTick=actorField(b,actorState,"last_tick");equal(b,eq(b,priorTick,b.literal(0)),eq(b,actual.priorEvent(),b.literal(0)),refused);equal(b,nextTick,checkedAdd(b,priorTick,b.literal(1),refused),refused);
        disjoint(b,actual.base(),actual.extent(),actorState,b.literal(R8NativeAtomicWitness.stride(ACTOR_CLOCK)),refused);
        Table clocks=table(b,directory,CLOCK,refused),slices=table(b,directory,SLICE,refused);
        disjoint(b,actual.base(),actual.extent(),clocks.base(),clocks.extent(),refused);disjoint(b,actual.base(),actual.extent(),slices.base(),slices.extent(),refused);
        Reg used=b.fresh("staged-clock-entries");b.literal(used,0);Table staged=new Table(actual.base(),actual.base(),used,actual.capacity(),actual.extent(),ENTRY,stride);
        mergeClock(b,directory,clocks,staged,actual.originalClock(),false,refused);
        verifyPriorTick(b,staged,actorId,actorGeneration,priorTick,refused);
        synchronizationClocks.emit(source->mergeClock(b,directory,clocks,staged,source,true,refused));
        mergeEntry(b,staged,actorId,actorGeneration,nextTick,true,refused);
        var sliceRecord=new R8NativeMemoryTransaction.NewRecord(SLICE,Map.of("slice_id",actual.sliceId(),"generation",actual.sliceGeneration(),"element_kind",b.literal(R8NativeSidecars.enumCode("ENUM_SLICE_KIND","CLOCK_ENTRY")),"element_stride",b.literal(stride),"used_count",used,"capacity_count",actual.capacity(),"base",actual.base(),"backing_extent",actual.extent(),"charge_id",actual.charge(),"state",b.literal(R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","LIVE"))));
        var clockRecord=new R8NativeMemoryTransaction.NewRecord(CLOCK,Map.of("clock_id",actual.clockId(),"clock_entries",actual.sliceId(),"entry_count",used,"charge_id",actual.charge()));
        var sliceInsertion=R8NativeMemoryTransaction.prepareInsertion(b,slices,List.of("slice_id"),List.of(sliceRecord),refused);
        var clockInsertion=R8NativeMemoryTransaction.prepareInsertion(b,clocks,List.of("clock_id"),List.of(clockRecord),refused);
        // Private, immutable reserved metadata may be retained before any user-region effect.
        R8NativeMemoryTransaction.applyInsertion(b,sliceInsertion);R8NativeMemoryTransaction.applyInsertion(b,clockInsertion);
        return new Prepared(actual,staged,nextTick,actorId,actorGeneration);
    }
    /** The actor clock becomes current only when the semantic event has actually occurred. */
    static void commit(R8WordBuilder b,Prepared prepared){
        if(prepared.committed)throw invalid("Native clock publication emitted twice");prepared.committed=true;
        Reg state=prepared.storage.actorClockState();actorField(b,state,"current_clock",prepared.clockId());actorField(b,state,"last_event",prepared.eventId());actorField(b,state,"last_tick",prepared.tick);
    }
    /** A later gated boundary may use this event only after its actual actor clock has been published. */
    static void verifyCommitted(R8WordBuilder b,Reg directory,Prepared prepared,Label unknown){
        if(!prepared.committed)throw invalid("Native boundary precedes clock commit emission");
        Reg state=prepared.storage.actorClockState(),ledger=field(b,directory,"MemoryDirectoryPrefix","shared_ledger_ptr");
        pointer(b,state,8,unknown);pointer(b,ledger,8,unknown);
        for(String name:List.of("runtime_instance","domain_generation"))equal(b,actorField(b,state,name),field(b,directory,"MemoryDirectoryPrefix",name),unknown);
        for(String name:List.of("run_ledger_identity","ledger_generation","authority_id"))equal(b,actorField(b,state,name),field(b,ledger,"LedgerDirectoryPrefix",name),unknown);
        equal(b,actorField(b,state,"actor_id"),prepared.actorId(),unknown);equal(b,actorField(b,state,"actor_generation"),prepared.actorGeneration(),unknown);
        equal(b,actorField(b,state,"current_clock"),prepared.clockId(),unknown);equal(b,actorField(b,state,"last_event"),prepared.eventId(),unknown);
        equal(b,actorField(b,state,"last_tick"),prepared.tick,unknown);
        constant(b,actorField(b,state,"state"),R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","LIVE"),unknown);
        Reg clock=lookup(b,table(b,directory,CLOCK,unknown),prepared.clockId(),unknown);
        Table entries=slice(b,directory,field(b,clock,CLOCK,"clock_entries"),"CLOCK_ENTRY",unknown);
        equal(b,entries.used(),field(b,clock,CLOCK,"entry_count"),unknown);
        verifyPriorTick(b,entries,prepared.actorId(),prepared.actorGeneration(),prepared.tick,unknown);
    }
    /** Reobserve a committed earlier event of the same actual actor after a later known event advanced its clock. */
    static void verifyHistoricalCommitted(R8WordBuilder b,Reg directory,Prepared prepared,Label unknown){
        if(!prepared.committed)throw invalid("Native historical boundary precedes clock commit emission");Reg state=prepared.storage.actorClockState(),ledger=field(b,directory,"MemoryDirectoryPrefix","shared_ledger_ptr");pointer(b,state,8,unknown);pointer(b,ledger,8,unknown);
        for(String name:List.of("runtime_instance","domain_generation"))equal(b,actorField(b,state,name),field(b,directory,"MemoryDirectoryPrefix",name),unknown);
        for(String name:List.of("run_ledger_identity","ledger_generation","authority_id"))equal(b,actorField(b,state,name),field(b,ledger,"LedgerDirectoryPrefix",name),unknown);
        equal(b,actorField(b,state,"actor_id"),prepared.actorId(),unknown);equal(b,actorField(b,state,"actor_generation"),prepared.actorGeneration(),unknown);constant(b,actorField(b,state,"state"),R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","LIVE"),unknown);
        Reg currentClock=actorField(b,state,"current_clock"),currentTick=actorField(b,state,"last_tick");atMost(b,prepared.tick,currentTick,unknown);Reg clock=lookup(b,table(b,directory,CLOCK,unknown),prepared.clockId(),unknown);Table entries=slice(b,directory,field(b,clock,CLOCK,"clock_entries"),"CLOCK_ENTRY",unknown);equal(b,entries.used(),field(b,clock,CLOCK,"entry_count"),unknown);verifyPriorTick(b,entries,prepared.actorId(),prepared.actorGeneration(),prepared.tick,unknown);clockBefore(b,directory,prepared.clockId(),currentClock,unknown,unknown);
        Label newer=b.label("historical-actor-clock-advanced");b.branchZero(eq(b,currentTick,prepared.tick),newer);equal(b,currentClock,prepared.clockId(),unknown);equal(b,actorField(b,state,"last_event"),prepared.eventId(),unknown);b.mark(newer);
    }
    private static Reg actorField(R8WordBuilder b,Reg state,String name){return loadWord(b,state,R8NativeAtomicWitness.offset(ACTOR_CLOCK,name));}
    private static void actorField(R8WordBuilder b,Reg state,String name,Reg value){b.storeWord(state,R8NativeAtomicWitness.offset(ACTOR_CLOCK,name),value);}
    private static void disjoint(R8WordBuilder b,Reg base,Reg extent,Reg other,Reg otherExtent,Label refused){
        Reg end=checkedAdd(b,base,extent,refused),otherEnd=checkedAdd(b,other,otherExtent,refused);
        require(b,binary(b,"OR",not(b,ult(b,base,otherEnd)),not(b,ult(b,other,end))),refused);
    }
    private static Reg less(R8WordBuilder b,Reg actor,Reg generation,Reg otherActor,Reg otherGeneration){return binary(b,"OR",ult(b,actor,otherActor),and(b,eq(b,actor,otherActor),ult(b,generation,otherGeneration)));}
    private static void verifyPriorTick(R8WordBuilder b,Table entries,Reg actor,Reg generation,Reg expected,Label refused){
        Reg index=b.fresh("prior-clock-index"),tick=b.fresh("prior-clock-tick");b.literal(index,0);b.literal(tick,0);Label scan=b.label("prior-clock-scan"),next=b.label("prior-clock-next"),done=b.label("prior-clock-found");
        b.mark(scan);b.branchZero(ult(b,index,entries.used()),done);Reg row=row(b,entries,index,refused);
        b.branchZero(and(b,eq(b,field(b,row,ENTRY,"actor_id"),actor),eq(b,field(b,row,ENTRY,"actor_generation"),generation)),next);b.move(tick,field(b,row,ENTRY,"tick"));b.jump(done);
        b.mark(next);b.move(index,add(b,index,b.literal(1)));b.jump(scan);b.mark(done);equal(b,tick,expected,refused);
    }
    private static void mergeClock(R8WordBuilder b,Reg directory,Table clocks,Table staged,Reg clockId,boolean optional,Label refused){
        Label done=b.label("merge-clock-done");if(optional)b.branchZero(clockId,done);else nonzero(b,clockId,refused);
        Reg sourceRecord=lookup(b,clocks,clockId,refused);Table source=slice(b,directory,field(b,sourceRecord,CLOCK,"clock_entries"),"CLOCK_ENTRY",refused);
        equal(b,source.used(),field(b,sourceRecord,CLOCK,"entry_count"),refused);disjoint(b,staged.base(),staged.extent(),source.base(),source.extent(),refused);
        Reg i=b.fresh(),priorActor=b.fresh(),priorGeneration=b.fresh();b.literal(i,0);b.literal(priorActor,0);b.literal(priorGeneration,0);
        Label scan=b.label("merge-clock-source");b.mark(scan);b.branchZero(ult(b,i,source.used()),done);
        Reg entry=row(b,source,i,refused),actor=field(b,entry,ENTRY,"actor_id"),generation=field(b,entry,ENTRY,"actor_generation"),tick=field(b,entry,ENTRY,"tick");
        nonzero(b,actor,refused);nonzero(b,generation,refused);nonzero(b,tick,refused);require(b,less(b,priorActor,priorGeneration,actor,generation),refused);
        mergeEntry(b,staged,actor,generation,tick,false,refused);b.move(priorActor,actor);b.move(priorGeneration,generation);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);
    }
    private static void mergeEntry(R8WordBuilder b,Table staged,Reg actor,Reg generation,Reg tick,boolean advancing,Label refused){
        Reg index=b.fresh("clock-position");b.literal(index,0);Label scan=b.label("clock-entry-scan"),insert=b.label("clock-entry-insert"),same=b.label("clock-entry-match"),done=b.label("clock-entry-done");
        b.mark(scan);b.branchZero(ult(b,index,staged.used()),insert);Reg current=row(b,staged,index,refused),otherActor=field(b,current,ENTRY,"actor_id"),otherGeneration=field(b,current,ENTRY,"actor_generation");
        Label distinct=b.label("clock-entry-distinct");b.branchZero(and(b,eq(b,actor,otherActor),eq(b,generation,otherGeneration)),distinct);b.jump(same);
        b.mark(distinct);b.branchZero(less(b,otherActor,otherGeneration,actor,generation),insert);b.move(index,add(b,index,b.literal(1)));b.jump(scan);
        b.mark(same);Reg currentTick=field(b,current,ENTRY,"tick");
        if(advancing){require(b,ult(b,currentTick,tick),refused);setField(b,current,ENTRY,"tick",tick);}else{
            Label keep=b.label("clock-entry-keep");b.branchZero(ult(b,currentTick,tick),keep);setField(b,current,ENTRY,"tick",tick);b.mark(keep);
        }
        b.jump(done);b.mark(insert);Reg newUsed=checkedAdd(b,staged.used(),b.literal(1),refused);atMost(b,newUsed,staged.capacity(),refused);
        Reg cursor=b.fresh("clock-shift-index");b.move(cursor,staged.used());Label shift=b.label("clock-entry-shift"),write=b.label("clock-entry-write");b.mark(shift);b.branchZero(ult(b,index,cursor),write);
        Reg destination=rowWithinCapacity(b,staged,cursor,refused),source=row(b,staged,sub(b,cursor,b.literal(1)),refused);
        for(String name:List.of("actor_id","actor_generation","tick"))setField(b,destination,ENTRY,name,field(b,source,ENTRY,name));
        b.move(cursor,sub(b,cursor,b.literal(1)));b.jump(shift);b.mark(write);
        Reg target=rowWithinCapacity(b,staged,index,refused);setField(b,target,ENTRY,"actor_id",actor);setField(b,target,ENTRY,"actor_generation",generation);setField(b,target,ENTRY,"tick",tick);b.move(staged.used(),newUsed);b.mark(done);
    }
}
