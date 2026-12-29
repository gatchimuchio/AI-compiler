package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeArenaAllocator.IdentityRange;
import aic.R8NativeArenaAllocator.MetadataBacking;
import aic.R8NativeArenaAllocator.Runtime;
import aic.R8NativeGuardLowering.Reference;
import aic.R8NativeGuardLowering.Table;
import java.util.List;
import java.util.Objects;
import static aic.R8NativeGuardLowering.*;

/** DP08/11 ordinary interval and immutable reader-set construction into word MIR. */
final class R8NativeRaceLowering {
    private static final String INTERVAL="RaceIntervalRecord",SLICE="SliceDescriptor",READER="ReadClockEntry";
    private static final int INTERVAL_BYTES=72,SLICE_BYTES=80,READER_BYTES=32;
    /** Actual privately admitted precharged transaction scratch. Capacity can grow through the runtime provider. */
    record Region(Reg base,Reg capacity,Reg extent,Reg chargeId){
        Region{Objects.requireNonNull(base);Objects.requireNonNull(capacity);Objects.requireNonNull(extent);Objects.requireNonNull(chargeId);}
    }
    record Staging(Region intervals,Region slices){Staging{Objects.requireNonNull(intervals);Objects.requireNonNull(slices);}}
    /** Exact retirement population in protected scratch, retained with occurrence before physical release. */
    record Retirements(Reg base,Reg count){
        R8NativeArenaAllocator.SliceRetirement receipt(R8WordBuilder b,Reg index,Label invalid){
            require(b,ult(b,index,count),invalid);Reg row=address(b,base,index,SLICE_BYTES);
            return new R8NativeArenaAllocator.SliceRetirement(loadWord(b,row,0),loadWord(b,row,8),loadWord(b,row,16),loadWord(b,row,24));
        }
    }
    static final class Prepared {
        final Table intervals,slices;final Region intervalStage,sliceStage;final Reg intervalUsed,sliceUsed,finalSliceUsed;
        final MetadataBacking backing;final Retirements retirements;boolean committed;
        Prepared(Table intervals,Table slices,Region intervalStage,Region sliceStage,Reg intervalUsed,Reg sliceUsed,Reg finalSliceUsed,MetadataBacking backing,Retirements retirements){
            this.intervals=intervals;this.slices=slices;this.intervalStage=intervalStage;this.sliceStage=sliceStage;
            this.intervalUsed=intervalUsed;this.sliceUsed=sliceUsed;this.finalSliceUsed=finalSliceUsed;this.backing=backing;this.retirements=retirements;
        }
        Retirements retirements(){return retirements;}
        Region remainingSliceScratch(R8WordBuilder b,Label invalid){
            Reg consumed=checkedAdd(b,sliceUsed,retirements.count(),invalid),offset=checkedMultiply(b,consumed,SLICE_BYTES,invalid);
            Reg extent=checkedSubtract(b,sliceStage.extent(),offset,invalid),base=checkedAdd(b,sliceStage.base(),offset,invalid);
            return new Region(base,binary(b,"LSHR",extent,b.literal(3)),extent,sliceStage.chargeId());
        }
    }
    private record Build(Reg directory,Table intervals,Table slices,Staging staging,IdentityRange identities,Reference reference,
                         Reg actor,Reg actorGeneration,Reg clock,Reg event,Reg intervalUsed,Reg sliceUsed,Reg backingBytes,
                         Reg emptyReaders,boolean write,Label unavailable,Label invalid){}
    private R8NativeRaceLowering(){}

    static IdentityRange reserve(R8WordBuilder b,Runtime runtime,Staging staging,Label invalid){
        return reserve(b,runtime,staging,0,invalid);
    }
    static IdentityRange reserve(R8WordBuilder b,Runtime runtime,Staging staging,long additional,Label invalid){
        Reg count=checkedAdd(b,checkedAdd(b,staging.intervals().capacity(),staging.slices().capacity(),invalid),b.literal(Math.addExact(1,additional)),invalid);
        return R8NativeArenaAllocator.reserveIdentityRange(b,runtime,count,invalid);
    }
    /** One new cell per actually reserved PATH_STEP slice, plus the ordinary race/slice population and interval identity. */
    static IdentityRange reserveAggregate(R8WordBuilder b,Runtime runtime,Staging staging,Label invalid){
        Reg count=checkedAdd(b,checkedAdd(b,staging.intervals().capacity(),checkedMultiply(b,staging.slices().capacity(),2,invalid),invalid),b.literal(1),invalid);
        return R8NativeArenaAllocator.reserveIdentityRange(b,runtime,count,invalid);
    }
    static IdentityRange reserveLanes(R8WordBuilder b,Runtime runtime,Staging staging,int lanes,Label invalid){
        if(lanes<=0)throw invalid("Actual adopted vector lane population required");
        Reg count=checkedAdd(b,checkedAdd(b,checkedMultiply(b,staging.intervals().capacity(),lanes,invalid),staging.slices().capacity(),invalid),b.literal(1),invalid);
        return R8NativeArenaAllocator.reserveIdentityRange(b,runtime,count,invalid);
    }
    private static void region(R8WordBuilder b,Region region,int stride,Label invalid){
        equal(b,checkedMultiply(b,region.capacity(),stride,invalid),region.extent(),invalid);
        Label empty=b.label("race-stage-empty"),ready=b.label("race-stage-region");b.branchZero(region.capacity(),empty);
        pointer(b,region.base(),8,invalid);nonzero(b,region.chargeId(),invalid);checkedAdd(b,region.base(),region.extent(),invalid);b.jump(ready);
        b.mark(empty);constant(b,region.base(),0,invalid);constant(b,region.chargeId(),0,invalid);b.mark(ready);
    }
    private static void disjoint(R8WordBuilder b,Reg a,Reg bytes,Reg c,Reg otherBytes,Label invalid){
        Reg aEnd=checkedAdd(b,a,bytes,invalid),cEnd=checkedAdd(b,c,otherBytes,invalid);
        Reg both=and(b,not(b,eq(b,bytes,b.literal(0))),not(b,eq(b,otherBytes,b.literal(0))));
        constant(b,and(b,both,and(b,ult(b,a,cEnd),ult(b,c,aEnd))),0,invalid);
    }
    private static Reg address(R8WordBuilder b,Reg base,Reg index,int stride){return add(b,base,binary(b,"MULLO",index,b.literal(stride)));}
    private static Reg minimum(R8WordBuilder b,Reg a,Reg c){Reg r=b.fresh();b.move(r,c);Label done=b.label("race-min");b.branchZero(ult(b,a,c),done);b.move(r,a);b.mark(done);return r;}
    private static Reg maximum(R8WordBuilder b,Reg a,Reg c){Reg r=b.fresh();b.move(r,a);Label done=b.label("race-max");b.branchZero(ult(b,a,c),done);b.move(r,c);b.mark(done);return r;}
    private static Reg pairLess(R8WordBuilder b,Reg a,Reg ag,Reg c,Reg cg){return binary(b,"OR",ult(b,a,c),and(b,eq(b,a,c),ult(b,ag,cg)));}
    private static void advance(R8WordBuilder b,Reg value){b.move(value,add(b,value,b.literal(1)));}
    private static void copy(R8WordBuilder b,Reg dst,Reg src,int bytes){for(int i=0;i<bytes;i+=8)b.storeWord(dst,i,loadWord(b,src,i));}

    /** Actual immutable interval transformation. Caller holds the directory gate and has completed race checks. */
    static Prepared prepare(R8WordBuilder b,Runtime runtime,Reg directory,Reference reference,Reg length,Reg dataAddress,
                            Reg actorGeneration,Reg clock,Reg event,Reg observation,boolean write,Staging staging,IdentityRange ids,Label unavailable,Label invalid){
        return prepare(b,runtime,directory,reference,length,List.of(dataAddress),actorGeneration,clock,event,observation,write,staging,ids,unavailable,invalid);
    }
    static Prepared prepare(R8WordBuilder b,Runtime runtime,Reg directory,Reference reference,Reg length,List<Reg> dataAddresses,
                            Reg actorGeneration,Reg clock,Reg event,Reg observation,boolean write,Staging staging,IdentityRange ids,Label unavailable,Label invalid){
        Build state=stageSingle(b,runtime,directory,reference,length,dataAddresses,actorGeneration,clock,event,observation,write,staging,ids,unavailable,invalid);
        return finish(b,runtime,state,staging,dataAddresses,length,observation);
    }
    private static Build stageSingle(R8WordBuilder b,Runtime runtime,Reg directory,Reference reference,Reg length,List<Reg> dataAddresses,
                                     Reg actorGeneration,Reg clock,Reg event,Reg observation,boolean write,Staging staging,IdentityRange ids,Label unavailable,Label invalid){
        return stageSingle(b,runtime,directory,reference,length,dataAddresses,actorGeneration,clock,event,observation,write,staging,ids,true,unavailable,invalid);
    }
    private static Build stageSingle(R8WordBuilder b,Runtime runtime,Reg directory,Reference reference,Reg length,List<Reg> dataAddresses,
                                     Reg actorGeneration,Reg clock,Reg event,Reg observation,boolean write,Staging staging,IdentityRange ids,boolean memoryEvent,Label unavailable,Label invalid){
        if(memoryEvent){nonzero(b,length,invalid);nonzero(b,event,invalid);nonzero(b,clock,invalid);}else{constant(b,length,0,invalid);constant(b,event,0,invalid);constant(b,clock,0,invalid);}nonzero(b,runtime.actor(),invalid);nonzero(b,actorGeneration,invalid);
        nonzero(b,observation,invalid);
        region(b,staging.intervals(),INTERVAL_BYTES,invalid);region(b,staging.slices(),SLICE_BYTES,invalid);
        Table intervals=table(b,directory,INTERVAL,invalid),slices=table(b,directory,SLICE,invalid);
        disjoint(b,staging.intervals().base(),staging.intervals().extent(),staging.slices().base(),staging.slices().extent(),invalid);
        for(Region stage:List.of(staging.intervals(),staging.slices())){
            disjoint(b,stage.base(),stage.extent(),intervals.base(),intervals.extent(),invalid);
            disjoint(b,stage.base(),stage.extent(),slices.base(),slices.extent(),invalid);
            for(Reg dataAddress:dataAddresses)disjoint(b,stage.base(),stage.extent(),dataAddress,length,invalid);
        }
        Reg used=b.fresh(),newSlices=b.fresh(),bytes=b.fresh(),emptyReaders=b.fresh();
        for(Reg r:List.of(used,newSlices,bytes,emptyReaders))b.literal(r,0);
        Build state=new Build(directory,intervals,slices,staging,ids,reference,runtime.actor(),actorGeneration,clock,event,used,newSlices,bytes,emptyReaders,write,unavailable,invalid);
        transform(b,state,intervals,length,true);
        return state;
    }
    record ImmutableRead(Prepared race,R8NativeArenaAllocator.ImmutablePlan result){}
    record AggregateStore(Prepared race,R8NativeAggregateMemory.Publication result){}
    /** Stage one actual arena interval and one sorted slice merge for all protected logical carriers and the memory occurrence. */
    static AggregateStore prepareAggregateStore(R8WordBuilder b,Runtime runtime,Reg directory,Reference reference,Reg length,Reg dataAddress,
                                                 Reg actorGeneration,Reg clock,Reg event,Reg observation,Staging staging,IdentityRange ids,
                                                 boolean memoryEvent,R8NativeAggregateMemory.Values values,Label unavailable,Label invalid){
        Build state=stageSingle(b,runtime,directory,reference,length,List.of(dataAddress),actorGeneration,clock,event,observation,true,staging,ids,memoryEvent,unavailable,invalid);
        Reg newSlices=checkedAdd(b,state.sliceUsed(),checkedAdd(b,values.count(),b.literal(1),invalid),invalid);atMost(b,newSlices,staging.slices().capacity(),unavailable);atMost(b,checkedAdd(b,state.slices().used(),newSlices,invalid),state.slices().capacity(),unavailable);
        Reg total=checkedAdd(b,state.backingBytes(),values.backingBytes(),invalid);MetadataBacking backing=selectBacking(b,runtime,state,staging,List.of(dataAddress),length,total);
        materializeReaders(b,state,backing);Reg start=checkedAdd(b,backing.address(),state.backingBytes(),invalid);
        var publication=R8NativeAggregateMemory.materialize(b,runtime,directory,values,ids,start,backing.charge(),(id,element,count,base,extent,charge)->{
            require(b,ult(b,state.sliceUsed(),staging.slices().capacity()),unavailable);Reg row=address(b,staging.slices().base(),state.sliceUsed(),SLICE_BYTES);
            Reg[] words={id,b.literal(1),b.literal(R8NativeSidecars.enumCode("ENUM_SLICE_KIND",element)),b.literal(R8NativeSidecars.sliceStride(element)),count,count,base,extent,charge,b.literal(R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","LIVE"))};
            for(int i=0;i<words.length;i++)b.storeWord(row,i*8L,words[i]);advance(b,state.sliceUsed());
        },unavailable,invalid);
        return new AggregateStore(finalizePrepared(b,state,observation,backing,publication),publication);
    }
    /** Both the result storage and immutable ordinary read sets consume one actual arena free interval and one slice merge. */
    static ImmutableRead prepareImmutableRead(R8WordBuilder b,Runtime runtime,Reg directory,Reference source,Reg length,Reg sourceAddress,Reg resultType,
                                             Reg actorGeneration,Reg clock,Reg event,Reg observation,Staging staging,IdentityRange ids,
                                             Label unavailable,Label overflow,Label invalid){
        Build state=stageSingle(b,runtime,directory,source,length,List.of(sourceAddress),actorGeneration,clock,event,observation,false,staging,ids,unavailable,invalid);
        R8NativeImmutableLowering.Body body=new R8NativeImmutableLowering.Body("load.bytes",length,List.of(new R8NativeImmutableLowering.Span(sourceAddress,length)),null,null,List.of(),false);
        var geometry=R8NativeArenaAllocator.immutableGeometry(b,body,overflow);
        Reg bytes=checkedAdd(b,state.backingBytes(),geometry.total(),overflow);
        MetadataBacking backing=selectBacking(b,runtime,state,staging,List.of(sourceAddress),length,bytes);
        // Materialize reader sets from their original snapshots while the result tail is still private.
        materializeReaders(b,state,backing);
        Reg resultAddress=checkedAdd(b,backing.address(),state.backingBytes(),invalid);
        var result=R8NativeArenaAllocator.prepareImmutableLocked(b,runtime,directory,body,resultType,"bytes",ids,geometry,resultAddress,backing.arenaId(),backing.charge(),unavailable,invalid);
        for(var descriptor:result.slices()){
            require(b,ult(b,state.sliceUsed(),staging.slices().capacity()),unavailable);
            Reg dst=address(b,staging.slices().base(),state.sliceUsed(),SLICE_BYTES);
            for(var field:R8NativeSidecars.geometry(SLICE).fields())setField(b,dst,SLICE,field.name(),descriptor.fields().get(field.name()));
            advance(b,state.sliceUsed());
        }
        return new ImmutableRead(finalizePrepared(b,state,observation,backing),result);
    }
    /** One original copy/move event: source READ and destination WRITE are checked against the same prior clock population.
     * For overlapping copies the destination write supersedes the own read there; source-only residual retains read evidence. */
    static Prepared prepareCopy(R8WordBuilder b,Runtime runtime,Reg directory,Reference src,Reg srcAddress,Reference dst,Reg dstAddress,Reg length,
                                Reg actorGeneration,Reg clock,Reg event,Reg observation,Staging staging,IdentityRange ids,Label unavailable,Label invalid){
        nonzero(b,length,invalid);nonzero(b,event,invalid);nonzero(b,clock,invalid);nonzero(b,runtime.actor(),invalid);nonzero(b,actorGeneration,invalid);nonzero(b,observation,invalid);
        region(b,staging.intervals(),INTERVAL_BYTES,invalid);region(b,staging.slices(),SLICE_BYTES,invalid);
        Table intervals=table(b,directory,INTERVAL,invalid),slices=table(b,directory,SLICE,invalid);
        disjoint(b,staging.intervals().base(),staging.intervals().extent(),staging.slices().base(),staging.slices().extent(),invalid);
        for(Region stage:List.of(staging.intervals(),staging.slices())){
            disjoint(b,stage.base(),stage.extent(),intervals.base(),intervals.extent(),invalid);disjoint(b,stage.base(),stage.extent(),slices.base(),slices.extent(),invalid);
            disjoint(b,stage.base(),stage.extent(),srcAddress,length,invalid);disjoint(b,stage.base(),stage.extent(),dstAddress,length,invalid);
        }
        Reg srcEnd=checkedAdd(b,src.offset(),length,invalid),dstEnd=checkedAdd(b,dst.offset(),length,invalid),residualStart=b.fresh(),residualLength=b.fresh();
        b.move(residualStart,src.offset());b.move(residualLength,length);
        Label residualReady=b.label("copy-race-residual-ready"),rightResidual=b.label("copy-race-right-residual");
        b.branchZero(and(b,eq(b,src.allocationId(),dst.allocationId()),eq(b,src.generation(),dst.generation())),residualReady);
        b.branchZero(and(b,ult(b,src.offset(),dstEnd),ult(b,dst.offset(),srcEnd)),residualReady);
        b.branchZero(ult(b,src.offset(),dst.offset()),rightResidual);b.move(residualLength,sub(b,dst.offset(),src.offset()));b.jump(residualReady);
        b.mark(rightResidual);b.move(residualStart,dstEnd);b.move(residualLength,sub(b,srcEnd,dstEnd));b.mark(residualReady);
        Reference residual=new Reference(src.descriptor(),src.allocation(),src.payload(),src.allocationId(),src.generation(),residualStart,src.lower(),src.upper(),src.rights(),src.leaseId(),src.life());
        Reg firstUsed=b.fresh(),secondUsed=b.fresh(),newSlices=b.fresh(),bytes=b.fresh(),emptyReaders=b.fresh();
        for(Reg r:List.of(firstUsed,secondUsed,newSlices,bytes,emptyReaders))b.literal(r,0);
        Build read=new Build(directory,intervals,slices,staging,ids,residual,runtime.actor(),actorGeneration,clock,event,firstUsed,newSlices,bytes,emptyReaders,false,unavailable,invalid);
        transform(b,read,intervals,residualLength,true);
        Reg firstBytes=checkedMultiply(b,firstUsed,INTERVAL_BYTES,invalid),remaining=checkedSubtract(b,staging.intervals().capacity(),firstUsed,invalid);
        Region second=new Region(checkedAdd(b,staging.intervals().base(),firstBytes,invalid),remaining,checkedSubtract(b,staging.intervals().extent(),firstBytes,invalid),staging.intervals().chargeId());
        Staging tail=new Staging(second,staging.slices());Table intermediate=new Table(intervals.descriptor(),staging.intervals().base(),firstUsed,firstUsed,firstBytes,INTERVAL,INTERVAL_BYTES);
        Build write=new Build(directory,intervals,slices,tail,ids,dst,runtime.actor(),actorGeneration,clock,event,secondUsed,newSlices,bytes,emptyReaders,true,unavailable,invalid);
        transform(b,write,intermediate,length,false);
        return finish(b,runtime,write,staging,List.of(srcAddress,dstAddress),length,observation);
    }
    private static void transform(R8WordBuilder b,Build state,Table input,Reg length,boolean validateReaders){
        Reference reference=state.reference();Reg directory=state.directory();Label invalid=state.invalid();
        Reg i=b.fresh(),cursor=b.fresh(),end=checkedAdd(b,reference.offset(),length,invalid),previousAllocation=b.fresh(),previousGeneration=b.fresh(),previousUpper=b.fresh();
        b.literal(i,0);b.move(cursor,reference.offset());for(Reg r:List.of(previousAllocation,previousGeneration,previousUpper))b.literal(r,0);
        Label scan=b.label("race-transform"),finish=b.label("race-transform-end"),unchanged=b.label("race-unchanged"),later=b.label("race-later"),next=b.label("race-next"),sameAllocation=b.label("race-same-allocation");
        b.mark(scan);b.branchZero(ult(b,i,input.used()),finish);
        Reg old=row(b,input,i,invalid),allocation=field(b,old,INTERVAL,"allocation_id"),generation=field(b,old,INTERVAL,"generation");
        Reg lower=field(b,old,INTERVAL,"lower"),upper=field(b,old,INTERVAL,"upper"),oldRead=field(b,old,INTERVAL,"ordinary_reads");
        nonzero(b,field(b,old,INTERVAL,"race_interval_id"),invalid);nonzero(b,allocation,invalid);nonzero(b,generation,invalid);require(b,ult(b,lower,upper),invalid);
        Label first=b.label("race-first"),ordered=b.label("race-ordered"),samePrevious=b.label("race-previous-same");
        b.branchZero(i,first);b.branchZero(pairLess(b,previousAllocation,previousGeneration,allocation,generation),samePrevious);b.jump(ordered);
        b.mark(samePrevious);equal(b,allocation,previousAllocation,invalid);equal(b,generation,previousGeneration,invalid);atMost(b,previousUpper,lower,invalid);b.jump(ordered);
        b.mark(first);b.mark(ordered);b.move(previousAllocation,allocation);b.move(previousGeneration,generation);b.move(previousUpper,upper);
        // All old reader slices are retained and live until publication; validate even untouched intervals.
        if(validateReaders)slice(b,directory,oldRead,"READ_CLOCK_ENTRY",invalid);else nonzero(b,oldRead,invalid);
        Reg writer=field(b,old,INTERVAL,"last_write_clock"),writerEvent=field(b,old,INTERVAL,"last_write_event");
        equal(b,eq(b,writer,b.literal(0)),eq(b,writerEvent,b.literal(0)),invalid);
        b.branchZero(length,unchanged);
        b.branchZero(pairLess(b,allocation,generation,reference.allocationId(),reference.generation()),sameAllocation);b.jump(unchanged);
        b.mark(sameAllocation);b.branchZero(not(b,pairLess(b,reference.allocationId(),reference.generation(),allocation,generation)),later);
        b.branchZero(ult(b,reference.offset(),upper),unchanged);b.branchZero(ult(b,lower,end),later);
        Reg overlapLower=maximum(b,lower,reference.offset()),overlapUpper=minimum(b,upper,end);
        // Prefix preserves existing writer/read set. Interior gap has no previous events.
        Label prefixDone=b.label("race-prefix-done"),gapDone=b.label("race-gap-done"),suffixDone=b.label("race-suffix-done");
        b.branchZero(ult(b,lower,overlapLower),prefixDone);append(b,state,lower,overlapLower,writer,writerEvent,oldRead);b.mark(prefixDone);
        b.branchZero(ult(b,cursor,overlapLower),gapDone);changed(b,state,cursor,overlapLower,b.literal(0),b.literal(0),b.literal(0));b.mark(gapDone);
        changed(b,state,overlapLower,overlapUpper,writer,writerEvent,oldRead);b.move(cursor,overlapUpper);
        b.branchZero(ult(b,overlapUpper,upper),suffixDone);append(b,state,overlapUpper,upper,writer,writerEvent,oldRead);b.mark(suffixDone);b.jump(next);
        b.mark(later);Label noTail=b.label("race-no-tail");b.branchZero(ult(b,cursor,end),noTail);changed(b,state,cursor,end,b.literal(0),b.literal(0),b.literal(0));b.move(cursor,end);b.mark(noTail);
        b.mark(unchanged);Reg dst=intervalSlot(b,state);copy(b,dst,old,INTERVAL_BYTES);b.jump(next);
        b.mark(next);advance(b,i);b.jump(scan);
        b.mark(finish);Label allCovered=b.label("race-all-covered");b.branchZero(ult(b,cursor,end),allCovered);changed(b,state,cursor,end,b.literal(0),b.literal(0),b.literal(0));b.mark(allCovered);
    }
    record LaneRange(Reg active,Reference reference,Reg address,Reg length){}
    /** Compose all selected, disjoint vector lane updates in private ping-pong scratch before any user-byte effect. */
    static Prepared prepareLanes(R8WordBuilder b,Runtime runtime,Reg directory,List<LaneRange> lanes,Reg actorGeneration,Reg clock,Reg event,Reg observation,
                                 boolean write,Staging staging,IdentityRange ids,Label unavailable,Label invalid){
        if(lanes.isEmpty())throw invalid("Exact vector lane range population required");
        for(Reg r:List.of(runtime.actor(),actorGeneration,clock,event,observation))nonzero(b,r,invalid);
        region(b,staging.intervals(),INTERVAL_BYTES,invalid);region(b,staging.slices(),SLICE_BYTES,invalid);
        Table intervals=table(b,directory,INTERVAL,invalid),slices=table(b,directory,SLICE,invalid);
        disjoint(b,staging.intervals().base(),staging.intervals().extent(),staging.slices().base(),staging.slices().extent(),invalid);
        for(Region stage:List.of(staging.intervals(),staging.slices())){
            disjoint(b,stage.base(),stage.extent(),intervals.base(),intervals.extent(),invalid);disjoint(b,stage.base(),stage.extent(),slices.base(),slices.extent(),invalid);
            for(LaneRange lane:lanes){Label skip=b.label("lane-stage-disjoint-inactive");b.branchZero(lane.active(),skip);disjoint(b,stage.base(),stage.extent(),lane.address(),lane.length(),invalid);b.mark(skip);}
        }
        Reg scan=b.fresh();b.literal(scan,0);Label loop=b.label("lane-old-readers"),validated=b.label("lane-old-readers-ready");
        b.mark(loop);b.branchZero(ult(b,scan,intervals.used()),validated);Reg old=row(b,intervals,scan,invalid);slice(b,directory,field(b,old,INTERVAL,"ordinary_reads"),"READ_CLOCK_ENTRY",invalid);advance(b,scan);b.jump(loop);b.mark(validated);
        Reg firstCap=binary(b,"LSHR",staging.intervals().capacity(),b.literal(1)),firstBytes=checkedMultiply(b,firstCap,INTERVAL_BYTES,invalid);
        Region first=new Region(staging.intervals().base(),firstCap,firstBytes,staging.intervals().chargeId()),second=new Region(checkedAdd(b,first.base(),firstBytes,invalid),
                checkedSubtract(b,staging.intervals().capacity(),firstCap,invalid),checkedSubtract(b,staging.intervals().extent(),firstBytes,invalid),staging.intervals().chargeId());
        Reg currentBase=b.fresh(),currentUsed=b.fresh(),currentCap=b.fresh(),currentExtent=b.fresh(),selector=b.fresh(),selected=b.fresh(),newSlices=b.fresh(),bytes=b.fresh(),emptyReaders=b.fresh();
        b.move(currentBase,intervals.base());b.move(currentUsed,intervals.used());b.move(currentCap,intervals.capacity());b.move(currentExtent,intervals.extent());
        for(Reg r:List.of(selector,selected,newSlices,bytes,emptyReaders))b.literal(r,0);
        for(LaneRange lane:lanes){
            Label skip=b.label("lane-race-inactive"),chooseSecond=b.label("lane-stage-second"),chosen=b.label("lane-stage-selected");b.branchZero(lane.active(),skip);
            Reg base=b.fresh(),capacity=b.fresh(),extent=b.fresh(),used=b.fresh();b.literal(used,0);
            b.branchZero(not(b,selector),chooseSecond);b.move(base,first.base());b.move(capacity,first.capacity());b.move(extent,first.extent());b.jump(chosen);
            b.mark(chooseSecond);b.move(base,second.base());b.move(capacity,second.capacity());b.move(extent,second.extent());b.mark(chosen);
            Region target=new Region(base,capacity,extent,staging.intervals().chargeId());
            Table input=new Table(intervals.descriptor(),currentBase,currentUsed,currentCap,currentExtent,INTERVAL,INTERVAL_BYTES);
            Build state=new Build(directory,intervals,slices,new Staging(target,staging.slices()),ids,lane.reference(),runtime.actor(),actorGeneration,clock,event,used,newSlices,bytes,emptyReaders,write,unavailable,invalid);
            transform(b,state,input,lane.length(),false);
            b.move(currentBase,base);b.move(currentUsed,used);b.move(currentCap,capacity);b.move(currentExtent,extent);
            b.move(selector,binary(b,"XOR",selector,b.literal(1)));b.literal(selected,1);b.mark(skip);
        }
        nonzero(b,selected,invalid);
        Region result=new Region(currentBase,currentCap,currentExtent,staging.intervals().chargeId());
        Build state=new Build(directory,intervals,slices,new Staging(result,staging.slices()),ids,lanes.get(0).reference(),runtime.actor(),actorGeneration,clock,event,currentUsed,newSlices,bytes,emptyReaders,write,unavailable,invalid);
        MetadataBacking backing=selectBacking(b,runtime,state,staging,List.of(),b.literal(0),bytes);
        for(LaneRange lane:lanes){Label skip=b.label("lane-backing-disjoint-inactive");b.branchZero(lane.active(),skip);disjoint(b,backing.address(),backing.bytes(),lane.address(),lane.length(),invalid);b.mark(skip);}
        materializeReaders(b,state,backing);return finalizePrepared(b,state,observation,backing);
    }
    private static Prepared finish(R8WordBuilder b,Runtime runtime,Build state,Staging fullStaging,List<Reg> dataAddresses,Reg length,Reg observation){
        MetadataBacking backing=selectBacking(b,runtime,state,fullStaging,dataAddresses,length,state.backingBytes());
        materializeReaders(b,state,backing);
        return finalizePrepared(b,state,observation,backing);
    }
    private static MetadataBacking selectBacking(R8WordBuilder b,Runtime runtime,Build state,Staging fullStaging,List<Reg> dataAddresses,Reg length,Reg bytes){
        Table intervals=state.intervals(),slices=state.slices();Label invalid=state.invalid(),unavailable=state.unavailable();
        atMost(b,state.intervalUsed(),intervals.capacity(),unavailable);
        atMost(b,checkedAdd(b,slices.used(),state.sliceUsed(),invalid),slices.capacity(),unavailable);
        MetadataBacking backing=R8NativeArenaAllocator.prepareMetadataBacking(b,runtime,state.directory(),bytes,state.identities().next(b,invalid),unavailable,invalid);
        for(Region stage:List.of(fullStaging.intervals(),fullStaging.slices()))
            disjoint(b,backing.address(),backing.bytes(),stage.base(),stage.extent(),invalid);
        for(Reg dataAddress:dataAddresses)disjoint(b,backing.address(),backing.bytes(),dataAddress,length,invalid);
        disjoint(b,backing.address(),backing.bytes(),intervals.base(),intervals.extent(),invalid);
        disjoint(b,backing.address(),backing.bytes(),slices.base(),slices.extent(),invalid);
        return backing;
    }
    private static Prepared finalizePrepared(R8WordBuilder b,Build state,Reg observation,MetadataBacking backing){
        return finalizePrepared(b,state,observation,backing,null);
    }
    private static Prepared finalizePrepared(R8WordBuilder b,Build state,Reg observation,MetadataBacking backing,R8NativeAggregateMemory.Publication aggregate){
        Table intervals=state.intervals(),slices=state.slices();Label invalid=state.invalid(),unavailable=state.unavailable();
        Reg finalSlices=checkedAdd(b,slices.used(),state.sliceUsed(),invalid);atMost(b,finalSlices,slices.capacity(),unavailable);
        // New slice IDs must not collide with retained IDs, even if a concurrently admitted actor reserved earlier IDs.
        validateSliceMerge(b,state);
        Retirements retirements=prepareRetirements(b,state,observation);
        if(aggregate!=null){
            Label alreadyOwned=b.label("aggregate-prior-index-owned-backing");b.branchZero(eq(b,aggregate.retirement(),b.literal(R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","RELEASE_PENDING"))),alreadyOwned);
            Reg slot=checkedAdd(b,state.sliceUsed(),retirements.count(),invalid);require(b,ult(b,slot,state.staging().slices().capacity()),unavailable);Reg out=address(b,retirements.base(),retirements.count(),SLICE_BYTES),old=aggregate.values().ids().descriptor();
            Reg[] words={field(b,old,SLICE,"slice_id"),field(b,old,SLICE,"generation"),observation,field(b,old,SLICE,"charge_id"),old,aggregate.retirement()};
            for(int i=0;i<words.length;i++)b.storeWord(out,i*8L,words[i]);advance(b,retirements.count());b.mark(alreadyOwned);
        }
        return new Prepared(intervals,slices,state.staging().intervals(),state.staging().slices(),state.intervalUsed(),state.sliceUsed(),finalSlices,backing,retirements);
    }
    private static Reg intervalSlot(R8WordBuilder b,Build state){
        require(b,ult(b,state.intervalUsed(),state.staging().intervals().capacity()),state.unavailable());
        Reg dst=address(b,state.staging().intervals().base(),state.intervalUsed(),INTERVAL_BYTES);advance(b,state.intervalUsed());return dst;
    }
    private static void append(R8WordBuilder b,Build s,Reg lo,Reg hi,Reg writer,Reg writerEvent,Reg readers){
        Reg dst=intervalSlot(b,s);nonzero(b,readers,s.invalid());require(b,ult(b,lo,hi),s.invalid());
        Reg[] words={s.identities().next(b,s.invalid()),s.reference().allocationId(),s.reference().generation(),lo,hi,writer,writerEvent,readers,field(b,s.intervals().descriptor(),"TableDescriptor","charge_id")};
        for(int i=0;i<words.length;i++)b.storeWord(dst,i*8L,words[i]);
    }
    private static void changed(R8WordBuilder b,Build s,Reg lo,Reg hi,Reg writer,Reg writerEvent,Reg readers){
        Reg replacement=readerPlan(b,s,readers);
        append(b,s,lo,hi,s.write()?s.clock():writer,s.write()?s.event():writerEvent,replacement);
    }
    /** Scratch SliceDescriptor contains source slice ID in generation slot and backing offset in base until materialization. */
    private static Reg readerPlan(R8WordBuilder b,Build s,Reg source){
        Reg result=b.fresh();Label create=b.label("reader-plan-create"),done=b.label("reader-plan-done");
        if(s.write()){b.branchZero(s.emptyReaders(),create);b.move(result,s.emptyReaders());b.jump(done);b.mark(create);}
        require(b,ult(b,s.sliceUsed(),s.staging().slices().capacity()),s.unavailable());
        Reg dst=address(b,s.staging().slices().base(),s.sliceUsed(),SLICE_BYTES);advance(b,s.sliceUsed());
        Reg count=b.fresh();b.literal(count,0);
        if(!s.write()){
            Label gap=b.label("reader-plan-gap"),ready=b.label("reader-plan-counted");b.branchZero(source,gap);
            Table old=slice(b,s.directory(),source,"READ_CLOCK_ENTRY",s.invalid());b.move(count,old.used());
            Reg i=b.fresh(),prior=b.fresh(),priorGeneration=b.fresh(),found=b.fresh();for(Reg r:List.of(i,prior,priorGeneration,found))b.literal(r,0);
            Label scan=b.label("reader-plan-count"),finish=b.label("reader-plan-count-end"),next=b.label("reader-plan-count-next"),first=b.label("reader-plan-first");
            b.mark(scan);b.branchZero(ult(b,i,old.used()),finish);Reg entry=row(b,old,i,s.invalid());
            Reg actor=field(b,entry,READER,"actor_id"),generation=field(b,entry,READER,"actor_generation");
            nonzero(b,actor,s.invalid());nonzero(b,generation,s.invalid());nonzero(b,field(b,entry,READER,"observed_clock"),s.invalid());nonzero(b,field(b,entry,READER,"event_id"),s.invalid());
            b.branchZero(i,first);require(b,pairLess(b,prior,priorGeneration,actor,generation),s.invalid());b.mark(first);
            b.move(prior,actor);b.move(priorGeneration,generation);
            b.branchZero(and(b,eq(b,actor,s.actor()),eq(b,generation,s.actorGeneration())),next);b.literal(found,1);b.mark(next);advance(b,i);b.jump(scan);
            b.mark(finish);b.move(count,checkedAdd(b,count,not(b,found),s.invalid()));b.jump(ready);
            b.mark(gap);b.literal(count,1);b.mark(ready);
        }
        Reg id=s.identities().next(b,s.invalid());b.move(result,id);Reg extent=checkedMultiply(b,count,READER_BYTES,s.invalid());
        Reg[] words={id,s.write()?b.literal(0):source,b.literal(R8NativeSidecars.enumCode("ENUM_SLICE_KIND","READ_CLOCK_ENTRY")),b.literal(READER_BYTES),count,count,s.backingBytes(),extent,b.literal(0),b.literal(0)};
        for(int i=0;i<words.length;i++)b.storeWord(dst,i*8L,words[i]);
        b.move(s.backingBytes(),checkedAdd(b,s.backingBytes(),extent,s.invalid()));
        if(s.write()){b.move(s.emptyReaders(),id);b.mark(done);}return result;
    }
    private static void materializeReaders(R8WordBuilder b,Build s,MetadataBacking backing){
        Reg i=b.fresh();b.literal(i,0);Label scan=b.label("reader-materialize"),finish=b.label("reader-materialize-end"),next=b.label("reader-materialize-next"),nonempty=b.label("reader-materialize-nonempty"),publish=b.label("reader-materialize-descriptor");
        b.mark(scan);b.branchZero(ult(b,i,s.sliceUsed()),finish);Reg plan=address(b,s.staging().slices().base(),i,SLICE_BYTES);
        Reg count=loadWord(b,plan,32),offset=loadWord(b,plan,48),extent=loadWord(b,plan,56),source=loadWord(b,plan,8),base=b.fresh(),charge=b.fresh();
        b.literal(base,0);b.literal(charge,0);b.branchZero(not(b,eq(b,count,b.literal(0))),publish);
        b.mark(nonempty);atMost(b,extent,checkedSubtract(b,backing.bytes(),offset,s.invalid()),s.invalid());
        b.move(base,checkedAdd(b,backing.address(),offset,s.invalid()));b.move(charge,backing.charge());nonzero(b,charge,s.invalid());
        // Source entries were validated while counting. Copy until the new actor key, replacing only its own entry.
        Reg srcBase=b.fresh(),srcUsed=b.fresh();b.literal(srcBase,0);b.literal(srcUsed,0);Label sourceReady=b.label("reader-source-ready");
        b.branchZero(source,sourceReady);Table old=slice(b,s.directory(),source,"READ_CLOCK_ENTRY",s.invalid());b.move(srcBase,old.base());b.move(srcUsed,old.used());b.mark(sourceReady);
        Reg at=b.fresh(),out=b.fresh(),inserted=b.fresh();for(Reg r:List.of(at,out,inserted))b.literal(r,0);
        Label merge=b.label("reader-merge"),mergeEnd=b.label("reader-merge-end"),copyOld=b.label("reader-copy-old"),consume=b.label("reader-consume-old"),alreadyInserted=b.label("reader-inserted"),skipInsert=b.label("reader-skip-insert");
        b.mark(merge);b.branchZero(ult(b,at,srcUsed),mergeEnd);Reg entry=address(b,srcBase,at,READER_BYTES),actor=loadWord(b,entry,0),gen=loadWord(b,entry,8);
        b.branchZero(not(b,pairLess(b,actor,gen,s.actor(),s.actorGeneration())),copyOld);
        b.branchZero(not(b,inserted),alreadyInserted);writeReader(b,s,base,count,out);b.literal(inserted,1);b.mark(alreadyInserted);
        b.branchZero(and(b,eq(b,actor,s.actor()),eq(b,gen,s.actorGeneration())),copyOld);b.jump(consume);
        b.mark(copyOld);require(b,ult(b,out,count),s.invalid());copy(b,address(b,base,out,READER_BYTES),entry,READER_BYTES);advance(b,out);
        b.mark(consume);advance(b,at);b.jump(merge);
        b.mark(mergeEnd);b.branchZero(not(b,inserted),skipInsert);writeReader(b,s,base,count,out);b.mark(skipInsert);equal(b,out,count,s.invalid());
        b.mark(publish);b.storeWord(plan,8,b.literal(1));b.storeWord(plan,48,base);b.storeWord(plan,64,charge);b.storeWord(plan,72,b.literal(R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","LIVE")));
        b.mark(next);advance(b,i);b.jump(scan);b.mark(finish);
    }
    private static void writeReader(R8WordBuilder b,Build s,Reg base,Reg count,Reg out){
        require(b,ult(b,out,count),s.invalid());Reg dst=address(b,base,out,READER_BYTES);
        b.storeWord(dst,0,s.actor());b.storeWord(dst,8,s.actorGeneration());b.storeWord(dst,16,s.clock());b.storeWord(dst,24,s.event());advance(b,out);
    }
    private static void validateSliceMerge(R8WordBuilder b,Build s){
        Reg i=b.fresh(),j=b.fresh(),previous=b.fresh();for(Reg r:List.of(i,j,previous))b.literal(r,0);
        Label scan=b.label("reader-merge-check"),nextOld=b.label("reader-merge-check-old"),newOnly=b.label("reader-merge-check-new"),done=b.label("reader-merge-checked");
        b.mark(scan);b.branchZero(ult(b,j,s.sliceUsed()),done);
        Reg fresh=address(b,s.staging().slices().base(),j,SLICE_BYTES),id=loadWord(b,fresh,0);require(b,ult(b,previous,id),s.invalid());
        b.branchZero(ult(b,i,s.slices().used()),newOnly);Reg prior=row(b,s.slices(),i,s.invalid()),oldId=loadWord(b,prior,0);
        constant(b,eq(b,oldId,id),0,s.invalid());b.branchZero(ult(b,oldId,id),newOnly);advance(b,i);b.jump(scan);
        b.mark(newOnly);b.move(previous,id);advance(b,j);b.jump(scan);b.mark(done);
    }
    private static Retirements prepareRetirements(R8WordBuilder b,Build s,Reg observation){
        Reg base=address(b,s.staging().slices().base(),s.sliceUsed(),SLICE_BYTES),count=b.fresh(),i=b.fresh();b.literal(i,0);b.literal(count,0);
        Label loop=b.label("reader-stage-retirement"),next=b.label("reader-stage-retirement-next"),done=b.label("reader-stage-retirement-done");
        b.mark(loop);b.branchZero(ult(b,i,s.slices().used()),done);Reg item=row(b,s.slices(),i,s.invalid()),id=loadWord(b,item,0);
        b.branchZero(eq(b,loadWord(b,item,16),b.literal(R8NativeSidecars.enumCode("ENUM_SLICE_KIND","READ_CLOCK_ENTRY"))),next);
        b.branchZero(eq(b,loadWord(b,item,72),b.literal(R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","LIVE"))),next);
        b.branchZero(hasReader(b,s.intervals().base(),s.intervals().used(),id),next);
        b.branchZero(not(b,hasReader(b,s.staging().intervals().base(),s.intervalUsed(),id)),next);
        Reg slot=checkedAdd(b,s.sliceUsed(),count,s.invalid());require(b,ult(b,slot,s.staging().slices().capacity()),s.unavailable());
        Reg generation=loadWord(b,item,8),charge=loadWord(b,item,64),extent=loadWord(b,item,56),state=b.fresh();
        nonzero(b,id,s.invalid());nonzero(b,generation,s.invalid());b.literal(state,R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","RELEASE_PENDING"));
        Label noBacking=b.label("reader-retirement-empty"),ready=b.label("reader-retirement-ready");b.branchZero(extent,noBacking);
        nonzero(b,charge,s.invalid());b.jump(ready);b.mark(noBacking);constant(b,charge,0,s.invalid());b.literal(state,R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","RETIRED"));b.mark(ready);
        Reg dst=address(b,base,count,SLICE_BYTES);Reg[] words={id,generation,observation,charge,item,state};
        for(int word=0;word<words.length;word++)b.storeWord(dst,word*8L,words[word]);advance(b,count);
        b.mark(next);advance(b,i);b.jump(loop);b.mark(done);return new Retirements(base,count);
    }

    /** No fallible guard follows the first live byte mutation. All loops use preflighted actual geometry. */
    static void commit(R8WordBuilder b,Prepared staged){
        if(staged.committed)throw invalid("Race transition already emitted");staged.committed=true;
        // The reader bitmap slices have no owners outside the exact race interval table. Preserve a slice if any split still references it.
        retireUnused(b,staged);
        R8NativeArenaAllocator.commitMetadataBacking(b,staged.backing);
        mergeSlices(b,staged);
        Reg i=b.fresh();b.literal(i,0);Label loop=b.label("race-publish"),done=b.label("race-publish-end");
        b.mark(loop);b.branchZero(ult(b,i,staged.intervalUsed),done);
        copy(b,address(b,staged.intervals.base(),i,INTERVAL_BYTES),address(b,staged.intervalStage.base(),i,INTERVAL_BYTES),INTERVAL_BYTES);
        advance(b,i);b.jump(loop);b.mark(done);setField(b,staged.intervals.descriptor(),"TableDescriptor","used_count",staged.intervalUsed);
    }
    private static void retireUnused(R8WordBuilder b,Prepared p){
        Reg i=b.fresh();b.literal(i,0);Label loop=b.label("reader-retire"),next=b.label("reader-retire-next"),done=b.label("reader-retire-done");
        b.mark(loop);b.branchZero(ult(b,i,p.retirements.count()),done);Reg receipt=address(b,p.retirements.base(),i,SLICE_BYTES);
        // Actual release is deferred until the owning observation and physical extent are reconciled by the allocator drainer.
        b.storeWord(loadWord(b,receipt,32),72,loadWord(b,receipt,40));
        b.mark(next);advance(b,i);b.jump(loop);b.mark(done);
    }
    private static Reg hasReader(R8WordBuilder b,Reg base,Reg count,Reg id){
        Reg i=b.fresh(),found=b.fresh();b.literal(i,0);b.literal(found,0);Label scan=b.label("reader-reference-scan"),next=b.label("reader-reference-next"),done=b.label("reader-reference-done");
        b.mark(scan);b.branchZero(ult(b,i,count),done);Reg row=address(b,base,i,INTERVAL_BYTES);
        b.branchZero(eq(b,loadWord(b,row,56),id),next);b.literal(found,1);b.jump(done);b.mark(next);advance(b,i);b.jump(scan);b.mark(done);return found;
    }
    private static void mergeSlices(R8WordBuilder b,Prepared p){
        Reg old=b.fresh(),fresh=b.fresh(),out=b.fresh();b.move(old,p.slices.used());b.move(fresh,p.sliceUsed);b.move(out,p.finalSliceUsed);
        Label loop=b.label("reader-publish-merge"),copyNew=b.label("reader-publish-new"),copyOld=b.label("reader-publish-old"),done=b.label("reader-publish-done");
        b.mark(loop);b.branchZero(fresh,done);b.branchZero(old,copyNew);
        Reg oldRow=address(b,p.slices.base(),sub(b,old,b.literal(1)),SLICE_BYTES),newRow=address(b,p.sliceStage.base(),sub(b,fresh,b.literal(1)),SLICE_BYTES);
        b.branchZero(ult(b,loadWord(b,newRow,0),loadWord(b,oldRow,0)),copyNew);b.jump(copyOld);
        b.mark(copyOld);b.move(old,sub(b,old,b.literal(1)));b.move(out,sub(b,out,b.literal(1)));copy(b,address(b,p.slices.base(),out,SLICE_BYTES),address(b,p.slices.base(),old,SLICE_BYTES),SLICE_BYTES);b.jump(loop);
        b.mark(copyNew);b.move(fresh,sub(b,fresh,b.literal(1)));b.move(out,sub(b,out,b.literal(1)));copy(b,address(b,p.slices.base(),out,SLICE_BYTES),address(b,p.sliceStage.base(),fresh,SLICE_BYTES),SLICE_BYTES);b.jump(loop);
        b.mark(done);setField(b,p.slices.descriptor(),"TableDescriptor","used_count",p.finalSliceUsed);
    }
}
