package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeGuardLowering.NativeContext;
import aic.R8NativeGuardLowering.Table;
import aic.R8NativeGuardLowering.Reference;
import aic.R8NativeManagedLowering.ValueShape;
import aic.R8NativeMemoryTransaction.NewRecord;
import aic.R8NativeMemoryTransaction.PreparedInsertion;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import static aic.R8NativeGuardLowering.*;

/** Product-owned native first-fit storage and protected metadata publication. */
final class R8NativeArenaAllocator {
    private static final int DIRECTORY_BYTES=112, ARENA_BYTES=80;
    record Runtime(NativeContext context,Reg arenaDirectory,Reg actor,Reg scope){
        Runtime{Objects.requireNonNull(context);Objects.requireNonNull(arenaDirectory);Objects.requireNonNull(actor);Objects.requireNonNull(scope);}
    }
    /** An allocation-owned lease/cell index can outlive both the active creator and recipient frame. */
    static Runtime leaseMetadataRuntime(R8WordBuilder b,Runtime rt){return new Runtime(rt.context(),rt.arenaDirectory(),rt.actor(),b.literal(0));}
    record Request(String kind,Reg referenceType,Reg pointeeType,Reg size,Reg alignment,long requiredAlignment,long pointeeSize,
                   boolean zeroInit,boolean exactPlainZero,R8NativeCellLowering.ZeroPlan zeroPlan,R8NativeManagedLowering.Environment zeroEnvironment){
        Request(String kind,Reg referenceType,Reg pointeeType,Reg size,Reg alignment,long requiredAlignment,long pointeeSize,
                boolean zeroInit,boolean exactPlainZero){
            this(kind,referenceType,pointeeType,size,alignment,requiredAlignment,pointeeSize,zeroInit,exactPlainZero,null,null);
        }
        Request{
            if(!List.of("HEAP","STACK").contains(kind)||requiredAlignment<=0||(requiredAlignment&(requiredAlignment-1))!=0||pointeeSize<0)throw invalid("Exact managed allocation type/geometry required");
            Objects.requireNonNull(referenceType);Objects.requireNonNull(pointeeType);Objects.requireNonNull(size);Objects.requireNonNull(alignment);
            if((zeroPlan!=null)!=(zeroEnvironment!=null)||zeroPlan!=null&&!zeroInit&&zeroPlan.type().kind()!=R8TypedCore.TypeKind.VECTOR)
                throw invalid("Exact typed initialization recipe must match allocation mode");
        }
    }
    record Allocation(Reg descriptorId,Reg allocationId,Reg address,Reg size,Reg arenaId,Reg arenaCharge){}
    @FunctionalInterface interface AllocationStart {void start(R8WordBuilder b,Reg directory,Allocation prepared,Label invalid);}
    @FunctionalInterface interface RetirementStart {void start(R8WordBuilder b,Reg directory,Retirement prepared,Label invalid);}
    private record Directory(Reg base,Reg used,Reg capacity,Reg extent){}
    private record Arena(Reg id,Reg generation,Reg kind,Reg state,Reg base,Reg extent,Reg charge,Reg authority,Reg rights,Reg owner){}
    private record Fit(Table table,Reg row,Reg index,Arena arena,Reg lo,Reg hi,Reg start,Reg end,Reg address){}
    private record Geometry(Reg user,Reg payloadOffset,Reg bitmapOffset,Reg bitmapBytes,Reg cellListOffset,Reg cellListBytes,Reg pathOffset,Reg total){}
    private record ZeroReservation(Reg firstCell,Reg firstPath,Reg count,Reg pathSteps){}
    private record Ids(Reg allocation,Reg descriptor,Reg payload,Reg path,Reg bitmap,Reg cells,Reg leases,Reg init,Reg cell,Reg cellPath,Reg remainder){}
    private record Rows(Table allocation,Table descriptor,Table slices,Table initMaps,Table cells){}
    private R8NativeArenaAllocator(){}
    static Reg validatedDirectory(R8WordBuilder b,Runtime rt,Label invalid){arenaDirectory(b,rt,invalid);return rt.arenaDirectory();}
    private static long directoryMagic(){return ByteBuffer.wrap("AICARN1\0".getBytes(StandardCharsets.US_ASCII)).order(ByteOrder.LITTLE_ENDIAN).getLong();}
    private static Directory arenaDirectory(R8WordBuilder b,Runtime rt,Label fail){
        Reg root=rt.arenaDirectory(),ledger=ledger(b,rt.context(),fail);
        pointer(b,root,8,fail);constant(b,loadWord(b,root,0),directoryMagic(),fail);constant(b,loadWord(b,root,8),1,fail);
        constant(b,loadWord(b,root,16),DIRECTORY_BYTES,fail);equal(b,loadWord(b,root,24),loadWord(b,rt.context().context(),48),fail);
        equal(b,loadWord(b,root,32),field(b,ledger,"LedgerDirectoryPrefix","run_ledger_identity"),fail);
        equal(b,loadWord(b,root,40),field(b,ledger,"LedgerDirectoryPrefix","ledger_generation"),fail);
        equal(b,loadWord(b,root,48),field(b,ledger,"LedgerDirectoryPrefix","authority_id"),fail);
        Reg base=loadWord(b,root,56),used=loadWord(b,root,64),cap=loadWord(b,root,72),extent=loadWord(b,root,80);
        nonzero(b,loadWord(b,root,88),fail);nonzero(b,loadWord(b,root,104),fail);
        atMost(b,used,cap,fail);equal(b,extent,checkedMultiply(b,cap,ARENA_BYTES,fail),fail);
        Label empty=b.label("arena-directory-empty"),done=b.label("arena-directory-ready");
        b.branchZero(cap,empty);pointer(b,base,8,fail);nonzero(b,loadWord(b,root,96),fail);checkedAdd(b,base,extent,fail);b.jump(done);
        b.mark(empty);constant(b,base,0,fail);constant(b,loadWord(b,root,96),0,fail);b.mark(done);
        return new Directory(base,used,cap,extent);
    }
    private static Arena arena(R8WordBuilder b,Directory directory,Reg id,Label fail){
        nonzero(b,id,fail);Reg index=b.fresh(),record=b.fresh();b.literal(index,0);b.literal(record,0);
        Label loop=b.label("arena-identity"),next=b.label("arena-identity-next"),done=b.label("arena-identity-found");
        b.mark(loop);b.branchZero(ult(b,index,directory.used()),done);
        Reg off=checkedMultiply(b,index,ARENA_BYTES,fail);atMost(b,b.literal(ARENA_BYTES),checkedSubtract(b,directory.extent(),off,fail),fail);
        Reg candidate=checkedAdd(b,directory.base(),off,fail);
        b.branchZero(eq(b,loadWord(b,candidate,0),id),next);constant(b,record,0,fail);b.move(record,candidate);
        b.mark(next);b.move(index,add(b,index,b.literal(1)));b.jump(loop);b.mark(done);nonzero(b,record,fail);
        Reg generation=loadWord(b,record,8),kind=loadWord(b,record,16),state=loadWord(b,record,24),
                base=loadWord(b,record,32),extent=loadWord(b,record,40),charge=loadWord(b,record,48),
                authority=loadWord(b,record,56),rights=loadWord(b,record,64),owner=loadWord(b,record,72);
        nonzero(b,generation,fail);nonzero(b,authority,fail);equal(b,and(b,rights,b.literal(3)),rights,fail);
        Label empty=b.label("arena-empty"),validated=b.label("arena-extent-ready");
        b.branchZero(extent,empty);pointer(b,base,1,fail);nonzero(b,charge,fail);checkedAdd(b,base,extent,fail);b.jump(validated);
        b.mark(empty);constant(b,base,0,fail);constant(b,charge,0,fail);b.mark(validated);
        return new Arena(id,generation,kind,state,base,extent,charge,authority,rights,owner);
    }
    private static Reg alignDynamic(R8WordBuilder b,Reg value,Reg alignment,Label fail){
        Reg rem=and(b,sub(b,b.literal(0),value),sub(b,alignment,b.literal(1)));return checkedAdd(b,value,rem,fail);
    }
    private static Reg alignment(R8WordBuilder b,Request request,Label fail){
        nonzero(b,request.alignment(),fail);constant(b,and(b,request.alignment(),sub(b,request.alignment(),b.literal(1))),0,fail);
        atMost(b,b.literal(request.requiredAlignment()),request.alignment(),fail);
        Reg effective=b.fresh();Label large=b.label("arena-alignment-large"),done=b.label("arena-alignment-ready");
        b.branchZero(ult(b,request.alignment(),b.literal(8)),large);b.literal(effective,8);b.jump(done);
        b.mark(large);b.move(effective,request.alignment());b.mark(done);return effective;
    }
    private static Geometry geometry(R8WordBuilder b,Request request,Reg cellCount,Reg pathSteps,Label overflow){
        Reg user=request.size(),payload=alignDynamic(b,user,b.literal(8),overflow);
        Reg bitmap=checkedAdd(b,payload,b.literal(R8NativeSidecars.stride("ReferencePayload")),overflow);
        Reg bitmapBytes=add(b,binary(b,"LSHR",user,b.literal(3)),not(b,eq(b,and(b,user,b.literal(7)),b.literal(0))));
        Reg list=alignDynamic(b,checkedAdd(b,bitmap,bitmapBytes,overflow),b.literal(8),overflow);
        Reg cellBytes=checkedMultiply(b,cellCount,8,overflow),pathOffset=checkedAdd(b,list,cellBytes,overflow);
        Reg total=checkedAdd(b,pathOffset,checkedMultiply(b,pathSteps,R8NativeSidecars.stride("PathStepRecord"),overflow),overflow);
        return new Geometry(user,payload,bitmap,bitmapBytes,list,cellBytes,pathOffset,total);
    }
    private static Fit firstFit(R8WordBuilder b,Reg directory,Directory arenas,Runtime rt,Request request,Reg total,Reg align,Label unavailable,Label invalid){
        return firstFit(b,table(b,directory,"FreeIntervalRecord",invalid),arenas,rt,request,total,align,unavailable,invalid);
    }
    private static Fit firstFit(R8WordBuilder b,Table table,Directory arenas,Runtime rt,Request request,Reg total,Reg align,Label unavailable,Label invalid){
        String k=table.kind();
        Reg index=b.fresh(),chosen=b.fresh(),lo=b.fresh(),hi=b.fresh(),start=b.fresh(),end=b.fresh(),address=b.fresh(),arenaId=b.fresh();
        b.literal(index,0);
        Label loop=b.label("arena-first-fit"),next=b.label("arena-fit-next"),found=b.label("arena-fit-found");
        b.mark(loop);b.branchZero(ult(b,index,table.used()),unavailable);
        Reg record=row(b,table,index,invalid);b.branchZero(eq(b,field(b,record,k,"state"),b.literal(R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","LIVE"))),next);
        Arena a=arena(b,arenas,field(b,record,k,"arena_id"),invalid);
        b.branchZero(eq(b,a.kind(),b.literal(R8NativeSidecars.enumCode("ENUM_ALLOCATION_KIND",request.kind()))),next);
        constant(b,a.state(),R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","LIVE"),invalid);
        constant(b,and(b,a.rights(),b.literal(3)),3,invalid);
        if(request.kind().equals("STACK"))b.branchZero(eq(b,a.owner(),rt.scope()),next);
        else b.branchZero(binary(b,"OR",eq(b,a.owner(),b.literal(0)),eq(b,a.owner(),rt.scope())),next);
        Reg lower=field(b,record,k,"lower"),upper=field(b,record,k,"upper");
        require(b,ult(b,lower,upper),invalid);atMost(b,upper,a.extent(),invalid);
        Reg base=checkedAdd(b,a.base(),lower,invalid),padding=and(b,sub(b,b.literal(0),base),sub(b,align,b.literal(1)));
        Reg space=sub(b,upper,lower);b.branchZero(not(b,ult(b,space,padding)),next);
        Reg selected=add(b,lower,padding);b.branchZero(not(b,ult(b,sub(b,upper,selected),total)),next);
        b.move(chosen,record);b.move(lo,lower);b.move(hi,upper);b.move(start,selected);b.move(end,add(b,selected,total));b.move(address,add(b,a.base(),selected));b.move(arenaId,a.id());b.jump(found);
        b.mark(next);b.move(index,add(b,index,b.literal(1)));b.jump(loop);b.mark(found);
        Arena chosenArena=arena(b,arenas,arenaId,invalid);return new Fit(table,chosen,index,chosenArena,lo,hi,start,end,address);
    }
    private static Ids ids(R8WordBuilder b,Reg ledger,Label fail){
        Reg gate=ledgerLock(b,ledger);Label invalid=b.label("allocation-identities-invalid"),done=b.label("allocation-identities-ready");
        acquire(b,gate);
        Reg first=field(b,ledger,"LedgerDirectoryPrefix","next_identity");nonzero(b,first,invalid);
        Reg future=checkedAdd(b,first,b.literal(11),invalid);setField(b,ledger,"LedgerDirectoryPrefix","next_identity",future);
        release(b,gate);b.jump(done);b.mark(invalid);release(b,gate);b.jump(fail);b.mark(done);
        List<Reg> r=new ArrayList<>();r.add(first);for(int i=1;i<11;i++)r.add(add(b,first,b.literal(i)));
        return new Ids(r.get(0),r.get(1),r.get(2),r.get(3),r.get(4),r.get(5),r.get(6),r.get(7),r.get(8),r.get(9),r.get(10));
    }
    private static void capacity(R8WordBuilder b,Table table,int count,Label unavailable,Label invalid){
        Reg remaining=checkedSubtract(b,table.capacity(),table.used(),invalid);atMost(b,b.literal(count),remaining,unavailable);
    }
    private static Rows rows(R8WordBuilder b,Reg directory,boolean hasCell,Label unavailable,Label invalid){
        Table a=table(b,directory,"AllocationHeader",invalid),d=table(b,directory,"DescriptorHeader",invalid),
                s=table(b,directory,"SliceDescriptor",invalid),m=table(b,directory,"InitMapRecord",invalid),c=table(b,directory,"TypedCellRecord",invalid);
        capacity(b,a,1,unavailable,invalid);capacity(b,d,1,unavailable,invalid);capacity(b,s,hasCell?6:5,unavailable,invalid);capacity(b,m,1,unavailable,invalid);
        if(hasCell)capacity(b,c,1,unavailable,invalid);return new Rows(a,d,s,m,c);
    }
    private record IntervalChange(Reg mode,Reg source,Reg moveBytes,Reg reducedCount,PreparedInsertion suffix){}
    private static IntervalChange prepareInterval(R8WordBuilder b,Fit fit,Ids ids,Label unavailable,Label invalid){
        return prepareInterval(b,fit,ids.remainder(),unavailable,invalid);
    }
    private static IntervalChange prepareInterval(R8WordBuilder b,Fit fit,Reg remainderId,Label unavailable,Label invalid){
        String k="FreeIntervalRecord";Reg prefix=ult(b,fit.lo(),fit.start()),suffix=ult(b,fit.end(),fit.hi());
        Reg mode=add(b,prefix,binary(b,"SHL",suffix,b.literal(1)));
        Reg next=add(b,fit.index(),b.literal(1)),remain=checkedSubtract(b,fit.table().used(),next,invalid);
        Reg move=checkedMultiply(b,remain,fit.table().stride(),invalid),source=checkedAdd(b,fit.row(),b.literal(fit.table().stride()),invalid);
        Reg reducedCount=checkedSubtract(b,fit.table().used(),b.literal(1),invalid);
        Label noSplit=b.label("arena-no-split");
        b.branchZero(eq(b,mode,b.literal(3)),noSplit);capacity(b,fit.table(),1,unavailable,invalid);
        NewRecord tail=record(k,"interval_id",remainderId,"arena_id",fit.arena().id(),"lower",fit.end(),"upper",fit.hi(),
                "charge_id",field(b,fit.table().descriptor(),"TableDescriptor","charge_id"),
                "state",code(b,"ENUM_ALLOC_STATE","LIVE"));
        PreparedInsertion insertion=R8NativeMemoryTransaction.prepareInsertion(b,fit.table(),List.of("arena_id","lower"),List.of(tail),invalid);
        b.mark(noSplit);return new IntervalChange(mode,source,move,reducedCount,insertion);
    }
    private static void applyInterval(R8WordBuilder b,Fit fit,IntervalChange prepared){
        String k="FreeIntervalRecord";
        Label split=b.label("arena-commit-split"),prefix=b.label("arena-commit-prefix"),suffix=b.label("arena-commit-suffix"),remove=b.label("arena-commit-remove"),done=b.label("arena-interval-committed");
        b.branchZero(eq(b,prepared.mode(),b.literal(3)),prefix);b.jump(split);
        b.mark(split);setField(b,fit.row(),k,"upper",fit.start());R8NativeMemoryTransaction.applyInsertion(b,prepared.suffix());b.jump(done);
        b.mark(prefix);b.branchZero(eq(b,prepared.mode(),b.literal(1)),suffix);setField(b,fit.row(),k,"upper",fit.start());b.jump(done);
        b.mark(suffix);b.branchZero(eq(b,prepared.mode(),b.literal(2)),remove);setField(b,fit.row(),k,"lower",fit.end());b.jump(done);
        b.mark(remove);copy(b,fit.row(),prepared.source(),prepared.moveBytes());setField(b,fit.table().descriptor(),"TableDescriptor","used_count",prepared.reducedCount());b.mark(done);
    }
    private static NewRecord record(String kind,Object... kv){
        if((kv.length&1)!=0)throw invalid("Exact native record field pairs required");
        Map<String,Reg> fields=new LinkedHashMap<>();
        for(int i=0;i<kv.length;i+=2)if(fields.putIfAbsent((String)kv[i],(Reg)kv[i+1])!=null)throw invalid("Repeated native record field");
        return new NewRecord(kind,fields);
    }
    private static Reg code(R8WordBuilder b,String name,String member){return b.literal(R8NativeSidecars.enumCode(name,member));}
    private static NewRecord slice(R8WordBuilder b,Reg id,String element,Reg count,Reg base,Reg extent,Reg arenaCharge){
        Reg normalizedBase=b.fresh(),charge=b.fresh();Label empty=b.label("allocator-empty-slice"),done=b.label("allocator-slice-ready");
        b.branchZero(count,empty);b.move(normalizedBase,base);b.move(charge,arenaCharge);b.jump(done);
        b.mark(empty);b.literal(normalizedBase,0);b.literal(charge,0);b.mark(done);
        return record("SliceDescriptor","slice_id",id,"generation",b.literal(1),"element_kind",code(b,"ENUM_SLICE_KIND",element),
                "element_stride",b.literal(R8NativeSidecars.sliceStride(element)),"used_count",count,"capacity_count",count,
                "base",normalizedBase,"backing_extent",extent,"charge_id",charge,"state",code(b,"ENUM_ALLOC_STATE","LIVE"));
    }
    private static PreparedInsertion insert(R8WordBuilder b,Table table,String key,List<NewRecord> values,Label invalid){
        return R8NativeMemoryTransaction.prepareInsertion(b,table,List.of(key),values,invalid);
    }
    private static void copy(R8WordBuilder b,Reg dst,Reg src,Reg bytes){
        Reg i=b.fresh();b.literal(i,0);Label loop=b.label("arena-metadata-move"),done=b.label("arena-metadata-moved");
        b.mark(loop);b.branchZero(ult(b,i,bytes),done);b.storeByte(add(b,dst,i),0,loadByte(b,add(b,src,i),0));
        b.move(i,add(b,i,b.literal(1)));b.jump(loop);b.mark(done);
    }
    private static void fill(R8WordBuilder b,Reg dst,Reg count,Reg value){
        Reg i=b.fresh();b.literal(i,0);Label loop=b.label("arena-fill"),done=b.label("arena-filled");
        b.mark(loop);b.branchZero(ult(b,i,count),done);b.storeByte(add(b,dst,i),0,value);b.move(i,add(b,i,b.literal(1)));b.jump(loop);b.mark(done);
    }
    private static void initializeBitmap(R8WordBuilder b,Reg bitmap,Reg length,Reg dataSize,boolean initialize){
        fill(b,bitmap,length,b.literal(initialize?255:0));
        if(initialize){
            Reg partial=and(b,dataSize,b.literal(7));Label full=b.label("arena-bitmap-full");
            b.branchZero(partial,full);Reg mask=sub(b,binary(b,"SHL",b.literal(1),partial),b.literal(1));
            b.storeByte(add(b,bitmap,sub(b,length,b.literal(1))),0,mask);b.mark(full);
        }
    }
    /** Positive protected storage/type/owner association, before lock acquisition or any user-region effect. */
    private static Reg ownerLifetime(R8WordBuilder b,Reg directory,Runtime rt,Request request,Label invalid){
        Reg owner=lookup(b,table(b,directory,"OwnerScopeRecord",invalid),rt.scope(),invalid);
        equal(b,field(b,owner,"OwnerScopeRecord","actor_id"),rt.actor(),invalid);
        if(request.kind().equals("STACK"))expectedField(b,owner,"OwnerScopeRecord","scope_kind",R8NativeSidecars.enumCode("ENUM_SCOPE_KIND","FUNCTION_FRAME"),invalid);
        Reg lifetime=field(b,owner,"OwnerScopeRecord","lifetime_id");nonzero(b,lifetime,invalid);
        Reg type=lookup(b,table(b,directory,"TypeLayoutRecord",invalid),request.pointeeType(),invalid);
        constant(b,field(b,type,"TypeLayoutRecord","size_bytes"),request.pointeeSize(),invalid);
        constant(b,field(b,type,"TypeLayoutRecord","alignment_bytes"),request.requiredAlignment(),invalid);
        constant(b,and(b,field(b,type,"TypeLayoutRecord","lifecycle_flags"),b.literal(1)),1,invalid);
        Reg reference=lookup(b,table(b,directory,"TypeLayoutRecord",invalid),request.referenceType(),invalid);
        expectedField(b,reference,"TypeLayoutRecord","kind",R8NativeSidecars.enumCode("TYPE_KIND_CODE","reference"),invalid);return lifetime;
    }
    private static Allocation allocateOne(R8WordBuilder b,Runtime rt,Request request,Reg directory,Directory arenas,Reg align,Ids ids,boolean hasCell,ZeroReservation zeroReservation,
                                          Label grow,Label overflow,Label invalid,AllocationStart start){
        Reg lifetime=ownerLifetime(b,directory,rt,request,invalid);
        boolean typedZero=hasCell&&zeroReservation!=null;
        Reg cellCount=typedZero?zeroReservation.count():b.literal(hasCell?1:0),pathSteps=typedZero?zeroReservation.pathSteps():b.literal(0);
        Geometry g=geometry(b,request,cellCount,pathSteps,overflow);Rows rows=rows(b,directory,hasCell&&!typedZero,grow,invalid);
        R8NativeCellLowering.Block typedCells=null,typedPaths=null;R8NativeCellLowering.Bound boundZero=null;
        if(typedZero){
            boundZero=R8NativeCellLowering.bind(b,request.zeroEnvironment(),directory,request.zeroPlan(),invalid);
            typedCells=R8NativeCellLowering.prepareBlock(b,rows.cells(),zeroReservation.firstCell(),cellCount,0,grow,invalid);
            typedPaths=R8NativeCellLowering.prepareBlock(b,rows.slices(),zeroReservation.firstPath(),cellCount,5,grow,invalid);
        }
        Fit fit=firstFit(b,directory,arenas,rt,request,g.total(),align,grow,invalid);
        Reg base=fit.address(),payload=checkedAdd(b,base,g.payloadOffset(),invalid),
                bitmap=checkedAdd(b,base,g.bitmapOffset(),invalid),cellList=checkedAdd(b,base,g.cellListOffset(),invalid),pathBase=checkedAdd(b,base,g.pathOffset(),invalid);
        Arena arena=fit.arena();Reg one=b.literal(1),zero=b.literal(0),live=code(b,"ENUM_ALLOC_STATE","LIVE");
        List<NewRecord> slices=new ArrayList<>();
        slices.add(slice(b,ids.payload(),"REFERENCE_PAYLOAD",one,payload,b.literal(R8NativeSidecars.stride("ReferencePayload")),arena.charge()));
        slices.add(slice(b,ids.path(),"PATH_STEP",zero,zero,zero,arena.charge()));
        slices.add(slice(b,ids.bitmap(),"INIT_BITMAP",g.bitmapBytes(),bitmap,g.bitmapBytes(),arena.charge()));
        slices.add(slice(b,ids.cells(),"ID_WORD",cellCount,cellList,g.cellListBytes(),arena.charge()));
        slices.add(slice(b,ids.leases(),"ID_WORD",zero,zero,zero,arena.charge()));
        if(hasCell&&!typedZero)slices.add(slice(b,ids.cellPath(),"PATH_STEP",zero,zero,zero,arena.charge()));
        PreparedInsertion sliceInsertion=insert(b,rows.slices(),"slice_id",slices,invalid);
        NewRecord allocation=record("AllocationHeader","allocation_id",ids.allocation(),"generation",one,"kind",code(b,"ENUM_ALLOCATION_KIND",request.kind()),
                "state",live,"size_bytes",request.size(),"alignment_bytes",request.alignment(),"physical_base",base,"charged_extent_bytes",g.total(),
                "owner_actor_id",rt.actor(),"scope_id",rt.scope(),"rights_mask",b.literal(3),"shared_mode",code(b,"ENUM_SHARED_MODE","EXCLUSIVE"),
                "sync_binding_id",zero,"init_bitmap_ref",ids.init(),"cell_table_ref",ids.cells(),"lease_table_ref",ids.leases(),"pin_count",zero,"charge_id",arena.charge(),
                "region_contract_id",arena.id(),"lifetime_id",lifetime);
        PreparedInsertion allocationInsertion=insert(b,rows.allocation(),"allocation_id",List.of(allocation),invalid);
        NewRecord descriptor=record("DescriptorHeader","descriptor_id",ids.descriptor(),"value_kind",code(b,"TYPE_KIND_CODE","reference"),
                "type_registry_index",request.referenceType(),"state",code(b,"ENUM_VALUE_STATE","LIVE"),"owner_actor_id",rt.actor(),"scope_id",rt.scope(),
                "payload_ref",ids.payload(),"charge_id",field(b,rows.descriptor().descriptor(),"TableDescriptor","charge_id"));
        PreparedInsertion descriptorInsertion=insert(b,rows.descriptor(),"descriptor_id",List.of(descriptor),invalid);
        NewRecord init=record("InitMapRecord","init_map_id",ids.init(),"byte_size",request.size(),"initialized_bits",ids.bitmap(),"known_bits",zero,
                "evidence",code(b,"ENUM_INIT_EVIDENCE","KNOWN"),"charge_id",field(b,rows.initMaps().descriptor(),"TableDescriptor","charge_id"));
        PreparedInsertion initInsertion=insert(b,rows.initMaps(),"init_map_id",List.of(init),invalid);
        PreparedInsertion cellInsertion=null;
        if(hasCell&&!typedZero){
            boolean initialized=request.zeroInit()&&request.exactPlainZero();
            NewRecord c=record("TypedCellRecord","cell_id",ids.cell(),"allocation_id",ids.allocation(),"generation",one,
                    "type_index",request.pointeeType(),"path_slice",ids.cellPath(),"lower",zero,"upper",b.literal(request.pointeeSize()),
                    "value_state",code(b,"ENUM_VALUE_STATE",initialized?"VALID":"UNINITIALIZED"),"initialized",code(b,"ENUM_INIT_STATE",initialized?"INITIALIZED":"UNINITIALIZED"),
                    "active_member",zero,"tag_present",zero,"tag_type",zero,"tag_lo",zero,"tag_hi",zero,"owner_scope",zero,"descriptor_id",zero,
                    "charge_id",field(b,rows.cells().descriptor(),"TableDescriptor","charge_id"));
            cellInsertion=insert(b,rows.cells(),"cell_id",List.of(c),invalid);
        }
        IntervalChange interval=prepareInterval(b,fit,ids,grow,invalid);
        // Complete actual physical backing and all table insertions have been selected and capacity-checked before publication.
        Allocation prepared=new Allocation(ids.descriptor(),ids.allocation(),base,request.size(),arena.id(),arena.charge());
        if(start!=null)start.start(b,directory,prepared,invalid);
        if(request.zeroInit())fill(b,base,request.size(),zero);
        initializeBitmap(b,bitmap,g.bitmapBytes(),g.user(),request.zeroInit());
        if(hasCell&&!typedZero)b.storeWord(cellList,0,ids.cell());
        String p="ReferencePayload";
        Map<String,Reg> fields=Map.ofEntries(Map.entry("allocation_id",ids.allocation()),Map.entry("generation",one),Map.entry("offset",zero),
                Map.entry("lower_bound",zero),Map.entry("upper_bound",request.size()),Map.entry("logical_view_id",zero),Map.entry("lease_id",zero),
                Map.entry("reference_identity",ids.path()),Map.entry("rights_mask",b.literal(3)),Map.entry("lifetime_id",lifetime),Map.entry("owner_actor_id",rt.actor()));
        for(var field:fields.entrySet())setField(b,payload,p,field.getKey(),field.getValue());
        applyInterval(b,fit,interval);R8NativeMemoryTransaction.applyInsertion(b,sliceInsertion);R8NativeMemoryTransaction.applyInsertion(b,initInsertion);
        if(typedZero){
            R8NativeCellLowering.shiftBlock(b,typedCells);R8NativeCellLowering.shiftBlock(b,typedPaths);
            R8NativeCellLowering.emitZero(b,boundZero,ids.allocation(),zeroReservation.firstCell(),zeroReservation.firstPath(),cellList,pathBase,arena.charge(),typedCells,typedPaths,request.zeroInit());
            R8NativeCellLowering.sealBlock(b,typedCells);R8NativeCellLowering.sealBlock(b,typedPaths);
        }
        if(cellInsertion!=null)R8NativeMemoryTransaction.applyInsertion(b,cellInsertion);
        R8NativeMemoryTransaction.applyInsertion(b,allocationInsertion);R8NativeMemoryTransaction.applyInsertion(b,descriptorInsertion);
        return prepared;
    }
    /** Common generated allocating operation. Growth is reached only before user storage or table publication. */
    static Allocation allocate(R8WordBuilder b,Runtime rt,Request request,Label growth,Label badAlignment,Label overflow,Label invalid){
        return allocate(b,rt,request,growth,badAlignment,overflow,invalid,null);
    }
    static Allocation allocate(R8WordBuilder b,Runtime rt,Request request,Label growth,Label badAlignment,Label overflow,Label invalid,AllocationStart start){
        Reg align=alignment(b,request,badAlignment),ledger=ledger(b,rt.context(),invalid);
        Ids ids=ids(b,ledger,invalid);ZeroReservation zeroReservation=null;
        if(request.zeroPlan()!=null){
            Label incomplete=b.label("typed-zero-incomplete-allocation");
            b.branchZero(not(b,ult(b,request.size(),b.literal(request.pointeeSize()))),incomplete);
            if(!request.zeroPlan().representable())b.jump(overflow);
            else{
                Reg count=b.literal(request.zeroPlan().cellCount()),paths=b.literal(request.zeroPlan().pathSteps());
                IdentityRange range=reserveIdentityRange(b,rt,b.literal(request.zeroPlan().cellCount().multiply(java.math.BigInteger.TWO)),invalid);
                zeroReservation=new ZeroReservation(range.cursor(),add(b,range.cursor(),count),count,paths);
            }
            b.mark(incomplete);
        }
        Reg directory=directory(b,rt.context(),invalid),gate=directoryLock(b,directory);
        acquire(b,gate);
        Label growLocked=b.label("arena-growth-before-effect"),overflowLocked=b.label("arena-size-overflow"),invalidLocked=b.label("arena-invalid"),noCell=b.label("arena-no-initial-cell"),done=b.label("arena-allocation-done");
        Directory arenas=arenaDirectory(b,rt,invalidLocked);
        Reg addr=b.fresh(),arena=b.fresh(),charge=b.fresh();
        b.branchZero(not(b,ult(b,request.size(),b.literal(request.pointeeSize()))),noCell);
        Allocation yes=allocateOne(b,rt,request,directory,arenas,align,ids,true,zeroReservation,growLocked,overflowLocked,invalidLocked,start);
        b.move(addr,yes.address());b.move(arena,yes.arenaId());b.move(charge,yes.arenaCharge());release(b,gate);b.jump(done);
        b.mark(noCell);Allocation no=allocateOne(b,rt,request,directory,arenas,align,ids,false,null,growLocked,overflowLocked,invalidLocked,start);
        b.move(addr,no.address());b.move(arena,no.arenaId());b.move(charge,no.arenaCharge());release(b,gate);b.jump(done);
        b.mark(growLocked);release(b,gate);b.jump(growth);
        b.mark(overflowLocked);release(b,gate);b.jump(overflow);
        b.mark(invalidLocked);release(b,gate);b.jump(invalid);
        b.mark(done);return new Allocation(ids.descriptor(),ids.allocation(),addr,request.size(),arena,charge);
    }
    record ImmutableGeometry(Reg payloadOffset,Reg bitmapOffset,Reg bitmapBytes,Reg total){}
    static ImmutableGeometry immutableGeometry(R8WordBuilder b,R8NativeImmutableLowering.Body body,Label overflow){
        Reg payloadOffset=alignDynamic(b,body.length(),b.literal(8),overflow);
        Reg bitmapOffset=checkedAdd(b,payloadOffset,b.literal(R8NativeSidecars.stride("ImmutableViewPayload")),overflow);
        Reg bitmapBytes=add(b,binary(b,"LSHR",body.length(),b.literal(3)),not(b,eq(b,and(b,body.length(),b.literal(7)),b.literal(0))));
        return new ImmutableGeometry(payloadOffset,bitmapOffset,bitmapBytes,checkedAdd(b,bitmapOffset,bitmapBytes,overflow));
    }
    record ImmutablePlan(Allocation allocation,R8NativeImmutableLowering.Body body,Reg payload,Reg bitmap,Reg bitmapBytes,
                         List<NewRecord> slices,List<PreparedInsertion> tables){
        ImmutablePlan{slices=List.copyOf(slices);tables=List.copyOf(tables);}
    }
    /** Prepare actual immutable metadata against a disjoint subextent of the caller's already selected backing plan.
     * Slice rows are returned for a common staged insertion with any accompanying memory/race operation. */
    static ImmutablePlan prepareImmutableLocked(R8WordBuilder b,Runtime rt,Reg directory,R8NativeImmutableLowering.Body body,Reg resultType,String kind,
                                                IdentityRange ids,ImmutableGeometry geometry,Reg base,Reg arenaId,Reg charge,Label grow,Label invalid){
        if(!List.of("bytes","string").contains(kind))throw invalid("Exact immutable result kind required");nonzero(b,body.length(),invalid);
        pointer(b,base,8,invalid);nonzero(b,arenaId,invalid);nonzero(b,charge,invalid);
        Reg allocationId=ids.next(b,invalid),descriptorId=ids.next(b,invalid),payloadId=ids.next(b,invalid),
                bitmapId=ids.next(b,invalid),cellListId=ids.next(b,invalid),leaseListId=ids.next(b,invalid),
                initId=ids.next(b,invalid);
        Reg one=b.literal(1),zero=b.literal(0);
        Reg owner=lookup(b,table(b,directory,"OwnerScopeRecord",invalid),rt.scope(),invalid);
        equal(b,field(b,owner,"OwnerScopeRecord","actor_id"),rt.actor(),invalid);
        Reg lifetime=field(b,owner,"OwnerScopeRecord","lifetime_id");nonzero(b,lifetime,invalid);
        Reg layout=lookup(b,table(b,directory,"TypeLayoutRecord",invalid),resultType,invalid);
        expectedField(b,layout,"TypeLayoutRecord","kind",R8NativeSidecars.enumCode("TYPE_KIND_CODE",kind),invalid);
        int payloadBytes=R8NativeSidecars.stride("ImmutableViewPayload");Reg total=geometry.total(),bitmapBytes=geometry.bitmapBytes();
        Table a=table(b,directory,"AllocationHeader",invalid),d=table(b,directory,"DescriptorHeader",invalid),
                slices=table(b,directory,"SliceDescriptor",invalid),m=table(b,directory,"InitMapRecord",invalid);
        capacity(b,a,1,grow,invalid);capacity(b,d,1,grow,invalid);capacity(b,slices,4,grow,invalid);capacity(b,m,1,grow,invalid);
        Reg payload=checkedAdd(b,base,geometry.payloadOffset(),invalid),bitmap=checkedAdd(b,base,geometry.bitmapOffset(),invalid);
        R8NativeImmutableLowering.validateDestination(b,body,base,total,invalid);
        Reg live=code(b,"ENUM_ALLOC_STATE","LIVE");
        List<NewRecord> sliceRows=List.of(
                slice(b,payloadId,"IMMUTABLE_VIEW_PAYLOAD",one,payload,b.literal(payloadBytes),charge),
                slice(b,bitmapId,"INIT_BITMAP",bitmapBytes,bitmap,bitmapBytes,charge),
                slice(b,cellListId,"ID_WORD",zero,zero,zero,charge),
                slice(b,leaseListId,"ID_WORD",zero,zero,zero,charge));
        NewRecord allocation=record("AllocationHeader","allocation_id",allocationId,"generation",one,"kind",code(b,"ENUM_ALLOCATION_KIND","HEAP"),
                "state",live,"size_bytes",body.length(),"alignment_bytes",one,"physical_base",base,"charged_extent_bytes",total,
                "owner_actor_id",rt.actor(),"scope_id",rt.scope(),"rights_mask",one,"shared_mode",code(b,"ENUM_SHARED_MODE","EXCLUSIVE"),
                "sync_binding_id",zero,"init_bitmap_ref",initId,"cell_table_ref",cellListId,"lease_table_ref",leaseListId,"pin_count",zero,
                "charge_id",charge,"region_contract_id",arenaId,"lifetime_id",lifetime);
        PreparedInsertion allocInsert=insert(b,a,"allocation_id",List.of(allocation),invalid);
        NewRecord descriptor=record("DescriptorHeader","descriptor_id",descriptorId,"value_kind",code(b,"TYPE_KIND_CODE",kind),
                "type_registry_index",resultType,"state",code(b,"ENUM_VALUE_STATE","LIVE"),"owner_actor_id",rt.actor(),"scope_id",rt.scope(),
                "payload_ref",payloadId,"charge_id",field(b,d.descriptor(),"TableDescriptor","charge_id"));
        PreparedInsertion descInsert=insert(b,d,"descriptor_id",List.of(descriptor),invalid);
        NewRecord init=record("InitMapRecord","init_map_id",initId,"byte_size",body.length(),"initialized_bits",bitmapId,"known_bits",zero,
                "evidence",code(b,"ENUM_INIT_EVIDENCE","KNOWN"),"charge_id",field(b,m.descriptor(),"TableDescriptor","charge_id"));
        PreparedInsertion initInsert=insert(b,m,"init_map_id",List.of(init),invalid);
        return new ImmutablePlan(new Allocation(descriptorId,allocationId,base,body.length(),arenaId,charge),body,payload,bitmap,bitmapBytes,sliceRows,List.of(initInsert,allocInsert,descInsert));
    }
    /** First source byte read/write begins here, after all actual capacity, race, and insertion checks. */
    static void writeImmutable(R8WordBuilder b,ImmutablePlan plan){
        R8NativeImmutableLowering.writeBody(b,plan.body(),plan.allocation().address());
        initializeBitmap(b,plan.bitmap(),plan.bitmapBytes(),plan.body().length(),true);
        setField(b,plan.payload(),"ImmutableViewPayload","allocation_id",plan.allocation().allocationId());
        setField(b,plan.payload(),"ImmutableViewPayload","generation",b.literal(1));
        setField(b,plan.payload(),"ImmutableViewPayload","offset",b.literal(0));
        setField(b,plan.payload(),"ImmutableViewPayload","length",plan.body().length());
    }
    static void publishImmutable(R8WordBuilder b,ImmutablePlan plan){for(PreparedInsertion insertion:plan.tables())R8NativeMemoryTransaction.applyInsertion(b,insertion);}
    /** Exact ordinary immutable result without any accompanying memory/race operation. */
    static Allocation immutableLocked(R8WordBuilder b,Runtime rt,Reg directory,R8NativeImmutableLowering.Body body,Reg resultType,String kind,
                                      IdentityRange ids,Label grow,Label overflow,Label invalid){
        ImmutableGeometry geometry=immutableGeometry(b,body,overflow);Reg intervalId=ids.next(b,invalid);
        MetadataBacking backing=prepareMetadataBacking(b,rt,directory,geometry.total(),intervalId,grow,invalid);
        ImmutablePlan plan=prepareImmutableLocked(b,rt,directory,body,resultType,kind,ids,geometry,backing.address(),backing.arenaId(),backing.charge(),grow,invalid);
        PreparedInsertion slices=insert(b,table(b,directory,"SliceDescriptor",invalid),"slice_id",plan.slices(),invalid);
        writeImmutable(b,plan);commitMetadataBacking(b,backing);R8NativeMemoryTransaction.applyInsertion(b,slices);publishImmutable(b,plan);return plan.allocation();
    }

    /** Close only the exact scope-owned immutable allocations whose backing was
     * allocated by prepareImmutableLocked. No dynamic owner or external alias
     * can be retired by this specialized plain-frame path. */
    static Reg retireScopedImmutables(R8WordBuilder b,Runtime rt,R8NativeOperationEvents.Roots roots,
                                      R8NativeActorLowering.IdentityCurrent current,Reg site,Label unknown){
        String a="AllocationHeader",o="OwnerScopeRecord";
        Reg directory=directory(b,rt.context(),unknown),gate=directoryLock(b,directory);
        constant(b,eq(b,gate,roots.atomicGate()),0,unknown);equal(b,current.actorScope(),rt.scope(),unknown);equal(b,current.actorId(),rt.actor(),unknown);nonzero(b,site,unknown);
        Reg count=b.literal(0),index=b.literal(0),id=b.fresh();
        Label scan=b.label("immutable-scope-retirement-scan"),next=b.label("immutable-scope-next-allocation"),candidate=b.label("immutable-scope-candidate"),
                doneLocked=b.label("immutable-scope-storage-ready"),failedLocked=b.label("immutable-scope-retirement-unresolved"),complete=b.label("immutable-scope-retirement-complete");
        b.mark(scan);acquire(b,roots.atomicGate());acquire(b,gate);
        Reg owner=lookup(b,table(b,directory,o,failedLocked),rt.scope(),failedLocked);
        equal(b,field(b,owner,o,"actor_id"),rt.actor(),failedLocked);expectedField(b,owner,o,"scope_kind",R8NativeSidecars.enumCode("ENUM_SCOPE_KIND","FUNCTION_FRAME"),failedLocked);
        Reg lifetime=field(b,owner,o,"lifetime_id");nonzero(b,lifetime,failedLocked);
        Table allocations=table(b,directory,a,failedLocked);
        b.branchZero(ult(b,index,allocations.used()),doneLocked);Reg allocation=row(b,allocations,index,failedLocked);
        Reg selected=and(b,eq(b,field(b,allocation,a,"scope_id"),rt.scope()),and(b,eq(b,field(b,allocation,a,"state"),code(b,"ENUM_ALLOC_STATE","LIVE")),and(b,eq(b,field(b,allocation,a,"kind"),code(b,"ENUM_ALLOCATION_KIND","HEAP")),eq(b,field(b,allocation,a,"rights_mask"),b.literal(1)))));
        b.branchZero(selected,next);b.move(id,field(b,allocation,a,"allocation_id"));nonzero(b,id,failedLocked);b.jump(candidate);
        b.mark(next);release(b,gate);release(b,roots.atomicGate());b.move(index,add(b,index,b.literal(1)));b.jump(scan);
        b.mark(candidate);
        // Reserve the exact observation and potential interval row before the
        // allocation's metadata or bytes are changed. No ledger lock nests
        // inside the atomic/directory gate pair.
        release(b,gate);release(b,roots.atomicGate());
        Reg interval=reserveIdentityRange(b,rt,b.literal(1),unknown).next(b,unknown);
        var event=R8NativeOperationEvents.reserveMemory(b,rt,roots,current,site,1,unknown,unknown);
        acquire(b,roots.atomicGate());acquire(b,gate);
        Reg actual=lookup(b,table(b,directory,a,failedLocked),id,failedLocked);
        ImmutableRetirement prepared=prepareScopedImmutableRetirement(b,rt,directory,actual,lifetime,interval,failedLocked);
        Reg eventRow=R8NativeOperationEvents.memoryRow(b,event,failedLocked);
        // All matching aliases, inline metadata slice geometry, initialization,
        // effect and free-list capacity have been checked under the gates.
        commitScopedImmutableRetirement(b,prepared);
        R8NativeOperationEvents.publishMemory(b,event,eventRow,R8NativeOperationEvents.FREE,List.of(id,prepared.identity().generation(),prepared.arena().id(),prepared.lower(),prepared.upper(),prepared.arena().charge(),prepared.base(),lifetime),failedLocked);
        release(b,gate);release(b,roots.atomicGate());b.move(count,add(b,count,b.literal(1)));b.move(index,add(b,index,b.literal(1)));b.jump(scan);
        b.mark(doneLocked);release(b,gate);release(b,roots.atomicGate());b.jump(complete);
        b.mark(failedLocked);release(b,gate);release(b,roots.atomicGate());b.jump(unknown);
        b.mark(complete);return count;
    }

    private record ImmutableRetirement(AllocationIdentity identity,Arena arena,Reg base,Reg lower,Reg upper,Reg payloadId,
                                       Table payload,RetireSlices slices,Table descriptors,Table races,Table views,ReturnedExtent returned){}
    private static Reg immutableKind(R8WordBuilder b,Reg kind){
        return binary(b,"OR",eq(b,kind,code(b,"TYPE_KIND_CODE","bytes")),eq(b,kind,code(b,"TYPE_KIND_CODE","string")));
    }
    private static ImmutableRetirement prepareScopedImmutableRetirement(R8WordBuilder b,Runtime rt,Reg directory,Reg allocation,
                                                                        Reg lifetime,Reg interval,Label bad){
        String a="AllocationHeader",d="DescriptorHeader",s="SliceDescriptor",m="InitMapRecord",v="ImmutableViewPayload";
        expectedField(b,allocation,a,"kind",R8NativeSidecars.enumCode("ENUM_ALLOCATION_KIND","HEAP"),bad);
        expectedField(b,allocation,a,"state",R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","LIVE"),bad);
        equal(b,field(b,allocation,a,"owner_actor_id"),rt.actor(),bad);equal(b,field(b,allocation,a,"scope_id"),rt.scope(),bad);
        equal(b,field(b,allocation,a,"lifetime_id"),lifetime,bad);constant(b,field(b,allocation,a,"rights_mask"),1,bad);constant(b,field(b,allocation,a,"alignment_bytes"),1,bad);
        AllocationIdentity identity=new AllocationIdentity(allocation,field(b,allocation,a,"allocation_id"),field(b,allocation,a,"generation"));
        nonzero(b,identity.allocationId(),bad);constant(b,identity.generation(),1,bad);
        Reg size=field(b,allocation,a,"size_bytes"),base=field(b,allocation,a,"physical_base");nonzero(b,size,bad);pointer(b,base,8,bad);
        Reg payloadOffset=alignDynamic(b,size,b.literal(8),bad),bitmapOffset=checkedAdd(b,payloadOffset,b.literal(R8NativeSidecars.stride(v)),bad);
        Reg bitmapBytes=add(b,binary(b,"LSHR",size,b.literal(3)),not(b,eq(b,and(b,size,b.literal(7)),b.literal(0))));
        Reg total=checkedAdd(b,bitmapOffset,bitmapBytes,bad);equal(b,total,field(b,allocation,a,"charged_extent_bytes"),bad);
        Directory arenas=arenaDirectory(b,rt,bad);Arena storage=arena(b,arenas,field(b,allocation,a,"region_contract_id"),bad);
        constant(b,storage.kind(),R8NativeSidecars.enumCode("ENUM_ALLOCATION_KIND","HEAP"),bad);constant(b,storage.state(),R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","LIVE"),bad);
        equal(b,storage.charge(),field(b,allocation,a,"charge_id"),bad);Reg lower=checkedSubtract(b,base,storage.base(),bad),upper=checkedAdd(b,lower,total,bad);atMost(b,upper,storage.extent(),bad);
        scopeStorageClear(b,directory,identity,bad,bad);
        RetireSlices slices=retireSlices(b,directory,identity,arenas,bad);
        constant(b,slices.cellIds().used(),0,bad);constant(b,slices.cellIds().capacity(),0,bad);constant(b,slices.cellIds().extent(),0,bad);
        constant(b,slices.leaseIds().used(),0,bad);constant(b,slices.leaseIds().capacity(),0,bad);constant(b,slices.leaseIds().extent(),0,bad);constant(b,slices.known().descriptor(),0,bad);
        expectedField(b,slices.initRecord(),m,"evidence",R8NativeSidecars.enumCode("ENUM_INIT_EVIDENCE","KNOWN"),bad);
        equal(b,slices.bitmap().base(),checkedAdd(b,base,bitmapOffset,bad),bad);equal(b,slices.bitmap().used(),bitmapBytes,bad);equal(b,slices.bitmap().capacity(),bitmapBytes,bad);equal(b,slices.bitmap().extent(),bitmapBytes,bad);
        for(Table slice:List.of(slices.bitmap(),slices.cellIds(),slices.leaseIds()))equal(b,field(b,slice.descriptor(),s,"charge_id"),storage.charge(),bad);
        initialized(b,directory,new Access(base,b.literal(0),size,allocation,slices.initRecord()),bad);
        matchingReferences(b,directory,identity,(alias,payload,payloadSlice,path)->b.jump(bad),bad);
        // Select the real inline immutable payload through protected descriptors,
        // then prove every live immutable alias is confined to this scope.
        Table descriptors=table(b,directory,d,bad),types=table(b,directory,"TypeLayoutRecord",bad);Reg cursor=b.literal(0),payloadId=b.literal(0);
        Label scan=b.label("immutable-retirement-aliases"),next=b.label("immutable-retirement-other-alias"),matched=b.label("immutable-retirement-payload-known"),done=b.label("immutable-retirement-aliases-ready");
        b.mark(scan);b.branchZero(ult(b,cursor,descriptors.used()),done);Reg descriptor=row(b,descriptors,cursor,bad),kind=field(b,descriptor,d,"value_kind"),state=field(b,descriptor,d,"state");
        b.branchZero(immutableKind(b,kind),next);constant(b,eq(b,state,code(b,"ENUM_VALUE_STATE","UNKNOWN")),0,bad);b.branchZero(eq(b,state,code(b,"ENUM_VALUE_STATE","LIVE")),next);
        Reg actualPayload=field(b,descriptor,d,"payload_ref"),payload=fixedPayload(b,directory,descriptor,"IMMUTABLE_VIEW_PAYLOAD",bad);
        b.branchZero(eq(b,field(b,payload,v,"allocation_id"),identity.allocationId()),next);
        equal(b,field(b,payload,v,"generation"),identity.generation(),bad);constant(b,field(b,payload,v,"offset"),0,bad);equal(b,field(b,payload,v,"length"),size,bad);
        equal(b,field(b,descriptor,d,"owner_actor_id"),rt.actor(),bad);equal(b,field(b,descriptor,d,"scope_id"),rt.scope(),bad);
        Reg type=lookup(b,types,field(b,descriptor,d,"type_registry_index"),bad);equal(b,field(b,type,"TypeLayoutRecord","kind"),kind,bad);constant(b,and(b,field(b,type,"TypeLayoutRecord","lifecycle_flags"),b.literal(128)),0,bad);
        noCleanupForDescriptor(b,directory,descriptor,bad,bad);
        b.branchZero(eq(b,payloadId,b.literal(0)),matched);b.move(payloadId,actualPayload);b.mark(matched);equal(b,payloadId,actualPayload,bad);
        b.mark(next);b.move(cursor,add(b,cursor,b.literal(1)));b.jump(scan);b.mark(done);nonzero(b,payloadId,bad);
        Table payloadTable=R8NativeGuardLowering.slice(b,directory,payloadId,"IMMUTABLE_VIEW_PAYLOAD",bad);
        equal(b,payloadTable.base(),checkedAdd(b,base,payloadOffset,bad),bad);constant(b,payloadTable.used(),1,bad);constant(b,payloadTable.capacity(),1,bad);constant(b,payloadTable.extent(),R8NativeSidecars.stride(v),bad);
        equal(b,field(b,payloadTable.descriptor(),s,"charge_id"),storage.charge(),bad);
        b.literal(cursor,0);Label payloadScan=b.label("immutable-retirement-payload-aliases"),payloadNext=b.label("immutable-retirement-other-payload"),payloadDone=b.label("immutable-retirement-payload-confined");
        b.mark(payloadScan);b.branchZero(ult(b,cursor,descriptors.used()),payloadDone);Reg alias=row(b,descriptors,cursor,bad);
        b.branchZero(eq(b,field(b,alias,d,"payload_ref"),payloadId),payloadNext);nonzero(b,immutableKind(b,field(b,alias,d,"value_kind")),bad);
        Reg aliasState=field(b,alias,d,"state");constant(b,eq(b,aliasState,code(b,"ENUM_VALUE_STATE","UNKNOWN")),0,bad);
        b.branchZero(eq(b,aliasState,code(b,"ENUM_VALUE_STATE","LIVE")),payloadNext);equal(b,field(b,alias,d,"scope_id"),rt.scope(),bad);equal(b,field(b,alias,d,"owner_actor_id"),rt.actor(),bad);
        b.mark(payloadNext);b.move(cursor,add(b,cursor,b.literal(1)));b.jump(payloadScan);b.mark(payloadDone);
        // Returning the charged span must not release a second live slice
        // that was never part of the immutable allocation's construction.
        Table allSlices=table(b,directory,s,bad);Reg bitmapId=field(b,slices.bitmap().descriptor(),s,"slice_id"),end=checkedAdd(b,base,total,bad);b.literal(cursor,0);
        Label sliceScan=b.label("immutable-retirement-inline-extents"),sliceNext=b.label("immutable-retirement-other-extent"),sliceDone=b.label("immutable-retirement-inline-extents-clear");
        b.mark(sliceScan);b.branchZero(ult(b,cursor,allSlices.used()),sliceDone);Reg slice=row(b,allSlices,cursor,bad),sliceState=field(b,slice,s,"state"),extent=field(b,slice,s,"backing_extent");
        b.branchZero(and(b,eq(b,field(b,slice,s,"charge_id"),storage.charge()),not(b,eq(b,extent,b.literal(0)))),sliceNext);
        Reg sliceBase=field(b,slice,s,"base"),sliceEnd=checkedAdd(b,sliceBase,extent,bad);b.branchZero(and(b,ult(b,base,sliceEnd),ult(b,sliceBase,end)),sliceNext);
        constant(b,eq(b,sliceState,code(b,"ENUM_ALLOC_STATE","UNKNOWN")),0,bad);
        b.branchZero(eq(b,sliceState,code(b,"ENUM_ALLOC_STATE","LIVE")),sliceNext);
        Reg sliceId=field(b,slice,s,"slice_id");nonzero(b,binary(b,"OR",eq(b,sliceId,payloadId),eq(b,sliceId,bitmapId)),bad);
        b.mark(sliceNext);b.move(cursor,add(b,cursor,b.literal(1)));b.jump(sliceScan);b.mark(sliceDone);
        // A value may also be copied into an initialized typed cell. A live
        // such occurrence must not silently outlive this frame's backing.
        ensureNoStoredImmutableAlias(b,directory,identity,payloadId,descriptors,types,bad);
        Table leases=table(b,directory,"LeaseRecord",bad);b.literal(cursor,0);
        Label leaseScan=b.label("immutable-retirement-lease-inventory"),leaseNext=b.label("immutable-retirement-other-lease"),leaseDone=b.label("immutable-retirement-leases-clear");
        b.mark(leaseScan);b.branchZero(ult(b,cursor,leases.used()),leaseDone);Reg lease=row(b,leases,cursor,bad);
        b.branchZero(eq(b,field(b,lease,"LeaseRecord","allocation_id"),identity.allocationId()),leaseNext);equal(b,field(b,lease,"LeaseRecord","generation"),identity.generation(),bad);expectedField(b,lease,"LeaseRecord","state",R8NativeSidecars.enumCode("ENUM_LEASE_STATE","RELEASED"),bad);constant(b,field(b,lease,"LeaseRecord","pin_count"),0,bad);
        b.mark(leaseNext);b.move(cursor,add(b,cursor,b.literal(1)));b.jump(leaseScan);b.mark(leaseDone);
        Table races=table(b,directory,"RaceIntervalRecord",bad),views=table(b,directory,"LogicalViewRecord",bad);
        ReturnedExtent returned=prepareReturn(b,directory,storage,lower,upper,interval,bad,bad);
        return new ImmutableRetirement(identity,storage,base,lower,upper,payloadId,payloadTable,slices,descriptors,races,views,returned);
    }
    private static void ensureNoStoredImmutableAlias(R8WordBuilder b,Reg directory,AllocationIdentity identity,Reg payloadId,
                                                     Table descriptors,Table types,Label bad){
        String c="TypedCellRecord",a="AllocationHeader",d="DescriptorHeader";Table cells=table(b,directory,c,bad),allocations=table(b,directory,a,bad);
        Reg cursor=b.literal(0);Label scan=b.label("immutable-retirement-stored-values"),next=b.label("immutable-retirement-other-cell"),done=b.label("immutable-retirement-no-stored-alias");
        b.mark(scan);b.branchZero(ult(b,cursor,cells.used()),done);Reg cell=row(b,cells,cursor,bad);
        constant(b,eq(b,field(b,cell,c,"allocation_id"),identity.allocationId()),0,bad);
        Reg state=field(b,cell,c,"value_state");constant(b,eq(b,state,code(b,"ENUM_VALUE_STATE","UNKNOWN")),0,bad);
        b.branchZero(eq(b,state,code(b,"ENUM_VALUE_STATE","VALID")),next);
        Reg type=lookup(b,types,field(b,cell,c,"type_index"),bad),kind=field(b,type,"TypeLayoutRecord","kind");b.branchZero(immutableKind(b,kind),next);
        Reg allocation=lookup(b,allocations,field(b,cell,c,"allocation_id"),bad);expectedField(b,allocation,a,"state",R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","LIVE"),bad);equal(b,field(b,allocation,a,"generation"),field(b,cell,c,"generation"),bad);
        Reg lo=field(b,cell,c,"lower"),hi=field(b,cell,c,"upper"),size=checkedSubtract(b,hi,lo,bad);constant(b,size,16,bad);atMost(b,hi,field(b,allocation,a,"size_bytes"),bad);
        Reg base=field(b,allocation,a,"physical_base");pointer(b,base,1,bad);Reg address=checkedAdd(b,base,lo,bad);
        Reg init=lookup(b,table(b,directory,"InitMapRecord",bad),field(b,allocation,a,"init_bitmap_ref"),bad);equal(b,field(b,init,"InitMapRecord","byte_size"),field(b,allocation,a,"size_bytes"),bad);
        initialized(b,directory,new Access(address,lo,size,allocation,init),bad);Reg stored=b.literal(0);
        for(int i=0;i<Long.BYTES;i++)b.move(stored,binary(b,"OR",stored,binary(b,"SHL",loadByte(b,address,i),b.literal(i*8))));
        b.branchZero(stored,next);Reg descriptor=lookup(b,descriptors,stored,bad);equal(b,field(b,descriptor,d,"value_kind"),kind,bad);constant(b,eq(b,field(b,descriptor,d,"payload_ref"),payloadId),0,bad);
        b.mark(next);b.move(cursor,add(b,cursor,b.literal(1)));b.jump(scan);b.mark(done);
    }
    /** Commit contains no further allocation, lookup, proof, or capacity
     * branch. The prepared free interval becomes reusable only after every
     * live alias and all inline metadata are terminal. */
    private static void commitScopedImmutableRetirement(R8WordBuilder b,ImmutableRetirement prepared){
        Reg cursor=b.literal(0);Table descriptors=prepared.descriptors();String d=descriptors.kind();
        Label scan=b.label("immutable-retirement-invalidate-aliases"),next=b.label("immutable-retirement-invalidate-next"),done=b.label("immutable-retirement-aliases-invalidated");
        b.mark(scan);b.branchZero(ult(b,cursor,descriptors.used()),done);
        Reg descriptor=add(b,descriptors.base(),binary(b,"MULLO",cursor,b.literal(descriptors.stride())));
        b.branchZero(and(b,eq(b,field(b,descriptor,d,"payload_ref"),prepared.payloadId()),eq(b,field(b,descriptor,d,"state"),code(b,"ENUM_VALUE_STATE","LIVE"))),next);
        setField(b,descriptor,d,"state",code(b,"ENUM_VALUE_STATE","INVALIDATED"));
        b.mark(next);b.move(cursor,add(b,cursor,b.literal(1)));b.jump(scan);b.mark(done);
        for(Table slice:List.of(prepared.payload(),prepared.slices().bitmap(),prepared.slices().cellIds(),prepared.slices().leaseIds()))
            setField(b,slice.descriptor(),"SliceDescriptor","state",code(b,"ENUM_ALLOC_STATE","RETIRED"));
        setField(b,prepared.slices().initRecord(),"InitMapRecord","evidence",code(b,"ENUM_INIT_EVIDENCE","UNKNOWN"));
        compactAllocationRecords(b,prepared.races(),"allocation_id","generation",prepared.identity());compactAllocationRecords(b,prepared.views(),"allocation_id","generation",prepared.identity());
        setField(b,prepared.identity().allocation(),"AllocationHeader","state",code(b,"ENUM_ALLOC_STATE","RETIRED"));applyReturn(b,prepared.returned());
    }
    private record DynamicCells(Reg firstCell,Reg firstPath,Reg cellList,Reg pathBase,Reg count,Reg elementType,long elementSize,long stride,
                                R8NativeCellLowering.Block cellBlock,R8NativeCellLowering.Block pathBlock){}
    private record DynamicBacking(Allocation allocation,Fit fit,IntervalChange interval,Reg payload,Reg bitmap,Reg bitmapBytes,
                                  Reg usedBytes,Reg length,Reg capacity,List<PreparedInsertion> insertions,DynamicCells cells){}
    private static DynamicBacking prepareDynamicBacking(R8WordBuilder b,Runtime rt,Reg directory,Reg resultType,Reg length,Reg capacity,
                                                         long stride,long alignment,IdentityRange ids,Label grow,Label overflow,Label invalid){
        return prepareDynamicBacking(b,rt,directory,resultType,length,capacity,stride,alignment,null,0,ids,grow,overflow,invalid);
    }
    private static DynamicBacking prepareDynamicBacking(R8WordBuilder b,Runtime rt,Reg directory,Reg resultType,Reg length,Reg capacity,
                                                         long stride,long alignment,Reg elementType,long elementSize,IdentityRange ids,Label grow,Label overflow,Label invalid){
        return prepareDynamicBacking(b,rt,directory,resultType,length,capacity,stride,alignment,elementType,elementSize,
                elementType==null?null:capacity,null,ids,grow,overflow,invalid);
    }
    private static DynamicBacking prepareDynamicBacking(R8WordBuilder b,Runtime rt,Reg directory,Reg resultType,Reg length,Reg capacity,
                                                         long stride,long alignment,Reg elementType,long elementSize,Reg cellPopulation,Reg pathStorage,
                                                         IdentityRange ids,Label grow,Label overflow,Label invalid){
        Reg allocationId=ids.next(b,invalid),descriptorId=ids.next(b,invalid),payloadId=ids.next(b,invalid),
                bitmapId=ids.next(b,invalid),cellListId=ids.next(b,invalid),leaseListId=ids.next(b,invalid),
                initId=ids.next(b,invalid),intervalId=ids.next(b,invalid);
        Reg one=b.literal(1),zero=b.literal(0);
        atMost(b,length,capacity,overflow);
        Reg scope=lookup(b,table(b,directory,"OwnerScopeRecord",invalid),rt.scope(),invalid);
        equal(b,field(b,scope,"OwnerScopeRecord","actor_id"),rt.actor(),invalid);
        Reg lifetime=field(b,scope,"OwnerScopeRecord","lifetime_id");nonzero(b,lifetime,invalid);
        Reg layout=lookup(b,table(b,directory,"TypeLayoutRecord",invalid),resultType,invalid);
        expectedField(b,layout,"TypeLayoutRecord","kind",R8NativeSidecars.enumCode("TYPE_KIND_CODE","dynamic_array"),invalid);
        Reg bytes=checkedMultiply(b,capacity,stride,overflow),usedBytes=checkedMultiply(b,length,stride,overflow);
        int payloadBytes=R8NativeSidecars.stride("DynamicArrayPayload");
        Reg payloadOffset=alignDynamic(b,bytes,b.literal(8),overflow),bitmapOffset=checkedAdd(b,payloadOffset,b.literal(payloadBytes),overflow);
        Reg bitmapBytes=add(b,binary(b,"LSHR",bytes,b.literal(3)),not(b,eq(b,and(b,bytes,b.literal(7)),zero)));
        Reg total=checkedAdd(b,bitmapOffset,bitmapBytes,overflow);
        Reg cellListOffset=zero,pathOffset=zero,cellBytes=zero,pathBytes=zero;
        if(elementType!=null){
            nonzero(b,cellPopulation,invalid);
            Reg element=lookup(b,table(b,directory,"TypeLayoutRecord",invalid),elementType,invalid);
            constant(b,field(b,element,"TypeLayoutRecord","size_bytes"),elementSize,invalid);
            constant(b,field(b,element,"TypeLayoutRecord","stride_bytes"),stride,invalid);
            cellListOffset=alignDynamic(b,total,b.literal(8),overflow);cellBytes=checkedMultiply(b,cellPopulation,8,overflow);
            pathOffset=checkedAdd(b,cellListOffset,cellBytes,overflow);
            pathBytes=pathStorage==null?checkedMultiply(b,cellPopulation,R8NativeSidecars.stride("PathStepRecord"),overflow):pathStorage;
            total=checkedAdd(b,pathOffset,pathBytes,overflow);
        }
        Table a=table(b,directory,"AllocationHeader",invalid),d=table(b,directory,"DescriptorHeader",invalid),
                slices=table(b,directory,"SliceDescriptor",invalid),m=table(b,directory,"InitMapRecord",invalid);
        capacity(b,a,1,grow,invalid);capacity(b,d,1,grow,invalid);capacity(b,slices,4,grow,invalid);capacity(b,m,1,grow,invalid);
        Directory arenas=arenaDirectory(b,rt,invalid);
        long requiredAlign=Math.max(8,alignment);
        Request request=new Request("HEAP",b.literal(0),b.literal(0),bytes,b.literal(requiredAlign),requiredAlign,0,false,false);
        Fit fit=firstFit(b,directory,arenas,rt,request,total,b.literal(requiredAlign),grow,invalid);
        IntervalChange interval=prepareInterval(b,fit,intervalId,grow,invalid);
        Reg base=fit.address(),charge=fit.arena().charge(),payload=checkedAdd(b,base,payloadOffset,invalid),
                bitmap=checkedAdd(b,base,bitmapOffset,invalid),live=code(b,"ENUM_ALLOC_STATE","LIVE");
        Reg cellBase=elementType==null?zero:checkedAdd(b,base,cellListOffset,invalid);
        PreparedInsertion sliceInsert=insert(b,slices,"slice_id",List.of(
                slice(b,payloadId,"DYNAMIC_ARRAY_PAYLOAD",one,payload,b.literal(payloadBytes),charge),
                slice(b,bitmapId,"INIT_BITMAP",bitmapBytes,bitmap,bitmapBytes,charge),
                slice(b,cellListId,"ID_WORD",elementType==null?zero:cellPopulation,cellBase,cellBytes,charge),
                slice(b,leaseListId,"ID_WORD",zero,zero,zero,charge)),invalid);
        NewRecord allocation=record("AllocationHeader","allocation_id",allocationId,"generation",one,"kind",code(b,"ENUM_ALLOCATION_KIND","HEAP"),
                "state",live,"size_bytes",bytes,"alignment_bytes",b.literal(alignment),"physical_base",base,"charged_extent_bytes",total,
                "owner_actor_id",rt.actor(),"scope_id",rt.scope(),"rights_mask",b.literal(3),"shared_mode",code(b,"ENUM_SHARED_MODE","EXCLUSIVE"),
                "sync_binding_id",zero,"init_bitmap_ref",initId,"cell_table_ref",cellListId,"lease_table_ref",leaseListId,"pin_count",zero,
                "charge_id",charge,"region_contract_id",fit.arena().id(),"lifetime_id",lifetime);
        PreparedInsertion allocInsert=insert(b,a,"allocation_id",List.of(allocation),invalid);
        NewRecord descriptor=record("DescriptorHeader","descriptor_id",descriptorId,"value_kind",code(b,"TYPE_KIND_CODE","dynamic_array"),
                "type_registry_index",resultType,"state",code(b,"ENUM_VALUE_STATE","LIVE"),"owner_actor_id",rt.actor(),"scope_id",rt.scope(),
                "payload_ref",payloadId,"charge_id",field(b,d.descriptor(),"TableDescriptor","charge_id"));
        PreparedInsertion descInsert=insert(b,d,"descriptor_id",List.of(descriptor),invalid);
        NewRecord init=record("InitMapRecord","init_map_id",initId,"byte_size",bytes,"initialized_bits",bitmapId,"known_bits",zero,
                "evidence",code(b,"ENUM_INIT_EVIDENCE","KNOWN"),"charge_id",field(b,m.descriptor(),"TableDescriptor","charge_id"));
        PreparedInsertion initInsert=insert(b,m,"init_map_id",List.of(init),invalid);
        Allocation actual=new Allocation(descriptorId,allocationId,base,bytes,fit.arena().id(),charge);
        DynamicCells protectedCells=null;
        if(elementType!=null){
            Reg firstCell=ids.block(b,cellPopulation,invalid),firstPath=ids.block(b,cellPopulation,invalid),paths=checkedAdd(b,base,pathOffset,invalid);
            var cellBlock=R8NativeCellLowering.prepareBlock(b,table(b,directory,"TypedCellRecord",invalid),firstCell,cellPopulation,0,grow,invalid);
            var pathBlock=R8NativeCellLowering.prepareBlock(b,slices,firstPath,cellPopulation,4,grow,invalid);
            protectedCells=new DynamicCells(firstCell,firstPath,cellBase,paths,cellPopulation,elementType,elementSize,stride,cellBlock,pathBlock);
        }
        return new DynamicBacking(actual,fit,interval,payload,bitmap,bitmapBytes,usedBytes,length,capacity,List.of(sliceInsert,initInsert,allocInsert,descInsert),protectedCells);
    }
    /** Newly reserved backing is private; initialized logical elements acquire canonical padding, unused capacity stays uninitialized. */
    private static void initializeDynamicBacking(R8WordBuilder b,DynamicBacking prepared){
        Reg zero=b.literal(0),usedBytes=prepared.usedBytes();
        fill(b,prepared.allocation().address(),usedBytes,zero);
        initializeBitmap(b,prepared.bitmap(),prepared.bitmapBytes(),prepared.allocation().size(),false);
        Reg usedBitmapBytes=add(b,binary(b,"LSHR",usedBytes,b.literal(3)),not(b,eq(b,and(b,usedBytes,b.literal(7)),zero)));
        initializeBitmap(b,prepared.bitmap(),usedBitmapBytes,usedBytes,true);
    }
    private static void publishDynamicBacking(R8WordBuilder b,DynamicBacking prepared){
        Allocation actual=prepared.allocation();Reg payload=prepared.payload();
        setField(b,payload,"DynamicArrayPayload","allocation_id",actual.allocationId());
        setField(b,payload,"DynamicArrayPayload","generation",b.literal(1));
        setField(b,payload,"DynamicArrayPayload","length",prepared.length());
        setField(b,payload,"DynamicArrayPayload","capacity",prepared.capacity());
        setField(b,payload,"DynamicArrayPayload","owner_lease",actual.descriptorId());
        applyInterval(b,prepared.fit(),prepared.interval());
        for(PreparedInsertion insertion:prepared.insertions())R8NativeMemoryTransaction.applyInsertion(b,insertion);
    }
    /** Populate an actual protected root cell and exact INDEX path for every allocated capacity slot. */
    private static void materializeDynamicCells(R8WordBuilder b,DynamicBacking prepared){
        DynamicCells cells=Objects.requireNonNull(prepared.cells());String c="TypedCellRecord",s="SliceDescriptor";
        Reg i=b.fresh(),zero=b.literal(0),one=b.literal(1);b.literal(i,0);
        Label scan=b.label("protected-array-cell-initialize"),done=b.label("protected-array-cell-ready");
        R8NativeCellLowering.shiftBlock(b,cells.cellBlock());R8NativeCellLowering.shiftBlock(b,cells.pathBlock());
        b.mark(scan);b.branchZero(ult(b,i,cells.count()),done);
        Reg cellId=add(b,cells.firstCell(),i),pathId=add(b,cells.firstPath(),i),
                row=add(b,cells.cellBlock().start(),binary(b,"MULLO",i,b.literal(R8NativeSidecars.stride(c)))),
                slice=add(b,cells.pathBlock().start(),binary(b,"MULLO",i,b.literal(R8NativeSidecars.stride(s)))),
                path=add(b,cells.pathBase(),binary(b,"MULLO",i,b.literal(R8NativeSidecars.stride("PathStepRecord")))),
                lower=binary(b,"MULLO",i,b.literal(cells.stride()));
        b.storeWord(add(b,cells.cellList(),binary(b,"SHL",i,b.literal(3))),0,cellId);
        for(var item:Map.of("slice_id",pathId,"generation",one,"element_kind",code(b,"ENUM_SLICE_KIND","PATH_STEP"),
                "element_stride",b.literal(R8NativeSidecars.stride("PathStepRecord")),"used_count",one,"capacity_count",one,
                "base",path,"backing_extent",b.literal(R8NativeSidecars.stride("PathStepRecord")),"charge_id",prepared.allocation().arenaCharge(),
                "state",code(b,"ENUM_ALLOC_STATE","LIVE")).entrySet())setField(b,slice,s,item.getKey(),item.getValue());
        setField(b,path,"PathStepRecord","step_kind",code(b,"ENUM_PATH_KIND","INDEX"));setField(b,path,"PathStepRecord","tag_type_index",zero);
        setField(b,path,"PathStepRecord","value_lo",i);setField(b,path,"PathStepRecord","value_hi",zero);
        for(var item:Map.ofEntries(Map.entry("cell_id",cellId),Map.entry("allocation_id",prepared.allocation().allocationId()),Map.entry("generation",one),
                Map.entry("type_index",cells.elementType()),Map.entry("path_slice",pathId),Map.entry("lower",lower),
                Map.entry("upper",add(b,lower,b.literal(cells.elementSize()))),Map.entry("value_state",code(b,"ENUM_VALUE_STATE","UNINITIALIZED")),
                Map.entry("initialized",code(b,"ENUM_INIT_STATE","UNINITIALIZED")),Map.entry("active_member",zero),Map.entry("tag_present",zero),
                Map.entry("tag_type",zero),Map.entry("tag_lo",zero),Map.entry("tag_hi",zero),Map.entry("owner_scope",zero),Map.entry("descriptor_id",zero),
                Map.entry("charge_id",field(b,cells.cellBlock().table().descriptor(),"TableDescriptor","charge_id"))).entrySet())
            setField(b,row,c,item.getKey(),item.getValue());
        b.move(i,add(b,i,one));b.jump(scan);b.mark(done);
        R8NativeCellLowering.sealBlock(b,cells.cellBlock());R8NativeCellLowering.sealBlock(b,cells.pathBlock());
    }
    private static Reg dynamicPreparedCell(R8WordBuilder b,DynamicCells cells,Reg index){
        return add(b,cells.cellBlock().start(),binary(b,"MULLO",index,b.literal(R8NativeSidecars.stride("TypedCellRecord"))));
    }
    /** Dynamic array own backing and initialized-extent publication, including zero-byte buffers. */
    static Allocation dynamicNewLocked(R8WordBuilder b,Runtime rt,Reg directory,Reg resultType,Reg length,Reg capacity,
                                       long stride,long alignment,List<R8NativeManagedLowering.ValueShape> initial,
                                       IdentityRange ids,Label grow,Label overflow,Label invalid){
        equal(b,length,b.literal(initial.size()),invalid);
        DynamicBacking prepared=prepareDynamicBacking(b,rt,directory,resultType,length,capacity,stride,alignment,ids,grow,overflow,invalid);
        initializeDynamicBacking(b,prepared);
        Reg base=prepared.allocation().address();
        for(int i=0;i<initial.size();i++)R8NativeDynamicLowering.writeElement(b,add(b,base,b.literal(Math.multiplyExact(i,stride))),initial.get(i));
        publishDynamicBacking(b,prepared);return prepared.allocation();
    }
    static Allocation protectedDynamicNewLocked(R8WordBuilder b,Runtime rt,Reg directory,Reg resultType,Reg length,Reg capacity,
                                                long stride,long alignment,long elementSize,Reg elementType,List<R8NativeManagedLowering.ValueShape> initial,
                                                R8NativeManagedLowering.Environment env,IdentityRange ids,Label grow,Label overflow,Label conflict,Label invalid){
        equal(b,length,b.literal(initial.size()),invalid);
        var admitted=R8NativeProtectedDynamicLowering.prepareInitial(b,env,directory,initial,conflict,invalid);
        Reg descriptor=b.fresh(),allocation=b.fresh(),address=b.fresh(),size=b.fresh(),arena=b.fresh(),charge=b.fresh();
        Label empty=b.label("protected-array-empty-capacity"),complete=b.label("protected-array-new-published");b.branchZero(capacity,empty);
        DynamicBacking prepared=prepareDynamicBacking(b,rt,directory,resultType,length,capacity,stride,alignment,elementType,elementSize,ids,grow,overflow,invalid);
        initializeDynamicBacking(b,prepared);
        for(int i=0;i<initial.size();i++)R8NativeDynamicLowering.writeElement(b,add(b,prepared.allocation().address(),b.literal(Math.multiplyExact(i,stride))),initial.get(i));
        publishDynamicBacking(b,prepared);materializeDynamicCells(b,prepared);
        for(int i=0;i<admitted.size();i++)R8NativeProtectedDynamicLowering.publishCell(b,dynamicPreparedCell(b,prepared.cells(),b.literal(i)),admitted.get(i),true);
        var actual=prepared.allocation();b.move(descriptor,actual.descriptorId());b.move(allocation,actual.allocationId());b.move(address,actual.address());
        b.move(size,actual.size());b.move(arena,actual.arenaId());b.move(charge,actual.arenaCharge());b.jump(complete);
        b.mark(empty);constant(b,length,0,invalid);
        Allocation zero=dynamicNewLocked(b,rt,directory,resultType,length,capacity,stride,alignment,List.of(),ids,grow,overflow,invalid);
        b.move(descriptor,zero.descriptorId());b.move(allocation,zero.allocationId());b.move(address,zero.address());b.move(size,zero.size());b.move(arena,zero.arenaId());b.move(charge,zero.arenaCharge());b.mark(complete);
        return new Allocation(descriptor,allocation,address,size,arena,charge);
    }
    private static R8NativeAggregateMemory.ArrayRows startAggregateRows(R8WordBuilder b,DynamicBacking backing){
        DynamicCells cells=Objects.requireNonNull(backing.cells());
        R8NativeCellLowering.shiftBlock(b,cells.cellBlock());R8NativeCellLowering.shiftBlock(b,cells.pathBlock());
        Reg nextCell=b.fresh(),nextPath=b.fresh(),index=b.fresh(),path=b.fresh();
        b.move(nextCell,cells.firstCell());b.move(nextPath,cells.firstPath());b.literal(index,0);b.move(path,cells.pathBase());
        return new R8NativeAggregateMemory.ArrayRows(cells.cellBlock().start(),cells.pathBlock().start(),cells.cellList(),
                field(b,cells.cellBlock().table().descriptor(),"TableDescriptor","charge_id"),backing.allocation().arenaCharge(),
                nextCell,nextPath,index,path);
    }
    private static void sealAggregateRows(R8WordBuilder b,DynamicBacking backing){
        R8NativeCellLowering.sealBlock(b,backing.cells().cellBlock());R8NativeCellLowering.sealBlock(b,backing.cells().pathBlock());
    }
    private static R8NativeAggregateMemory.DynamicBacking aggregateBacking(R8WordBuilder b,Runtime rt,Reg directory,DynamicBacking prepared,long stride,Label invalid){
        Allocation actual=prepared.allocation();Reg scope=lookup(b,table(b,directory,"OwnerScopeRecord",invalid),rt.scope(),invalid);equal(b,field(b,scope,"OwnerScopeRecord","actor_id"),rt.actor(),invalid);Reg lifetime=field(b,scope,"OwnerScopeRecord","lifetime_id");nonzero(b,lifetime,invalid);
        return new R8NativeAggregateMemory.DynamicBacking(actual.allocationId(),b.literal(1),actual.descriptorId(),rt.actor(),rt.scope(),lifetime,actual.address(),actual.size(),prepared.length(),prepared.capacity(),actual.arenaCharge(),stride,true);
    }
    /** Actual aggregate initial values, active sidecars and array owner are published together on the new backing. */
    static Allocation aggregateDynamicNewLocked(R8WordBuilder b,Runtime rt,Reg directory,Reg resultType,Reg length,Reg capacity,long stride,long alignment,
                                                long size,Reg elementType,List<R8NativeManagedLowering.ValueShape> initial,R8NativeManagedLowering.Environment env,
                                                IdentityRange ids,R8NativeAggregateMemory.DynamicBinding carriers,Label grow,Label overflow,Label conflict,Label invalid){
        equal(b,length,b.literal(initial.size()),invalid);
        if(initial.isEmpty())return dynamicNewLocked(b,rt,directory,resultType,length,capacity,stride,alignment,List.of(),ids,grow,overflow,invalid);
        var prepared=R8NativeAggregateDynamic.prepareInitial(b,env,directory,initial,carriers,conflict,overflow,invalid);
        DynamicBacking backing=prepareDynamicBacking(b,rt,directory,resultType,length,capacity,stride,alignment,elementType,size,
                prepared.cells(),prepared.paths(),ids,grow,overflow,invalid);
        var destination=aggregateBacking(b,rt,directory,backing,stride,invalid);for(var element:prepared.elements())R8NativeAggregateMemory.admitArrayDestination(b,directory,element,carriers,destination,conflict,invalid);
        initializeDynamicBacking(b,backing);
        for(int i=0;i<prepared.elements().size();i++)R8NativeAggregateMemory.writeArrayElementBytes(b,prepared.elements().get(i),add(b,backing.allocation().address(),b.literal(Math.multiplyExact(i,stride))));
        publishDynamicBacking(b,backing);var rows=startAggregateRows(b,backing);
        for(int i=0;i<prepared.elements().size();i++)R8NativeAggregateMemory.emitArrayElementRows(b,prepared.elements().get(i),backing.allocation().allocationId(),b.literal(1),b.literal(Math.multiplyExact(i,stride)),rows);
        sealAggregateRows(b,backing);return backing.allocation();
    }
    record AggregateAppend(MetadataBacking backing,PreparedInsertion indexInsertion,R8NativeCellLowering.Block cells,R8NativeCellLowering.Block paths,
                           Reg firstCell,Reg firstPath,Reg indexId,Reg pathAddress,Reg appendedIndex,Table priorIndex,Reg priorRetirement,boolean shadowed){}
    /** Group one actual active-row population and replacement cell index into one pre-reserved backing. */
    static AggregateAppend prepareAggregateAppend(R8WordBuilder b,Runtime rt,Reg directory,R8NativeDynamicLowering.View view,
                                                   Reg count,Reg pathBytes,IdentityRange ids,RetirementShadow shadow,Label grow,Label overflow,Label invalid){
        nonzero(b,count,invalid);String a="AllocationHeader";
        Table prior=R8NativeGuardLowering.slice(b,directory,field(b,view.allocation(),a,"cell_table_ref"),"ID_WORD",invalid);
        Reg oldBytes=checkedMultiply(b,prior.used(),8,overflow),totalCount=checkedAdd(b,prior.used(),count,overflow),indexBytes=checkedMultiply(b,totalCount,8,overflow);
        Reg bytes=checkedAdd(b,pathBytes,indexBytes,overflow),indexId=ids.next(b,invalid),intervalId=ids.next(b,invalid);
        MetadataBacking backing=shadow==null?prepareMetadataBacking(b,rt,directory,bytes,intervalId,grow,invalid):
                prepareMetadataBackingShadow(b,rt,bytes,intervalId,shadow,grow,invalid);
        Reg index=checkedAdd(b,backing.address(),pathBytes,invalid),appended=checkedAdd(b,index,oldBytes,invalid);
        Reg firstCell=ids.block(b,count,invalid),firstPath=ids.block(b,count,invalid);
        Table slices=table(b,directory,"SliceDescriptor",invalid);capacity(b,slices,1,grow,invalid);
        PreparedInsertion indexInsertion=insert(b,slices,"slice_id",List.of(slice(b,indexId,"ID_WORD",totalCount,index,indexBytes,backing.charge())),invalid);
        var cellBlock=R8NativeCellLowering.prepareBlock(b,table(b,directory,"TypedCellRecord",invalid),firstCell,count,0,grow,invalid);
        var pathBlock=R8NativeCellLowering.prepareBlock(b,slices,firstPath,count,1,grow,invalid);
        Reg priorRetirement=forestRetiredSliceState(b,rt,directory,view.allocation(),prior,invalid);
        copy(b,index,prior.base(),oldBytes);
        return new AggregateAppend(backing,indexInsertion,cellBlock,pathBlock,firstCell,firstPath,indexId,backing.address(),appended,prior,priorRetirement,shadow!=null);
    }
    static R8NativeAggregateMemory.ArrayRows publishAggregateAppend(R8WordBuilder b,AggregateAppend append){
        if(!append.shadowed())commitMetadataBacking(b,append.backing());R8NativeMemoryTransaction.applyInsertion(b,append.indexInsertion());
        R8NativeCellLowering.shiftBlock(b,append.cells());R8NativeCellLowering.shiftBlock(b,append.paths());
        Reg cell=b.fresh(),path=b.fresh(),row=b.fresh(),base=b.fresh();
        b.move(cell,append.firstCell());b.move(path,append.firstPath());b.literal(row,0);b.move(base,append.pathAddress());
        return new R8NativeAggregateMemory.ArrayRows(append.cells().start(),append.paths().start(),append.appendedIndex(),
                field(b,append.cells().table().descriptor(),"TableDescriptor","charge_id"),append.backing().charge(),cell,path,row,base);
    }
    static void sealAggregateAppend(R8WordBuilder b,R8NativeDynamicLowering.View view,AggregateAppend append){
        R8NativeCellLowering.sealBlock(b,append.cells());R8NativeCellLowering.sealBlock(b,append.paths());
        setField(b,view.allocation(),"AllocationHeader","cell_table_ref",append.indexId());
        setField(b,append.priorIndex().descriptor(),"SliceDescriptor","state",append.priorRetirement());
    }
    record DynamicRenew(R8NativeDynamicLowering.View source,Reg original,Reg descriptorId,Reg newLength,
                        Reg newOwnerBinding,PreparedInsertion insertion){}
    /** Reserve a fresh protected owner for an in-place dynamic mutation without publishing it yet. */
    static DynamicRenew prepareDynamicRenew(R8WordBuilder b,Runtime rt,Reg directory,R8NativeDynamicLowering.View source,
                                             Reg newLength,Reg newId,Label grow,Label conflict,Label invalid){
        String h="DescriptorHeader",a="AllocationHeader";Reg original=field(b,source.descriptor(),h,"descriptor_id");
        atMost(b,newLength,source.capacity(),invalid);
        constant(b,field(b,source.allocation(),a,"pin_count"),0,conflict);
        noCleanup(b,directory,source.descriptor(),source.allocationId(),source.generation(),conflict,invalid);
        Table descriptors=table(b,directory,h,invalid);capacity(b,descriptors,1,grow,invalid);
        NewRecord record=record(h,"descriptor_id",newId,"value_kind",code(b,"TYPE_KIND_CODE","dynamic_array"),
                "type_registry_index",field(b,source.descriptor(),h,"type_registry_index"),"state",code(b,"ENUM_VALUE_STATE","LIVE"),
                "owner_actor_id",rt.actor(),"scope_id",rt.scope(),"payload_ref",field(b,source.descriptor(),h,"payload_ref"),
                "charge_id",field(b,descriptors.descriptor(),"TableDescriptor","charge_id"));
        PreparedInsertion insertion=insert(b,descriptors,"descriptor_id",List.of(record),invalid);
        Reg owner=b.fresh();Label externalLease=b.label("array-owner-retain-lease"),ready=b.label("array-owner-renewed");
        b.branchZero(eq(b,source.ownerBinding(),original),externalLease);b.move(owner,newId);b.jump(ready);
        b.mark(externalLease);b.move(owner,source.ownerBinding());b.mark(ready);
        return new DynamicRenew(source,original,newId,newLength,owner,insertion);
    }
    static void publishDynamicRenew(R8WordBuilder b,DynamicRenew prepared){
        String h="DescriptorHeader",p="DynamicArrayPayload";
        setField(b,prepared.source().descriptor(),h,"state",code(b,"ENUM_VALUE_STATE","MOVED"));
        setField(b,prepared.source().payload(),p,"length",prepared.newLength());
        setField(b,prepared.source().payload(),p,"owner_lease",prepared.newOwnerBinding());
        R8NativeMemoryTransaction.applyInsertion(b,prepared.insertion());
    }
    private record ReturnedExtent(Table table,Reg lower,Reg upper,Reg left,Reg right,Reg rightUpper,Reg removeSource,Reg removeBytes,Reg reducedCount,
                                  PreparedInsertion insertion){}
    private static ReturnedExtent prepareReturn(R8WordBuilder b,Reg directory,Arena arena,Reg lower,Reg upper,Reg newId,Label grow,Label fail){
        return prepareReturn(b,table(b,directory,"FreeIntervalRecord",fail),arena,lower,upper,newId,grow,fail);
    }
    private static ReturnedExtent prepareReturn(R8WordBuilder b,Table table,Arena arena,Reg lower,Reg upper,Reg newId,Label grow,Label fail){
        require(b,ult(b,lower,upper),fail);atMost(b,upper,arena.extent(),fail);
        String k=table.kind();
        Reg i=b.fresh(),left=b.fresh(),right=b.fresh(),rightIndex=b.fresh(),rightUpper=b.fresh();
        for(Reg r:List.of(i,left,right,rightIndex,rightUpper))b.literal(r,0);
        Label scan=b.label("return-interval-scan"),next=b.label("return-interval-next"),rightCase=b.label("return-interval-right"),found=b.label("return-neighbors");
        b.mark(scan);b.branchZero(ult(b,i,table.used()),found);Reg current=row(b,table,i,fail);
        b.branchZero(eq(b,field(b,current,k,"arena_id"),arena.id()),next);
        b.branchZero(eq(b,field(b,current,k,"state"),code(b,"ENUM_ALLOC_STATE","LIVE")),next);
        Reg lo=field(b,current,k,"lower"),hi=field(b,current,k,"upper");
        require(b,ult(b,lo,hi),fail);atMost(b,hi,arena.extent(),fail);
        constant(b,and(b,ult(b,lower,hi),ult(b,lo,upper)),0,fail);
        b.branchZero(eq(b,hi,lower),rightCase);constant(b,left,0,fail);b.move(left,current);
        b.mark(rightCase);b.branchZero(eq(b,lo,upper),next);constant(b,right,0,fail);b.move(right,current);b.move(rightIndex,i);b.move(rightUpper,hi);
        b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(found);
        // Prepare only the applicable action: one insertion for an isolated interval or one row removal for coalescing both neighbors.
        Reg source=b.fresh(),bytes=b.fresh(),reduced=b.fresh();
        Label mayInsert=b.label("return-interval-candidate"),prepared=b.label("return-interval-prepared");
        b.branchZero(and(b,not(b,eq(b,left,b.literal(0))),not(b,eq(b,right,b.literal(0)))),mayInsert);
        Reg remaining=checkedSubtract(b,table.used(),add(b,rightIndex,b.literal(1)),fail);
        b.move(source,checkedAdd(b,right,b.literal(table.stride()),fail));b.move(bytes,checkedMultiply(b,remaining,table.stride(),fail));
        b.move(reduced,checkedSubtract(b,table.used(),b.literal(1),fail));b.jump(prepared);
        b.mark(mayInsert);b.branchZero(and(b,eq(b,left,b.literal(0)),eq(b,right,b.literal(0))),prepared);
        capacity(b,table,1,grow,fail);
        NewRecord record=record(k,"interval_id",newId,"arena_id",arena.id(),"lower",lower,"upper",upper,
                "charge_id",field(b,table.descriptor(),"TableDescriptor","charge_id"),"state",code(b,"ENUM_ALLOC_STATE","LIVE"));
        PreparedInsertion insertion=R8NativeMemoryTransaction.prepareInsertion(b,table,List.of("arena_id","lower"),List.of(record),fail);
        b.mark(prepared);return new ReturnedExtent(table,lower,upper,left,right,rightUpper,source,bytes,reduced,insertion);
    }
    /** Preflight the return topology and intermediate capacity after the already-prepared consumption. */
    private static void preflightReturnAfterFit(R8WordBuilder b,Fit fit,Arena oldArena,Reg oldLo,Reg oldHi,Label grow,Label invalid){
        require(b,ult(b,oldLo,oldHi),invalid);atMost(b,oldHi,oldArena.extent(),invalid);
        Table table=fit.table();String k=table.kind();Reg i=b.fresh(),left=b.fresh(),right=b.fresh();
        b.literal(i,0);b.literal(left,0);b.literal(right,0);
        Label scan=b.label("replacement-return-scan"),next=b.label("replacement-return-next"),done=b.label("replacement-return-topology");
        b.mark(scan);b.branchZero(ult(b,i,table.used()),done);Reg row=row(b,table,i,invalid);
        b.branchZero(eq(b,field(b,row,k,"arena_id"),oldArena.id()),next);
        b.branchZero(eq(b,field(b,row,k,"state"),code(b,"ENUM_ALLOC_STATE","LIVE")),next);
        Reg lo=field(b,row,k,"lower"),hi=field(b,row,k,"upper");
        require(b,ult(b,lo,hi),invalid);atMost(b,hi,oldArena.extent(),invalid);
        constant(b,and(b,ult(b,oldLo,hi),ult(b,lo,oldHi)),0,invalid);
        Reg different=not(b,eq(b,row,fit.row()));
        Reg staysLeft=binary(b,"OR",different,ult(b,fit.end(),fit.hi()));
        Reg staysRight=binary(b,"OR",different,ult(b,fit.lo(),fit.start()));
        Reg leftAdjacent=and(b,eq(b,hi,oldLo),staysLeft),rightAdjacent=and(b,eq(b,lo,oldHi),staysRight);
        constant(b,and(b,left,leftAdjacent),0,invalid);constant(b,and(b,right,rightAdjacent),0,invalid);
        b.move(left,binary(b,"OR",left,leftAdjacent));b.move(right,binary(b,"OR",right,rightAdjacent));
        b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);
        Reg newUsed=checkedAdd(b,checkedSubtract(b,table.used(),b.literal(1),invalid),
                add(b,ult(b,fit.lo(),fit.start()),ult(b,fit.end(),fit.hi())),invalid);
        Reg remaining=checkedSubtract(b,table.capacity(),newUsed,invalid);
        Reg isolated=not(b,binary(b,"OR",left,right));atMost(b,isolated,remaining,grow);
    }
    private static Reg dynamicRetirementLeases(R8WordBuilder b,Reg directory,R8NativeDynamicLowering.View view,Label conflict,Label invalid){
        Table ids=R8NativeGuardLowering.slice(b,directory,field(b,view.allocation(),"AllocationHeader","lease_table_ref"),"ID_WORD",invalid);
        Table leases=table(b,directory,"LeaseRecord",invalid);String k=leases.kind();
        Reg cursor=b.fresh(),ownerLease=b.fresh();b.literal(cursor,0);b.literal(ownerLease,0);
        Label scan=b.label("replacement-lease-scan"),next=b.label("replacement-lease-next"),ordinary=b.label("replacement-ordinary-lease"),done=b.label("replacement-leases-clear");
        b.mark(scan);b.branchZero(ult(b,cursor,ids.used()),done);Reg id=loadWord(b,row(b,ids,cursor,invalid),0),entry=lookup(b,leases,id,invalid);
        equal(b,field(b,entry,k,"allocation_id"),view.allocationId(),invalid);equal(b,field(b,entry,k,"generation"),view.generation(),invalid);
        constant(b,field(b,entry,k,"pin_count"),0,conflict);
        b.branchZero(eq(b,id,view.ownerBinding()),ordinary);
        expectedField(b,entry,k,"state",R8NativeSidecars.enumCode("ENUM_LEASE_STATE","ACTIVE"),invalid);b.move(ownerLease,entry);b.jump(next);
        b.mark(ordinary);expectedField(b,entry,k,"state",R8NativeSidecars.enumCode("ENUM_LEASE_STATE","RELEASED"),conflict);
        b.mark(next);b.move(cursor,add(b,cursor,b.literal(1)));b.jump(scan);b.mark(done);
        Reg descriptorId=field(b,view.descriptor(),"DescriptorHeader","descriptor_id");
        Reg direct=eq(b,descriptorId,view.ownerBinding());
        equal(b,direct,eq(b,ownerLease,b.literal(0)),invalid);return ownerLease;
    }
    record DynamicRelocation(Allocation replacement,Retirement retired,R8NativeDynamicLowering.OwnerTransition owner){}
    /** Replace a dynamic buffer, preflighting both interval changes and all old metadata before private writes. */
    static DynamicRelocation dynamicRelocateLocked(R8WordBuilder b,Runtime rt,Reg directory,R8NativeDynamicLowering.View view,
                                                    Reg resultType,Reg newLength,long stride,long alignment,
                                                    R8NativeManagedLowering.ValueShape fillValue,R8NativeManagedLowering.Environment env,
                                                    IdentityRange ids,R8NativeAggregateMemory.DynamicBinding carriers,R8NativeDynamicRace.Writer race,Label grow,Label overflow,Label conflict,Label invalid){
        boolean protectedElement=R8NativeManagedLowering.supportsProtectedLeaf(fillValue.type());
        boolean aggregateElement=R8NativeAggregateDynamic.supports(env.graph(),fillValue.type());
        require(b,ult(b,view.capacity(),newLength),invalid);
        String a="AllocationHeader",h="DescriptorHeader";Reg oldRecord=view.allocation(),oldId=field(b,view.descriptor(),h,"descriptor_id");
        constant(b,field(b,oldRecord,a,"pin_count"),0,conflict);
        noCleanup(b,directory,view.descriptor(),view.allocationId(),view.generation(),conflict,invalid);
        Reg ownerLease=dynamicRetirementLeases(b,directory,view,conflict,invalid);
        AllocationIdentity old=allocationOf(view);noLiveAtomic(b,directory,old,conflict,invalid);
        R8NativeProtectedDynamicLowering.Relocation protectedPlan=null;
        R8NativeAggregateDynamic.Relocation aggregatePlan=null;
        if(protectedElement)protectedPlan=R8NativeProtectedDynamicLowering.prepareRelocation(b,env,directory,view,newLength,fillValue,conflict,invalid);
        else if(aggregateElement)aggregatePlan=R8NativeAggregateDynamic.prepareRelocation(b,env,directory,view,newLength,fillValue,carriers,conflict,overflow,invalid);
        else noStoredOwners(b,directory,old,conflict,invalid);
        Directory arenas=arenaDirectory(b,rt,invalid);
        Arena original=arena(b,arenas,field(b,oldRecord,a,"region_contract_id"),invalid);
        equal(b,original.charge(),field(b,oldRecord,a,"charge_id"),invalid);
        Reg oldLo=checkedSubtract(b,view.base(),original.base(),invalid),oldExtent=field(b,oldRecord,a,"charged_extent_bytes"),
                oldHi=checkedAdd(b,oldLo,oldExtent,invalid);
        atMost(b,oldHi,original.extent(),invalid);atMost(b,field(b,oldRecord,a,"size_bytes"),oldExtent,invalid);
        RetireSlices slices=retireSlices(b,directory,old,arenas,invalid);
        Table payloadSlice=R8NativeGuardLowering.slice(b,directory,field(b,view.descriptor(),h,"payload_ref"),"DYNAMIC_ARRAY_PAYLOAD",invalid);
        preflightSliceRange(b,arenas,payloadSlice,invalid);
        matchingReferences(b,directory,old,(descriptor,payload,ps,path)->{
            preflightSliceRange(b,arenas,ps,invalid);preflightSliceRange(b,arenas,path,invalid);
        },invalid);
        cellPaths(b,directory,slices.cellIds(),old,arenas,original,oldLo,oldHi,false,invalid);
        Table races=table(b,directory,"RaceIntervalRecord",invalid),views=table(b,directory,"LogicalViewRecord",invalid);
        Reg oldUsed=checkedMultiply(b,view.length(),stride,invalid);
        initialized(b,directory,new R8NativeGuardLowering.Access(view.base(),b.literal(0),oldUsed,oldRecord,view.initMap()),invalid);
        DynamicBacking next=protectedElement?
                prepareDynamicBacking(b,rt,directory,resultType,newLength,newLength,stride,alignment,env.index(b,fillValue.type()),env.layouts().get(fillValue.type().id()).size().longValueExact(),ids,grow,overflow,invalid):
                aggregateElement?prepareDynamicBacking(b,rt,directory,resultType,newLength,newLength,stride,alignment,env.index(b,fillValue.type()),
                        env.layouts().get(fillValue.type().id()).size().longValueExact(),aggregatePlan.cells(),aggregatePlan.paths(),ids,grow,overflow,invalid):
                prepareDynamicBacking(b,rt,directory,resultType,newLength,newLength,stride,alignment,ids,grow,overflow,invalid);
        Reg retiredIntervalId=ids.next(b,invalid),nextBase=next.allocation().address(),nextEnd=checkedAdd(b,nextBase,sub(b,next.fit().end(),next.fit().start()),invalid);
        Reg oldEnd=checkedAdd(b,view.base(),oldExtent,invalid);
        constant(b,and(b,ult(b,nextBase,oldEnd),ult(b,view.base(),nextEnd)),0,invalid);
        preflightReturnAfterFit(b,next.fit(),original,oldLo,oldHi,grow,invalid);
        Reg addedSlices=next.cells()==null?b.literal(4):checkedAdd(b,b.literal(4),next.cells().count(),invalid);
        race.beforeRelocation(b,directory,next.allocation(),addedSlices,grow,invalid);
        initializeDynamicBacking(b,next);
        if(aggregateElement)R8NativeAggregateDynamic.writeRelocationBytes(b,env,directory,aggregatePlan,aggregateBacking(b,rt,directory,next,stride,invalid),newLength,stride,conflict,overflow,invalid);
        else{
            R8NativeDynamicLowering.copyElements(b,view.base(),nextBase,view.length(),stride,fillValue,env.graph(),invalid);
            R8NativeDynamicLowering.fillElements(b,nextBase,view.length(),newLength,stride,fillValue);
        }
        // Every guard, old retirement proof and both capacity changes have been prepared before mutating any live record.
        race.mutationStarted(b);
        publishDynamicBacking(b,next);
        if(protectedPlan!=null){
            materializeDynamicCells(b,next);Reg i=b.fresh();b.literal(i,0);
            Label scan=b.label("protected-relocation-cells"),filled=b.label("protected-relocation-fill-cell"),then=b.label("protected-relocation-cell-next"),ready=b.label("protected-relocation-cells-ready");
            b.mark(scan);b.branchZero(ult(b,i,newLength),ready);Reg target=dynamicPreparedCell(b,next.cells(),i);
            b.branchZero(ult(b,i,view.length()),filled);
            Reg source=R8NativeProtectedDynamicLowering.trustedCell(b,protectedPlan.source(),i);
            R8NativeProtectedDynamicLowering.publishCell(b,target,new R8NativeManagedLowering.ProtectedValue(field(b,source,"TypedCellRecord","descriptor_id"),field(b,source,"TypedCellRecord","owner_scope")),true);
            b.jump(then);b.mark(filled);R8NativeProtectedDynamicLowering.publishCell(b,target,protectedPlan.fill(),true);
            b.mark(then);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(ready);
        }
        if(aggregatePlan!=null){
            var rows=startAggregateRows(b,next);
            R8NativeAggregateDynamic.emitRelocationRows(b,aggregatePlan,next.allocation().allocationId(),b.literal(1),newLength,stride,rows);
            sealAggregateRows(b,next);
        }
        Label unresolved=b.label("replacement-publication-unknown"),complete=b.label("replacement-commit-ready");
        ReturnedExtent returned=prepareReturn(b,directory,original,oldLo,oldHi,retiredIntervalId,unresolved,unresolved);
        cellPaths(b,directory,slices.cellIds(),old,arenas,original,oldLo,oldHi,true,unresolved);
        matchingReferences(b,directory,old,(descriptor,payload,ps,path)->{
            setField(b,descriptor,h,"state",code(b,"ENUM_VALUE_STATE","INVALIDATED"));
            retireSlice(b,ps,original,oldLo,oldHi,unresolved);retireSlice(b,path,original,oldLo,oldHi,unresolved);
        },unresolved);
        retireSlice(b,payloadSlice,original,oldLo,oldHi,unresolved);retireSlice(b,slices.bitmap(),original,oldLo,oldHi,unresolved);
        Label noKnown=b.label("replacement-no-known-bitmap"),noLease=b.label("replacement-no-owner-lease");
        b.branchZero(slices.known().descriptor(),noKnown);retireSlice(b,slices.known(),original,oldLo,oldHi,unresolved);b.mark(noKnown);
        b.branchZero(ownerLease,noLease);setField(b,ownerLease,"LeaseRecord","state",code(b,"ENUM_LEASE_STATE","RELEASED"));b.mark(noLease);
        retireSlice(b,slices.cellIds(),original,oldLo,oldHi,unresolved);retireSlice(b,slices.leaseIds(),original,oldLo,oldHi,unresolved);
        setField(b,slices.initRecord(),"InitMapRecord","evidence",code(b,"ENUM_INIT_EVIDENCE","UNKNOWN"));
        compactAllocationRecords(b,races,"allocation_id","generation",old);compactAllocationRecords(b,views,"allocation_id","generation",old);
        setField(b,view.descriptor(),h,"state",code(b,"ENUM_VALUE_STATE","MOVED"));setField(b,oldRecord,a,"state",code(b,"ENUM_ALLOC_STATE","RETIRED"));
        applyReturn(b,returned);b.jump(complete);
        b.mark(unresolved);setField(b,view.descriptor(),h,"state",code(b,"ENUM_VALUE_STATE","UNKNOWN"));setField(b,oldRecord,a,"state",code(b,"ENUM_ALLOC_STATE","UNKNOWN"));
        Reg newRecord=lookup(b,table(b,directory,a,invalid),next.allocation().allocationId(),invalid);
        setField(b,newRecord,a,"state",code(b,"ENUM_ALLOC_STATE","UNKNOWN"));
        Reg newDescriptor=lookup(b,table(b,directory,h,invalid),next.allocation().descriptorId(),invalid);
        setField(b,newDescriptor,h,"state",code(b,"ENUM_VALUE_STATE","UNKNOWN"));
        b.jump(invalid);b.mark(complete);
        Allocation allocation=next.allocation();Retirement retirement=new Retirement(view.allocationId(),view.generation(),original.id(),oldLo,oldHi,original.charge());
        return new DynamicRelocation(allocation,retirement,new R8NativeDynamicLowering.OwnerTransition(oldId,allocation.descriptorId(),
                view.allocationId(),view.generation(),allocation.allocationId(),b.literal(1),view.length(),newLength,newLength));
    }
    private static void applyReturn(R8WordBuilder b,ReturnedExtent r){
        Label withoutLeft=b.label("return-without-left"),leftOnly=b.label("return-left-only"),insert=b.label("return-new-interval"),done=b.label("return-interval-observed");
        String k="FreeIntervalRecord";b.branchZero(r.left(),withoutLeft);b.branchZero(r.right(),leftOnly);
        setField(b,r.left(),k,"upper",r.rightUpper());copy(b,r.right(),r.removeSource(),r.removeBytes());setField(b,r.table().descriptor(),"TableDescriptor","used_count",r.reducedCount());b.jump(done);
        b.mark(leftOnly);setField(b,r.left(),k,"upper",r.upper());b.jump(done);
        b.mark(withoutLeft);b.branchZero(r.right(),insert);setField(b,r.right(),k,"lower",r.lower());b.jump(done);
        b.mark(insert);R8NativeMemoryTransaction.applyInsertion(b,r.insertion());b.mark(done);
    }
    record RetirementShadow(Table original,Reg descriptor,Reg base,Reg capacity,Reg extent){}
    static void requireRetirementScratchDisjointFreeLocked(R8WordBuilder b,Runtime rt,Reg directory,R8NativeRaceLowering.Region scratch,Label invalid){
        Directory arenas=arenaDirectory(b,rt,invalid);Table free=table(b,directory,"FreeIntervalRecord",invalid);
        Reg end=checkedAdd(b,scratch.base(),scratch.extent(),invalid),i=b.fresh();b.literal(i,0);
        Label scan=b.label("retirement-scratch-free-scan"),next=b.label("retirement-scratch-free-next"),done=b.label("retirement-scratch-free-clear");
        b.branchZero(scratch.extent(),done);b.mark(scan);b.branchZero(ult(b,i,free.used()),done);
        Reg row=row(b,free,i,invalid);
        b.branchZero(eq(b,field(b,row,free.kind(),"state"),code(b,"ENUM_ALLOC_STATE","LIVE")),next);
        Arena arena=arena(b,arenas,field(b,row,free.kind(),"arena_id"),invalid);
        Reg lo=field(b,row,free.kind(),"lower"),hi=field(b,row,free.kind(),"upper");require(b,ult(b,lo,hi),invalid);atMost(b,hi,arena.extent(),invalid);
        Reg first=checkedAdd(b,arena.base(),lo,invalid),last=checkedAdd(b,arena.base(),hi,invalid);
        constant(b,and(b,ult(b,scratch.base(),last),ult(b,first,end)),0,invalid);
        b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);
    }
    static RetirementShadow prepareRetirementShadow(R8WordBuilder b,Reg directory,R8NativeRaceLowering.Region region,Label growth,Label invalid){
        Table original=table(b,directory,"FreeIntervalRecord",invalid);Reg rows=checkedMultiply(b,region.capacity(),original.stride(),invalid);
        long header=R8NativeSidecars.stride("TableDescriptor");equal(b,region.extent(),checkedAdd(b,b.literal(header),rows,invalid),invalid);
        pointer(b,region.base(),8,invalid);nonzero(b,region.chargeId(),invalid);checkedAdd(b,region.base(),region.extent(),invalid);
        Reg capacity=b.fresh();Label bounded=b.label("retirement-shadow-capacity"),ready=b.label("retirement-shadow-ready");
        b.branchZero(ult(b,region.capacity(),original.capacity()),bounded);b.move(capacity,region.capacity());b.jump(ready);
        b.mark(bounded);b.move(capacity,original.capacity());b.mark(ready);atMost(b,original.used(),capacity,growth);
        Reg base=checkedAdd(b,region.base(),b.literal(header),invalid),extent=checkedMultiply(b,capacity,original.stride(),invalid);
        copy(b,region.base(),original.descriptor(),b.literal(header));setField(b,region.base(),"TableDescriptor","base",base);
        setField(b,region.base(),"TableDescriptor","capacity_count",capacity);setField(b,region.base(),"TableDescriptor","backing_extent",extent);
        setField(b,region.base(),"TableDescriptor","lock_owner",b.literal(0));
        copy(b,base,original.base(),checkedMultiply(b,original.used(),original.stride(),invalid));
        return new RetirementShadow(original,region.base(),base,capacity,extent);
    }
    private static Table retirementShadowTable(R8WordBuilder b,RetirementShadow shadow){
        return new Table(shadow.descriptor(),shadow.base(),field(b,shadow.descriptor(),"TableDescriptor","used_count"),shadow.capacity(),shadow.extent(),shadow.original().kind(),shadow.original().stride());
    }
    /** Actual forest owner already validated, directory gate held. All original table and backing guards precede publication. */
    static void stageContainedReturn(R8WordBuilder b,Runtime runtime,Reg directory,RetirementShadow shadow,Reg descriptor,Reg allocation,Reg id,
                                     Reg generation,Reg valueKind,Reg intervalId,Label growth,Label conflict,Label invalid){
        String a="AllocationHeader",d="DescriptorHeader";Directory arenas=arenaDirectory(b,runtime,invalid);
        Arena backing=arena(b,arenas,field(b,allocation,a,"region_contract_id"),invalid);
        equal(b,backing.charge(),field(b,allocation,a,"charge_id"),invalid);
        constant(b,backing.kind(),R8NativeSidecars.enumCode("ENUM_ALLOCATION_KIND","HEAP"),invalid);
        constant(b,backing.state(),R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","LIVE"),invalid);
        Reg lower=checkedSubtract(b,field(b,allocation,a,"physical_base"),backing.base(),invalid);
        Reg upper=checkedAdd(b,lower,field(b,allocation,a,"charged_extent_bytes"),invalid);
        atMost(b,field(b,allocation,a,"size_bytes"),checkedSubtract(b,upper,lower,invalid),invalid);
        AllocationIdentity identity=new AllocationIdentity(allocation,id,generation);
        RetireSlices slices=retireSlices(b,directory,identity,arenas,invalid);
        matchingReferences(b,directory,identity,(alias,payload,ps,path)->{noCleanupForDescriptor(b,directory,alias,conflict,invalid);
            preflightSliceRange(b,arenas,ps,invalid);preflightSliceRange(b,arenas,path,invalid);},invalid);
        Label reference=b.label("contained-retirement-reference-owner");b.branchZero(eq(b,valueKind,code(b,"TYPE_KIND_CODE","dynamic_array")),reference);
        Table payload=R8NativeGuardLowering.slice(b,directory,field(b,descriptor,d,"payload_ref"),"DYNAMIC_ARRAY_PAYLOAD",invalid);preflightSliceRange(b,arenas,payload,invalid);
        b.mark(reference);cellPaths(b,directory,slices.cellIds(),identity,arenas,backing,lower,upper,false,invalid);
        table(b,directory,"RaceIntervalRecord",invalid);table(b,directory,"LogicalViewRecord",invalid);
        applyReturn(b,prepareReturn(b,retirementShadowTable(b,shadow),backing,lower,upper,intervalId,growth,invalid));
    }
    /** Commit only prepared logical owner retirement; the shared free table is published once after all owners. */
    static void commitContainedOwner(R8WordBuilder b,Runtime runtime,Reg directory,Reg descriptor,Reg allocation,Reg id,Reg generation,
                                     Reg valueKind,Reg ownerLease,Label unknown){
        String a="AllocationHeader",d="DescriptorHeader";Directory arenas=arenaDirectory(b,runtime,unknown);
        Arena backing=arena(b,arenas,field(b,allocation,a,"region_contract_id"),unknown);
        Reg lower=checkedSubtract(b,field(b,allocation,a,"physical_base"),backing.base(),unknown);
        Reg upper=checkedAdd(b,lower,field(b,allocation,a,"charged_extent_bytes"),unknown);
        AllocationIdentity identity=new AllocationIdentity(allocation,id,generation);RetireSlices slices=retireSlices(b,directory,identity,arenas,unknown);
        cellPaths(b,directory,slices.cellIds(),identity,arenas,backing,lower,upper,true,unknown);
        matchingReferences(b,directory,identity,(alias,payload,ps,path)->{
            setField(b,alias,d,"state",code(b,"ENUM_VALUE_STATE","INVALIDATED"));retireSlice(b,ps,backing,lower,upper,unknown);retireSlice(b,path,backing,lower,upper,unknown);
        },unknown);
        Label reference=b.label("contained-owner-reference-retired");b.branchZero(eq(b,valueKind,code(b,"TYPE_KIND_CODE","dynamic_array")),reference);
        Table payload=R8NativeGuardLowering.slice(b,directory,field(b,descriptor,d,"payload_ref"),"DYNAMIC_ARRAY_PAYLOAD",unknown);
        retireSlice(b,payload,backing,lower,upper,unknown);b.mark(reference);
        Label noLease=b.label("contained-owner-no-lease");b.branchZero(ownerLease,noLease);setField(b,ownerLease,"LeaseRecord","state",code(b,"ENUM_LEASE_STATE","RELEASED"));b.mark(noLease);
        retireSlice(b,slices.bitmap(),backing,lower,upper,unknown);Label noKnown=b.label("contained-owner-no-known-bits");
        b.branchZero(slices.known().descriptor(),noKnown);retireSlice(b,slices.known(),backing,lower,upper,unknown);b.mark(noKnown);
        retireSlice(b,slices.cellIds(),backing,lower,upper,unknown);retireSlice(b,slices.leaseIds(),backing,lower,upper,unknown);
        setField(b,slices.initRecord(),"InitMapRecord","evidence",code(b,"ENUM_INIT_EVIDENCE","UNKNOWN"));
        compactAllocationRecords(b,table(b,directory,"RaceIntervalRecord",unknown),"allocation_id","generation",identity);
        compactAllocationRecords(b,table(b,directory,"LogicalViewRecord",unknown),"allocation_id","generation",identity);
        setField(b,descriptor,d,"state",code(b,"ENUM_VALUE_STATE","INVALIDATED"));setField(b,allocation,a,"state",code(b,"ENUM_ALLOC_STATE","RETIRED"));
    }
    static void publishRetirementShadow(R8WordBuilder b,RetirementShadow shadow,Reg count,Reg bytes){
        copy(b,shadow.original().base(),shadow.base(),bytes);
        setField(b,shadow.original().descriptor(),"TableDescriptor","used_count",count);
    }
    private static void noLeases(R8WordBuilder b,Reg directory,Reference reference,Label borrow,Label invalid){
        noLeases(b,directory,allocationOf(reference),borrow,invalid);
    }
    private static void noLeases(R8WordBuilder b,Reg directory,AllocationIdentity reference,Label borrow,Label invalid){
        Table ids=R8NativeGuardLowering.slice(b,directory,field(b,reference.allocation(),"AllocationHeader","lease_table_ref"),"ID_WORD",invalid);
        Table leases=table(b,directory,"LeaseRecord",invalid);String k=leases.kind();Reg i=b.fresh();b.literal(i,0);
        Label scan=b.label("retire-lease-scan"),done=b.label("retire-leases-clear");
        b.mark(scan);b.branchZero(ult(b,i,ids.used()),done);
        Reg lease=lookup(b,leases,loadWord(b,row(b,ids,i,invalid),0),invalid);
        equal(b,field(b,lease,k,"allocation_id"),reference.allocationId(),invalid);equal(b,field(b,lease,k,"generation"),reference.generation(),invalid);
        Reg state=field(b,lease,k,"state");
        constant(b,eq(b,state,code(b,"ENUM_LEASE_STATE","ACTIVE")),0,borrow);
        equal(b,state,code(b,"ENUM_LEASE_STATE","RELEASED"),invalid);
        b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);
    }
    private static void noCleanup(R8WordBuilder b,Reg directory,Reference reference,Label ownership,Label invalid){
        noCleanup(b,directory,reference.descriptor(),reference.allocationId(),reference.generation(),ownership,invalid);
    }
    private static void noCleanup(R8WordBuilder b,Reg directory,Reg descriptor,Reg allocationId,Reg generation,Label ownership,Label invalid){
        Table reservations=table(b,directory,"CleanupReservationRecord",invalid),resources=table(b,directory,"CleanupResourceRecord",invalid);
        Reg i=b.fresh();b.literal(i,0);String k=reservations.kind(),r=resources.kind();
        Label scan=b.label("retire-cleanup-scan"),next=b.label("retire-cleanup-next"),done=b.label("retire-cleanup-clear");
        b.mark(scan);b.branchZero(ult(b,i,reservations.used()),done);
        Reg item=row(b,reservations,i,invalid),state=field(b,item,k,"state");
        Reg unresolved=eq(b,state,code(b,"ENUM_CLEANUP_STATE","UNKNOWN"));
        Reg active=binary(b,"OR",unresolved,binary(b,"OR",eq(b,state,code(b,"ENUM_CLEANUP_STATE","REGISTERED")),eq(b,state,code(b,"ENUM_CLEANUP_STATE","RUNNING"))));
        b.branchZero(active,next);
        Reg resource=lookup(b,resources,field(b,item,k,"resource_identity"),invalid);
        Reg ownsAllocation=and(b,eq(b,field(b,resource,r,"allocation_id"),allocationId),eq(b,field(b,resource,r,"allocation_generation"),generation));
        Reg ownsDescriptor=eq(b,field(b,resource,r,"descriptor_id"),field(b,descriptor,"DescriptorHeader","descriptor_id"));
        Reg related=binary(b,"OR",ownsAllocation,ownsDescriptor);constant(b,and(b,related,unresolved),0,invalid);constant(b,related,0,ownership);
        b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);
    }
    private record AllocationIdentity(Reg allocation,Reg allocationId,Reg generation){}
    private static AllocationIdentity allocationOf(Reference ref){return new AllocationIdentity(ref.allocation(),ref.allocationId(),ref.generation());}
    private static AllocationIdentity allocationOf(R8NativeDynamicLowering.View view){return new AllocationIdentity(view.allocation(),view.allocationId(),view.generation());}
    private static void noLiveAtomic(R8WordBuilder b,Reg directory,AllocationIdentity reference,Label conflict,Label invalid){
        Table locations=table(b,directory,"AtomicLocationRecord",invalid);Reg i=b.fresh();b.literal(i,0);String k=locations.kind();
        Label scan=b.label("retire-atomic-scan"),next=b.label("retire-atomic-next"),done=b.label("retire-atomic-clear");
        b.mark(scan);b.branchZero(ult(b,i,locations.used()),done);Reg row=row(b,locations,i,invalid);
        b.branchZero(eq(b,field(b,row,k,"allocation_id"),reference.allocationId()),next);
        b.branchZero(eq(b,field(b,row,k,"generation"),reference.generation()),next);
        Reg state=field(b,row,k,"location_state");constant(b,eq(b,state,code(b,"ENUM_ALLOC_STATE","LIVE")),0,conflict);
        equal(b,state,code(b,"ENUM_ALLOC_STATE","RETIRED"),invalid);
        b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);
    }
    private static void noStoredOwners(R8WordBuilder b,Reg directory,AllocationIdentity reference,Label ownership,Label invalid){
        String k="TypedCellRecord";
        Table ids=R8NativeGuardLowering.slice(b,directory,field(b,reference.allocation(),"AllocationHeader","cell_table_ref"),"ID_WORD",invalid);
        Table cells=table(b,directory,k,invalid),types=table(b,directory,"TypeLayoutRecord",invalid);
        Reg i=b.fresh();b.literal(i,0);Label scan=b.label("retire-cell-scan"),next=b.label("retire-cell-next"),done=b.label("retire-stored-owners-clear");
        b.mark(scan);b.branchZero(ult(b,i,ids.used()),done);Reg cell=lookup(b,cells,loadWord(b,row(b,ids,i,invalid),0),invalid);
        equal(b,field(b,cell,k,"allocation_id"),reference.allocationId(),invalid);equal(b,field(b,cell,k,"generation"),reference.generation(),invalid);
        // The actual lifecycle flags belong to the declared nominal type, not to a raw address or payload bit.
        Reg state=field(b,cell,k,"value_state");constant(b,eq(b,state,code(b,"ENUM_VALUE_STATE","UNKNOWN")),0,invalid);
        b.branchZero(eq(b,state,code(b,"ENUM_VALUE_STATE","VALID")),next);
        Reg type=lookup(b,types,field(b,cell,k,"type_index"),invalid);constant(b,and(b,field(b,type,"TypeLayoutRecord","lifecycle_flags"),b.literal(128)),0,ownership);
        b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);
    }
    private interface ReferenceAction {void emit(Reg descriptor,Reg payload,Table payloadSlice,Table path);}
    private static void matchingReferences(R8WordBuilder b,Reg directory,AllocationIdentity reference,ReferenceAction handler,Label invalid){
        Table descriptors=table(b,directory,"DescriptorHeader",invalid);String k=descriptors.kind();
        Reg i=b.fresh();b.literal(i,0);Label scan=b.label("retire-descriptor-scan"),next=b.label("retire-descriptor-next"),done=b.label("retire-descriptors-done");
        b.mark(scan);b.branchZero(ult(b,i,descriptors.used()),done);Reg d=row(b,descriptors,i,invalid);
        b.branchZero(eq(b,field(b,d,k,"value_kind"),code(b,"TYPE_KIND_CODE","reference")),next);
        b.branchZero(eq(b,field(b,d,k,"state"),code(b,"ENUM_VALUE_STATE","LIVE")),next);
        Table payloadSlice=R8NativeGuardLowering.slice(b,directory,field(b,d,k,"payload_ref"),"REFERENCE_PAYLOAD",invalid);
        constant(b,payloadSlice.used(),1,invalid);Reg p=row(b,payloadSlice,b.literal(0),invalid);
        b.branchZero(eq(b,field(b,p,"ReferencePayload","allocation_id"),reference.allocationId()),next);
        equal(b,field(b,p,"ReferencePayload","generation"),reference.generation(),invalid);
        Table path=R8NativeGuardLowering.slice(b,directory,field(b,p,"ReferencePayload","reference_identity"),"PATH_STEP",invalid);
        handler.emit(d,p,payloadSlice,path);
        b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);
    }
    private static void preflightSliceRange(R8WordBuilder b,Directory directory,Table slice,Label invalid){
        Label empty=b.label("retire-empty-slice"),done=b.label("retire-slice-range");
        b.branchZero(slice.extent(),empty);
        Reg charge=field(b,slice.descriptor(),"SliceDescriptor","charge_id");nonzero(b,charge,invalid);
        Arena a=arenaForCharge(b,directory,charge,invalid);
        Reg lower=checkedSubtract(b,slice.base(),a.base(),invalid);atMost(b,slice.extent(),checkedSubtract(b,a.extent(),lower,invalid),invalid);b.jump(done);
        b.mark(empty);b.mark(done);
    }
    private static Arena arenaForCharge(R8WordBuilder b,Directory directory,Reg charge,Label fail){
        Reg index=b.fresh(),id=b.fresh();b.literal(index,0);b.literal(id,0);
        Label scan=b.label("arena-charge-scan"),next=b.label("arena-charge-next"),done=b.label("arena-charge-match");
        b.mark(scan);b.branchZero(ult(b,index,directory.used()),done);
        Reg record=checkedAdd(b,directory.base(),checkedMultiply(b,index,ARENA_BYTES,fail),fail);
        b.branchZero(eq(b,loadWord(b,record,48),charge),next);constant(b,id,0,fail);b.move(id,loadWord(b,record,0));
        b.mark(next);b.move(index,add(b,index,b.literal(1)));b.jump(scan);b.mark(done);nonzero(b,id,fail);
        Arena actual=arena(b,directory,id,fail);constant(b,actual.state(),R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","LIVE"),fail);return actual;
    }
    private static void retireSlice(R8WordBuilder b,Table slice,Arena backing,Reg lower,Reg upper,Label invalid){
        String k="SliceDescriptor";Reg root=slice.descriptor(),state=b.fresh();
        Label empty=b.label("retire-slice-empty"),outside=b.label("retire-slice-pending"),done=b.label("retire-slice-state-ready");
        b.branchZero(slice.extent(),empty);
        b.branchZero(eq(b,field(b,root,k,"charge_id"),backing.charge()),outside);
        Reg offset=checkedSubtract(b,slice.base(),backing.base(),invalid),end=checkedAdd(b,offset,slice.extent(),invalid);
        b.branchZero(and(b,not(b,ult(b,offset,lower)),not(b,ult(b,upper,end))),outside);
        b.mark(empty);b.move(state,code(b,"ENUM_ALLOC_STATE","RETIRED"));b.jump(done);
        b.mark(outside);b.move(state,code(b,"ENUM_ALLOC_STATE","RELEASE_PENDING"));b.mark(done);
        setField(b,root,k,"state",state);
    }
    private record RetireSlices(Table bitmap,Table known,Table cellIds,Table leaseIds,Reg initRecord){}
    private static RetireSlices retireSlices(R8WordBuilder b,Reg directory,AllocationIdentity reference,Directory arenas,Label invalid){
        String k="AllocationHeader",m="InitMapRecord";
        Reg init=lookup(b,table(b,directory,m,invalid),field(b,reference.allocation(),k,"init_bitmap_ref"),invalid);
        equal(b,field(b,init,m,"byte_size"),field(b,reference.allocation(),k,"size_bytes"),invalid);
        Table bitmap=R8NativeGuardLowering.slice(b,directory,field(b,init,m,"initialized_bits"),"INIT_BITMAP",invalid);
        Reg optional=field(b,init,m,"known_bits"),knownBase=b.fresh(),knownUsed=b.fresh(),knownCapacity=b.fresh(),knownExtent=b.fresh(),knownRecord=b.fresh();
        Label absent=b.label("retire-known-absent"),ready=b.label("retire-known-ready");
        b.branchZero(optional,absent);Table known=R8NativeGuardLowering.slice(b,directory,optional,"INIT_BITMAP",invalid);
        b.move(knownBase,known.base());b.move(knownUsed,known.used());b.move(knownCapacity,known.capacity());b.move(knownExtent,known.extent());b.move(knownRecord,known.descriptor());
        preflightSliceRange(b,arenas,known,invalid);b.jump(ready);
        b.mark(absent);for(Reg r:List.of(knownBase,knownUsed,knownCapacity,knownExtent,knownRecord))b.literal(r,0);b.mark(ready);
        Table cellIds=R8NativeGuardLowering.slice(b,directory,field(b,reference.allocation(),k,"cell_table_ref"),"ID_WORD",invalid),
                leaseIds=R8NativeGuardLowering.slice(b,directory,field(b,reference.allocation(),k,"lease_table_ref"),"ID_WORD",invalid);
        for(Table t:List.of(bitmap,cellIds,leaseIds))preflightSliceRange(b,arenas,t,invalid);
        return new RetireSlices(bitmap,new Table(knownRecord,knownBase,knownUsed,knownCapacity,knownExtent,"INIT_BITMAP",1),cellIds,leaseIds,init);
    }
    private static void cellPaths(R8WordBuilder b,Reg directory,Table ids,AllocationIdentity reference,Directory arenas,Arena backing,Reg lower,Reg upper,
                                  boolean mutate,Label invalid){
        String k="TypedCellRecord";Table cells=table(b,directory,k,invalid);Reg i=b.fresh();b.literal(i,0);
        Label scan=b.label("retire-cell-paths"),done=b.label("retire-cell-paths-ready");b.mark(scan);b.branchZero(ult(b,i,ids.used()),done);
        Reg cell=lookup(b,cells,loadWord(b,row(b,ids,i,invalid),0),invalid);
        equal(b,field(b,cell,k,"allocation_id"),reference.allocationId(),invalid);equal(b,field(b,cell,k,"generation"),reference.generation(),invalid);
        Table path=R8NativeGuardLowering.slice(b,directory,field(b,cell,k,"path_slice"),"PATH_STEP",invalid);
        if(mutate){
            setField(b,cell,k,"value_state",code(b,"ENUM_VALUE_STATE","INVALIDATED"));setField(b,cell,k,"initialized",code(b,"ENUM_INIT_STATE","UNINITIALIZED"));
            setField(b,cell,k,"owner_scope",b.literal(0));
            if(backing==null)retireIndependentSlice(b,path);else retireSlice(b,path,backing,lower,upper,invalid);
        }else preflightSliceRange(b,arenas,path,invalid);
        b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);
    }
    /** Stable compaction of actual records for retired allocation generation; their immutable prior observations retain identity. */
    private static void compactAllocationRecords(R8WordBuilder b,Table table,String allocationField,String generationField,AllocationIdentity reference){
        Reg read=b.fresh(),write=b.fresh();b.literal(read,0);b.literal(write,0);
        Label scan=b.label("retire-table-scan"),skip=b.label("retire-table-skip"),copy=b.label("retire-table-copy"),next=b.label("retire-table-next"),done=b.label("retire-table-compacted");
        b.mark(scan);b.branchZero(ult(b,read,table.used()),done);
        Reg source=add(b,table.base(),binary(b,"MULLO",read,b.literal(table.stride())));
        Reg belongs=and(b,eq(b,field(b,source,table.kind(),allocationField),reference.allocationId()),eq(b,field(b,source,table.kind(),generationField),reference.generation()));
        b.branchZero(belongs,skip);b.jump(next);
        b.mark(skip);b.branchZero(eq(b,read,write),copy);b.jump(next);
        b.mark(copy);
        Reg destination=add(b,table.base(),binary(b,"MULLO",write,b.literal(table.stride())));
        copy(b,destination,source,b.literal(table.stride()));b.jump(next);
        b.mark(next);b.move(read,add(b,read,b.literal(1)));
        // Count only retained rows.
        b.move(write,add(b,write,not(b,belongs)));b.jump(scan);
        b.mark(done);setField(b,table.descriptor(),"TableDescriptor","used_count",write);
    }
    /** Guarded non-user cleanup of actual scope storage. Incoming live resources require prior exact ownership settlement. */
    private static void scopeStorageClear(R8WordBuilder b,Reg directory,AllocationIdentity identity,Label conflict,Label invalid){
        String a="AllocationHeader",c="TypedCellRecord",d="DescriptorHeader",r="CleanupResourceRecord",q="CleanupReservationRecord";
        constant(b,field(b,identity.allocation(),a,"pin_count"),0,conflict);
        expectedField(b,identity.allocation(),a,"shared_mode",R8NativeSidecars.enumCode("ENUM_SHARED_MODE","EXCLUSIVE"),conflict);
        constant(b,field(b,identity.allocation(),a,"sync_binding_id"),0,conflict);
        noLeases(b,directory,identity,conflict,invalid);noLiveAtomic(b,directory,identity,conflict,invalid);
        Table cells=table(b,directory,c,invalid),ids=R8NativeGuardLowering.slice(b,directory,field(b,identity.allocation(),a,"cell_table_ref"),"ID_WORD",invalid),types=table(b,directory,"TypeLayoutRecord",invalid);
        Reg i=b.fresh();b.literal(i,0);Label check=b.label("scope-storage-cells"),next=b.label("scope-storage-cell-next"),done=b.label("scope-storage-cells-ready");
        b.mark(check);b.branchZero(ult(b,i,cells.used()),done);Reg cell=row(b,cells,i,invalid);
        b.branchZero(eq(b,field(b,cell,c,"allocation_id"),identity.allocationId()),next);equal(b,field(b,cell,c,"generation"),identity.generation(),invalid);
        b.branchZero(sharedListContains(b,directory,field(b,identity.allocation(),a,"cell_table_ref"),field(b,cell,c,"cell_id"),invalid),invalid);
        Reg cellState=field(b,cell,c,"value_state");constant(b,eq(b,cellState,code(b,"ENUM_VALUE_STATE","UNKNOWN")),0,invalid);
        b.branchZero(eq(b,cellState,code(b,"ENUM_VALUE_STATE","VALID")),next);
        Reg type=lookup(b,types,field(b,cell,c,"type_index"),invalid);b.branchZero(and(b,field(b,type,"TypeLayoutRecord","lifecycle_flags"),b.literal(128)),next);
        // A composite containing no live owner does not become an owner merely because its nominal type is linear.
        constant(b,field(b,cell,c,"owner_scope"),0,conflict);constant(b,field(b,cell,c,"descriptor_id"),0,conflict);
        b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(check);b.mark(done);
        b.literal(i,0);Label scan=b.label("scope-storage-cleanup"),other=b.label("scope-storage-cleanup-next"),clear=b.label("scope-storage-cleanup-ready");
        Table cleanup=table(b,directory,q,invalid),resources=table(b,directory,r,invalid);
        b.mark(scan);b.branchZero(ult(b,i,cleanup.used()),clear);Reg entry=row(b,cleanup,i,invalid),state=field(b,entry,q,"state");
        Reg unresolved=eq(b,state,code(b,"ENUM_CLEANUP_STATE","UNKNOWN")),active=binary(b,"OR",unresolved,binary(b,"OR",eq(b,state,code(b,"ENUM_CLEANUP_STATE","RUNNING")),eq(b,state,code(b,"ENUM_CLEANUP_STATE","REGISTERED"))));
        b.branchZero(active,other);Reg resource=lookup(b,resources,field(b,entry,q,"resource_identity"),invalid),related=and(b,eq(b,field(b,resource,r,"allocation_id"),identity.allocationId()),eq(b,field(b,resource,r,"allocation_generation"),identity.generation()));
        constant(b,and(b,unresolved,related),0,invalid);constant(b,related,0,conflict);b.mark(other);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(clear);
        Table descriptors=table(b,directory,d,invalid);b.literal(i,0);Label descriptorsLoop=b.label("scope-storage-unknown-alias"),descriptorsNext=b.label("scope-storage-unknown-alias-next"),descriptorsDone=b.label("scope-storage-unknown-alias-ready");
        b.mark(descriptorsLoop);b.branchZero(ult(b,i,descriptors.used()),descriptorsDone);Reg descriptor=row(b,descriptors,i,invalid);
        b.branchZero(eq(b,field(b,descriptor,d,"value_kind"),code(b,"TYPE_KIND_CODE","reference")),descriptorsNext);b.branchZero(eq(b,field(b,descriptor,d,"state"),code(b,"ENUM_VALUE_STATE","UNKNOWN")),descriptorsNext);
        Reg payload=fixedPayload(b,directory,descriptor,"REFERENCE_PAYLOAD",invalid);constant(b,eq(b,field(b,payload,"ReferencePayload","allocation_id"),identity.allocationId()),0,invalid);
        b.mark(descriptorsNext);b.move(i,add(b,i,b.literal(1)));b.jump(descriptorsLoop);b.mark(descriptorsDone);
    }
    private record ScopedStorage(AllocationIdentity identity,RetireSlices slices,Directory arenas,Arena backing,Reg lower,Reg upper){}
    private static ScopedStorage scopedStorage(R8WordBuilder b,Runtime rt,Reg directory,Reg allocation,boolean stack,Label invalid){
        String a="AllocationHeader";Reg id=field(b,allocation,a,"allocation_id"),generation=field(b,allocation,a,"generation");nonzero(b,id,invalid);nonzero(b,generation,invalid);
        AllocationIdentity identity=new AllocationIdentity(allocation,id,generation);Directory arenas=arenaDirectory(b,rt,invalid);Arena backing=null;Reg lower=b.literal(0),upper=b.literal(0);
        if(stack){backing=arena(b,arenas,field(b,allocation,a,"region_contract_id"),invalid);constant(b,backing.kind(),R8NativeSidecars.enumCode("ENUM_ALLOCATION_KIND","STACK"),invalid);constant(b,backing.state(),R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","LIVE"),invalid);equal(b,backing.owner(),rt.scope(),invalid);equal(b,backing.charge(),field(b,allocation,a,"charge_id"),invalid);
            lower=checkedSubtract(b,field(b,allocation,a,"physical_base"),backing.base(),invalid);upper=checkedAdd(b,lower,field(b,allocation,a,"charged_extent_bytes"),invalid);atMost(b,upper,backing.extent(),invalid);atMost(b,field(b,allocation,a,"size_bytes"),sub(b,upper,lower),invalid);}
        RetireSlices slices=retireSlices(b,directory,identity,arenas,invalid);return new ScopedStorage(identity,slices,arenas,backing,lower,upper);
    }
    static void stageScopedStorageLocked(R8WordBuilder b,Runtime rt,Reg directory,Reg allocation,boolean stack,Reg lifetime,RetirementShadow shadow,Reg intervalIdentity,
                                         Label growth,Label conflict,Label invalid){
        String a="AllocationHeader";expectedField(b,allocation,a,"kind",R8NativeSidecars.enumCode("ENUM_ALLOCATION_KIND",stack?"STACK":"TLS"),conflict);
        expectedField(b,allocation,a,"state",R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","LIVE"),invalid);equal(b,field(b,allocation,a,"scope_id"),rt.scope(),conflict);equal(b,field(b,allocation,a,"owner_actor_id"),rt.actor(),conflict);equal(b,field(b,allocation,a,"lifetime_id"),lifetime,conflict);
        ScopedStorage storage=scopedStorage(b,rt,directory,allocation,stack,invalid);scopeStorageClear(b,directory,storage.identity(),conflict,invalid);
        matchingReferences(b,directory,storage.identity(),(alias,payload,payloadSlice,path)->{noCleanupForDescriptor(b,directory,alias,conflict,invalid);preflightSliceRange(b,storage.arenas(),payloadSlice,invalid);preflightSliceRange(b,storage.arenas(),path,invalid);},invalid);
        cellPaths(b,directory,storage.slices().cellIds(),storage.identity(),storage.arenas(),storage.backing(),storage.lower(),storage.upper(),false,invalid);
        table(b,directory,"RaceIntervalRecord",invalid);table(b,directory,"LogicalViewRecord",invalid);
        if(stack){Objects.requireNonNull(shadow);Objects.requireNonNull(intervalIdentity);applyReturn(b,prepareReturn(b,retirementShadowTable(b,shadow),storage.backing(),storage.lower(),storage.upper(),intervalIdentity,growth,invalid));}
    }
    private static void retireScopedSlice(R8WordBuilder b,ScopedStorage storage,Table slice,Label unknown){
        if(storage.backing()==null)retireIndependentSlice(b,slice);else retireSlice(b,slice,storage.backing(),storage.lower(),storage.upper(),unknown);
    }
    static void commitScopedStorageLocked(R8WordBuilder b,Runtime rt,Reg directory,Reg allocation,boolean stack,Label unknown){
        String a="AllocationHeader",d="DescriptorHeader";ScopedStorage storage=scopedStorage(b,rt,directory,allocation,stack,unknown);RetireSlices slices=storage.slices();
        cellPaths(b,directory,slices.cellIds(),storage.identity(),storage.arenas(),storage.backing(),storage.lower(),storage.upper(),true,unknown);
        matchingReferences(b,directory,storage.identity(),(alias,payload,payloadSlice,path)->{setField(b,alias,d,"state",code(b,"ENUM_VALUE_STATE","INVALIDATED"));retireScopedSlice(b,storage,payloadSlice,unknown);retireScopedSlice(b,storage,path,unknown);},unknown);
        retireScopedSlice(b,storage,slices.bitmap(),unknown);Label noKnown=b.label("scope-storage-no-known-bits");b.branchZero(slices.known().descriptor(),noKnown);retireScopedSlice(b,storage,slices.known(),unknown);b.mark(noKnown);
        retireScopedSlice(b,storage,slices.cellIds(),unknown);retireScopedSlice(b,storage,slices.leaseIds(),unknown);setField(b,slices.initRecord(),"InitMapRecord","evidence",code(b,"ENUM_INIT_EVIDENCE","UNKNOWN"));
        compactAllocationRecords(b,table(b,directory,"RaceIntervalRecord",unknown),"allocation_id","generation",storage.identity());compactAllocationRecords(b,table(b,directory,"LogicalViewRecord",unknown),"allocation_id","generation",storage.identity());
        // STACK extent is returned through the enclosing preflighted shadow. TLS physical backing is never returned here.
        setField(b,allocation,a,"state",code(b,"ENUM_ALLOC_STATE","RETIRED"));
    }
    /** A scope-ending nonowner descriptor may close without retiring its referent or the controlling shared lease. */
    static void stageScopedAliasLocked(R8WordBuilder b,Runtime rt,Reg directory,Reference ref,Reg descriptorId,Label conflict,Label invalid){
        String d="DescriptorHeader",p="ReferencePayload",l="LeaseRecord";Directory arenas=arenaDirectory(b,rt,invalid);
        equal(b,field(b,ref.descriptor(),d,"scope_id"),rt.scope(),conflict);equal(b,field(b,ref.descriptor(),d,"owner_actor_id"),rt.actor(),conflict);
        equal(b,field(b,ref.payload(),p,"owner_actor_id"),rt.actor(),conflict);noCleanupForDescriptor(b,directory,ref.descriptor(),conflict,invalid);
        Label noLease=b.label("scope-alias-no-lease"),ordinary=b.label("scope-alias-ordinary-lease");b.branchZero(ref.leaseId(),noLease);Reg lease=lookup(b,table(b,directory,l,invalid),ref.leaseId(),invalid);
        equal(b,field(b,lease,l,"allocation_id"),ref.allocationId(),invalid);equal(b,field(b,lease,l,"generation"),ref.generation(),invalid);expectedField(b,lease,l,"state",R8NativeSidecars.enumCode("ENUM_LEASE_STATE","ACTIVE"),conflict);
        b.branchZero(eq(b,field(b,lease,l,"access"),code(b,"ENUM_LEASE_ACCESS","SHARED_SYNC")),ordinary);
        Reg shared=lookup(b,table(b,directory,"SharedScopeRecord",invalid),field(b,lease,l,"shared_scope"),invalid);Reg quiescence=field(b,shared,"SharedScopeRecord","quiescence");
        constant(b,eq(b,quiescence,code(b,"ENUM_QUIESCENCE","UNKNOWN")),0,invalid);sharedMember(b,directory,ref,shared,rt.actor(),rt.scope(),conflict,invalid);b.jump(noLease);
        b.mark(ordinary);constant(b,field(b,lease,l,"shared_scope"),0,invalid);constant(b,eq(b,field(b,lease,l,"holder_scope"),rt.scope()),0,conflict);b.mark(noLease);
        stageAliasBacking(b,directory,ref,descriptorId,arenas,invalid);
    }
    /** Transfer of an ordinary linear dependent view retires only that descriptor, not its controlling lease or allocation. */
    static void stageOrdinaryViewMoveLocked(R8WordBuilder b,Runtime rt,Reg directory,Reference ref,Reg descriptorId,Reg permittedCell,Label denied,Label invalid){
        String d="DescriptorHeader",p="ReferencePayload",l="LeaseRecord",a="AllocationHeader";
        equal(b,field(b,ref.descriptor(),d,"descriptor_id"),descriptorId,invalid);equal(b,field(b,ref.descriptor(),d,"owner_actor_id"),rt.actor(),denied);equal(b,field(b,ref.descriptor(),d,"scope_id"),rt.scope(),denied);
        equal(b,field(b,ref.payload(),p,"owner_actor_id"),rt.actor(),denied);constant(b,ref.rights(),3,denied);
        expectedField(b,ref.allocation(),a,"shared_mode",R8NativeSidecars.enumCode("ENUM_SHARED_MODE","EXCLUSIVE"),denied);constant(b,field(b,ref.allocation(),a,"pin_count"),0,denied);
        Label noLease=b.label("ordinary-view-move-no-lease");b.branchZero(ref.leaseId(),noLease);Reg lease=lookup(b,table(b,directory,l,invalid),ref.leaseId(),invalid);Reg state=field(b,lease,l,"state");
        constant(b,eq(b,state,code(b,"ENUM_LEASE_STATE","UNKNOWN")),0,invalid);constant(b,state,R8NativeSidecars.enumCode("ENUM_LEASE_STATE","ACTIVE"),denied);
        equal(b,field(b,lease,l,"allocation_id"),ref.allocationId(),invalid);equal(b,field(b,lease,l,"generation"),ref.generation(),invalid);equal(b,field(b,lease,l,"holder_scope"),rt.scope(),denied);
        constant(b,field(b,lease,l,"shared_scope"),0,denied);expectedField(b,lease,l,"access",R8NativeSidecars.enumCode("ENUM_LEASE_ACCESS","WRITE"),denied);
        constant(b,field(b,lease,l,"pin_count"),0,denied);nonzero(b,sharedListContains(b,directory,field(b,ref.allocation(),a,"lease_table_ref"),ref.leaseId(),invalid),invalid);
        atMost(b,field(b,lease,l,"lower"),ref.lower(),denied);atMost(b,ref.upper(),field(b,lease,l,"upper"),denied);b.mark(noLease);
        preflightStoredLinearReference(b,rt,directory,descriptorId,field(b,ref.descriptor(),d,"type_registry_index"),permittedCell,denied,invalid);
        stageAliasBacking(b,directory,ref,descriptorId,arenaDirectory(b,rt,invalid),invalid);
    }
    private static void stageAliasBacking(R8WordBuilder b,Reg directory,Reference ref,Reg descriptorId,Directory arenas,Label invalid){
        String d="DescriptorHeader",p="ReferencePayload";
        Table payload=R8NativeGuardLowering.slice(b,directory,field(b,ref.descriptor(),d,"payload_ref"),"REFERENCE_PAYLOAD",invalid),path=referencePath(b,directory,ref,invalid);preflightSliceRange(b,arenas,payload,invalid);preflightSliceRange(b,arenas,path,invalid);
        // Only this independently identified descriptor's private payload/path can retire. Live aliases may never lose shared metadata.
        Table descriptors=table(b,directory,d,invalid);Reg i=b.fresh();b.literal(i,0);Label scan=b.label("scope-alias-slice-users"),next=b.label("scope-alias-slice-user-next"),ready=b.label("scope-alias-slices-exclusive");
        b.mark(scan);b.branchZero(ult(b,i,descriptors.used()),ready);Reg item=row(b,descriptors,i,invalid);b.branchZero(not(b,eq(b,field(b,item,d,"descriptor_id"),descriptorId)),next);
        Reg itemState=field(b,item,d,"state");b.branchZero(binary(b,"OR",eq(b,itemState,code(b,"ENUM_VALUE_STATE","LIVE")),eq(b,itemState,code(b,"ENUM_VALUE_STATE","UNKNOWN"))),next);
        constant(b,eq(b,field(b,item,d,"payload_ref"),field(b,ref.descriptor(),d,"payload_ref")),0,invalid);
        Label refNext=b.label("scope-alias-nonreference");b.branchZero(eq(b,field(b,item,d,"value_kind"),code(b,"TYPE_KIND_CODE","reference")),refNext);Reg actual=fixedPayload(b,directory,item,"REFERENCE_PAYLOAD",invalid);
        constant(b,eq(b,field(b,actual,p,"reference_identity"),field(b,ref.payload(),p,"reference_identity")),0,invalid);b.mark(refNext);
        b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(ready);
        ownedSliceRetirementState(b,ref.allocation(),payload,arenas,invalid);ownedSliceRetirementState(b,ref.allocation(),path,arenas,invalid);
    }
    static void commitScopedAliasLocked(R8WordBuilder b,Runtime rt,Reg directory,Reg descriptorId,Reg typeIndex,Label unknown){
        commitScopedAliasLocked(b,rt,directory,descriptorId,typeIndex,"CLOSED",unknown);
    }
    static void commitScopedAliasMoveLocked(R8WordBuilder b,Runtime rt,Reg directory,Reg descriptorId,Reg typeIndex,Label unknown){
        commitScopedAliasLocked(b,rt,directory,descriptorId,typeIndex,"MOVED",unknown);
    }
    private static void commitScopedAliasLocked(R8WordBuilder b,Runtime rt,Reg directory,Reg descriptorId,Reg typeIndex,String terminal,Label unknown){
        String d="DescriptorHeader";Reference ref=reference(b,directory,descriptorId,typeIndex,unknown,unknown);Directory arenas=arenaDirectory(b,rt,unknown);
        Table payload=R8NativeGuardLowering.slice(b,directory,field(b,ref.descriptor(),d,"payload_ref"),"REFERENCE_PAYLOAD",unknown),path=referencePath(b,directory,ref,unknown);
        Reg payloadState=ownedSliceRetirementState(b,ref.allocation(),payload,arenas,unknown),pathState=ownedSliceRetirementState(b,ref.allocation(),path,arenas,unknown);
        setField(b,ref.descriptor(),d,"state",code(b,"ENUM_VALUE_STATE",terminal));setField(b,payload.descriptor(),"SliceDescriptor","state",payloadState);setField(b,path.descriptor(),"SliceDescriptor","state",pathState);
    }
    record Retirement(Reg allocationId,Reg generation,Reg arenaId,Reg lower,Reg upper,Reg arenaCharge){}
    /** Actual heap owner retirement and immediate return of the complete owned arena subextent. */
    static Retirement free(R8WordBuilder b,Runtime rt,Reg descriptorId,Reg ownerReferenceType,Label growth,Label stale,
                           Label doubleFree,Label nonbase,Label ownership,Label borrow,Label invalid,Label unknown){
        return free(b,rt,descriptorId,ownerReferenceType,growth,stale,doubleFree,nonbase,ownership,borrow,invalid,unknown,null);
    }
    static Retirement free(R8WordBuilder b,Runtime rt,Reg descriptorId,Reg ownerReferenceType,Label growth,Label stale,
                           Label doubleFree,Label nonbase,Label ownership,Label borrow,Label invalid,Label unknown,RetirementStart start){
        Reg ledger=ledger(b,rt.context(),invalid);Ids ids=ids(b,ledger,invalid);
        Reg directory=directory(b,rt.context(),invalid),gate=directoryLock(b,directory);acquire(b,gate);
        Label growLocked=b.label("free-growth-before-effect"),staleLocked=b.label("free-stale"),doubleLocked=b.label("free-already-retired"),nonbaseLocked=b.label("free-non-base"),ownershipLocked=b.label("free-owner-conflict"),
                borrowLocked=b.label("free-borrow-conflict"),invalidLocked=b.label("free-invalid-before-effect"),unknownLocked=b.label("free-observation-unknown"),done=b.label("free-observed");
        nonzero(b,descriptorId,staleLocked);
        Reg candidate=lookup(b,table(b,directory,"DescriptorHeader",invalidLocked),descriptorId,staleLocked);
        equal(b,field(b,candidate,"DescriptorHeader","type_registry_index"),ownerReferenceType,staleLocked);
        Reg state=field(b,candidate,"DescriptorHeader","state");constant(b,eq(b,state,code(b,"ENUM_VALUE_STATE","INVALIDATED")),0,doubleLocked);
        constant(b,eq(b,state,code(b,"ENUM_VALUE_STATE","UNKNOWN")),0,invalidLocked);
        Reference reference=reference(b,directory,descriptorId,ownerReferenceType,staleLocked);
        String a="AllocationHeader";Reg record=reference.allocation();
        expectedField(b,record,a,"kind",R8NativeSidecars.enumCode("ENUM_ALLOCATION_KIND","HEAP"),nonbaseLocked);
        expectedField(b,record,a,"shared_mode",R8NativeSidecars.enumCode("ENUM_SHARED_MODE","EXCLUSIVE"),ownershipLocked);
        equal(b,field(b,record,a,"owner_actor_id"),rt.actor(),ownershipLocked);equal(b,field(b,record,a,"scope_id"),rt.scope(),ownershipLocked);
        equal(b,field(b,reference.descriptor(),"DescriptorHeader","owner_actor_id"),rt.actor(),ownershipLocked);
        equal(b,field(b,reference.descriptor(),"DescriptorHeader","scope_id"),rt.scope(),ownershipLocked);
        constant(b,reference.offset(),0,nonbaseLocked);constant(b,reference.lower(),0,nonbaseLocked);constant(b,reference.leaseId(),0,ownershipLocked);
        equal(b,reference.upper(),field(b,record,a,"size_bytes"),nonbaseLocked);constant(b,field(b,record,a,"pin_count"),0,borrowLocked);
        noLeases(b,directory,reference,borrowLocked,invalidLocked);noLiveAtomic(b,directory,allocationOf(reference),borrowLocked,invalidLocked);
        noStoredOwners(b,directory,allocationOf(reference),ownershipLocked,invalidLocked);noCleanup(b,directory,reference,ownershipLocked,invalidLocked);
        Directory arenas=arenaDirectory(b,rt,invalidLocked);
        Arena arena=arena(b,arenas,field(b,record,a,"region_contract_id"),invalidLocked);
        constant(b,arena.kind(),R8NativeSidecars.enumCode("ENUM_ALLOCATION_KIND","HEAP"),invalidLocked);
        constant(b,arena.state(),R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","LIVE"),invalidLocked);
        equal(b,arena.charge(),field(b,record,a,"charge_id"),invalidLocked);
        Reg lower=checkedSubtract(b,field(b,record,a,"physical_base"),arena.base(),invalidLocked);
        Reg size=field(b,record,a,"charged_extent_bytes"),upper=checkedAdd(b,lower,size,invalidLocked);
        atMost(b,field(b,record,a,"size_bytes"),size,invalidLocked);atMost(b,upper,arena.extent(),invalidLocked);
        ReturnedExtent returned=prepareReturn(b,directory,arena,lower,upper,ids.remainder(),growLocked,invalidLocked);
        RetireSlices slices=retireSlices(b,directory,allocationOf(reference),arenas,invalidLocked);
        matchingReferences(b,directory,allocationOf(reference),(descriptor,payload,payloadSlice,path)->{
            preflightSliceRange(b,arenas,payloadSlice,invalidLocked);preflightSliceRange(b,arenas,path,invalidLocked);
        },invalidLocked);
        cellPaths(b,directory,slices.cellIds(),allocationOf(reference),arenas,arena,lower,upper,false,invalidLocked);
        Table races=table(b,directory,"RaceIntervalRecord",invalidLocked),views=table(b,directory,"LogicalViewRecord",invalidLocked);
        // Complete preflight. A later unexpected evidence/state loss preserves UNKNOWN and does not return the interval.
        Retirement prepared=new Retirement(reference.allocationId(),reference.generation(),arena.id(),lower,upper,arena.charge());
        if(start!=null)start.start(b,directory,prepared,invalidLocked);
        cellPaths(b,directory,slices.cellIds(),allocationOf(reference),arenas,arena,lower,upper,true,unknownLocked);
        matchingReferences(b,directory,allocationOf(reference),(descriptor,payload,payloadSlice,path)->{
            setField(b,descriptor,"DescriptorHeader","state",code(b,"ENUM_VALUE_STATE","INVALIDATED"));
            retireSlice(b,payloadSlice,arena,lower,upper,unknownLocked);retireSlice(b,path,arena,lower,upper,unknownLocked);
        },unknownLocked);
        retireSlice(b,slices.bitmap(),arena,lower,upper,unknownLocked);
        Label noKnown=b.label("free-no-known-bitmap");
        b.branchZero(slices.known().descriptor(),noKnown);retireSlice(b,slices.known(),arena,lower,upper,unknownLocked);b.mark(noKnown);
        retireSlice(b,slices.cellIds(),arena,lower,upper,unknownLocked);retireSlice(b,slices.leaseIds(),arena,lower,upper,unknownLocked);
        setField(b,slices.initRecord(),"InitMapRecord","evidence",code(b,"ENUM_INIT_EVIDENCE","UNKNOWN"));
        compactAllocationRecords(b,races,"allocation_id","generation",allocationOf(reference));compactAllocationRecords(b,views,"allocation_id","generation",allocationOf(reference));
        setField(b,record,a,"state",code(b,"ENUM_ALLOC_STATE","RETIRED"));applyReturn(b,returned);
        release(b,gate);b.jump(done);
        b.mark(unknownLocked);setField(b,record,a,"state",code(b,"ENUM_ALLOC_STATE","UNKNOWN"));
        setField(b,reference.descriptor(),"DescriptorHeader","state",code(b,"ENUM_VALUE_STATE","UNKNOWN"));release(b,gate);b.jump(unknown);
        b.mark(growLocked);release(b,gate);b.jump(growth);
        b.mark(staleLocked);release(b,gate);b.jump(stale);
        b.mark(doubleLocked);release(b,gate);b.jump(doubleFree);
        b.mark(nonbaseLocked);release(b,gate);b.jump(nonbase);
        b.mark(ownershipLocked);release(b,gate);b.jump(ownership);
        b.mark(borrowLocked);release(b,gate);b.jump(borrow);
        b.mark(invalidLocked);release(b,gate);b.jump(invalid);
        b.mark(done);return prepared;
    }
    /** Actual retained retirement observation supplied by the protected runtime drainer. */
    record SliceRetirement(Reg sliceId,Reg generation,Reg observationId,Reg backingCharge){
        SliceRetirement{Objects.requireNonNull(sliceId);Objects.requireNonNull(generation);Objects.requireNonNull(observationId);Objects.requireNonNull(backingCharge);}
    }
    static void drainRetiredSlice(R8WordBuilder b,Runtime rt,SliceRetirement receipt,Label growth,Label invalid){
        nonzero(b,receipt.observationId(),invalid);
        Reg ledger=ledger(b,rt.context(),invalid);Ids ids=ids(b,ledger,invalid);
        Reg directory=directory(b,rt.context(),invalid),gate=directoryLock(b,directory);acquire(b,gate);
        Label growLocked=b.label("retired-slice-growth"),invalidLocked=b.label("retired-slice-invalid"),done=b.label("retired-slice-returned");
        String k="SliceDescriptor";Reg slice=lookup(b,table(b,directory,k,invalidLocked),receipt.sliceId(),invalidLocked);
        expectedField(b,slice,k,"state",R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","RELEASE_PENDING"),invalidLocked);
        equal(b,field(b,slice,k,"generation"),receipt.generation(),invalidLocked);equal(b,field(b,slice,k,"charge_id"),receipt.backingCharge(),invalidLocked);
        Arena arena=arenaForCharge(b,arenaDirectory(b,rt,invalidLocked),receipt.backingCharge(),invalidLocked);
        Reg lower=checkedSubtract(b,field(b,slice,k,"base"),arena.base(),invalidLocked),extent=field(b,slice,k,"backing_extent");
        nonzero(b,extent,invalidLocked);Reg upper=checkedAdd(b,lower,extent,invalidLocked);atMost(b,upper,arena.extent(),invalidLocked);
        ReturnedExtent returned=prepareReturn(b,directory,arena,lower,upper,ids.remainder(),growLocked,invalidLocked);
        setField(b,slice,k,"state",code(b,"ENUM_ALLOC_STATE","RETIRED"));applyReturn(b,returned);
        release(b,gate);b.jump(done);
        b.mark(growLocked);release(b,gate);b.jump(growth);
        b.mark(invalidLocked);release(b,gate);b.jump(invalid);
        b.mark(done);
    }
    record PathAppend(Reg kind,Reg low,Reg high,Reg tagType,boolean replacesLast){
        PathAppend{Objects.requireNonNull(kind);Objects.requireNonNull(low);Objects.requireNonNull(high);Objects.requireNonNull(tagType);}
    }
    private record RefPlan(Reference source,Reg targetType,Reg offset,Reg lower,Reg upper,Reg rights,Reg holderActor,Reg holderScope,
                           Reg lease,Reg view,Reg lifetime,Table oldPath,PathAppend append){}
    private record CellSeed(Reg type,Reg lower,Reg upper,Table oldCells){}
    private record DerivedCell(CellSeed seed,Reg cellPath,Reg cellList,Reg priorBytes,PreparedInsertion insertion,
                               Arena original,Reg originalLo,Reg originalHi){}
    private record Derived(RefPlan plan,Fit fit,Ids ids,Reg payload,Reg path,Reg oldPathBytes,Reg pathCount,Reg pathBytes,
                           PreparedInsertion slices,PreparedInsertion descriptor,IntervalChange interval,Reg extraBase,DerivedCell cell){}
    private record ExtraSlice(Reg id,String element,Reg count,Reg bytes){}
    private static Derived prepareDerived(R8WordBuilder b,Runtime rt,Reg directory,Directory arenas,RefPlan plan,Ids ids,ExtraSlice additional,
                                           Label unavailable,Label invalid){
        return prepareDerived(b,rt,directory,arenas,plan,ids,additional,null,unavailable,invalid);
    }
    private static Derived prepareDerived(R8WordBuilder b,Runtime rt,Reg directory,Directory arenas,RefPlan plan,Ids ids,ExtraSlice additional,CellSeed cellSeed,
                                           Label unavailable,Label invalid){
        if(additional!=null&&cellSeed!=null)throw invalid("Independent derived-cell and lease backing reservations cannot share ID roles");
        atMost(b,plan.source().lower(),plan.lower(),invalid);atMost(b,plan.lower(),plan.offset(),invalid);
        atMost(b,plan.offset(),plan.upper(),invalid);atMost(b,plan.upper(),plan.source().upper(),invalid);
        equal(b,plan.rights(),and(b,plan.rights(),plan.source().rights()),invalid);
        Reg target=lookup(b,table(b,directory,"TypeLayoutRecord",invalid),plan.targetType(),invalid);
        expectedField(b,target,"TypeLayoutRecord","kind",R8NativeSidecars.enumCode("TYPE_KIND_CODE","reference"),invalid);
        Reg count=plan.oldPath().used(),oldCount=count;
        if(plan.append()!=null){
            if(plan.append().replacesLast())oldCount=checkedSubtract(b,count,b.literal(1),invalid);
            else count=checkedAdd(b,count,b.literal(1),invalid);
        }
        Reg oldBytes=checkedMultiply(b,oldCount,R8NativeSidecars.stride("PathStepRecord"),invalid),pathBytes=checkedMultiply(b,count,R8NativeSidecars.stride("PathStepRecord"),invalid);
        Reg total=checkedAdd(b,b.literal(R8NativeSidecars.stride("ReferencePayload")),pathBytes,invalid);if(additional!=null)total=checkedAdd(b,total,additional.bytes(),invalid);
        Reg cellListCount=null,cellListBytes=null,priorCellBytes=null;
        if(cellSeed!=null){
            cellListCount=checkedAdd(b,cellSeed.oldCells().used(),b.literal(1),invalid);
            cellListBytes=checkedMultiply(b,cellListCount,8,invalid);priorCellBytes=checkedMultiply(b,cellSeed.oldCells().used(),8,invalid);
            total=checkedAdd(b,checkedAdd(b,total,pathBytes,invalid),cellListBytes,invalid);
        }
        Table descriptors=table(b,directory,"DescriptorHeader",invalid),slices=table(b,directory,"SliceDescriptor",invalid);
        capacity(b,descriptors,1,unavailable,invalid);capacity(b,slices,cellSeed!=null?4:additional==null?2:3,unavailable,invalid);
        Request metadata=new Request("HEAP",plan.targetType(),plan.targetType(),total,b.literal(8),8,0,false,false);
        Fit fit=firstFit(b,directory,arenas,rt,metadata,total,b.literal(8),unavailable,invalid);
        Reg payload=fit.address(),path=checkedAdd(b,payload,b.literal(R8NativeSidecars.stride("ReferencePayload")),invalid),extra=checkedAdd(b,path,pathBytes,invalid);
        // Source path remains pinned and live under the same directory gate; fresh arena backing must not overlap it.
        Label noOld=b.label("derive-empty-source-path");b.branchZero(oldBytes,noOld);
        Reg oldEnd=checkedAdd(b,plan.oldPath().base(),oldBytes,invalid),newEnd=checkedAdd(b,payload,total,invalid);
        constant(b,and(b,ult(b,plan.oldPath().base(),newEnd),ult(b,payload,oldEnd)),0,invalid);b.mark(noOld);
        List<NewRecord> records=new ArrayList<>();
        records.add(slice(b,ids.payload(),"REFERENCE_PAYLOAD",b.literal(1),payload,b.literal(R8NativeSidecars.stride("ReferencePayload")),fit.arena().charge()));
        records.add(slice(b,ids.path(),"PATH_STEP",count,path,pathBytes,fit.arena().charge()));
        if(additional!=null)records.add(slice(b,additional.id(),additional.element(),additional.count(),extra,additional.bytes(),fit.arena().charge()));
        DerivedCell cell=null;
        if(cellSeed!=null){
            Table old=cellSeed.oldCells();preflightSliceRange(b,arenas,old,invalid);
            Label empty=b.label("derived-cell-empty-prior-list");b.branchZero(old.extent(),empty);
            Reg oldListEnd=checkedAdd(b,old.base(),old.extent(),invalid),newEndCell=checkedAdd(b,payload,total,invalid);
            constant(b,and(b,ult(b,old.base(),newEndCell),ult(b,payload,oldListEnd)),0,invalid);b.mark(empty);
            Reg cellPath=extra,cellList=checkedAdd(b,cellPath,pathBytes,invalid);
            records.add(slice(b,ids.cells(),"ID_WORD",cellListCount,cellList,cellListBytes,fit.arena().charge()));
            records.add(slice(b,ids.cellPath(),"PATH_STEP",count,cellPath,pathBytes,fit.arena().charge()));
            Table cells=table(b,directory,"TypedCellRecord",invalid);capacity(b,cells,1,unavailable,invalid);
            Reg zero=b.literal(0),allocation=plan.source().allocation();String a="AllocationHeader";
            NewRecord newCell=record("TypedCellRecord","cell_id",ids.cell(),"allocation_id",plan.source().allocationId(),"generation",plan.source().generation(),
                    "type_index",cellSeed.type(),"path_slice",ids.cellPath(),"lower",cellSeed.lower(),"upper",cellSeed.upper(),
                    "value_state",code(b,"ENUM_VALUE_STATE","UNINITIALIZED"),"initialized",code(b,"ENUM_INIT_STATE","UNINITIALIZED"),
                    "active_member",zero,"tag_present",zero,"tag_type",zero,"tag_lo",zero,"tag_hi",zero,"owner_scope",zero,"descriptor_id",zero,
                    "charge_id",field(b,cells.descriptor(),"TableDescriptor","charge_id"));
            Arena original=arena(b,arenas,field(b,allocation,a,"region_contract_id"),invalid);
            Reg originalLo=checkedSubtract(b,field(b,allocation,a,"physical_base"),original.base(),invalid),
                    originalHi=checkedAdd(b,originalLo,field(b,allocation,a,"charged_extent_bytes"),invalid);
            atMost(b,originalHi,original.extent(),invalid);
            cell=new DerivedCell(cellSeed,cellPath,cellList,priorCellBytes,insert(b,cells,"cell_id",List.of(newCell),invalid),original,originalLo,originalHi);
        }
        PreparedInsertion sliceInsert=insert(b,slices,"slice_id",records,invalid);
        NewRecord descriptor=record("DescriptorHeader","descriptor_id",ids.descriptor(),"value_kind",code(b,"TYPE_KIND_CODE","reference"),
                "type_registry_index",plan.targetType(),"state",code(b,"ENUM_VALUE_STATE","LIVE"),"owner_actor_id",plan.holderActor(),"scope_id",plan.holderScope(),
                "payload_ref",ids.payload(),"charge_id",field(b,descriptors.descriptor(),"TableDescriptor","charge_id"));
        PreparedInsertion descInsert=insert(b,descriptors,"descriptor_id",List.of(descriptor),invalid);
        return new Derived(plan,fit,ids,payload,path,oldBytes,count,pathBytes,sliceInsert,descInsert,prepareInterval(b,fit,ids,unavailable,invalid),extra,cell);
    }
    private static void publishDerived(R8WordBuilder b,Derived prepared){publishDerived(b,prepared,null);}
    private static void publishDerived(R8WordBuilder b,Derived prepared,Label invalid){
        RefPlan plan=prepared.plan();Ids ids=prepared.ids();String k="ReferencePayload";
        copy(b,prepared.path(),plan.oldPath().base(),prepared.oldPathBytes());
        if(plan.append()!=null){
            Reg start=add(b,prepared.path(),prepared.oldPathBytes());String p="PathStepRecord";
            setField(b,start,p,"step_kind",plan.append().kind());setField(b,start,p,"value_lo",plan.append().low());
            setField(b,start,p,"value_hi",plan.append().high());setField(b,start,p,"tag_type_index",plan.append().tagType());
        }
        DerivedCell cell=prepared.cell();
        if(cell!=null){
            Objects.requireNonNull(invalid);
            copy(b,cell.cellPath(),prepared.path(),prepared.pathBytes());copy(b,cell.cellList(),cell.seed().oldCells().base(),cell.priorBytes());
            b.storeWord(add(b,cell.cellList(),cell.priorBytes()),0,ids.cell());
        }
        Map<String,Reg> values=Map.ofEntries(Map.entry("allocation_id",plan.source().allocationId()),Map.entry("generation",plan.source().generation()),
                Map.entry("offset",plan.offset()),Map.entry("lower_bound",plan.lower()),Map.entry("upper_bound",plan.upper()),
                Map.entry("logical_view_id",plan.view()),Map.entry("lease_id",plan.lease()),Map.entry("reference_identity",ids.path()),
                Map.entry("rights_mask",plan.rights()),Map.entry("lifetime_id",plan.lifetime()),Map.entry("owner_actor_id",plan.holderActor()));
        for(var e:values.entrySet())setField(b,prepared.payload(),k,e.getKey(),e.getValue());
        applyInterval(b,prepared.fit(),prepared.interval());R8NativeMemoryTransaction.applyInsertion(b,prepared.slices());
        if(cell!=null){
            R8NativeMemoryTransaction.applyInsertion(b,cell.insertion());
            setField(b,plan.source().allocation(),"AllocationHeader","cell_table_ref",ids.cells());
            retireSlice(b,cell.seed().oldCells(),cell.original(),cell.originalLo(),cell.originalHi(),invalid);
        }
        R8NativeMemoryTransaction.applyInsertion(b,prepared.descriptor());
    }
    private static Reg signedOffset(R8WordBuilder b,Reg base,Reg signed,long stride,Label overflow){
        Reg result=b.fresh();Label positive=b.label("reference-offset-positive"),done=b.label("reference-offset-calculated");
        b.branchZero(and(b,signed,b.literal(Long.MIN_VALUE)),positive);
        Reg magnitude=sub(b,b.literal(0),signed);b.move(result,checkedSubtract(b,base,checkedMultiply(b,magnitude,stride,overflow),overflow));b.jump(done);
        b.mark(positive);b.move(result,checkedAdd(b,base,checkedMultiply(b,signed,stride,overflow),overflow));b.mark(done);return result;
    }
    enum DeriveKind { OFFSET,INDEX,SUBOBJECT,FIELD }
    record DeriveRequest(DeriveKind kind,Reg descriptorId,Reg sourceType,Reg sourcePointee,Reg targetType,Reg targetPointee,
                         long targetRights,Reg amount,Reg count,Reg fieldIdentity,String fieldName,long stride){
        DeriveRequest{
            Objects.requireNonNull(kind);Objects.requireNonNull(descriptorId);Objects.requireNonNull(sourceType);Objects.requireNonNull(sourcePointee);
            Objects.requireNonNull(targetType);Objects.requireNonNull(targetPointee);
            if(targetRights!=1&&targetRights!=3||stride<0)throw invalid("Exact derived reference type/rights/stride required");
        }
    }
    private record Component(Reg offset,Reg extent,Reg kind,Reg low,Reg high,Reg tagType){}
    private static Component component(R8WordBuilder b,Reg directory,Reference reference,DeriveRequest request,Label invalid){
        Reg layout=lookup(b,table(b,directory,"TypeLayoutRecord",invalid),request.sourcePointee(),invalid);
        Reg identity=request.fieldIdentity()==null?identity(b,directory,field(b,layout,"TypeLayoutRecord","nominal_type_id"),field(b,layout,"TypeLayoutRecord","kind"),request.fieldName(),invalid):request.fieldIdentity();
        Table components=R8NativeGuardLowering.slice(b,directory,field(b,layout,"TypeLayoutRecord","component_map"),"COMPONENT",invalid);
        String k="ComponentRecord";Reg i=b.fresh(),match=b.fresh();b.literal(i,0);b.literal(match,0);
        Label scan=b.label("reference-component-scan"),next=b.label("reference-component-next"),done=b.label("reference-component-found");
        b.mark(scan);b.branchZero(ult(b,i,components.used()),done);Reg item=row(b,components,i,invalid);
        b.branchZero(eq(b,field(b,item,k,"component_id"),identity),next);
        equal(b,field(b,item,k,"element_type_index"),request.targetPointee(),invalid);constant(b,match,0,invalid);b.move(match,item);
        b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);nonzero(b,match,invalid);
        Reg offset=field(b,match,k,"byte_offset"),extent=field(b,match,k,"byte_extent"),kind=field(b,match,k,"component_kind"),low=b.fresh(),high=b.fresh(),tagType=b.fresh();
        b.literal(high,0);b.literal(tagType,0);b.move(low,identity);
        Label tag=b.label("reference-variant-field"),ordinary=b.label("reference-ordinary-field"),ready=b.label("reference-component-key");
        b.branchZero(eq(b,kind,code(b,"ENUM_PATH_KIND","MEMBER")),tag);
        Reg cell=typedCell(b,directory,reference,request.sourcePointee(),field(b,layout,"TypeLayoutRecord","size_bytes"),false,invalid);
        equal(b,field(b,cell,"TypedCellRecord","active_member"),identity,invalid);b.jump(ready);
        b.mark(tag);b.branchZero(eq(b,kind,code(b,"ENUM_PATH_KIND","VARIANT_TAG")),ordinary);
        Reg variantCell=typedCell(b,directory,reference,request.sourcePointee(),field(b,layout,"TypeLayoutRecord","size_bytes"),false,invalid);
        b.move(tagType,field(b,match,k,"tag_type_index"));b.move(low,field(b,match,k,"tag_lo"));b.move(high,field(b,match,k,"tag_hi"));
        expectedField(b,variantCell,"TypedCellRecord","tag_present",1,invalid);equal(b,field(b,variantCell,"TypedCellRecord","tag_type"),tagType,invalid);
        equal(b,field(b,variantCell,"TypedCellRecord","tag_lo"),low,invalid);equal(b,field(b,variantCell,"TypedCellRecord","tag_hi"),high,invalid);b.jump(ready);
        b.mark(ordinary);require(b,binary(b,"OR",eq(b,kind,code(b,"ENUM_PATH_KIND","FIELD")),eq(b,kind,code(b,"ENUM_PATH_KIND","POSITION"))),invalid);b.mark(ready);
        return new Component(offset,extent,kind,low,high,tagType);
    }
    static Reg identity(R8WordBuilder b,Reg directory,Reg nominalParent,Reg typeKind,String name,Label invalid){
        if(name==null||name.isEmpty())throw invalid("Exact declared component identity unavailable");
        byte[] ascii=name.getBytes(StandardCharsets.US_ASCII);if(!name.equals(new String(ascii,StandardCharsets.US_ASCII)))throw invalid("Protected component identity is not exact ASCII");
        Reg namespace=b.fresh();Label tuple=b.label("field-namespace-tuple"),union=b.label("field-namespace-union"),variant=b.label("field-namespace-variant"),known=b.label("field-namespace-known");
        b.branchZero(eq(b,typeKind,code(b,"TYPE_KIND_CODE","record")),tuple);b.move(namespace,code(b,"ENUM_ID_NAMESPACE","FIELD"));b.jump(known);
        b.mark(tuple);b.branchZero(eq(b,typeKind,code(b,"TYPE_KIND_CODE","tuple")),union);b.move(namespace,code(b,"ENUM_ID_NAMESPACE","POSITION"));b.jump(known);
        b.mark(union);b.branchZero(eq(b,typeKind,code(b,"TYPE_KIND_CODE","union")),variant);b.move(namespace,code(b,"ENUM_ID_NAMESPACE","MEMBER"));b.jump(known);
        b.mark(variant);equal(b,typeKind,code(b,"TYPE_KIND_CODE","variant"),invalid);b.move(namespace,code(b,"ENUM_ID_NAMESPACE","VARIANT_ALTERNATIVE"));b.mark(known);
        Table records=table(b,directory,"IdentityRecord",invalid);Reg i=b.fresh(),found=b.fresh();b.literal(i,0);b.literal(found,0);
        Label scan=b.label("component-identity-scan"),next=b.label("component-identity-next"),done=b.label("component-identity-resolved");
        b.mark(scan);b.branchZero(ult(b,i,records.used()),done);
        Reg r=row(b,records,i,invalid);String k=records.kind();
        b.branchZero(eq(b,field(b,r,k,"namespace_kind"),namespace),next);
        b.branchZero(eq(b,field(b,r,k,"nominal_parent_scope_index"),nominalParent),next);
        b.branchZero(eq(b,field(b,r,k,"byte_count"),b.literal(ascii.length)),next);
        Table text=R8NativeGuardLowering.slice(b,directory,field(b,r,k,"exact_ascii_bytes"),"BYTE",invalid);
        constant(b,text.used(),ascii.length,invalid);Reg bytes=text.base();pointer(b,bytes,1,invalid);checkedAdd(b,bytes,b.literal(ascii.length),invalid);
        for(int j=0;j<ascii.length;j++)b.branchZero(eq(b,loadByte(b,bytes,j),b.literal(ascii[j]&255)),next);
        constant(b,found,0,invalid);b.move(found,field(b,r,k,"identity_index"));
        b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);nonzero(b,found,invalid);return found;
    }
    private static void holder(R8WordBuilder b,Reg directory,Runtime rt,Reference ref,Label invalid){
        equal(b,field(b,ref.descriptor(),"DescriptorHeader","owner_actor_id"),rt.actor(),invalid);
        equal(b,field(b,ref.descriptor(),"DescriptorHeader","scope_id"),rt.scope(),invalid);
        Label noLease=b.label("derive-no-lease");
        b.branchZero(ref.leaseId(),noLease);Reg lease=lookup(b,table(b,directory,"LeaseRecord",invalid),ref.leaseId(),invalid);
        expectedField(b,lease,"LeaseRecord","state",R8NativeSidecars.enumCode("ENUM_LEASE_STATE","ACTIVE"),invalid);
        equal(b,field(b,lease,"LeaseRecord","allocation_id"),ref.allocationId(),invalid);equal(b,field(b,lease,"LeaseRecord","generation"),ref.generation(),invalid);
        equal(b,field(b,lease,"LeaseRecord","holder_scope"),rt.scope(),invalid);b.mark(noLease);
    }
    private static Reg retainedView(R8WordBuilder b,Reference reference,Reg newOffset,Reg newLower,Reg newUpper){
        Reg view=b.fresh();b.literal(view,0);
        Label done=b.label("reference-view-preserved");
        b.branchZero(and(b,eq(b,newOffset,reference.offset()),and(b,eq(b,newLower,reference.lower()),eq(b,newUpper,reference.upper()))),done);
        b.move(view,field(b,reference.payload(),"ReferencePayload","logical_view_id"));b.mark(done);return view;
    }
    private static RefPlan simplePlan(R8WordBuilder b,Runtime rt,Reg directory,Reference ref,DeriveRequest request,Label range,Label overflow,Label invalid){
        Reg offset=ref.offset(),lower=ref.lower(),upper=ref.upper(),view=field(b,ref.payload(),"ReferencePayload","logical_view_id");PathAppend append=null;
        switch(request.kind()){
            case OFFSET->{Objects.requireNonNull(request.amount());offset=signedOffset(b,ref.offset(),request.amount(),1,overflow);view=retainedView(b,ref,offset,lower,upper);}
            case SUBOBJECT->{
                Objects.requireNonNull(request.amount());Objects.requireNonNull(request.count());
                lower=checkedAdd(b,ref.offset(),request.amount(),overflow);upper=checkedAdd(b,lower,request.count(),overflow);offset=lower;
                view=retainedView(b,ref,offset,lower,upper);
            }
            case FIELD->{
                Component c=component(b,directory,ref,request,invalid);
                lower=checkedAdd(b,ref.offset(),c.offset(),overflow);upper=checkedAdd(b,lower,c.extent(),overflow);offset=lower;view=b.literal(0);
                append=new PathAppend(c.kind(),c.low(),c.high(),c.tagType(),false);
            }
            case INDEX->{
                Objects.requireNonNull(request.amount());
                offset=signedOffset(b,ref.offset(),request.amount(),request.stride(),overflow);
                view=b.literal(0);
            }
        }
        atMost(b,ref.lower(),lower,range);atMost(b,lower,offset,range);atMost(b,offset,upper,range);atMost(b,upper,ref.upper(),range);
        return new RefPlan(ref,request.targetType(),offset,lower,upper,b.literal(request.targetRights()),rt.actor(),rt.scope(),ref.leaseId(),view,ref.life(),
                referencePath(b,directory,ref,invalid),append);
    }
    private record Indexed(RefPlan plan,PreparedInsertion view,Reg dereferenceable){}
    private static Indexed indexedPlan(R8WordBuilder b,Runtime rt,Reg directory,Reference ref,DeriveRequest request,Ids ids,Label grow,Label range,Label overflow,Label invalid){
        String k="LogicalViewRecord";Table views=table(b,directory,k,invalid);Reg selected=field(b,ref.payload(),"ReferencePayload","logical_view_id");
        Reg current=lookup(b,views,selected,invalid);
        equal(b,field(b,current,k,"allocation_id"),ref.allocationId(),invalid);equal(b,field(b,current,k,"generation"),ref.generation(),invalid);
        equal(b,field(b,current,k,"element_type"),request.sourcePointee(),invalid);expectedField(b,current,k,"stride_bytes",request.stride(),invalid);
        Reg count=field(b,current,k,"count"),oldIndex=field(b,current,k,"index"),index=signedOffset(b,oldIndex,request.amount(),1,range);
        atMost(b,oldIndex,count,invalid);atMost(b,index,count,range);
        Reg offset=request.stride()==0?ref.offset():signedOffset(b,ref.offset(),request.amount(),request.stride(),overflow);
        atMost(b,ref.lower(),offset,range);atMost(b,offset,ref.upper(),range);
        Table oldPath=referencePath(b,directory,ref,invalid);
        Reg last=row(b,oldPath,checkedSubtract(b,oldPath.used(),b.literal(1),invalid),invalid);
        expectedField(b,last,"PathStepRecord","step_kind",R8NativeSidecars.enumCode("ENUM_PATH_KIND","INDEX"),invalid);
        equal(b,field(b,last,"PathStepRecord","value_lo"),oldIndex,invalid);
        NewRecord view=record(k,"view_id",ids.init(),"element_type",request.targetPointee(),"count",count,"index",index,"stride_bytes",b.literal(request.stride()),
                "allocation_id",ref.allocationId(),"generation",ref.generation(),"owner_kind",field(b,current,k,"owner_kind"),
                "owner_or_lease_id",field(b,current,k,"owner_or_lease_id"),"charge_id",field(b,views.descriptor(),"TableDescriptor","charge_id"));
        capacity(b,views,1,grow,invalid);PreparedInsertion insertion=insert(b,views,"view_id",List.of(view),invalid);
        PathAppend append=new PathAppend(code(b,"ENUM_PATH_KIND","INDEX"),index,b.literal(0),b.literal(0),true);
        return new Indexed(new RefPlan(ref,request.targetType(),offset,ref.lower(),ref.upper(),b.literal(request.targetRights()),rt.actor(),rt.scope(),ref.leaseId(),
                ids.init(),ref.life(),oldPath,append),insertion,ult(b,index,count));
    }
    /** Compare the complete planned path before any derived descriptor or cell is published. */
    private static Reg plannedPathEqual(R8WordBuilder b,RefPlan plan,Table candidate,Label invalid){
        Reg oldCount=plan.oldPath().used(),expectedCount=oldCount;
        if(plan.append()!=null){
            if(plan.append().replacesLast())oldCount=checkedSubtract(b,oldCount,b.literal(1),invalid);
            else expectedCount=checkedAdd(b,oldCount,b.literal(1),invalid);
        }
        Reg same=b.fresh(),i=b.fresh();b.literal(same,0);b.literal(i,0);
        Label loop=b.label("derived-cell-path-compare"),appended=b.label("derived-cell-path-appended"),done=b.label("derived-cell-path-result");
        b.branchZero(eq(b,candidate.used(),expectedCount),done);
        b.mark(loop);b.branchZero(ult(b,i,oldCount),appended);
        Reg old=row(b,plan.oldPath(),i,invalid),actualStep=row(b,candidate,i,invalid),matching=b.literal(1);
        for(String name:List.of("step_kind","value_lo","value_hi","tag_type_index"))matching=and(b,matching,eq(b,field(b,old,"PathStepRecord",name),field(b,actualStep,"PathStepRecord",name)));
        b.branchZero(matching,done);b.move(i,add(b,i,b.literal(1)));b.jump(loop);
        b.mark(appended);
        if(plan.append()!=null){
            Reg actual=row(b,candidate,oldCount,invalid);PathAppend append=plan.append();
            Reg equal=and(b,eq(b,field(b,actual,"PathStepRecord","step_kind"),append.kind()),eq(b,field(b,actual,"PathStepRecord","value_lo"),append.low()));
            equal=and(b,equal,eq(b,field(b,actual,"PathStepRecord","value_hi"),append.high()));
            equal=and(b,equal,eq(b,field(b,actual,"PathStepRecord","tag_type_index"),append.tagType()));b.branchZero(equal,done);
        }
        b.literal(same,1);b.mark(done);return same;
    }
    private static Reg existingCell(R8WordBuilder b,Reg directory,RefPlan plan,Reg targetType,Reg end,Table ids,Label invalid){
        String k="TypedCellRecord";Table cells=table(b,directory,k,invalid);Reg i=b.fresh(),found=b.fresh(),live=b.fresh();b.literal(i,0);b.literal(found,0);b.literal(live,0);
        Label loop=b.label("derived-cell-scan"),next=b.label("derived-cell-next"),done=b.label("derived-cell-current");
        b.mark(loop);b.branchZero(ult(b,i,ids.used()),done);
        Reg cell=lookup(b,cells,loadWord(b,row(b,ids,i,invalid),0),invalid);
        equal(b,field(b,cell,k,"allocation_id"),plan.source().allocationId(),invalid);equal(b,field(b,cell,k,"generation"),plan.source().generation(),invalid);
        b.branchZero(eq(b,field(b,cell,k,"type_index"),targetType),next);
        b.branchZero(and(b,eq(b,field(b,cell,k,"lower"),plan.offset()),eq(b,field(b,cell,k,"upper"),end)),next);
        Table path=R8NativeGuardLowering.slice(b,directory,field(b,cell,k,"path_slice"),"PATH_STEP",invalid);
        b.branchZero(plannedPathEqual(b,plan,path,invalid),next);
        Reg state=field(b,cell,k,"value_state");constant(b,eq(b,state,code(b,"ENUM_VALUE_STATE","UNKNOWN")),0,invalid);
        Label prior=b.label("derived-cell-historical");b.branchZero(eq(b,state,code(b,"ENUM_VALUE_STATE","VALID")),prior);constant(b,live,0,invalid);b.literal(live,1);b.move(found,cell);b.jump(next);
        b.mark(prior);b.branchZero(not(b,live),next);Reg restorable=binary(b,"OR",eq(b,state,code(b,"ENUM_VALUE_STATE","UNINITIALIZED")),binary(b,"OR",eq(b,state,code(b,"ENUM_VALUE_STATE","MOVED")),eq(b,state,code(b,"ENUM_VALUE_STATE","INVALIDATED"))));b.branchZero(restorable,next);b.move(found,cell);
        b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(loop);b.mark(done);return found;
    }
    private static Reg retainedLogicalAccess(R8WordBuilder b,Reg directory,RefPlan plan,Label invalid){
        Reg allowed=b.fresh();b.literal(allowed,1);Label none=b.label("derived-no-existing-logical-view");
        b.branchZero(plan.view(),none);Reg view=lookup(b,table(b,directory,"LogicalViewRecord",invalid),plan.view(),invalid);
        equal(b,field(b,view,"LogicalViewRecord","allocation_id"),plan.source().allocationId(),invalid);
        equal(b,field(b,view,"LogicalViewRecord","generation"),plan.source().generation(),invalid);
        b.move(allowed,ult(b,field(b,view,"LogicalViewRecord","index"),field(b,view,"LogicalViewRecord","count")));b.mark(none);return allowed;
    }
    /** A missing target cell reserves a real uninitialized typed path. Existing validity and authority are never inferred from address or raw bits. */
    private static void publishDerivedTarget(R8WordBuilder b,Runtime rt,Reg directory,Directory arenas,RefPlan plan,Reg targetPointee,
                                             Reg dereferenceable,Ids ids,PreparedInsertion viewInsertion,Label grow,Label invalid){
        Label descriptorOnly=b.label("derived-existing-or-one-past-cell"),done=b.label("derived-target-published");
        b.branchZero(dereferenceable,descriptorOnly);
        Reg layout=lookup(b,table(b,directory,"TypeLayoutRecord",invalid),targetPointee,invalid);
        Reg flags=field(b,layout,"TypeLayoutRecord","lifecycle_flags"),size=field(b,layout,"TypeLayoutRecord","size_bytes");
        b.branchZero(and(b,flags,b.literal(1)),descriptorOnly);
        Reg remaining=checkedSubtract(b,plan.upper(),plan.offset(),invalid);
        b.branchZero(not(b,ult(b,remaining,size)),descriptorOnly);
        Reg atEndOfNonempty=and(b,eq(b,plan.offset(),plan.upper()),ult(b,plan.lower(),plan.upper()));
        b.branchZero(not(b,atEndOfNonempty),descriptorOnly);
        Reg end=checkedAdd(b,plan.offset(),size,invalid);
        Table oldCells=R8NativeGuardLowering.slice(b,directory,field(b,plan.source().allocation(),"AllocationHeader","cell_table_ref"),"ID_WORD",invalid);
        b.branchZero(eq(b,existingCell(b,directory,plan,targetPointee,end,oldCells,invalid),b.literal(0)),descriptorOnly);
        Derived created=prepareDerived(b,rt,directory,arenas,plan,ids,null,new CellSeed(targetPointee,plan.offset(),end,oldCells),grow,invalid);
        publishDerived(b,created,invalid);b.jump(done);
        b.mark(descriptorOnly);Derived reused=prepareDerived(b,rt,directory,arenas,plan,ids,null,grow,invalid);
        publishDerived(b,reused);b.mark(done);if(viewInsertion!=null)R8NativeMemoryTransaction.applyInsertion(b,viewInsertion);
    }
    /** Actual reference descriptor/path publication, with zero-stride index identity preserved. */
    static final class AddressProjection {
        private final Reg descriptor;private final Derived prepared;private boolean used;
        private AddressProjection(Reg descriptor,Derived prepared){this.descriptor=descriptor;this.prepared=prepared;}
        Reg descriptor(){return descriptor;}
    }
    static AddressProjection prepareAddressLocked(R8WordBuilder b,Runtime rt,Reg directory,Reference source,Table path,Reg targetType,Reg targetRights,
                                                   Reg lower,Reg upper,Reg offset,Reg view,IdentityRange reserved,Label unavailable,Label invalid){
        // Four exact new private identities: descriptor, payload, path slice and a possible residual free interval.
        Reg descriptor=reserved.next(b,invalid),payload=reserved.next(b,invalid),pathId=reserved.next(b,invalid),remainder=reserved.next(b,invalid),zero=b.literal(0);
        Ids ids=new Ids(zero,descriptor,payload,pathId,zero,zero,zero,zero,zero,zero,remainder);
        RefPlan plan=new RefPlan(source,targetType,offset,lower,upper,targetRights,rt.actor(),rt.scope(),source.leaseId(),view,source.life(),path,null);
        return new AddressProjection(descriptor,prepareDerived(b,rt,directory,arenaDirectory(b,rt,invalid),plan,ids,null,unavailable,invalid));
    }
    static void publishAddress(R8WordBuilder b,AddressProjection projection){
        if(projection.used)throw invalid("Registered address projection already emitted");projection.used=true;publishDerived(b,projection.prepared);
    }
    static Reg projectAddressLocked(R8WordBuilder b,Runtime rt,Reg directory,Reference source,Table path,Reg targetType,Reg targetRights,
                                    Reg lower,Reg upper,Reg offset,Reg view,IdentityRange reserved,Label unavailable,Label invalid){
        AddressProjection projection=prepareAddressLocked(b,rt,directory,source,path,targetType,targetRights,lower,upper,offset,view,reserved,unavailable,invalid);
        publishAddress(b,projection);return projection.descriptor();
    }
    static Reg derive(R8WordBuilder b,Runtime rt,DeriveRequest request,Label growth,Label range,Label overflow,Label stale,Label invalid){
        Reg ledger=ledger(b,rt.context(),invalid);Ids ids=ids(b,ledger,invalid);
        Reg directory=directory(b,rt.context(),invalid),gate=directoryLock(b,directory);acquire(b,gate);
        Label growLocked=b.label("derive-growth"),rangeLocked=b.label("derive-range"),overflowLocked=b.label("derive-overflow"),staleLocked=b.label("derive-stale"),invalidLocked=b.label("derive-invalid"),done=b.label("derive-done");
        Directory arenas=arenaDirectory(b,rt,invalidLocked);
        Reference reference=reference(b,directory,request.descriptorId(),request.sourceType(),staleLocked);
        holder(b,directory,rt,reference,invalidLocked);
        if(request.kind()==DeriveKind.INDEX){
            Label noView=b.label("derive-index-no-view");
            b.branchZero(field(b,reference.payload(),"ReferencePayload","logical_view_id"),noView);
            Indexed indexed=indexedPlan(b,rt,directory,reference,request,ids,growLocked,rangeLocked,overflowLocked,invalidLocked);
            publishDerivedTarget(b,rt,directory,arenas,indexed.plan(),request.targetPointee(),indexed.dereferenceable(),ids,indexed.view(),growLocked,invalidLocked);
            release(b,gate);b.jump(done);
            b.mark(noView);
        }
        if(request.kind()==DeriveKind.INDEX&&request.stride()==0){
            // Without an actual logical view, zero-stride index zero needs positive current base proof.
            constant(b,request.amount(),0,rangeLocked);equal(b,reference.offset(),reference.lower(),rangeLocked);
            typedCell(b,directory,reference,request.sourcePointee(),b.literal(0),false,rangeLocked);
        }
        RefPlan plan=simplePlan(b,rt,directory,reference,request,rangeLocked,overflowLocked,invalidLocked);
        publishDerivedTarget(b,rt,directory,arenas,plan,request.targetPointee(),retainedLogicalAccess(b,directory,plan,invalidLocked),ids,null,growLocked,invalidLocked);
        release(b,gate);b.jump(done);
        b.mark(growLocked);release(b,gate);b.jump(growth);b.mark(rangeLocked);release(b,gate);b.jump(range);
        b.mark(overflowLocked);release(b,gate);b.jump(overflow);b.mark(staleLocked);release(b,gate);b.jump(stale);
        b.mark(invalidLocked);release(b,gate);b.jump(invalid);b.mark(done);return ids.descriptor();
    }
    record LeaseTransition(Reg descriptorId,Reg leaseId,Reg allocationId,Reg generation,Reg holderScope,Reg lower,Reg upper,Reg access,boolean released){}
    /** The actual D10/D20 binding supplies a previously admitted region and pin authority; raw bits never supply this record. */
    record RawGrant(Reg targetProfile,Reg unsafeScope,Reg authorityRecord,Reg allocationId,Reg allocationGeneration,
                    Reg lowerAddress,Reg upperAddress,Reg rights,Reg pinEvidence){
        RawGrant{for(Reg r:List.of(targetProfile,unsafeScope,authorityRecord,allocationId,allocationGeneration,lowerAddress,upperAddress,rights,pinEvidence))Objects.requireNonNull(r);}
    }
    record RawExport(Reg address,Reg proofId,Reg proofGeneration,Reg pinLease,Reg allocationId,Reg allocationGeneration){}
    record RawImport(Reg descriptorId,Reg proofId,Reg proofGeneration,Reg pinLease,Reg allocationId,Reg allocationGeneration){}
    private record RawPinIds(Reg proof,Reg lease,Reg list,Reg interval,Reg descriptor,Reg payload,Reg path){}
    private record RawPin(Reg proof,Reg generation,Reg lease,Reg descriptor){}
    private record RawSource(Reference ref,Reg base,Reg low,Reg high){}

    private static RawSource rawSource(R8WordBuilder b,Runtime rt,Reg directory,Reg descriptor,Reg sourceType,RawGrant grant,Label denied,Label invalid){
        Reference ref=reference(b,directory,descriptor,sourceType,denied,invalid);holder(b,directory,rt,ref,denied);
        String a="AllocationHeader";Reg allocation=ref.allocation();
        equal(b,ref.allocationId(),grant.allocationId(),denied);equal(b,ref.generation(),grant.allocationGeneration(),denied);
        nonzero(b,grant.pinEvidence(),denied);nonzero(b,grant.authorityRecord(),denied);
        lookup(b,table(b,directory,"ProfileRecord",invalid),grant.targetProfile(),invalid);
        lookup(b,table(b,directory,"IdentityRecord",invalid),grant.unsafeScope(),invalid);
        require(b,binary(b,"OR",eq(b,grant.rights(),b.literal(1)),eq(b,grant.rights(),b.literal(3))),denied);
        equal(b,and(b,ref.rights(),grant.rights()),grant.rights(),denied);
        expectedField(b,allocation,a,"shared_mode",R8NativeSidecars.enumCode("ENUM_SHARED_MODE","EXCLUSIVE"),denied);
        Reg owner=lookup(b,table(b,directory,"OwnerScopeRecord",invalid),field(b,allocation,a,"scope_id"),invalid);
        equal(b,field(b,owner,"OwnerScopeRecord","actor_id"),field(b,allocation,a,"owner_actor_id"),invalid);
        equal(b,field(b,owner,"OwnerScopeRecord","lifetime_id"),ref.life(),invalid);
        Label lease=b.label("raw-source-active-lease"),ready=b.label("raw-source-owner-ready");
        b.branchZero(eq(b,ref.leaseId(),b.literal(0)),lease);
        equal(b,field(b,allocation,a,"owner_actor_id"),rt.actor(),denied);b.jump(ready);
        b.mark(lease);Reg live=lookup(b,table(b,directory,"LeaseRecord",invalid),ref.leaseId(),invalid);
        atMost(b,field(b,live,"LeaseRecord","lower"),ref.lower(),denied);atMost(b,ref.upper(),field(b,live,"LeaseRecord","upper"),denied);
        Label readOnly=b.label("raw-source-read-rights");b.branchZero(eq(b,grant.rights(),b.literal(3)),readOnly);
        expectedField(b,live,"LeaseRecord","access",R8NativeSidecars.enumCode("ENUM_LEASE_ACCESS","WRITE"),denied);b.mark(readOnly);b.mark(ready);
        Reg base=field(b,allocation,a,"physical_base");pointer(b,base,1,denied);
        checkedAdd(b,base,field(b,allocation,a,"size_bytes"),invalid);
        Reg lower=checkedSubtract(b,grant.lowerAddress(),base,denied),upper=checkedSubtract(b,grant.upperAddress(),base,denied);
        atMost(b,ref.lower(),lower,denied);atMost(b,lower,upper,denied);atMost(b,upper,ref.upper(),denied);
        return new RawSource(ref,base,lower,upper);
    }

    private static void rawPinConflicts(R8WordBuilder b,Reg directory,Reference ref,Table ids,Reg lower,Reg upper,Reg parent,Reg rights,Label denied,Label invalid){
        pinConflicts(b,directory,ref.allocation(),ref.allocationId(),ref.generation(),ids,lower,upper,parent,rights,denied,invalid);
    }
    private static void pinConflicts(R8WordBuilder b,Reg directory,Reg allocation,Reg allocationId,Reg generation,Table ids,Reg lower,Reg upper,Reg parent,Reg rights,Label denied,Label invalid){
        Table leases=table(b,directory,"LeaseRecord",invalid);String k=leases.kind();Reg cursor=b.fresh(),previous=b.fresh();b.literal(cursor,0);b.literal(previous,0);
        Label scan=b.label("raw-pin-lease-scan"),next=b.label("raw-pin-lease-next"),done=b.label("raw-pin-leases-clear");
        b.mark(scan);b.branchZero(ult(b,cursor,ids.used()),done);Reg id=loadWord(b,row(b,ids,cursor,invalid),0);
        require(b,ult(b,previous,id),invalid);b.move(previous,id);Reg row=lookup(b,leases,id,invalid);
        equal(b,field(b,row,k,"allocation_id"),allocationId,invalid);equal(b,field(b,row,k,"generation"),generation,invalid);
        Reg lo=field(b,row,k,"lower"),hi=field(b,row,k,"upper"),state=field(b,row,k,"state");
        atMost(b,lo,hi,invalid);atMost(b,hi,field(b,allocation,"AllocationHeader","size_bytes"),invalid);
        Reg overlap=and(b,ult(b,lo,hi),and(b,ult(b,lower,upper),and(b,ult(b,lower,hi),ult(b,lo,upper))));
        b.branchZero(overlap,next);b.branchZero(not(b,eq(b,state,code(b,"ENUM_LEASE_STATE","RELEASED"))),next);
        equal(b,state,code(b,"ENUM_LEASE_STATE","ACTIVE"),invalid);
        Reg compatible=and(b,eq(b,rights,b.literal(1)),eq(b,field(b,row,k,"access"),code(b,"ENUM_LEASE_ACCESS","READ")));
        b.branchZero(not(b,compatible),next);
        Reg current=b.fresh(),visited=b.fresh();b.move(current,parent);b.literal(visited,0);
        Label ancestors=b.label("raw-pin-lease-ancestor");b.mark(ancestors);b.branchZero(current,denied);
        b.branchZero(not(b,eq(b,current,id)),next);require(b,ult(b,visited,leases.used()),invalid);
        Reg ancestor=lookup(b,leases,current,invalid);equal(b,field(b,ancestor,k,"allocation_id"),allocationId,invalid);
        equal(b,field(b,ancestor,k,"generation"),generation,invalid);expectedField(b,ancestor,k,"state",R8NativeSidecars.enumCode("ENUM_LEASE_STATE","ACTIVE"),denied);
        b.move(current,field(b,ancestor,k,"parent_lease"));b.move(visited,add(b,visited,b.literal(1)));b.jump(ancestors);
        b.mark(next);b.move(cursor,add(b,cursor,b.literal(1)));b.jump(scan);b.mark(done);
    }
    private static Reg rawListRetirementState(R8WordBuilder b,Reference ref,Table old,Directory arenas,Label invalid){
        return ownedSliceRetirementState(b,ref.allocation(),old,arenas,invalid);
    }
    /** A counted service holds an ordinary, non-exportable lease over the
     * exact source/destination bytes. No RawProof or substitute descriptor. */
    record CountedLease(Reg descriptor,Reg address,Reg extent,Reg allocationId,Reg generation,Reg offset,Reg lease,Reg charge,Reg parent,Reg access){}
    private record CountedTarget(Reg descriptor,Reg allocation,Reg id,Reg generation,Reg offset,Reg upper,Reg address,Reg parent,Reg charge){}
    private static CountedTarget countedTarget(R8WordBuilder b,Runtime rt,R8NativeManagedLowering.Environment env,Reg directory,ValueShape buffer,Reg bytes,boolean receiving,Label refused,Label invalid){
        String a="AllocationHeader",l="LeaseRecord",h="DescriptorHeader";Reg allocation,id,generation,offset,upper,address,parent,descriptor;
        if(buffer.type().kind()==R8TypedCore.TypeKind.REFERENCE){
            descriptor=buffer.single();Reference ref=reference(b,directory,descriptor,env.index(b,buffer.type()),refused,invalid);holder(b,directory,rt,ref,refused);
            equal(b,field(b,ref.payload(),"ReferencePayload","owner_actor_id"),rt.actor(),refused);
            allocation=ref.allocation();id=ref.allocationId();generation=ref.generation();offset=ref.offset();upper=checkedAdd(b,offset,bytes,refused);parent=ref.leaseId();
            var access=access(b,directory,ref,rt.actor(),rt.scope(),bytes,1,receiving,false,new AccessFailures(refused,refused,refused,refused,refused,invalid));address=access.address();
            if(!receiving)initialized(b,directory,access,refused,invalid);
            Label leased=b.label("counted-buffer-borrow"),ready=b.label("counted-buffer-owner-known");b.branchZero(eq(b,parent,b.literal(0)),leased);
            equal(b,field(b,allocation,a,"owner_actor_id"),rt.actor(),refused);b.jump(ready);
            b.mark(leased);Reg ancestor=lookup(b,table(b,directory,l,invalid),parent,invalid);constant(b,field(b,ancestor,l,"shared_scope"),0,refused);constant(b,field(b,ancestor,l,"pin_count"),0,refused);
            Reg kind=field(b,ancestor,l,"access");if(receiving)equal(b,kind,code(b,"ENUM_LEASE_ACCESS","WRITE"),refused);else require(b,binary(b,"OR",eq(b,kind,code(b,"ENUM_LEASE_ACCESS","READ")),eq(b,kind,code(b,"ENUM_LEASE_ACCESS","WRITE"))),refused);
            atMost(b,field(b,ancestor,l,"lower"),offset,refused);atMost(b,upper,field(b,ancestor,l,"upper"),refused);b.mark(ready);
        }else if(buffer.type().kind()==R8TypedCore.TypeKind.BYTES&&!receiving){
            descriptor=buffer.word(0,64);nonzero(b,descriptor,refused);Reg d=valueDescriptor(b,directory,descriptor,"bytes",env.index(b,buffer.type()),refused);
            equal(b,field(b,d,h,"owner_actor_id"),rt.actor(),refused);equal(b,field(b,d,h,"scope_id"),rt.scope(),refused);
            var view=R8NativeManagedLowering.immutable(b,buffer,env,directory,invalid);allocation=view.allocation();nonzero(b,allocation,refused);atMost(b,bytes,view.length(),refused);
            Reg payload=fixedPayload(b,directory,d,"IMMUTABLE_VIEW_PAYLOAD",invalid);id=field(b,payload,"ImmutableViewPayload","allocation_id");generation=field(b,payload,"ImmutableViewPayload","generation");offset=field(b,payload,"ImmutableViewPayload","offset");upper=checkedAdd(b,offset,bytes,refused);address=view.address();parent=b.literal(0);
            equal(b,field(b,allocation,a,"owner_actor_id"),rt.actor(),refused);constant(b,field(b,allocation,a,"rights_mask"),1,refused);
        }else throw invalid("Actual counted ordinary reference or immutable read buffer required");
        expectedField(b,allocation,a,"state",R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","LIVE"),invalid);equal(b,field(b,allocation,a,"allocation_id"),id,invalid);equal(b,field(b,allocation,a,"generation"),generation,invalid);
        expectedField(b,allocation,a,"shared_mode",R8NativeSidecars.enumCode("ENUM_SHARED_MODE","EXCLUSIVE"),refused);constant(b,field(b,allocation,a,"pin_count"),0,refused);constant(b,field(b,allocation,a,"sync_binding_id"),0,refused);
        Reg kind=field(b,allocation,a,"kind");require(b,binary(b,"OR",eq(b,kind,code(b,"ENUM_ALLOCATION_KIND","HEAP")),eq(b,kind,code(b,"ENUM_ALLOCATION_KIND","STACK"))),refused);
        verifyManagedArenaLocked(b,rt,allocation,refused,invalid);Reg owner=lookup(b,table(b,directory,"OwnerScopeRecord",invalid),field(b,allocation,a,"scope_id"),invalid);
        equal(b,field(b,owner,"OwnerScopeRecord","actor_id"),field(b,allocation,a,"owner_actor_id"),invalid);equal(b,field(b,owner,"OwnerScopeRecord","lifetime_id"),field(b,allocation,a,"lifetime_id"),invalid);
        noLiveAtomic(b,directory,new AllocationIdentity(allocation,id,generation),refused,invalid);
        atMost(b,upper,field(b,allocation,a,"size_bytes"),refused);equal(b,address,checkedAdd(b,field(b,allocation,a,"physical_base"),offset,invalid),invalid);
        Reg charge=field(b,allocation,a,"charge_id");nonzero(b,charge,invalid);return new CountedTarget(descriptor,allocation,id,generation,offset,upper,address,parent,charge);
    }
    /** Compare the complete indexed lease population with the actual global
     * lease table before adding or ending an ordinary pin. */
    private static void countedLeaseInventory(R8WordBuilder b,Reg directory,Reg allocationId,Reg generation,Table ids,Reg expectedPin,Reg requiredParent,Label denied,Label invalid){
        String l="LeaseRecord";Table leases=table(b,directory,l,invalid);Reg i=b.literal(0);Label loop=b.label("counted-lease-population"),next=b.label("counted-lease-next"),active=b.label("counted-active-lease"),done=b.label("counted-lease-population-done");
        b.mark(loop);b.branchZero(ult(b,i,leases.used()),done);Reg row=row(b,leases,i,invalid);b.branchZero(eq(b,field(b,row,l,"allocation_id"),allocationId),next);
        Reg id=field(b,row,l,"lease_id"),state=field(b,row,l,"state"),pin=field(b,row,l,"pin_count");
        b.branchZero(eq(b,state,code(b,"ENUM_LEASE_STATE","RELEASED")),active);constant(b,pin,0,invalid);b.jump(next);
        b.mark(active);equal(b,field(b,row,l,"generation"),generation,invalid);expectedField(b,row,l,"state",R8NativeSidecars.enumCode("ENUM_LEASE_STATE","ACTIVE"),denied);
        nonzero(b,sharedListContains(b,directory,field(b,ids.descriptor(),"SliceDescriptor","slice_id"),id,invalid),invalid);
        equal(b,pin,eq(b,id,expectedPin),denied);b.branchZero(expectedPin,next);constant(b,eq(b,field(b,row,l,"parent_lease"),expectedPin),0,denied);
        b.mark(next);b.move(i,checkedAdd(b,i,b.literal(1),invalid));b.jump(loop);b.mark(done);
        Label noParent=b.label("counted-buffer-unleased");b.branchZero(requiredParent,noParent);nonzero(b,sharedListContains(b,directory,field(b,ids.descriptor(),"SliceDescriptor","slice_id"),requiredParent,invalid),invalid);b.mark(noParent);
    }
    /** All checked table insertion and real charge-backed replacement index
     * geometry precede publication of the pin. Directory+atomic gates held. */
    static CountedLease createCountedLeaseLocked(R8WordBuilder b,Runtime rt,R8NativeManagedLowering.Environment env,Reg directory,ValueShape buffer,Reg bytes,boolean receiving,IdentityRange ids,Label refused,Label invalid){
        CountedTarget target=countedTarget(b,rt,env,directory,buffer,bytes,receiving,refused,invalid);String a="AllocationHeader",l="LeaseRecord";Reg zero=b.literal(0),one=b.literal(1);
        Reg rights=b.literal(receiving?3:1),access=code(b,"ENUM_LEASE_ACCESS",receiving?"WRITE":"READ"),leaseId=ids.next(b,invalid),listId=ids.next(b,invalid),intervalId=ids.next(b,invalid);
        Table prior=R8NativeGuardLowering.slice(b,directory,field(b,target.allocation(),a,"lease_table_ref"),"ID_WORD",invalid);
        countedLeaseInventory(b,directory,target.id(),target.generation(),prior,zero,target.parent(),refused,invalid);
        pinConflicts(b,directory,target.allocation(),target.id(),target.generation(),prior,target.offset(),target.upper(),target.parent(),rights,refused,invalid);
        Label noPrior=b.label("counted-pin-append-empty-index");b.branchZero(prior.used(),noPrior);
        require(b,ult(b,loadWord(b,row(b,prior,checkedSubtract(b,prior.used(),one,invalid),invalid),0),leaseId),refused);b.mark(noPrior);
        Directory arenas=arenaDirectory(b,rt,invalid);preflightSliceRange(b,arenas,prior,invalid);Reg oldState=ownedSliceRetirementState(b,target.allocation(),prior,arenas,invalid);
        Reg priorBytes=checkedMultiply(b,prior.used(),8,invalid),count=checkedAdd(b,prior.used(),one,invalid),listBytes=checkedMultiply(b,count,8,invalid);
        MetadataBacking backing=prepareMetadataBacking(b,leaseMetadataRuntime(b,rt),directory,listBytes,intervalId,refused,invalid);Reg list=backing.address();
        Label empty=b.label("counted-pin-empty-prior-index");b.branchZero(prior.extent(),empty);
        Reg priorEnd=checkedAdd(b,prior.base(),prior.extent(),invalid),listEnd=checkedAdd(b,list,listBytes,invalid);constant(b,and(b,ult(b,list,priorEnd),ult(b,prior.base(),listEnd)),0,invalid);b.mark(empty);
        Table slices=table(b,directory,"SliceDescriptor",invalid),leases=table(b,directory,l,invalid);capacity(b,slices,1,refused,invalid);capacity(b,leases,1,refused,invalid);
        PreparedInsertion sliceRows=insert(b,slices,"slice_id",List.of(slice(b,listId,"ID_WORD",count,list,listBytes,backing.charge())),invalid);
        NewRecord lease=record(l,"lease_id",leaseId,"allocation_id",target.id(),"generation",target.generation(),"holder_scope",rt.scope(),"lower",target.offset(),"upper",target.upper(),"access",access,"parent_lease",target.parent(),"state",code(b,"ENUM_LEASE_STATE","ACTIVE"),"pin_count",one,"shared_scope",zero,"charge_id",field(b,leases.descriptor(),"TableDescriptor","charge_id"));
        PreparedInsertion leaseRows=insert(b,leases,"lease_id",List.of(lease),invalid);
        copy(b,list,prior.base(),priorBytes);b.storeWord(add(b,list,priorBytes),0,leaseId);commitMetadataBacking(b,backing);R8NativeMemoryTransaction.applyInsertion(b,sliceRows);R8NativeMemoryTransaction.applyInsertion(b,leaseRows);
        setField(b,target.allocation(),a,"lease_table_ref",listId);setField(b,target.allocation(),a,"pin_count",one);setField(b,prior.descriptor(),"SliceDescriptor","state",oldState);physicalFence(b);
        return new CountedLease(target.descriptor(),target.address(),bytes,target.id(),target.generation(),target.offset(),leaseId,target.charge(),target.parent(),access);
    }
    record CountedLeaseRows(Reg allocation,Reg lease){}
    /** Reobserve the exact active lease and untouched owner allocation before
     * the caller commits its already reserved terminal event. */
    static CountedLeaseRows observeCountedLeaseLocked(R8WordBuilder b,Runtime rt,Reg directory,CountedLease actual,Label invalid){
        String a="AllocationHeader",l="LeaseRecord";Reg allocation=lookup(b,table(b,directory,a,invalid),actual.allocationId(),invalid),lease=lookup(b,table(b,directory,l,invalid),actual.lease(),invalid);Reg one=b.literal(1);
        expectedField(b,allocation,a,"state",R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","LIVE"),invalid);equal(b,field(b,allocation,a,"generation"),actual.generation(),invalid);equal(b,field(b,allocation,a,"charge_id"),actual.charge(),invalid);equal(b,field(b,allocation,a,"pin_count"),one,invalid);
        expectedField(b,lease,l,"state",R8NativeSidecars.enumCode("ENUM_LEASE_STATE","ACTIVE"),invalid);equal(b,field(b,lease,l,"allocation_id"),actual.allocationId(),invalid);equal(b,field(b,lease,l,"generation"),actual.generation(),invalid);equal(b,field(b,lease,l,"holder_scope"),rt.scope(),invalid);
        equal(b,field(b,lease,l,"lower"),actual.offset(),invalid);equal(b,field(b,lease,l,"upper"),checkedAdd(b,actual.offset(),actual.extent(),invalid),invalid);equal(b,field(b,lease,l,"parent_lease"),actual.parent(),invalid);equal(b,field(b,lease,l,"access"),actual.access(),invalid);equal(b,field(b,lease,l,"pin_count"),one,invalid);constant(b,field(b,lease,l,"shared_scope"),0,invalid);
        equal(b,actual.address(),checkedAdd(b,field(b,allocation,a,"physical_base"),actual.offset(),invalid),invalid);
        String descriptor="DescriptorHeader";Reg source=lookup(b,table(b,directory,descriptor,invalid),actual.descriptor(),invalid);
        expectedField(b,source,descriptor,"state",R8NativeSidecars.enumCode("ENUM_VALUE_STATE","LIVE"),invalid);equal(b,field(b,source,descriptor,"owner_actor_id"),rt.actor(),invalid);equal(b,field(b,source,descriptor,"scope_id"),rt.scope(),invalid);
        Label immutable=b.label("counted-pin-immutable-source"),sourceReady=b.label("counted-pin-source-reobserved");
        b.branchZero(eq(b,field(b,source,descriptor,"value_kind"),code(b,"TYPE_KIND_CODE","reference")),immutable);
        String ref="ReferencePayload";Reg payload=fixedPayload(b,directory,source,"REFERENCE_PAYLOAD",invalid);
        equal(b,field(b,payload,ref,"allocation_id"),actual.allocationId(),invalid);equal(b,field(b,payload,ref,"generation"),actual.generation(),invalid);equal(b,field(b,payload,ref,"offset"),actual.offset(),invalid);equal(b,field(b,payload,ref,"lease_id"),actual.parent(),invalid);
        equal(b,field(b,payload,ref,"owner_actor_id"),rt.actor(),invalid);equal(b,field(b,payload,ref,"lifetime_id"),field(b,allocation,a,"lifetime_id"),invalid);atMost(b,field(b,payload,ref,"lower_bound"),actual.offset(),invalid);atMost(b,checkedAdd(b,actual.offset(),actual.extent(),invalid),field(b,payload,ref,"upper_bound"),invalid);
        Reg needWrite=eq(b,actual.access(),code(b,"ENUM_LEASE_ACCESS","WRITE")),required=binary(b,"OR",b.literal(1),binary(b,"SHL",needWrite,b.literal(1)));equal(b,and(b,field(b,payload,ref,"rights_mask"),required),required,invalid);b.jump(sourceReady);
        b.mark(immutable);expectedField(b,source,descriptor,"value_kind",R8NativeSidecars.enumCode("TYPE_KIND_CODE","bytes"),invalid);equal(b,actual.access(),code(b,"ENUM_LEASE_ACCESS","READ"),invalid);constant(b,actual.parent(),0,invalid);
        String view="ImmutableViewPayload";Reg data=fixedPayload(b,directory,source,"IMMUTABLE_VIEW_PAYLOAD",invalid);equal(b,field(b,data,view,"allocation_id"),actual.allocationId(),invalid);equal(b,field(b,data,view,"generation"),actual.generation(),invalid);equal(b,field(b,data,view,"offset"),actual.offset(),invalid);atMost(b,actual.extent(),field(b,data,view,"length"),invalid);b.mark(sourceReady);
        Table ids=R8NativeGuardLowering.slice(b,directory,field(b,allocation,a,"lease_table_ref"),"ID_WORD",invalid);nonzero(b,sharedListContains(b,directory,field(b,allocation,a,"lease_table_ref"),actual.lease(),invalid),invalid);
        countedLeaseInventory(b,directory,actual.allocationId(),actual.generation(),ids,actual.lease(),actual.parent(),invalid,invalid);
        return new CountedLeaseRows(allocation,lease);
    }
    static void releaseCountedLeaseLocked(R8WordBuilder b,CountedLeaseRows rows){
        setField(b,rows.lease(),"LeaseRecord","pin_count",b.literal(0));setField(b,rows.lease(),"LeaseRecord","state",code(b,"ENUM_LEASE_STATE","RELEASED"));setField(b,rows.allocation(),"AllocationHeader","pin_count",b.literal(0));physicalFence(b);
    }
    static void holdCountedLeaseLocked(R8WordBuilder b,CountedLeaseRows rows){
        setField(b,rows.lease(),"LeaseRecord","pin_count",b.literal(1));setField(b,rows.lease(),"LeaseRecord","state",code(b,"ENUM_LEASE_STATE","UNKNOWN"));setField(b,rows.allocation(),"AllocationHeader","pin_count",b.literal(1));setField(b,rows.allocation(),"AllocationHeader","state",code(b,"ENUM_ALLOC_STATE","UNKNOWN"));physicalFence(b);
    }
    private static Reg ownedSliceRetirementState(R8WordBuilder b,Reg allocation,Table old,Directory arenas,Label invalid){
        String a="AllocationHeader",s="SliceDescriptor";Reg kind=field(b,allocation,a,"kind");
        Reg state=b.fresh();Label independent=b.label("raw-list-independent-metadata"),empty=b.label("raw-list-empty"),ready=b.label("raw-list-retired");
        b.branchZero(old.extent(),empty);
        Reg managed=binary(b,"OR",eq(b,kind,code(b,"ENUM_ALLOCATION_KIND","HEAP")),eq(b,kind,code(b,"ENUM_ALLOCATION_KIND","STACK")));
        b.branchZero(managed,independent);
        Arena original=arena(b,arenas,field(b,allocation,a,"region_contract_id"),invalid);
        Reg from=checkedSubtract(b,field(b,allocation,a,"physical_base"),original.base(),invalid),
                to=checkedAdd(b,from,field(b,allocation,a,"charged_extent_bytes"),invalid);
        atMost(b,to,original.extent(),invalid);b.branchZero(eq(b,field(b,old.descriptor(),s,"charge_id"),original.charge()),independent);
        Reg offset=checkedSubtract(b,old.base(),original.base(),invalid),end=checkedAdd(b,offset,old.extent(),invalid);
        b.branchZero(and(b,not(b,ult(b,offset,from)),not(b,ult(b,to,end))),independent);b.jump(empty);
        b.mark(independent);b.move(state,code(b,"ENUM_ALLOC_STATE","RELEASE_PENDING"));b.jump(ready);
        b.mark(empty);b.move(state,code(b,"ENUM_ALLOC_STATE","RETIRED"));b.mark(ready);return state;
    }
    private static RawPin publishRawPin(R8WordBuilder b,Runtime rt,Reg directory,RawSource source,RawGrant grant,Reg address,Reg lower,Reg upper,
                                         Reg parent,Reg rights,Reg targetType,RawPinIds ids,Label grow,Label denied,Label invalid){
        Reference ref=source.ref();String a="AllocationHeader",l="LeaseRecord",p="RawProofRecord",h="DescriptorHeader";boolean imported=targetType!=null;
        Reg allocation=ref.allocation(),one=b.literal(1),zero=b.literal(0),pins=checkedAdd(b,field(b,allocation,a,"pin_count"),one,invalid);
        Directory arenas=arenaDirectory(b,rt,invalid);Table old=R8NativeGuardLowering.slice(b,directory,field(b,allocation,a,"lease_table_ref"),"ID_WORD",invalid);
        rawPinConflicts(b,directory,ref,old,lower,upper,parent,rights,denied,invalid);preflightSliceRange(b,arenas,old,invalid);
        Reg retiredState=rawListRetirementState(b,ref,old,arenas,invalid);
        Table oldPath=imported?referencePath(b,directory,ref,invalid):null;
        Reg priorBytes=checkedMultiply(b,old.used(),8,invalid),count=checkedAdd(b,old.used(),one,invalid),listBytes=checkedMultiply(b,count,8,invalid),
                pathBytes=imported?checkedMultiply(b,oldPath.used(),R8NativeSidecars.stride("PathStepRecord"),invalid):zero;
        Reg total=imported?checkedAdd(b,checkedAdd(b,listBytes,b.literal(R8NativeSidecars.stride("ReferencePayload")),invalid),pathBytes,invalid):listBytes;
        Request backing=new Request("HEAP",b.literal(0),b.literal(0),total,b.literal(8),8,0,false,false);
        Fit fit=firstFit(b,directory,arenas,rt,backing,total,b.literal(8),grow,invalid);
        Reg list=fit.address(),payload=imported?checkedAdd(b,list,listBytes,invalid):zero,path=imported?checkedAdd(b,payload,b.literal(R8NativeSidecars.stride("ReferencePayload")),invalid):zero,
                charge=fit.arena().charge(),destEnd=checkedAdd(b,list,total,invalid);
        List<Table> prior=imported?List.of(old,oldPath):List.of(old);
        for(Table table:prior){Label empty=b.label("raw-pin-empty-prior-slice");b.branchZero(table.extent(),empty);
            Reg end=checkedAdd(b,table.base(),table.extent(),invalid);constant(b,and(b,ult(b,list,end),ult(b,table.base(),destEnd)),0,invalid);b.mark(empty);}
        Table slices=table(b,directory,"SliceDescriptor",invalid),leases=table(b,directory,l,invalid),proofs=table(b,directory,p,invalid),descriptors=table(b,directory,h,invalid);
        capacity(b,slices,imported?3:1,grow,invalid);capacity(b,leases,1,grow,invalid);capacity(b,proofs,1,grow,invalid);if(imported)capacity(b,descriptors,1,grow,invalid);
        List<NewRecord> sliceRows=new ArrayList<>();sliceRows.add(slice(b,ids.list(),"ID_WORD",count,list,listBytes,charge));
        if(imported){sliceRows.add(slice(b,ids.payload(),"REFERENCE_PAYLOAD",one,payload,b.literal(R8NativeSidecars.stride("ReferencePayload")),charge));
            sliceRows.add(slice(b,ids.path(),"PATH_STEP",oldPath.used(),path,pathBytes,charge));}
        PreparedInsertion sliceInsertion=insert(b,slices,"slice_id",sliceRows,invalid);
        Reg access=b.fresh();Label read=b.label("raw-pin-read-access"),accessReady=b.label("raw-pin-access-ready");
        b.branchZero(eq(b,rights,b.literal(3)),read);b.move(access,code(b,"ENUM_LEASE_ACCESS","WRITE"));b.jump(accessReady);
        b.mark(read);b.move(access,code(b,"ENUM_LEASE_ACCESS","READ"));b.mark(accessReady);
        NewRecord lease=record(l,"lease_id",ids.lease(),"allocation_id",ref.allocationId(),"generation",ref.generation(),"holder_scope",rt.scope(),
                "lower",lower,"upper",upper,"access",access,"parent_lease",parent,"state",code(b,"ENUM_LEASE_STATE","ACTIVE"),"pin_count",one,"shared_scope",zero,
                "charge_id",field(b,leases.descriptor(),"TableDescriptor","charge_id"));
        PreparedInsertion leaseInsertion=insert(b,leases,"lease_id",List.of(lease),invalid);
        NewRecord proof=record(p,"raw_proof_id",ids.proof(),"target_profile",grant.targetProfile(),"width_bits",b.literal(64),"address_bits",address,
                "unsafe_scope",grant.unsafeScope(),"authority_record",grant.authorityRecord(),"pin_lease",ids.lease(),"generation",one,
                "charge_id",field(b,proofs.descriptor(),"TableDescriptor","charge_id"));
        PreparedInsertion proofInsertion=insert(b,proofs,"raw_proof_id",List.of(proof),invalid),descriptorInsertion=null;
        if(imported){
            NewRecord descriptor=record(h,"descriptor_id",ids.descriptor(),"value_kind",code(b,"TYPE_KIND_CODE","reference"),"type_registry_index",targetType,
                    "state",code(b,"ENUM_VALUE_STATE","LIVE"),"owner_actor_id",rt.actor(),"scope_id",rt.scope(),"payload_ref",ids.payload(),
                    "charge_id",field(b,descriptors.descriptor(),"TableDescriptor","charge_id"));
            descriptorInsertion=insert(b,descriptors,"descriptor_id",List.of(descriptor),invalid);
        }
        IntervalChange interval=prepareInterval(b,fit,ids.interval(),grow,invalid);
        // Private bytes, table rows, new pin count and replacement lease index form one guarded publication.
        copy(b,list,old.base(),priorBytes);b.storeWord(add(b,list,priorBytes),0,ids.lease());
        if(imported){
            copy(b,path,oldPath.base(),pathBytes);Map<String,Reg> fields=Map.ofEntries(Map.entry("allocation_id",ref.allocationId()),Map.entry("generation",ref.generation()),
                    Map.entry("offset",lower),Map.entry("lower_bound",lower),Map.entry("upper_bound",upper),Map.entry("logical_view_id",zero),Map.entry("lease_id",ids.lease()),
                    Map.entry("reference_identity",ids.path()),Map.entry("rights_mask",rights),Map.entry("lifetime_id",ref.life()),Map.entry("owner_actor_id",rt.actor()));
            for(var f:fields.entrySet())setField(b,payload,"ReferencePayload",f.getKey(),f.getValue());
        }
        applyInterval(b,fit,interval);R8NativeMemoryTransaction.applyInsertion(b,sliceInsertion);R8NativeMemoryTransaction.applyInsertion(b,leaseInsertion);
        R8NativeMemoryTransaction.applyInsertion(b,proofInsertion);setField(b,allocation,a,"lease_table_ref",ids.list());setField(b,allocation,a,"pin_count",pins);
        setField(b,old.descriptor(),"SliceDescriptor","state",retiredState);if(descriptorInsertion!=null)R8NativeMemoryTransaction.applyInsertion(b,descriptorInsertion);
        return new RawPin(ids.proof(),one,ids.lease(),imported?ids.descriptor():zero);
    }
    static RawExport rawExportLocked(R8WordBuilder b,Runtime rt,Reg directory,Reg descriptor,Reg sourceType,RawGrant grant,IdentityRange ids,
                                     Label growth,Label denied,Label invalid){
        RawSource source=rawSource(b,rt,directory,descriptor,sourceType,grant,denied,invalid);Reference ref=source.ref();
        atMost(b,source.low(),ref.offset(),denied);atMost(b,ref.offset(),source.high(),denied);
        Reg address=checkedAdd(b,source.base(),ref.offset(),invalid);
        RawPinIds actual=new RawPinIds(ids.next(b,invalid),ids.next(b,invalid),ids.next(b,invalid),ids.next(b,invalid),null,null,null);
        RawPin pin=publishRawPin(b,rt,directory,source,grant,address,source.low(),source.high(),ref.leaseId(),grant.rights(),null,actual,growth,denied,invalid);
        return new RawExport(address,pin.proof(),pin.generation(),pin.lease(),ref.allocationId(),ref.generation());
    }

    private static void uniqueRegisteredExtent(R8WordBuilder b,Reg directory,Reg allocationId,Reg address,Reg end,Label denied,Label invalid){
        Table allocations=table(b,directory,"AllocationHeader",invalid);String a=allocations.kind();Reg i=b.fresh();b.literal(i,0);
        Label scan=b.label("raw-import-region-scan"),next=b.label("raw-import-region-next"),done=b.label("raw-import-region-unique");
        b.mark(scan);b.branchZero(ult(b,i,allocations.used()),done);Reg row=row(b,allocations,i,invalid);
        b.branchZero(not(b,eq(b,field(b,row,a,"allocation_id"),allocationId)),next);
        b.branchZero(not(b,eq(b,field(b,row,a,"state"),code(b,"ENUM_ALLOC_STATE","RETIRED"))),next);
        Reg otherBase=field(b,row,a,"physical_base"),otherSize=field(b,row,a,"size_bytes");Label nonempty=b.label("raw-import-other-region-nonempty");
        b.branchZero(otherSize,next);pointer(b,otherBase,1,invalid);b.mark(nonempty);
        Reg otherEnd=checkedAdd(b,otherBase,otherSize,invalid);
        constant(b,and(b,ult(b,address,end),and(b,ult(b,address,otherEnd),ult(b,otherBase,end))),0,denied);
        b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);
    }
    static RawImport rawImportLocked(R8WordBuilder b,Runtime rt,Reg directory,Reg raw,Reg region,Reg regionType,Reg targetType,Reg targetPointee,
                                     Reg count,long alignment,long requestedRights,RawGrant grant,Reg proofId,Reg proofGeneration,IdentityRange ids,
                                     Label growth,Label denied,Label range,Label invalid){
        RawSource source=rawSource(b,rt,directory,region,regionType,grant,denied,invalid);Reference ref=source.ref();String a="AllocationHeader",p="RawProofRecord",l="LeaseRecord";
        expectedField(b,ref.allocation(),a,"kind",R8NativeSidecars.enumCode("ENUM_ALLOCATION_KIND","EXTERN_REGION"),denied);
        Reg rights=b.literal(requestedRights);if(requestedRights!=1&&requestedRights!=3)throw invalid("Exact raw import rights required");
        equal(b,and(b,grant.rights(),rights),rights,denied);Reg end=checkedAdd(b,raw,count,range);
        atMost(b,grant.lowerAddress(),raw,range);atMost(b,end,grant.upperAddress(),range);aligned(b,raw,alignment,range);
        Reg lower=checkedSubtract(b,raw,source.base(),range),upper=checkedAdd(b,lower,count,range);
        atMost(b,source.low(),lower,range);atMost(b,upper,source.high(),range);
        uniqueRegisteredExtent(b,directory,ref.allocationId(),raw,end,denied,invalid);
        Reg proof=lookup(b,table(b,directory,p,invalid),proofId,denied);
        expectedField(b,proof,p,"width_bits",64,denied);equal(b,field(b,proof,p,"address_bits"),raw,denied);equal(b,field(b,proof,p,"generation"),proofGeneration,denied);
        equal(b,field(b,proof,p,"target_profile"),grant.targetProfile(),denied);equal(b,field(b,proof,p,"unsafe_scope"),grant.unsafeScope(),denied);
        equal(b,field(b,proof,p,"authority_record"),grant.authorityRecord(),denied);
        Reg ancestor=field(b,proof,p,"pin_lease");nonzero(b,ancestor,denied);Reg current=lookup(b,table(b,directory,l,invalid),ancestor,denied);
        expectedField(b,current,l,"state",R8NativeSidecars.enumCode("ENUM_LEASE_STATE","ACTIVE"),denied);
        nonzero(b,field(b,current,l,"pin_count"),denied);nonzero(b,field(b,ref.allocation(),a,"pin_count"),denied);
        equal(b,field(b,current,l,"allocation_id"),ref.allocationId(),denied);equal(b,field(b,current,l,"generation"),ref.generation(),denied);
        equal(b,field(b,current,l,"holder_scope"),rt.scope(),denied);atMost(b,field(b,current,l,"lower"),lower,denied);atMost(b,upper,field(b,current,l,"upper"),denied);
        if(requestedRights==3)expectedField(b,current,l,"access",R8NativeSidecars.enumCode("ENUM_LEASE_ACCESS","WRITE"),denied);
        Reg layout=lookup(b,table(b,directory,"TypeLayoutRecord",invalid),targetPointee,invalid);
        constant(b,field(b,layout,"TypeLayoutRecord","alignment_bytes"),alignment,invalid);
        Reg type=lookup(b,table(b,directory,"TypeLayoutRecord",invalid),targetType,invalid);
        expectedField(b,type,"TypeLayoutRecord","kind",R8NativeSidecars.enumCode("TYPE_KIND_CODE","reference"),invalid);
        RawPinIds actual=new RawPinIds(ids.next(b,invalid),ids.next(b,invalid),ids.next(b,invalid),ids.next(b,invalid),ids.next(b,invalid),ids.next(b,invalid),ids.next(b,invalid));
        RawPin pin=publishRawPin(b,rt,directory,source,grant,raw,lower,upper,ancestor,rights,targetType,actual,growth,denied,invalid);
        return new RawImport(pin.descriptor(),pin.proof(),pin.generation(),pin.lease(),ref.allocationId(),ref.generation());
    }
    record RawPinTerminal(Reg proofId,Reg proofGeneration,Reg pinLease,Reg allocationId,Reg allocationGeneration,
                          Reg unsafeScope,Reg authorityRecord,Reg terminalEvidence){}
    /** Close one actual pinned scope after the supervisor has observed its terminal evidence. Proof aliases share the same lifetime. */
    static void retireRawPinLocked(R8WordBuilder b,Runtime rt,Reg directory,RawPinTerminal observed,Label denied,Label invalid){
        String p="RawProofRecord",l="LeaseRecord",a="AllocationHeader",h="DescriptorHeader";
        nonzero(b,observed.terminalEvidence(),denied);Table proofs=table(b,directory,p,invalid),leases=table(b,directory,l,invalid);
        Reg proof=lookup(b,proofs,observed.proofId(),denied);equal(b,field(b,proof,p,"generation"),observed.proofGeneration(),denied);
        equal(b,field(b,proof,p,"pin_lease"),observed.pinLease(),denied);equal(b,field(b,proof,p,"unsafe_scope"),observed.unsafeScope(),denied);
        equal(b,field(b,proof,p,"authority_record"),observed.authorityRecord(),denied);Reg profile=field(b,proof,p,"target_profile");
        Reg lease=lookup(b,leases,observed.pinLease(),denied);
        expectedField(b,lease,l,"state",R8NativeSidecars.enumCode("ENUM_LEASE_STATE","ACTIVE"),denied);constant(b,field(b,lease,l,"pin_count"),1,denied);
        equal(b,field(b,lease,l,"holder_scope"),rt.scope(),denied);equal(b,field(b,lease,l,"allocation_id"),observed.allocationId(),denied);
        equal(b,field(b,lease,l,"generation"),observed.allocationGeneration(),denied);
        Reg allocation=lookup(b,table(b,directory,a,invalid),observed.allocationId(),invalid);
        expectedField(b,allocation,a,"state",R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","LIVE"),invalid);equal(b,field(b,allocation,a,"generation"),observed.allocationGeneration(),invalid);
        Reg pins=checkedSubtract(b,field(b,allocation,a,"pin_count"),b.literal(1),invalid),i=b.fresh();b.literal(i,0);
        Table ids=R8NativeGuardLowering.slice(b,directory,field(b,allocation,a,"lease_table_ref"),"ID_WORD",invalid);Reg present=b.fresh();b.literal(present,0);
        Label scan=b.label("raw-retire-child-scan"),next=b.label("raw-retire-child-next"),ready=b.label("raw-retire-no-children");
        b.mark(scan);b.branchZero(ult(b,i,ids.used()),ready);Reg id=loadWord(b,row(b,ids,i,invalid),0),child=lookup(b,leases,id,invalid);
        equal(b,field(b,child,l,"allocation_id"),observed.allocationId(),invalid);equal(b,field(b,child,l,"generation"),observed.allocationGeneration(),invalid);
        b.move(present,binary(b,"OR",present,eq(b,id,observed.pinLease())));b.branchZero(eq(b,field(b,child,l,"parent_lease"),observed.pinLease()),next);
        expectedField(b,child,l,"state",R8NativeSidecars.enumCode("ENUM_LEASE_STATE","RELEASED"),denied);
        b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(ready);constant(b,present,1,invalid);
        b.literal(i,0);Label proofScan=b.label("raw-retire-alias-scan"),proofNext=b.label("raw-retire-alias-next"),proofReady=b.label("raw-retire-alias-ready");
        b.mark(proofScan);b.branchZero(ult(b,i,proofs.used()),proofReady);Reg row=row(b,proofs,i,invalid);
        b.branchZero(eq(b,field(b,row,p,"pin_lease"),observed.pinLease()),proofNext);
        equal(b,field(b,row,p,"unsafe_scope"),observed.unsafeScope(),denied);equal(b,field(b,row,p,"authority_record"),observed.authorityRecord(),denied);
        equal(b,field(b,row,p,"target_profile"),profile,denied);nonzero(b,field(b,row,p,"generation"),invalid);
        b.mark(proofNext);b.move(i,add(b,i,b.literal(1)));b.jump(proofScan);b.mark(proofReady);
        AllocationIdentity identity=new AllocationIdentity(allocation,observed.allocationId(),observed.allocationGeneration());Directory arenas=arenaDirectory(b,rt,invalid);
        matchingReferences(b,directory,identity,(descriptor,payload,payloadSlice,path)->{
            Label other=b.label("raw-retire-other-reference");b.branchZero(eq(b,field(b,payload,"ReferencePayload","lease_id"),observed.pinLease()),other);
            noCleanupForDescriptor(b,directory,descriptor,denied,invalid);preflightSliceRange(b,arenas,payloadSlice,invalid);preflightSliceRange(b,arenas,path,invalid);b.mark(other);
        },invalid);
        // All imported derivatives are invalidated with their pin; the independently charged metadata is queued for observed retirement.
        matchingReferences(b,directory,identity,(descriptor,payload,payloadSlice,path)->{
            Label other=b.label("raw-retire-other-live-reference");b.branchZero(eq(b,field(b,payload,"ReferencePayload","lease_id"),observed.pinLease()),other);
            setField(b,descriptor,h,"state",code(b,"ENUM_VALUE_STATE","CLOSED"));
            for(Table slice:List.of(payloadSlice,path)){
                Reg state=b.fresh();Label empty=b.label("raw-retire-empty-path"),set=b.label("raw-retire-state-ready");
                b.branchZero(slice.extent(),empty);b.move(state,code(b,"ENUM_ALLOC_STATE","RELEASE_PENDING"));b.jump(set);
                b.mark(empty);b.move(state,code(b,"ENUM_ALLOC_STATE","RETIRED"));b.mark(set);setField(b,slice.descriptor(),"SliceDescriptor","state",state);
            }
            b.mark(other);
        },invalid);
        Reg read=b.fresh(),write=b.fresh();b.literal(read,0);b.literal(write,0);Label compact=b.label("raw-retire-proof-compact"),retain=b.label("raw-retire-proof-retain"),advance=b.label("raw-retire-proof-next"),complete=b.label("raw-retire-proof-complete");
        b.mark(compact);b.branchZero(ult(b,read,proofs.used()),complete);
        Reg source=add(b,proofs.base(),binary(b,"MULLO",read,b.literal(proofs.stride())));
        Reg matches=eq(b,field(b,source,p,"pin_lease"),observed.pinLease());b.branchZero(matches,retain);b.jump(advance);
        b.mark(retain);Reg dest=add(b,proofs.base(),binary(b,"MULLO",write,b.literal(proofs.stride())));copy(b,dest,source,b.literal(proofs.stride()));b.move(write,add(b,write,b.literal(1)));
        b.mark(advance);b.move(read,add(b,read,b.literal(1)));b.jump(compact);b.mark(complete);
        setField(b,proofs.descriptor(),"TableDescriptor","used_count",write);
        setField(b,lease,l,"pin_count",b.literal(0));setField(b,lease,l,"state",code(b,"ENUM_LEASE_STATE","RELEASED"));setField(b,allocation,a,"pin_count",pins);
    }
    /** Recipient carrier and actual D11 actor/clock evidence, admitted for this exact owner boundary. */
    record OwnerGrant(Reg runDescriptor,Reg runLength,Reg scopeDescriptor,Reg scopeLength,Reg scopeKindTag,Reg recipientGeneration,
                      Reg recipientActor,Reg recipientActorGeneration,Reg recipientScope,Reg recipientScopeKind,Reg recipientScopeIdentity,
                      Reg recipientLifetime,Reg sourceActorGeneration,Reg sourceClock,Reg recipientClock,Reg handoffEvent,
                      Reg boundaryIdentity,Reg authorityEvidence,R8NativeOwnerForest.Reservation forest){
        OwnerGrant(Reg runDescriptor,Reg runLength,Reg scopeDescriptor,Reg scopeLength,Reg scopeKindTag,Reg recipientGeneration,
                   Reg recipientActor,Reg recipientActorGeneration,Reg recipientScope,Reg recipientScopeKind,Reg recipientScopeIdentity,
                   Reg recipientLifetime,Reg sourceActorGeneration,Reg sourceClock,Reg recipientClock,Reg handoffEvent,
                   Reg boundaryIdentity,Reg authorityEvidence){this(runDescriptor,runLength,scopeDescriptor,scopeLength,scopeKindTag,recipientGeneration,recipientActor,recipientActorGeneration,
                recipientScope,recipientScopeKind,recipientScopeIdentity,recipientLifetime,sourceActorGeneration,sourceClock,recipientClock,handoffEvent,boundaryIdentity,authorityEvidence,null);}
    }
    record ForestObservation(Reg owners,Reg aliases,Reg rewrites,Reg reboundNonowners){}
    record OwnerHandoff(Reg oldDescriptor,Reg descriptor,Reg allocationId,Reg allocationGeneration,Reg sourceActor,Reg sourceScope,
                        Reg recipientActor,Reg recipientActorGeneration,Reg recipientScope,Reg recipientLifetime,Reg handoffEvent,ForestObservation forest){
        OwnerHandoff(Reg oldDescriptor,Reg descriptor,Reg allocationId,Reg allocationGeneration,Reg sourceActor,Reg sourceScope,
                     Reg recipientActor,Reg recipientActorGeneration,Reg recipientScope,Reg recipientLifetime,Reg handoffEvent){
            this(oldDescriptor,descriptor,allocationId,allocationGeneration,sourceActor,sourceScope,recipientActor,recipientActorGeneration,recipientScope,recipientLifetime,handoffEvent,null);
        }
    }
    /** Actual pre-reserved location and INITIALIZE witness for the selected atomic route. */
    record AtomicInitial(Reg typeIndex,int width,long alignment,long mode,Reg physicalCarrier,Reg nativeCarrierPlan,Reg carrierCharge,
                         R8NativeAtomicWitness.Reservation observation){
        AtomicInitial{Objects.requireNonNull(typeIndex);Objects.requireNonNull(physicalCarrier);Objects.requireNonNull(nativeCarrierPlan);Objects.requireNonNull(carrierCharge);Objects.requireNonNull(observation);}
    }
    record ShareGrant(Reg atomicGate,Reg actorGeneration,Reg scopeIdentity,Reg syncBindingId,Reg mode,Reg rights,Reg permission,
                      Reg capabilityHandle,Reg capabilityGeneration,Reg capabilityScope,Reg capabilityOwner,Reg capabilityOwnerScope,Reg capabilityLifetime,AtomicInitial initial){}
    record SharedUseGrant(Reg atomicGate,Reg actorGeneration,Reg sharedScopeId,Reg syncBindingId,Reg authorityEvidence,AtomicInitial initial){}
    /** Actual D09/D11 private transport authority; observed handoff precedes recipient publication. */
    record SharedTransportGrant(SharedUseGrant sourceUse,Reg sourceDescriptor,Reg sourceType,Reg targetType,
                                Reg recipientActor,Reg recipientActorGeneration,Reg recipientScope,Reg recipientScopeKind,
                                Reg recipientScopeIdentity,Reg recipientLifetime,Reg sourceClock,Reg recipientClock,
                                Reg handoffEvent,Reg boundaryIdentity,Reg authorityEvidence){}
    record ShareTransition(Reg descriptorId,Reg leaseId,Reg sharedScopeId,Reg allocationId,Reg generation,Reg mode,Reg syncBindingId,
                           Reg atomicLocationId,Reg initializationEvent){}
    record SharedViewTransition(Reg descriptorId,Reg leaseId,Reg sharedScopeId,Reg allocationId,Reg generation,
                                Reg atomicLocationId,Reg initializationEvent,boolean controlMove,boolean viewMove){
        SharedViewTransition{if(controlMove&&viewMove)throw invalid("Distinct shared control and dependent view movement required");}
        SharedViewTransition(Reg descriptorId,Reg leaseId,Reg sharedScopeId,Reg allocationId,Reg generation,Reg atomicLocationId,Reg initializationEvent,boolean controlMove){
            this(descriptorId,leaseId,sharedScopeId,allocationId,generation,atomicLocationId,initializationEvent,controlMove,false);}
        SharedViewTransition(Reg descriptorId,Reg leaseId,Reg sharedScopeId,Reg allocationId,Reg generation,Reg atomicLocationId,Reg initializationEvent){
            this(descriptorId,leaseId,sharedScopeId,allocationId,generation,atomicLocationId,initializationEvent,false,false);}
    }
    private record AtomicRegistration(Reg locationId,Reg scopeId,Reg offset,Reg end,AtomicInitial initial,
                                      R8NativeAtomicLowering.WordBits bits,R8NativeAtomicWitness.InitialObservation witness){}
    private static void shareGrant(R8WordBuilder b,Runtime rt,Reg directory,Reg capability,Reg capabilityType,ShareGrant grant,String mode,long rights,Label denied,Label invalid){
        equal(b,grant.mode(),code(b,"ENUM_SHARED_MODE",mode),denied);constant(b,grant.rights(),rights,denied);nonzero(b,grant.actorGeneration(),denied);
        nonzero(b,grant.permission(),denied);nonzero(b,grant.syncBindingId(),denied);
        lookup(b,table(b,directory,"IdentityRecord",invalid),grant.scopeIdentity(),invalid);
        Reg descriptor=valueDescriptor(b,directory,capability,"capability_handle",capabilityType,denied),payload=fixedPayload(b,directory,descriptor,"CAPABILITY_PAYLOAD",invalid);
        String p="CapabilityPayload",h="DescriptorHeader";
        for(var item:List.of(Map.entry("handle",grant.capabilityHandle()),Map.entry("generation",grant.capabilityGeneration()),Map.entry("scope",grant.capabilityScope()),
                Map.entry("owner_actor",grant.capabilityOwner()),Map.entry("lifetime",grant.capabilityLifetime()))){
            nonzero(b,item.getValue(),denied);equal(b,field(b,payload,p,item.getKey()),item.getValue(),denied);
        }
        equal(b,field(b,descriptor,h,"owner_actor_id"),grant.capabilityOwner(),denied);
        equal(b,field(b,descriptor,h,"scope_id"),grant.capabilityOwnerScope(),denied);nonzero(b,grant.capabilityOwnerScope(),denied);
        // The actual admitted synchronization registry supplies exact realm/mutex or atomic-region authority for this current actor.
        Reg owner=lookup(b,table(b,directory,"OwnerScopeRecord",invalid),grant.capabilityOwnerScope(),invalid);
        equal(b,field(b,owner,"OwnerScopeRecord","actor_id"),grant.capabilityOwner(),denied);
    }
    private static R8NativeAtomicLowering.WordBits readAtomic(R8WordBuilder b,Reg address,int width){
        Reg low=b.fresh(),high=width>64?b.fresh():null;b.literal(low,0);if(high!=null)b.literal(high,0);
        for(int i=0;i<width/8;i++){
            Reg octet=loadByte(b,address,i);int shift=(i%8)*8;if(shift!=0)octet=binary(b,"SHL",octet,b.literal(shift));Reg target=i<8?low:high;
            b.move(target,binary(b,"OR",target,octet));
        }
        return new R8NativeAtomicLowering.WordBits(low,high,width);
    }
    private static AtomicRegistration prepareAtomicRegistration(R8WordBuilder b,Runtime rt,Reg directory,Reg gate,Reg actorGeneration,Reference ref,
                                                                 Reg targetType,Reg pointeeType,Reg offset,Reg bound,Reg scope,Reg locationId,AtomicInitial initial,
                                                                 Label denied,Label invalid){
        if(initial==null)return null;
        if(!List.of(8,16,32,64,128).contains(initial.width())||initial.alignment()<=0||Long.bitCount(initial.alignment())!=1||initial.mode()!=1&&initial.mode()!=2)
            throw invalid("Actual adopted atomic initialization width, alignment and carrier mode required");
        if(initial.mode()==2&&!List.of(8,16,32).contains(initial.width()))throw invalid("Tagged-native initialization follows the adopted 64-bit carrier route");
        equal(b,initial.typeIndex(),pointeeType,denied);equal(b,initial.observation().actorGeneration(),actorGeneration,denied);
        Reg size=b.literal(initial.width()/8),end=checkedAdd(b,offset,size,invalid);atMost(b,end,bound,denied);
        Reg type=lookup(b,table(b,directory,"TypeLayoutRecord",invalid),pointeeType,invalid);
        equal(b,field(b,type,"TypeLayoutRecord","size_bytes"),size,denied);atMost(b,field(b,type,"TypeLayoutRecord","alignment_bytes"),b.literal(initial.alignment()),denied);
        constant(b,and(b,field(b,type,"TypeLayoutRecord","lifecycle_flags"),b.literal(130)),2,denied);
        Reg physical=field(b,ref.allocation(),"AllocationHeader","physical_base"),address=checkedAdd(b,physical,offset,invalid);pointer(b,address,initial.alignment(),denied);
        Reg map=lookup(b,table(b,directory,"InitMapRecord",invalid),field(b,ref.allocation(),"AllocationHeader","init_bitmap_ref"),invalid);
        equal(b,field(b,map,"InitMapRecord","byte_size"),field(b,ref.allocation(),"AllocationHeader","size_bytes"),invalid);
        initialized(b,directory,new R8NativeGuardLowering.Access(address,offset,size,ref.allocation(),map),denied);
        Table locations=table(b,directory,"AtomicLocationRecord",invalid);Reg i=b.fresh();b.literal(i,0);
        Label scan=b.label("share-initialize-overlap-scan"),next=b.label("share-initialize-overlap-next"),done=b.label("share-initialize-overlap-clear");
        b.mark(scan);b.branchZero(ult(b,i,locations.used()),done);Reg row=row(b,locations,i,invalid);String k=locations.kind();
        b.branchZero(and(b,eq(b,field(b,row,k,"allocation_id"),ref.allocationId()),eq(b,field(b,row,k,"generation"),ref.generation())),next);
        Reg state=field(b,row,k,"location_state");b.branchZero(not(b,eq(b,state,code(b,"ENUM_ALLOC_STATE","RETIRED"))),next);
        Reg lo=field(b,row,k,"lower"),hi=field(b,row,k,"upper");require(b,ult(b,lo,hi),invalid);
        constant(b,and(b,ult(b,offset,hi),ult(b,lo,end)),0,denied);b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);
        R8NativeAtomicLowering.WordBits bits=readAtomic(b,address,initial.width());
        Label notBool=b.label("share-initialize-non-bool");b.branchZero(eq(b,field(b,type,"TypeLayoutRecord","kind"),code(b,"TYPE_KIND_CODE","bool")),notBool);
        atMost(b,bits.low(),b.literal(1),denied);b.mark(notBool);
        if(initial.mode()==2){
            pointer(b,initial.physicalCarrier(),8,denied);nonzero(b,initial.nativeCarrierPlan(),denied);nonzero(b,initial.carrierCharge(),denied);
            Reg carrierEnd=checkedAdd(b,initial.physicalCarrier(),b.literal(8),invalid),allocationEnd=checkedAdd(b,physical,field(b,ref.allocation(),"AllocationHeader","size_bytes"),invalid);
            constant(b,and(b,ult(b,initial.physicalCarrier(),allocationEnd),ult(b,physical,carrierEnd)),0,invalid);
        }else{constant(b,initial.physicalCarrier(),0,denied);constant(b,initial.nativeCarrierPlan(),0,denied);constant(b,initial.carrierCharge(),0,denied);}
        var binding=new R8NativeAtomicLowering.Binding(rt.context(),gate,rt.actor(),rt.scope(),targetType,pointeeType,scope,initial.width(),initial.alignment(),"NONE",null);
        var witness=R8NativeAtomicWitness.prepareInitial(b,binding,initial.observation(),locationId,ref.allocationId(),ref.generation(),offset,bits,initial.mode(),invalid);
        return new AtomicRegistration(locationId,scope,offset,end,initial,bits,witness);
    }
    private static PreparedInsertion atomicInsertion(R8WordBuilder b,Reg directory,Reference ref,AtomicRegistration actual,Label grow,Label invalid){
        if(actual==null)return null;Table locations=table(b,directory,"AtomicLocationRecord",invalid);capacity(b,locations,1,grow,invalid);
        AtomicInitial initial=actual.initial();NewRecord row=record(locations.kind(),"atomic_location_id",actual.locationId(),"allocation_id",ref.allocationId(),"generation",ref.generation(),
                "lower",actual.offset(),"upper",actual.end(),"type_index",initial.typeIndex(),"mode",b.literal(initial.mode()),"location_state",code(b,"ENUM_ALLOC_STATE","LIVE"),
                "current_modification_id",actual.witness().eventId(),"physical_carrier",initial.physicalCarrier(),"native_carrier_plan",initial.nativeCarrierPlan(),
                "scope",actual.scopeId(),"charge_id",field(b,locations.descriptor(),"TableDescriptor","charge_id"));
        return insert(b,locations,"atomic_location_id",List.of(row),invalid);
    }
    private static void commitAtomicRegistration(R8WordBuilder b,AtomicRegistration actual,PreparedInsertion insertion){
        if(actual==null)return;
        if(actual.initial().mode()==2)b.storeWord(actual.initial().physicalCarrier(),0,actual.bits().low()); // tag zero is the independently admitted initial modification
        R8NativeMemoryTransaction.applyInsertion(b,insertion);R8NativeAtomicWitness.commitInitial(b,actual.witness());
    }
    private record ShareIds(Reg descriptor,Reg payload,Reg path,Reg lease,Reg leaseList,Reg shared,Reg views,Reg actors,
                            Reg atomicLocations,Reg hbEvents,Reg location,Reg logicalView,Reg interval){}
    private static void writeSharedReference(R8WordBuilder b,Reg holderActor,Reference source,Reg payload,Reg pathId,Reg leaseId,Reg offset,
                                              Reg lower,Reg upper,Reg rights,Reg logicalView){
        Map<String,Reg> fields=Map.ofEntries(Map.entry("allocation_id",source.allocationId()),Map.entry("generation",source.generation()),
                Map.entry("offset",offset),Map.entry("lower_bound",lower),Map.entry("upper_bound",upper),Map.entry("logical_view_id",logicalView),
                Map.entry("lease_id",leaseId),Map.entry("reference_identity",pathId),Map.entry("rights_mask",rights),
                Map.entry("lifetime_id",source.life()),Map.entry("owner_actor_id",holderActor));
        for(var field:fields.entrySet())setField(b,payload,"ReferencePayload",field.getKey(),field.getValue());
    }
    /** Create one actual shared control; exclusive ownership stays suspended until authenticated final retirement. */
    static ShareTransition shareLocked(R8WordBuilder b,Runtime rt,Reg directory,Reg descriptorId,Reg sourceType,Reg targetType,Reg pointeeType,
                                       Reg capability,Reg capabilityType,String mode,long rights,ShareGrant grant,IdentityRange reservation,
                                       Label grow,Label denied,Label conflict,Label invalid){
        if(!List.of("ATOMIC_ONLY","MUTEX_PROTECTED").contains(mode)||rights!=1&&rights!=3||mode.equals("MUTEX_PROTECTED")&&grant.initial()!=null)
            throw invalid("Exact admitted shared scope mode and control rights required");
        shareGrant(b,rt,directory,capability,capabilityType,grant,mode,rights,denied,invalid);
        Reference ref=reference(b,directory,descriptorId,sourceType,denied,invalid);holder(b,directory,rt,ref,denied);
        String a="AllocationHeader",h="DescriptorHeader",l="LeaseRecord",s="SharedScopeRecord";Reg allocation=ref.allocation(),one=b.literal(1),zero=b.literal(0);
        constant(b,ref.leaseId(),0,denied);equal(b,field(b,allocation,a,"owner_actor_id"),rt.actor(),denied);equal(b,field(b,allocation,a,"scope_id"),rt.scope(),denied);
        constant(b,and(b,ref.rights(),b.literal(rights)),rights,denied);expectedField(b,allocation,a,"shared_mode",R8NativeSidecars.enumCode("ENUM_SHARED_MODE","EXCLUSIVE"),conflict);
        constant(b,field(b,allocation,a,"pin_count"),0,conflict);noLeases(b,directory,ref,conflict,invalid);noLiveAtomic(b,directory,allocationOf(ref),conflict,invalid);
        noCleanup(b,directory,ref,conflict,invalid);
        Reg type=lookup(b,table(b,directory,"TypeLayoutRecord",invalid),targetType,invalid);expectedField(b,type,"TypeLayoutRecord","kind",R8NativeSidecars.enumCode("TYPE_KIND_CODE","reference"),invalid);
        ShareIds ids=new ShareIds(reservation.next(b,invalid),reservation.next(b,invalid),reservation.next(b,invalid),reservation.next(b,invalid),
                reservation.next(b,invalid),reservation.next(b,invalid),reservation.next(b,invalid),reservation.next(b,invalid),reservation.next(b,invalid),
                reservation.next(b,invalid),reservation.next(b,invalid),reservation.next(b,invalid),reservation.next(b,invalid));
        // The initial witness reserves and publishes only private clock storage before selecting other table insertions.
        AtomicRegistration atomic=prepareAtomicRegistration(b,rt,directory,grant.atomicGate(),grant.actorGeneration(),ref,targetType,pointeeType,ref.offset(),ref.upper(),ids.shared(),ids.location(),grant.initial(),denied,invalid);
        Directory arenas=arenaDirectory(b,rt,invalid);Table old=R8NativeGuardLowering.slice(b,directory,field(b,allocation,a,"lease_table_ref"),"ID_WORD",invalid),oldPath=referencePath(b,directory,ref,invalid);
        preflightSliceRange(b,arenas,old,invalid);Reg retiredState=rawListRetirementState(b,ref,old,arenas,invalid);
        Reg priorBytes=checkedMultiply(b,old.used(),8,invalid),leaseCount=checkedAdd(b,old.used(),one,invalid),leaseBytes=checkedMultiply(b,leaseCount,8,invalid),
                pathBytes=checkedMultiply(b,oldPath.used(),R8NativeSidecars.stride("PathStepRecord"),invalid),atomicBytes=b.literal(atomic==null?0:8);
        Reg total=checkedAdd(b,checkedAdd(b,checkedAdd(b,b.literal(R8NativeSidecars.stride("ReferencePayload")),pathBytes,invalid),leaseBytes,invalid),atomicBytes,invalid);
        Request request=new Request("HEAP",targetType,pointeeType,total,b.literal(8),8,0,false,false);
        // Linear shared control and its scope lists can survive transfer out of their original holder scope.
        Runtime metadata=new Runtime(rt.context(),rt.arenaDirectory(),rt.actor(),zero);
        Fit fit=firstFit(b,directory,arenas,metadata,request,total,b.literal(8),grow,invalid);
        Reg payload=fit.address(),path=checkedAdd(b,payload,b.literal(R8NativeSidecars.stride("ReferencePayload")),invalid),
                leaseList=checkedAdd(b,path,pathBytes,invalid),atomicList=checkedAdd(b,leaseList,leaseBytes,invalid),charge=fit.arena().charge();
        Reg backingEnd=checkedAdd(b,payload,total,invalid);
        for(Table prior:List.of(old,oldPath)){Label empty=b.label("share-empty-prior-backing");b.branchZero(prior.extent(),empty);
            Reg end=checkedAdd(b,prior.base(),prior.extent(),invalid);constant(b,and(b,ult(b,payload,end),ult(b,prior.base(),backingEnd)),0,invalid);b.mark(empty);}
        Table descriptors=table(b,directory,h,invalid),slices=table(b,directory,"SliceDescriptor",invalid),leases=table(b,directory,l,invalid),scopes=table(b,directory,s,invalid);
        capacity(b,descriptors,1,grow,invalid);capacity(b,slices,7,grow,invalid);capacity(b,leases,1,grow,invalid);capacity(b,scopes,1,grow,invalid);
        PreparedInsertion sliceInsertion=insert(b,slices,"slice_id",List.of(
                slice(b,ids.payload(),"REFERENCE_PAYLOAD",one,payload,b.literal(R8NativeSidecars.stride("ReferencePayload")),charge),
                slice(b,ids.path(),"PATH_STEP",oldPath.used(),path,pathBytes,charge),
                slice(b,ids.leaseList(),"ID_WORD",leaseCount,leaseList,leaseBytes,charge),
                slice(b,ids.views(),"ID_WORD",zero,zero,zero,charge),slice(b,ids.actors(),"ID_WORD",zero,zero,zero,charge),
                slice(b,ids.atomicLocations(),"ID_WORD",b.literal(atomic==null?0:1),atomicList,atomicBytes,charge),
                slice(b,ids.hbEvents(),"ID_WORD",zero,zero,zero,charge)),invalid);
        NewRecord lease=record(l,"lease_id",ids.lease(),"allocation_id",ref.allocationId(),"generation",ref.generation(),"holder_scope",rt.scope(),
                "lower",ref.lower(),"upper",ref.upper(),"access",code(b,"ENUM_LEASE_ACCESS","SHARED_SYNC"),"parent_lease",zero,
                "state",code(b,"ENUM_LEASE_STATE","ACTIVE"),"pin_count",zero,"shared_scope",ids.shared(),"charge_id",field(b,leases.descriptor(),"TableDescriptor","charge_id"));
        PreparedInsertion leaseInsertion=insert(b,leases,"lease_id",List.of(lease),invalid);
        NewRecord scope=record(s,"shared_scope_id",ids.shared(),"mode",grant.mode(),"original_owner",rt.scope(),"scope_identity",grant.scopeIdentity(),
                "dependent_views",ids.views(),"dependent_actors",ids.actors(),"atomic_locations",ids.atomicLocations(),
                "quiescence",code(b,"ENUM_QUIESCENCE","ACTIVE"),"hb_events",ids.hbEvents(),"charge_id",field(b,scopes.descriptor(),"TableDescriptor","charge_id"));
        PreparedInsertion scopeInsertion=insert(b,scopes,"shared_scope_id",List.of(scope),invalid);
        NewRecord descriptor=record(h,"descriptor_id",ids.descriptor(),"value_kind",code(b,"TYPE_KIND_CODE","reference"),"type_registry_index",targetType,
                "state",code(b,"ENUM_VALUE_STATE","LIVE"),"owner_actor_id",rt.actor(),"scope_id",rt.scope(),"payload_ref",ids.payload(),
                "charge_id",field(b,descriptors.descriptor(),"TableDescriptor","charge_id"));
        PreparedInsertion descriptorInsertion=insert(b,descriptors,"descriptor_id",List.of(descriptor),invalid),locationInsertion=atomicInsertion(b,directory,ref,atomic,grow,invalid);
        Reg priorView=field(b,ref.payload(),"ReferencePayload","logical_view_id"),controlView=b.fresh();b.literal(controlView,0);
        Label noLogicalView=b.label("share-no-logical-view"),publishView=b.label("share-publish-logical-view");
        b.branchZero(priorView,noLogicalView);
        Table logicalViews=table(b,directory,"LogicalViewRecord",invalid);capacity(b,logicalViews,1,grow,invalid);String v=logicalViews.kind();
        Reg ownerView=lookup(b,logicalViews,priorView,invalid);equal(b,field(b,ownerView,v,"allocation_id"),ref.allocationId(),invalid);
        equal(b,field(b,ownerView,v,"generation"),ref.generation(),invalid);expectedField(b,ownerView,v,"owner_kind",R8NativeSidecars.enumCode("ENUM_OWNER_KIND","OWNER_SCOPE"),denied);
        equal(b,field(b,ownerView,v,"owner_or_lease_id"),rt.scope(),denied);
        NewRecord logical=record(v,"view_id",ids.logicalView(),"element_type",field(b,ownerView,v,"element_type"),"count",field(b,ownerView,v,"count"),
                "index",field(b,ownerView,v,"index"),"stride_bytes",field(b,ownerView,v,"stride_bytes"),"allocation_id",ref.allocationId(),"generation",ref.generation(),
                "owner_kind",code(b,"ENUM_OWNER_KIND","LEASE"),"owner_or_lease_id",ids.lease(),"charge_id",field(b,logicalViews.descriptor(),"TableDescriptor","charge_id"));
        PreparedInsertion viewInsertion=insert(b,logicalViews,"view_id",List.of(logical),invalid);b.move(controlView,ids.logicalView());b.mark(noLogicalView);
        IntervalChange interval=prepareInterval(b,fit,ids.interval(),grow,invalid);
        copy(b,path,oldPath.base(),pathBytes);copy(b,leaseList,old.base(),priorBytes);b.storeWord(add(b,leaseList,priorBytes),0,ids.lease());
        if(atomic!=null)b.storeWord(atomicList,0,ids.location());
        writeSharedReference(b,rt.actor(),ref,payload,ids.path(),ids.lease(),ref.offset(),ref.lower(),ref.upper(),b.literal(rights),controlView);
        applyInterval(b,fit,interval);R8NativeMemoryTransaction.applyInsertion(b,sliceInsertion);R8NativeMemoryTransaction.applyInsertion(b,scopeInsertion);
        R8NativeMemoryTransaction.applyInsertion(b,leaseInsertion);R8NativeMemoryTransaction.applyInsertion(b,descriptorInsertion);
        b.branchZero(priorView,publishView);R8NativeMemoryTransaction.applyInsertion(b,viewInsertion);b.mark(publishView);
        commitAtomicRegistration(b,atomic,locationInsertion);
        setField(b,old.descriptor(),"SliceDescriptor","state",retiredState);setField(b,allocation,a,"lease_table_ref",ids.leaseList());
        setField(b,allocation,a,"shared_mode",grant.mode());setField(b,allocation,a,"sync_binding_id",grant.syncBindingId());
        return new ShareTransition(ids.descriptor(),ids.lease(),ids.shared(),ref.allocationId(),ref.generation(),grant.mode(),grant.syncBindingId(),
                atomic==null?zero:ids.location(),atomic==null?zero:atomic.witness().eventId());
    }
    private record SharedCurrent(Reference ref,Reg scope,Reg id,Reg mode,Reg syncBinding){}
    private static SharedCurrent sharedCurrent(R8WordBuilder b,Runtime rt,Reg directory,Reg descriptor,Reg sourceType,boolean control,SharedUseGrant grant,Label denied,Label stale,Label invalid){
        Reference ref=reference(b,directory,descriptor,sourceType,stale,invalid);
        equal(b,field(b,ref.descriptor(),"DescriptorHeader","owner_actor_id"),rt.actor(),denied);equal(b,field(b,ref.descriptor(),"DescriptorHeader","scope_id"),rt.scope(),denied);
        equal(b,field(b,ref.payload(),"ReferencePayload","owner_actor_id"),rt.actor(),denied);
        nonzero(b,ref.leaseId(),denied);nonzero(b,grant.authorityEvidence(),denied);nonzero(b,grant.actorGeneration(),denied);
        Reg lease=lookup(b,table(b,directory,"LeaseRecord",invalid),ref.leaseId(),invalid);
        Reg state=field(b,lease,"LeaseRecord","state");constant(b,eq(b,state,code(b,"ENUM_LEASE_STATE","UNKNOWN")),0,invalid);
        constant(b,state,R8NativeSidecars.enumCode("ENUM_LEASE_STATE","ACTIVE"),denied);
        equal(b,field(b,lease,"LeaseRecord","allocation_id"),ref.allocationId(),invalid);equal(b,field(b,lease,"LeaseRecord","generation"),ref.generation(),denied);
        expectedField(b,lease,"LeaseRecord","access",R8NativeSidecars.enumCode("ENUM_LEASE_ACCESS","SHARED_SYNC"),denied);
        Reg id=field(b,lease,"LeaseRecord","shared_scope");equal(b,id,grant.sharedScopeId(),denied);
        Reg scope=lookup(b,table(b,directory,"SharedScopeRecord",invalid),id,invalid),mode=field(b,scope,"SharedScopeRecord","mode"),
                sync=field(b,ref.allocation(),"AllocationHeader","sync_binding_id");equal(b,sync,grant.syncBindingId(),denied);nonzero(b,sync,invalid);
        equal(b,field(b,ref.allocation(),"AllocationHeader","shared_mode"),mode,denied);
        constant(b,eq(b,field(b,scope,"SharedScopeRecord","quiescence"),code(b,"ENUM_QUIESCENCE","UNKNOWN")),0,invalid);
        expectedField(b,scope,"SharedScopeRecord","quiescence",R8NativeSidecars.enumCode("ENUM_QUIESCENCE","ACTIVE"),denied);
        equal(b,field(b,ref.allocation(),"AllocationHeader","scope_id"),field(b,scope,"SharedScopeRecord","original_owner"),invalid);
        Reg actualHolder=lookup(b,table(b,directory,"OwnerScopeRecord",invalid),field(b,lease,"LeaseRecord","holder_scope"),invalid);
        nonzero(b,field(b,actualHolder,"OwnerScopeRecord","actor_id"),invalid);nonzero(b,field(b,actualHolder,"OwnerScopeRecord","lifetime_id"),invalid);
        if(control){
            equal(b,field(b,lease,"LeaseRecord","holder_scope"),rt.scope(),denied);constant(b,field(b,lease,"LeaseRecord","parent_lease"),0,invalid);
            constant(b,sharedListContains(b,directory,field(b,scope,"SharedScopeRecord","dependent_views"),descriptor,invalid),0,invalid);
        }else sharedMember(b,directory,ref,scope,rt.actor(),rt.scope(),denied,invalid);
        atMost(b,field(b,lease,"LeaseRecord","lower"),ref.lower(),denied);atMost(b,ref.upper(),field(b,lease,"LeaseRecord","upper"),denied);
        return new SharedCurrent(ref,scope,id,mode,sync);
    }
    private record IdList(Table old,Reg added,Reg alreadyPresent,Reg count,Reg bytes){}
    private static IdList mergeList(R8WordBuilder b,Table old,Reg added,boolean unique,Label invalid){
        Reg cursor=b.fresh(),prior=b.fresh(),present=b.fresh();b.literal(cursor,0);b.literal(prior,0);b.literal(present,0);
        Label loop=b.label("shared-id-list-validate"),done=b.label("shared-id-list-valid");b.mark(loop);b.branchZero(ult(b,cursor,old.used()),done);
        Reg id=loadWord(b,row(b,old,cursor,invalid),0);require(b,ult(b,prior,id),invalid);b.move(prior,id);
        b.move(present,binary(b,"OR",present,eq(b,id,added)));b.move(cursor,add(b,cursor,b.literal(1)));b.jump(loop);b.mark(done);
        if(unique)constant(b,present,0,invalid);
        Reg include=and(b,not(b,eq(b,added,b.literal(0))),not(b,present)),count=checkedAdd(b,old.used(),include,invalid);
        return new IdList(old,added,not(b,include),count,checkedMultiply(b,count,8,invalid));
    }
    /** Merge sorted exact ID records into private prevalidated backing; concurrent earlier reservations do not imply append order. */
    private static void writeMergedList(R8WordBuilder b,IdList list,Reg destination){
        Reg read=b.fresh(),write=b.fresh(),inserted=b.fresh();b.literal(read,0);b.literal(write,0);b.move(inserted,list.alreadyPresent());
        Label loop=b.label("shared-id-list-merge"),append=b.label("shared-id-list-append"),tail=b.label("shared-id-list-tail"),done=b.label("shared-id-list-published");
        b.mark(loop);b.branchZero(ult(b,read,list.old().used()),tail);Reg id=loadWord(b,add(b,list.old().base(),binary(b,"SHL",read,b.literal(3))),0);
        b.branchZero(and(b,not(b,inserted),ult(b,list.added(),id)),append);
        b.storeWord(add(b,destination,binary(b,"SHL",write,b.literal(3))),0,list.added());b.move(write,add(b,write,b.literal(1)));b.literal(inserted,1);
        b.mark(append);b.storeWord(add(b,destination,binary(b,"SHL",write,b.literal(3))),0,id);
        b.move(read,add(b,read,b.literal(1)));b.move(write,add(b,write,b.literal(1)));b.jump(loop);
        b.mark(tail);b.branchZero(not(b,inserted),done);b.storeWord(add(b,destination,binary(b,"SHL",write,b.literal(3))),0,list.added());b.mark(done);
    }
    private static void retireIndependentSlice(R8WordBuilder b,Table old){
        String s="SliceDescriptor";Reg state=b.fresh();Label empty=b.label("shared-retire-empty-slice"),done=b.label("shared-retire-slice-ready");
        b.branchZero(old.extent(),empty);b.move(state,code(b,"ENUM_ALLOC_STATE","RELEASE_PENDING"));b.jump(done);
        b.mark(empty);b.move(state,code(b,"ENUM_ALLOC_STATE","RETIRED"));b.mark(done);setField(b,old.descriptor(),s,"state",state);
    }
    private static SharedViewTransition publishSharedView(R8WordBuilder b,Runtime rt,Reg directory,SharedCurrent current,RefPlan plan,Reg targetPointee,
                                                           SharedUseGrant grant,Ids ids,IdentityRange range,PreparedInsertion logicalView,Reg dereferenceable,
                                                           Label grow,Label denied,Label invalid){
        return publishSharedView(b,rt,directory,current,plan,targetPointee,grant,ids,range,logicalView,dereferenceable,null,grow,denied,invalid);
    }
    private static SharedViewTransition publishSharedView(R8WordBuilder b,Runtime rt,Reg directory,SharedCurrent current,RefPlan plan,Reg targetPointee,
                                                           SharedUseGrant grant,Ids ids,IdentityRange range,PreparedInsertion logicalView,Reg dereferenceable,StoredSharedReadPreview expected,
                                                           Label grow,Label denied,Label invalid){
        Reference ref=current.ref();String s="SharedScopeRecord",h="DescriptorHeader";Reg one=b.literal(1),zero=b.literal(0);
        Reg viewListId=range.next(b,invalid),actorListId=range.next(b,invalid),atomicListId=range.next(b,invalid),locationId=range.next(b,invalid);
        preflightSliceRange(b,arenaDirectory(b,rt,invalid),plan.oldPath(),invalid);
        if(grant.initial()!=null)nonzero(b,dereferenceable,denied);
        AtomicRegistration atomic=prepareAtomicRegistration(b,rt,directory,grant.atomicGate(),grant.actorGeneration(),ref,plan.targetType(),targetPointee,
                plan.offset(),plan.upper(),current.id(),locationId,grant.initial(),denied,invalid);
        // Clock staging may have inserted immutable private slices; read the current directory after that stage.
        Directory arenas=arenaDirectory(b,rt,invalid);
        Table oldViews=R8NativeGuardLowering.slice(b,directory,field(b,current.scope(),s,"dependent_views"),"ID_WORD",invalid),
                oldActors=R8NativeGuardLowering.slice(b,directory,field(b,current.scope(),s,"dependent_actors"),"ID_WORD",invalid),
                oldLocations=R8NativeGuardLowering.slice(b,directory,field(b,current.scope(),s,"atomic_locations"),"ID_WORD",invalid);
        IdList views=mergeList(b,oldViews,ids.descriptor(),true,invalid),actors=mergeList(b,oldActors,plan.holderActor(),false,invalid),
                locations=mergeList(b,oldLocations,atomic==null?zero:locationId,true,invalid);
        Reg oldCount=plan.oldPath().used(),pathCount=oldCount;
        if(plan.append()!=null){if(plan.append().replacesLast())oldCount=checkedSubtract(b,oldCount,one,invalid);else pathCount=checkedAdd(b,pathCount,one,invalid);}
        Reg oldPathBytes=checkedMultiply(b,oldCount,R8NativeSidecars.stride("PathStepRecord"),invalid),pathBytes=checkedMultiply(b,pathCount,R8NativeSidecars.stride("PathStepRecord"),invalid);
        Reg total=checkedAdd(b,checkedAdd(b,checkedAdd(b,checkedAdd(b,b.literal(R8NativeSidecars.stride("ReferencePayload")),pathBytes,invalid),views.bytes(),invalid),actors.bytes(),invalid),locations.bytes(),invalid);
        Request request=new Request("HEAP",plan.targetType(),targetPointee,total,b.literal(8),8,0,false,false);
        // Shared scope lists outlive any individual participating frame. Their replacements use process-owned metadata.
        Runtime metadata=new Runtime(rt.context(),rt.arenaDirectory(),rt.actor(),b.literal(0));
        Fit fit=firstFit(b,directory,arenas,metadata,request,total,b.literal(8),grow,invalid);Reg charge=fit.arena().charge(),payload=fit.address(),
                path=checkedAdd(b,payload,b.literal(R8NativeSidecars.stride("ReferencePayload")),invalid),viewList=checkedAdd(b,path,pathBytes,invalid),
                actorList=checkedAdd(b,viewList,views.bytes(),invalid),atomicList=checkedAdd(b,actorList,actors.bytes(),invalid),end=checkedAdd(b,payload,total,invalid);
        if(expected!=null){equal(b,ids.descriptor(),expected.descriptor(),invalid);equal(b,total,expected.bytes(),invalid);equal(b,payload,expected.address(),invalid);equal(b,charge,expected.charge(),invalid);}
        for(Table prior:List.of(plan.oldPath(),oldViews,oldActors,oldLocations)){
            if(prior!=plan.oldPath())preflightSliceRange(b,arenas,prior,invalid);Label empty=b.label("shared-view-empty-prior-list");b.branchZero(prior.extent(),empty);
            Reg priorEnd=checkedAdd(b,prior.base(),prior.extent(),invalid);constant(b,and(b,ult(b,payload,priorEnd),ult(b,prior.base(),end)),0,invalid);b.mark(empty);
        }
        Table slices=table(b,directory,"SliceDescriptor",invalid),descriptors=table(b,directory,h,invalid);
        capacity(b,slices,5,grow,invalid);capacity(b,descriptors,1,grow,invalid);
        PreparedInsertion sliceInsertion=insert(b,slices,"slice_id",List.of(
                slice(b,ids.payload(),"REFERENCE_PAYLOAD",one,payload,b.literal(R8NativeSidecars.stride("ReferencePayload")),charge),
                slice(b,ids.path(),"PATH_STEP",pathCount,path,pathBytes,charge),slice(b,viewListId,"ID_WORD",views.count(),viewList,views.bytes(),charge),
                slice(b,actorListId,"ID_WORD",actors.count(),actorList,actors.bytes(),charge),slice(b,atomicListId,"ID_WORD",locations.count(),atomicList,locations.bytes(),charge)),invalid);
        NewRecord descriptor=record(h,"descriptor_id",ids.descriptor(),"value_kind",code(b,"TYPE_KIND_CODE","reference"),"type_registry_index",plan.targetType(),
                "state",code(b,"ENUM_VALUE_STATE","LIVE"),"owner_actor_id",plan.holderActor(),"scope_id",plan.holderScope(),"payload_ref",ids.payload(),
                "charge_id",field(b,descriptors.descriptor(),"TableDescriptor","charge_id"));
        PreparedInsertion descriptorInsertion=insert(b,descriptors,"descriptor_id",List.of(descriptor),invalid),locationInsertion=atomicInsertion(b,directory,ref,atomic,grow,invalid);
        IntervalChange interval=prepareInterval(b,fit,ids.remainder(),grow,invalid);
        copy(b,path,plan.oldPath().base(),oldPathBytes);
        if(plan.append()!=null){Reg step=add(b,path,oldPathBytes);String k="PathStepRecord";setField(b,step,k,"step_kind",plan.append().kind());
            setField(b,step,k,"value_lo",plan.append().low());setField(b,step,k,"value_hi",plan.append().high());setField(b,step,k,"tag_type_index",plan.append().tagType());}
        writeMergedList(b,views,viewList);writeMergedList(b,actors,actorList);writeMergedList(b,locations,atomicList);
        writeSharedReference(b,plan.holderActor(),ref,payload,ids.path(),ref.leaseId(),plan.offset(),plan.lower(),plan.upper(),plan.rights(),plan.view());
        applyInterval(b,fit,interval);R8NativeMemoryTransaction.applyInsertion(b,sliceInsertion);R8NativeMemoryTransaction.applyInsertion(b,descriptorInsertion);
        if(logicalView!=null)R8NativeMemoryTransaction.applyInsertion(b,logicalView);commitAtomicRegistration(b,atomic,locationInsertion);
        setField(b,current.scope(),s,"dependent_views",viewListId);setField(b,current.scope(),s,"dependent_actors",actorListId);setField(b,current.scope(),s,"atomic_locations",atomicListId);
        retireIndependentSlice(b,oldViews);retireIndependentSlice(b,oldActors);retireIndependentSlice(b,oldLocations);
        return new SharedViewTransition(ids.descriptor(),ref.leaseId(),current.id(),ref.allocationId(),ref.generation(),atomic==null?zero:locationId,atomic==null?zero:atomic.witness().eventId());
    }
    /** Every derived shared reference gets an actual dependent-view entry, preserving the original scoped authority. */
    static SharedViewTransition sharedViewLocked(R8WordBuilder b,Runtime rt,Reg directory,DeriveRequest request,SharedUseGrant grant,IdentityRange range,
                                                 boolean sourceControl,String targetMode,Label growth,Label denied,Label stale,Label bounds,Label overflow,Label invalid){
        SharedCurrent current=sharedCurrent(b,rt,directory,request.descriptorId(),request.sourceType(),sourceControl,grant,denied,stale,invalid);Reference ref=current.ref();
        String expected=targetMode.equals("ATOMIC")?"ATOMIC_ONLY":targetMode.equals("MUTEX_PROTECTED")?"MUTEX_PROTECTED":null;
        if(expected==null)throw invalid("Shared view cannot widen its admitted access mode");equal(b,current.mode(),code(b,"ENUM_SHARED_MODE",expected),denied);
        if(expected.equals("MUTEX_PROTECTED")&&grant.initial()!=null)throw invalid("Mutex-protected view cannot register an atomic location");
        Ids ids=rangeIds(b,range,invalid);Reg atomicLocation=b.fresh(),event=b.fresh();Label done=b.label("shared-view-result");
        if(request.kind()==DeriveKind.INDEX){
            Label noView=b.label("shared-index-no-logical-view");b.branchZero(field(b,ref.payload(),"ReferencePayload","logical_view_id"),noView);
            Indexed indexed=indexedPlan(b,rt,directory,ref,request,ids,growth,bounds,overflow,invalid);
            SharedViewTransition actual=publishSharedView(b,rt,directory,current,indexed.plan(),request.targetPointee(),grant,ids,range,indexed.view(),indexed.dereferenceable(),growth,denied,invalid);
            b.move(atomicLocation,actual.atomicLocationId());b.move(event,actual.initializationEvent());b.jump(done);b.mark(noView);
            if(request.stride()==0){constant(b,request.amount(),0,bounds);equal(b,ref.offset(),ref.lower(),bounds);typedCell(b,directory,ref,request.sourcePointee(),b.literal(0),false,bounds);}
        }
        RefPlan plan=simplePlan(b,rt,directory,ref,request,bounds,overflow,invalid);
        Reg allowable=retainedLogicalAccess(b,directory,plan,invalid);
        SharedViewTransition actual=publishSharedView(b,rt,directory,current,plan,request.targetPointee(),grant,ids,range,null,allowable,growth,denied,invalid);
        b.move(atomicLocation,actual.atomicLocationId());b.move(event,actual.initializationEvent());b.mark(done);
        return new SharedViewTransition(ids.descriptor(),ref.leaseId(),current.id(),ref.allocationId(),ref.generation(),atomicLocation,event);
    }
    private record SharedTransportPlan(SharedCurrent current,RefPlan plan,Reg targetPointee){}
    private static SharedTransportPlan transportPlan(R8WordBuilder b,Runtime rt,Reg directory,R8NativeManagedLowering.Environment env,
                                                      R8NativeManagedLowering.ValueShape source,R8TypedCore.Type target,
                                                      SharedTransportGrant grant,boolean nonownerOnly,Label denied,Label stale,Label invalid){
        var from=source.type();if(from.kind()!=R8TypedCore.TypeKind.REFERENCE||target.kind()!=R8TypedCore.TypeKind.REFERENCE)
            throw invalid("Exact reference transport types required");
        boolean control=from.field("ownership").equals("SHARED_SYNC");
        if(nonownerOnly&&control||!control&&!from.field("ownership").equals("NONOWNING")||!target.field("ownership").equals("NONOWNING")
                ||!from.referentTypeId().equals(target.referentTypeId())||!control&&!from.field("access_mode").equals(target.field("access_mode"))
                ||control&&R8TypedCore.bool(target.definition(),"nullable"))throw invalid("Exact nonowner shared transport type required");
        String mode=switch(target.field("access_mode")){case "ATOMIC"->"ATOMIC_ONLY";case "MUTEX_PROTECTED"->"MUTEX_PROTECTED";default->throw invalid("Shared transport requires the admitted synchronization mode");};
        if(grant.sourceUse().initial()!=null)throw invalid("Transport cannot initialize or duplicate an atomic location");
        Reg fromType=env.index(b,from),targetType=env.index(b,target),pointee=env.index(b,env.graph().types().get(target.referentTypeId()));
        equal(b,source.single(),grant.sourceDescriptor(),denied);equal(b,fromType,grant.sourceType(),denied);equal(b,targetType,grant.targetType(),denied);
        nonzero(b,grant.authorityEvidence(),denied);nonzero(b,grant.recipientActorGeneration(),denied);nonzero(b,grant.recipientLifetime(),denied);
        Reg recipient=lookup(b,table(b,directory,"OwnerScopeRecord",invalid),grant.recipientScope(),denied);
        equal(b,field(b,recipient,"OwnerScopeRecord","actor_id"),grant.recipientActor(),denied);
        equal(b,field(b,recipient,"OwnerScopeRecord","scope_kind"),grant.recipientScopeKind(),denied);
        equal(b,field(b,recipient,"OwnerScopeRecord","scope_identity"),grant.recipientScopeIdentity(),denied);
        equal(b,field(b,recipient,"OwnerScopeRecord","lifetime_id"),grant.recipientLifetime(),denied);
        Table identities=table(b,directory,"IdentityRecord",invalid);lookup(b,identities,grant.recipientScopeIdentity(),invalid);lookup(b,identities,grant.boundaryIdentity(),invalid);
        SharedCurrent current=sharedCurrent(b,rt,directory,source.single(),fromType,control,grant.sourceUse(),denied,stale,invalid);Reference ref=current.ref();
        equal(b,current.mode(),code(b,"ENUM_SHARED_MODE",mode),denied);
        Reg rights=b.literal(target.field("rights").equals("RW")?3:1);equal(b,and(b,ref.rights(),rights),rights,denied);
        Reg view=field(b,ref.payload(),"ReferencePayload","logical_view_id");Label noView=b.label("shared-transport-no-logical-view");
        b.branchZero(view,noView);Reg logical=lookup(b,table(b,directory,"LogicalViewRecord",invalid),view,invalid);
        equal(b,field(b,logical,"LogicalViewRecord","allocation_id"),ref.allocationId(),invalid);equal(b,field(b,logical,"LogicalViewRecord","generation"),ref.generation(),invalid);
        expectedField(b,logical,"LogicalViewRecord","owner_kind",R8NativeSidecars.enumCode("ENUM_OWNER_KIND","LEASE"),invalid);
        equal(b,field(b,logical,"LogicalViewRecord","owner_or_lease_id"),ref.leaseId(),invalid);
        atMost(b,field(b,logical,"LogicalViewRecord","index"),field(b,logical,"LogicalViewRecord","count"),denied);b.mark(noView);
        Table path=referencePath(b,directory,ref,invalid);
        RefPlan plan=new RefPlan(ref,targetType,ref.offset(),ref.lower(),ref.upper(),rights,grant.recipientActor(),grant.recipientScope(),ref.leaseId(),view,ref.life(),path,null);
        return new SharedTransportPlan(current,plan,pointee);
    }
    /** Transport under an already observed sender/recipient synchronization relation. */
    static SharedViewTransition sharedTransportLocked(R8WordBuilder b,Runtime rt,Reg directory,R8NativeManagedLowering.Environment env,
                                                       R8NativeManagedLowering.ValueShape source,R8TypedCore.Type target,
                                                       SharedTransportGrant grant,IdentityRange range,Label grow,Label denied,Label stale,Label invalid){
        nonzero(b,grant.handoffEvent(),denied);nonzero(b,grant.sourceClock(),denied);nonzero(b,grant.recipientClock(),denied);
        clockHasActor(b,directory,grant.sourceClock(),rt.actor(),grant.sourceUse().actorGeneration(),denied,invalid);
        clockHasActor(b,directory,grant.recipientClock(),grant.recipientActor(),grant.recipientActorGeneration(),denied,invalid);
        clockBefore(b,directory,grant.sourceClock(),grant.recipientClock(),denied,invalid);
        SharedTransportPlan actual=transportPlan(b,rt,directory,env,source,target,grant,false,denied,stale,invalid);
        return publishSharedView(b,rt,directory,actual.current(),actual.plan(),actual.targetPointee(),grant.sourceUse(),rangeIds(b,range,invalid),range,null,
                retainedLogicalAccess(b,directory,actual.plan(),invalid),grow,denied,invalid);
    }
    /** Check a retained spawn argument before actor creation. No descriptor or dependent membership changes here. */
    static void stageSharedSpawnLocked(R8WordBuilder b,Runtime rt,Reg directory,R8NativeManagedLowering.Environment env,
                                       R8NativeManagedLowering.ValueShape source,R8TypedCore.Type target,SharedTransportGrant pending,
                                       Label denied,Label stale,Label invalid){
        for(Reg absent:List.of(pending.sourceClock(),pending.recipientClock(),pending.handoffEvent()))constant(b,absent,0,invalid);
        SharedTransportPlan plan=transportPlan(b,rt,directory,env,source,target,pending,true,denied,stale,invalid);
        preflightSliceRange(b,arenaDirectory(b,rt,invalid),plan.plan().oldPath(),invalid);
        retainedLogicalAccess(b,directory,plan.plan(),invalid);
    }
    /** Gated spawn is a separate actual lifecycle boundary. The ACTOR_ENTER child event is still future. */
    static SharedViewTransition sharedSpawnLocked(R8WordBuilder b,Runtime rt,Reg directory,R8NativeManagedLowering.Environment env,
                                                   R8NativeManagedLowering.ValueShape source,R8TypedCore.Type target,SharedTransportGrant pending,
                                                   R8NativeActorServices.StartProof start,IdentityRange range,Label grow,Label denied,Label stale,Label invalid){
        for(Reg absent:List.of(pending.sourceClock(),pending.recipientClock(),pending.handoffEvent()))constant(b,absent,0,invalid);
        start.verify(b,rt,directory,pending,invalid);
        SharedTransportPlan actual=transportPlan(b,rt,directory,env,source,target,pending,true,denied,stale,invalid);
        return publishSharedView(b,rt,directory,actual.current(),actual.plan(),actual.targetPointee(),pending.sourceUse(),rangeIds(b,range,invalid),range,null,
                retainedLogicalAccess(b,directory,actual.plan(),invalid),grow,denied,invalid);
    }
    /** A linear qualified dependent view moves only after an actual gated actor birth. */
    static void stageSharedSpawnViewMoveLocked(R8WordBuilder b,Runtime rt,Reg directory,R8NativeManagedLowering.Environment env,
                                               R8NativeManagedLowering.ValueShape source,R8TypedCore.Type target,SharedTransportGrant pending,
                                               Label denied,Label stale,Label invalid){
        stageSharedSpawnViewMoveLocked(b,rt,directory,env,source,target,pending,b.literal(0),denied,stale,invalid);
    }
    static void stageSharedSpawnViewMoveLocked(R8WordBuilder b,Runtime rt,Reg directory,R8NativeManagedLowering.Environment env,
                                               R8NativeManagedLowering.ValueShape source,R8TypedCore.Type target,SharedTransportGrant pending,Reg sourceCell,
                                               Label denied,Label stale,Label invalid){
        var type=source.type();if(type.kind()!=R8TypedCore.TypeKind.REFERENCE||!"NONOWNING".equals(type.field("ownership"))||!"RW".equals(type.field("rights"))||!type.linear()||!type.movable()||!type.equals(target))
            throw invalid("Exact linear shared dependent view MOVE requires its original type");
        for(Reg absent:List.of(pending.sourceClock(),pending.recipientClock(),pending.handoffEvent()))constant(b,absent,0,invalid);
        SharedTransportPlan plan=transportPlan(b,rt,directory,env,source,target,pending,true,denied,stale,invalid);
        preflightStoredLinearReference(b,rt,directory,source,env.index(b,type),sourceCell,denied,invalid);
        stageScopedAliasLocked(b,rt,directory,plan.current().ref(),source.single(),denied,invalid);
        preflightSliceRange(b,arenaDirectory(b,rt,invalid),plan.plan().oldPath(),invalid);retainedLogicalAccess(b,directory,plan.plan(),invalid);
    }
    static SharedViewTransition sharedSpawnViewMoveLocked(R8WordBuilder b,Runtime rt,Reg directory,R8NativeManagedLowering.Environment env,
                                                          R8NativeManagedLowering.ValueShape source,R8TypedCore.Type target,SharedTransportGrant pending,
                                                          R8NativeActorServices.StartProof start,IdentityRange range,Label grow,Label denied,Label stale,Label invalid){
        return sharedSpawnViewMoveLocked(b,rt,directory,env,source,target,pending,start,b.literal(0),range,grow,denied,stale,invalid);
    }
    static SharedViewTransition sharedSpawnViewMoveLocked(R8WordBuilder b,Runtime rt,Reg directory,R8NativeManagedLowering.Environment env,
                                                          R8NativeManagedLowering.ValueShape source,R8TypedCore.Type target,SharedTransportGrant pending,
                                                          R8NativeActorServices.StartProof start,Reg sourceCell,IdentityRange range,Label grow,Label denied,Label stale,Label invalid){
        start.verify(b,rt,directory,pending,invalid);stageSharedSpawnViewMoveLocked(b,rt,directory,env,source,target,pending,sourceCell,denied,stale,invalid);
        SharedTransportPlan plan=transportPlan(b,rt,directory,env,source,target,pending,true,denied,stale,invalid);
        SharedViewTransition successor=publishSharedView(b,rt,directory,plan.current(),plan.plan(),plan.targetPointee(),pending.sourceUse(),rangeIds(b,range,invalid),range,null,
                retainedLogicalAccess(b,directory,plan.plan(),invalid),grow,denied,invalid);
        commitScopedAliasMoveLocked(b,rt,directory,source.single(),env.index(b,source.type()),invalid);
        return viewMove(successor);
    }
    private static SharedViewTransition viewMove(SharedViewTransition actual){
        return new SharedViewTransition(actual.descriptorId(),actual.leaseId(),actual.sharedScopeId(),actual.allocationId(),actual.generation(),actual.atomicLocationId(),actual.initializationEvent(),false,true);
    }
    /** Preflight the exact local frame loan without creating a view or changing the dependent lists. */
    static void stageSharedFrameLocked(R8WordBuilder b,Runtime rt,Reg directory,R8NativeManagedLowering.Environment env,
                                       R8NativeManagedLowering.ValueShape source,R8TypedCore.Type target,SharedTransportGrant pending,
                                       R8NativeSharedTransport.FrameAdmission admission,Label denied,Label stale,Label invalid){
        stageSharedScopedLocked(b,rt,directory,env,source,target,pending,admission,denied,stale,invalid);
    }
    static void stageSharedScopedLocked(R8WordBuilder b,Runtime rt,Reg directory,R8NativeManagedLowering.Environment env,
                                        R8NativeManagedLowering.ValueShape source,R8TypedCore.Type target,SharedTransportGrant pending,
                                        R8NativeSharedTransport.ScopeAdmission admission,Label denied,Label stale,Label invalid){
        for(Reg absent:List.of(pending.sourceClock(),pending.recipientClock(),pending.handoffEvent()))constant(b,absent,0,invalid);
        admission.verify(b,rt,directory,pending,denied,invalid);
        SharedTransportPlan actual=transportPlan(b,rt,directory,env,source,target,pending,true,denied,stale,invalid);
        preflightSliceRange(b,arenaDirectory(b,rt,invalid),actual.plan().oldPath(),invalid);
        retainedLogicalAccess(b,directory,actual.plan(),invalid);
    }
    /** A local call/return loan changes the admitted frame scope of a nonowner under the same actor. */
    static SharedViewTransition sharedFrameLocked(R8WordBuilder b,Runtime rt,Reg directory,R8NativeManagedLowering.Environment env,
                                                   R8NativeManagedLowering.ValueShape source,R8TypedCore.Type target,SharedTransportGrant pending,
                                                   R8NativeSharedTransport.FrameAdmission admission,IdentityRange range,Label grow,Label denied,Label stale,Label invalid){
        return sharedScopedLocked(b,rt,directory,env,source,target,pending,admission,range,grow,denied,stale,invalid);
    }
    static SharedViewTransition sharedScopedLocked(R8WordBuilder b,Runtime rt,Reg directory,R8NativeManagedLowering.Environment env,
                                                    R8NativeManagedLowering.ValueShape source,R8TypedCore.Type target,SharedTransportGrant pending,
                                                    R8NativeSharedTransport.ScopeAdmission admission,IdentityRange range,Label grow,Label denied,Label stale,Label invalid){
        for(Reg absent:List.of(pending.sourceClock(),pending.recipientClock(),pending.handoffEvent()))constant(b,absent,0,invalid);
        admission.verify(b,rt,directory,pending,denied,invalid);
        SharedTransportPlan actual=transportPlan(b,rt,directory,env,source,target,pending,true,denied,stale,invalid);
        return publishSharedView(b,rt,directory,actual.current(),actual.plan(),actual.targetPointee(),pending.sourceUse(),rangeIds(b,range,invalid),range,null,
                retainedLogicalAccess(b,directory,actual.plan(),invalid),grow,denied,invalid);
    }
    /** Actual registered-storage scope/HB proof is supplied by the enclosing admitted memory boundary. */
    static void stageSharedRegisteredLocked(R8WordBuilder b,Runtime rt,Reg directory,R8NativeManagedLowering.Environment env,
                                            R8NativeManagedLowering.ValueShape source,SharedTransportGrant grant,R8NativeSharedTransport.ScopeAdmission admission,
                                            Reg sourceCell,Label denied,Label stale,Label invalid){
        admission.verify(b,rt,directory,grant,denied,invalid);
        if("SHARED_SYNC".equals(source.type().field("ownership"))){controlMovePlan(b,rt,directory,env,source,source.type(),grant,sourceCell,denied,stale,invalid);return;}
        SharedTransportPlan plan=transportPlan(b,rt,directory,env,source,source.type(),grant,true,denied,stale,invalid);
        preflightSliceRange(b,arenaDirectory(b,rt,invalid),plan.plan().oldPath(),invalid);retainedLogicalAccess(b,directory,plan.plan(),invalid);
        if(source.type().linear()){
            preflightStoredLinearReference(b,rt,directory,source,env.index(b,source.type()),sourceCell,denied,invalid);
            stageScopedAliasLocked(b,rt,directory,plan.current().ref(),source.single(),denied,invalid);
        }
    }
    static SharedViewTransition sharedRegisteredLocked(R8WordBuilder b,Runtime rt,Reg directory,R8NativeManagedLowering.Environment env,
                                                       R8NativeManagedLowering.ValueShape source,SharedTransportGrant grant,R8NativeSharedTransport.ScopeAdmission admission,
                                                       Reg sourceCell,IdentityRange range,Label grow,Label denied,Label stale,Label invalid){
        stageSharedRegisteredLocked(b,rt,directory,env,source,grant,admission,sourceCell,denied,stale,invalid);
        if("SHARED_SYNC".equals(source.type().field("ownership")))return moveSharedControl(b,directory,controlMovePlan(b,rt,directory,env,source,source.type(),grant,sourceCell,denied,stale,invalid),grant,range,grow,invalid);
        SharedTransportPlan plan=transportPlan(b,rt,directory,env,source,source.type(),grant,true,denied,stale,invalid);
        SharedViewTransition actual=publishSharedView(b,rt,directory,plan.current(),plan.plan(),plan.targetPointee(),grant.sourceUse(),rangeIds(b,range,invalid),range,null,
                retainedLogicalAccess(b,directory,plan.plan(),invalid),grow,denied,invalid);
        // A linear dependent view moves; the controlling shared lease remains unchanged and its old dependent identity is retired.
        if(source.type().linear()){commitScopedAliasMoveLocked(b,rt,directory,source.single(),env.index(b,source.type()),invalid);return viewMove(actual);}
        return actual;
    }
    record StoredSharedReadPreview(Reg descriptor,Reg shared,Reg lease,Reg allocation,Reg generation,Reg address,Reg charge,Reg bytes){}
    /** Exact borrowed-array copy of a qualified dependent view. The source is observed, and shared metadata uses admitted process-owned backing that survives the participating frame. */
    static StoredSharedReadPreview previewStoredSharedReadLocked(R8WordBuilder b,Runtime source,Runtime recipient,Reg directory,R8NativeManagedLowering.Environment sourceEnv,
                                                               R8NativeManagedLowering.ValueShape value,SharedTransportGrant grant,R8NativeSharedTransport.ScopeAdmission admission,
                                                               Reg sourceCell,IdentityRange ids,RetirementShadow shadow,Reg shadowInterval,Reg priorSameScope,Label capacity,Label denied,Label invalid){
        if(!value.type().copyable()||!"NONOWNING".equals(value.type().field("ownership")))throw invalid("Exact copyable stored shared view required");
        stageSharedRegisteredLocked(b,source,directory,sourceEnv,value,grant,admission,sourceCell,denied,denied,invalid);
        SharedTransportPlan selected=transportPlan(b,source,directory,sourceEnv,value,value.type(),grant,true,denied,denied,invalid);
        String name="SharedScopeRecord";Reg scope=selected.current().scope();
        Table views=R8NativeGuardLowering.slice(b,directory,field(b,scope,name,"dependent_views"),"ID_WORD",invalid);
        Table actors=R8NativeGuardLowering.slice(b,directory,field(b,scope,name,"dependent_actors"),"ID_WORD",invalid);
        Table locations=R8NativeGuardLowering.slice(b,directory,field(b,scope,name,"atomic_locations"),"ID_WORD",invalid);
        Reg descriptor=reservedSharedViewDescriptor(b,ids,capacity,invalid);
        IdList viewList=mergeList(b,views,descriptor,true,invalid),actorList=mergeList(b,actors,grant.recipientActor(),false,invalid),locationList=mergeList(b,locations,b.literal(0),true,invalid);
        Reg viewsBytes=checkedAdd(b,viewList.bytes(),checkedMultiply(b,priorSameScope,8,invalid),invalid);
        Reg actorCount=actorList.count();
        if(grant.sourceUse().initial()!=null)throw invalid("Stored shared read cannot initialize new atomic locations");
        // The first copy adds the recipient actor when absent. Later same-scope copies retain that single existing actor.
        Reg pathBytes=checkedMultiply(b,selected.plan().oldPath().used(),R8NativeSidecars.stride("PathStepRecord"),invalid);
        Reg bytes=checkedAdd(b,checkedAdd(b,checkedAdd(b,b.literal(R8NativeSidecars.stride("ReferencePayload")),pathBytes,invalid),viewsBytes,invalid),
                checkedAdd(b,checkedMultiply(b,actorCount,8,invalid),locationList.bytes(),invalid),invalid);
        Runtime metadata=new Runtime(recipient.context(),recipient.arenaDirectory(),recipient.actor(),b.literal(0));
        Directory arenas=arenaDirectory(b,metadata,invalid);
        for(Table table:List.of(views,actors,locations))preflightSliceRange(b,arenas,table,invalid);
        var actual=prepareMetadataBackingShadow(b,metadata,bytes,shadowInterval,shadow,capacity,invalid);
        return new StoredSharedReadPreview(descriptor,selected.current().id(),selected.current().ref().leaseId(),selected.current().ref().allocationId(),selected.current().ref().generation(),actual.address(),actual.charge(),bytes);
    }
    static SharedViewTransition publishStoredSharedReadLocked(R8WordBuilder b,Runtime source,Runtime recipient,Reg directory,R8NativeManagedLowering.Environment sourceEnv,
                                                              R8NativeManagedLowering.ValueShape value,SharedTransportGrant grant,R8NativeSharedTransport.ScopeAdmission admission,
                                                              Reg sourceCell,IdentityRange ids,StoredSharedReadPreview expected,Label unknown){
        stageSharedRegisteredLocked(b,source,directory,sourceEnv,value,grant,admission,sourceCell,unknown,unknown,unknown);
        SharedTransportPlan selected=transportPlan(b,source,directory,sourceEnv,value,value.type(),grant,true,unknown,unknown,unknown);
        equal(b,selected.current().id(),expected.shared(),unknown);equal(b,selected.current().ref().leaseId(),expected.lease(),unknown);
        equal(b,selected.current().ref().allocationId(),expected.allocation(),unknown);equal(b,selected.current().ref().generation(),expected.generation(),unknown);
        Runtime metadata=new Runtime(recipient.context(),recipient.arenaDirectory(),recipient.actor(),b.literal(0));
        SharedViewTransition actual=publishSharedView(b,metadata,directory,selected.current(),selected.plan(),selected.targetPointee(),grant.sourceUse(),rangeIds(b,ids,unknown),ids,null,
                retainedLogicalAccess(b,directory,selected.plan(),unknown),expected,unknown,unknown,unknown);
        equal(b,actual.descriptorId(),expected.descriptor(),unknown);equal(b,actual.leaseId(),expected.lease(),unknown);equal(b,actual.sharedScopeId(),expected.shared(),unknown);
        String h="DescriptorHeader";Reg descriptor=lookup(b,table(b,directory,h,unknown),actual.descriptorId(),unknown);Table payload=R8NativeGuardLowering.slice(b,directory,field(b,descriptor,h,"payload_ref"),"REFERENCE_PAYLOAD",unknown);
        equal(b,payload.base(),expected.address(),unknown);equal(b,field(b,payload.descriptor(),"SliceDescriptor","charge_id"),expected.charge(),unknown);
        return actual;
    }
    /** Actual provider admission of all selected paths of one unique ordinary lease transfer. */
    record OrdinaryGroupClaim(Reg group,Reg control,Reg lease,Reg populationEvidence,Reg destinationEvidence,R8NativeRaceLowering.Region freeScratch){
        OrdinaryGroupClaim{for(Reg required:List.of(group,control,lease,populationEvidence,destinationEvidence))Objects.requireNonNull(required);}
    }
    record OrdinaryGroupMember(Reg active,R8NativeManagedLowering.ValueShape source,Reg actor,Reg scope,Reg lease,Reg sourceCell,IdentityRange identities,OrdinaryGroupClaim claim,
                               boolean frameBoundary,boolean sourceFrameSurvives){
        OrdinaryGroupMember{Objects.requireNonNull(source);Objects.requireNonNull(identities);for(Reg required:List.of(active,actor,scope,lease,sourceCell))Objects.requireNonNull(required);if(sourceFrameSurvives&&!frameBoundary)throw invalid("Actual surviving private frame boundary required");}
        OrdinaryGroupMember(Reg active,R8NativeManagedLowering.ValueShape source,Reg actor,Reg scope,Reg lease,Reg sourceCell,IdentityRange identities,OrdinaryGroupClaim claim){this(active,source,actor,scope,lease,sourceCell,identities,claim,false,false);}
    }
    private record RegisteredOrdinary(Reference reference,Reg descriptor,Reg type,Reg actor,Reg scope,Reg lease,boolean borrowed,boolean move){}
    private static Reg groupEnabled(R8WordBuilder b,OrdinaryGroupMember member){
        if(member.claim()==null)return b.literal(0);Reg enabled=b.fresh();b.literal(enabled,0);Label done=b.label("ordinary-group-enabled");b.branchZero(member.active(),done);b.move(enabled,not(b,eq(b,member.claim().group(),b.literal(0))));b.mark(done);return enabled;
    }
    private static boolean borrowControl(OrdinaryGroupMember member){return !"NONOWNING".equals(member.source().type().field("ownership"));}
    /** A compiler-side proof emitted only after actual descriptor/cell population and selected grants are reconciled under the directory gate. */
    static final class OrdinaryGroupProof {
        private final List<OrdinaryGroupMember> members;
        private OrdinaryGroupProof(List<OrdinaryGroupMember> members){this.members=List.copyOf(members);}
        private Reg enabled(R8WordBuilder b,OrdinaryGroupMember member){if(!members.contains(member))throw invalid("Ordinary group member is outside prepared actual population");return groupEnabled(b,member);}
    }
    private static Reg sameGroup(R8WordBuilder b,OrdinaryGroupMember left,OrdinaryGroupMember right){
        if(left.claim()==null||right.claim()==null)return b.literal(0);
        Reg same=b.fresh();b.literal(same,0);Label done=b.label("ordinary-group-member-match");b.branchZero(and(b,groupEnabled(b,left),groupEnabled(b,right)),done);b.literal(same,1);
        for(var pair:List.of(List.of(left.claim().group(),right.claim().group()),List.of(left.claim().control(),right.claim().control()),List.of(left.claim().lease(),right.claim().lease()),List.of(left.claim().populationEvidence(),right.claim().populationEvidence()),List.of(left.claim().destinationEvidence(),right.claim().destinationEvidence()),List.of(left.actor(),right.actor()),List.of(left.scope(),right.scope()),List.of(left.lease(),right.lease())))b.move(same,and(b,same,eq(b,pair.get(0),pair.get(1))));
        b.mark(done);return same;
    }
    static OrdinaryGroupProof stageOrdinaryGroupLocked(R8WordBuilder b,Runtime rt,Reg directory,R8NativeManagedLowering.Environment env,List<OrdinaryGroupMember> members,Label unavailable,Label denied,Label invalid){
        String d="DescriptorHeader",l="LeaseRecord",c="TypedCellRecord";
        for(var member:members){
            var claim=member.claim();if(claim==null)continue;
            Label inactive=b.label("ordinary-group-member-inactive");b.branchZero(groupEnabled(b,member),inactive);
            nonzero(b,claim.control(),invalid);nonzero(b,claim.lease(),invalid);nonzero(b,claim.populationEvidence(),unavailable);nonzero(b,claim.destinationEvidence(),unavailable);
            for(var other:members)if(other.claim()!=null){Label unrelated=b.label("ordinary-group-distinct-claim");b.branchZero(groupEnabled(b,other),unrelated);b.branchZero(eq(b,claim.group(),other.claim().group()),unrelated);nonzero(b,sameGroup(b,member,other),denied);b.mark(unrelated);}
            equal(b,member.lease(),claim.lease(),denied);Reg type=env.index(b,member.source().type()),id=member.source().single();Reference ref=reference(b,directory,id,type,denied,invalid);
            R8NativeManagedLowering.liveIdentity(b,ref,member.source().type(),env,directory,denied,invalid);equal(b,ref.leaseId(),claim.lease(),denied);
            equal(b,field(b,ref.descriptor(),d,"owner_actor_id"),rt.actor(),denied);equal(b,field(b,ref.descriptor(),d,"scope_id"),rt.scope(),denied);
            Reg lease=lookup(b,table(b,directory,l,invalid),claim.lease(),invalid);equal(b,field(b,lease,l,"holder_scope"),rt.scope(),denied);expectedField(b,lease,l,"state",R8NativeSidecars.enumCode("ENUM_LEASE_STATE","ACTIVE"),denied);constant(b,field(b,lease,l,"shared_scope"),0,denied);
            Reg controls=b.fresh();b.literal(controls,0);
            for(var possible:members)if(borrowControl(possible))b.move(controls,add(b,controls,and(b,sameGroup(b,member,possible),eq(b,possible.source().single(),claim.control()))));
            constant(b,controls,1,denied);
            if(borrowControl(member))equal(b,id,claim.control(),denied);else constant(b,eq(b,id,claim.control()),0,denied);
            Reg cellId=b.fresh();b.literal(cellId,0);Label ssa=b.label("ordinary-group-source-ssa");b.branchZero(member.sourceCell(),ssa);
            b.move(cellId,field(b,member.sourceCell(),c,"cell_id"));equal(b,lookup(b,table(b,directory,c,invalid),cellId,invalid),member.sourceCell(),invalid);
            expectedField(b,member.sourceCell(),c,"value_state",R8NativeSidecars.enumCode("ENUM_VALUE_STATE","VALID"),denied);equal(b,field(b,member.sourceCell(),c,"descriptor_id"),id,denied);equal(b,field(b,member.sourceCell(),c,"type_index"),type,denied);b.mark(ssa);
            R8NativeManagedLowering.guardCleanup(b,directory,id,cellId,denied,invalid);stageAliasBacking(b,directory,ref,id,arenaDirectory(b,rt,invalid),invalid);
            if(borrowControl(member)){
                for(var possible:members){Label other=b.label("ordinary-group-unrelated-candidate");b.branchZero(possible.active(),other);Reference selectedReference=reference(b,directory,possible.source().single(),env.index(b,possible.source().type()),denied,invalid);b.branchZero(eq(b,selectedReference.leaseId(),claim.lease()),other);nonzero(b,sameGroup(b,member,possible),denied);b.mark(other);}
                // Every actual live same-lease descriptor and protected stored path must occur in this exact selected group.
                Table descriptors=table(b,directory,d,invalid),cells=table(b,directory,c,invalid);Reg i=b.fresh();b.literal(i,0);
                Label scan=b.label("ordinary-group-descriptors"),next=b.label("ordinary-group-next-descriptor"),done=b.label("ordinary-group-population-ready");
                b.mark(scan);b.branchZero(ult(b,i,descriptors.used()),done);Reg row=row(b,descriptors,i,invalid),state=field(b,row,d,"state");
                b.branchZero(eq(b,field(b,row,d,"value_kind"),code(b,"TYPE_KIND_CODE","reference")),next);b.branchZero(binary(b,"OR",eq(b,state,code(b,"ENUM_VALUE_STATE","LIVE")),eq(b,state,code(b,"ENUM_VALUE_STATE","UNKNOWN"))),next);
                Reg payload=fixedPayload(b,directory,row,"REFERENCE_PAYLOAD",invalid);b.branchZero(eq(b,field(b,payload,"ReferencePayload","lease_id"),claim.lease()),next);constant(b,state,R8NativeSidecars.enumCode("ENUM_VALUE_STATE","LIVE"),invalid);
                Reg descriptor=field(b,row,d,"descriptor_id"),selected=b.fresh();b.literal(selected,0);for(var possible:members)b.move(selected,binary(b,"OR",selected,and(b,sameGroup(b,member,possible),eq(b,possible.source().single(),descriptor))));nonzero(b,selected,denied);
                Reg j=b.fresh();b.literal(j,0);Label cs=b.label("ordinary-group-stored-paths"),cn=b.label("ordinary-group-next-path"),cd=b.label("ordinary-group-paths-ready");b.mark(cs);b.branchZero(ult(b,j,cells.used()),cd);Reg actual=row(b,cells,j,invalid);
                b.branchZero(eq(b,field(b,actual,c,"descriptor_id"),descriptor),cn);Reg cellState=field(b,actual,c,"value_state");constant(b,eq(b,cellState,code(b,"ENUM_VALUE_STATE","UNKNOWN")),0,invalid);b.branchZero(eq(b,cellState,code(b,"ENUM_VALUE_STATE","VALID")),cn);
                Reg paths=b.fresh();b.literal(paths,0);for(var possible:members)b.move(paths,add(b,paths,and(b,and(b,sameGroup(b,member,possible),eq(b,possible.source().single(),descriptor)),eq(b,possible.sourceCell(),actual))));constant(b,paths,1,denied);
                b.mark(cn);b.move(j,add(b,j,b.literal(1)));b.jump(cs);b.mark(cd);b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);
            }
            b.mark(inactive);
        }
        // Independently reserve the full ordinary publication prefix. All views are published before controls and before other custody paths.
        for(var control:members)if(borrowControl(control)&&control.claim()!=null){
            Label inactive=b.label("ordinary-group-resource-inactive");b.branchZero(groupEnabled(b,control),inactive);var scratch=control.claim().freeScratch();
            if(scratch==null)b.jump(unavailable);else{
                requireRetirementScratchDisjointFreeLocked(b,rt,directory,scratch,invalid);RetirementShadow shadow=prepareRetirementShadow(b,directory,scratch,unavailable,invalid);Directory arenas=arenaDirectory(b,rt,invalid);Reg count=b.fresh(),views=b.fresh();b.literal(count,0);b.literal(views,0);
                for(boolean controls:List.of(false,true))for(var member:members){if(borrowControl(member)!=controls)continue;Label absent=b.label("ordinary-group-reserve-inactive");b.branchZero(member.frameBoundary()?groupEnabled(b,member):member.active(),absent);Reference ref=reference(b,directory,member.source().single(),env.index(b,member.source().type()),denied,invalid);Reg pathBytes=checkedMultiply(b,referencePath(b,directory,ref,invalid).used(),R8NativeSidecars.stride("PathStepRecord"),invalid);Reg total=checkedAdd(b,b.literal(R8NativeSidecars.stride("ReferencePayload")),pathBytes,invalid);
                    Reg cursor=b.fresh();b.move(cursor,member.identities().cursor());Ids ids=rangeIds(b,new IdentityRange(cursor,member.identities().end()),invalid);Request metadata=new Request("HEAP",b.literal(0),b.literal(0),total,b.literal(8),8,0,false,false);Runtime recipient=new Runtime(rt.context(),rt.arenaDirectory(),member.actor(),member.scope());Fit fit=firstFit(b,retirementShadowTable(b,shadow),arenas,recipient,metadata,total,b.literal(8),unavailable,invalid);applyInterval(b,fit,prepareInterval(b,fit,ids,unavailable,invalid));
                    b.move(count,checkedAdd(b,count,b.literal(1),invalid));b.move(views,checkedAdd(b,views,not(b,eq(b,field(b,ref.payload(),"ReferencePayload","logical_view_id"),b.literal(0))),invalid));b.mark(absent);}
                for(var check:List.of(Map.entry("DescriptorHeader",count),Map.entry("SliceDescriptor",checkedMultiply(b,count,2,invalid)),Map.entry("LogicalViewRecord",views))){Table table=table(b,directory,check.getKey(),invalid);atMost(b,check.getValue(),checkedSubtract(b,table.capacity(),table.used(),invalid),unavailable);}
            }b.mark(inactive);
        }
        return new OrdinaryGroupProof(members);
    }
    private static RegisteredOrdinary registeredOrdinary(R8WordBuilder b,Runtime rt,Reg directory,R8NativeManagedLowering.Environment env,
                                                         R8NativeManagedLowering.ValueShape source,Reg actor,Reg scope,Reg lease,Reg sourceCell,Label denied,Label invalid){
        return registeredOrdinary(b,rt,directory,env,source,actor,scope,lease,sourceCell,null,null,denied,invalid);
    }
    private static RegisteredOrdinary registeredOrdinary(R8WordBuilder b,Runtime rt,Reg directory,R8NativeManagedLowering.Environment env,
                                                         R8NativeManagedLowering.ValueShape source,Reg actor,Reg scope,Reg lease,Reg sourceCell,OrdinaryGroupProof group,OrdinaryGroupMember member,Label denied,Label invalid){
        Reg grouped=group==null?b.literal(0):group.enabled(b,member);
        return registeredOrdinary(b,rt,directory,env,source,actor,scope,lease,sourceCell,grouped,member!=null&&member.frameBoundary(),member!=null&&member.sourceFrameSurvives(),denied,invalid);
    }
    private static RegisteredOrdinary registeredOrdinary(R8WordBuilder b,Runtime rt,Reg directory,R8NativeManagedLowering.Environment env,
                                                         R8NativeManagedLowering.ValueShape source,Reg actor,Reg scope,Reg lease,Reg sourceCell,Reg grouped,Label denied,Label invalid){
        return registeredOrdinary(b,rt,directory,env,source,actor,scope,lease,sourceCell,grouped,false,false,denied,invalid);
    }
    private static RegisteredOrdinary registeredOrdinary(R8WordBuilder b,Runtime rt,Reg directory,R8NativeManagedLowering.Environment env,
                                                         R8NativeManagedLowering.ValueShape source,Reg actor,Reg scope,Reg lease,Reg sourceCell,Reg grouped,
                                                         boolean frameBoundary,boolean sourceFrameSurvives,Label denied,Label invalid){
        var type=source.type();String qualifier=type.field("ownership"),a="AllocationHeader",l="LeaseRecord";
        if(!"ORDINARY".equals(type.field("access_mode"))||!Set.of("NONOWNING","BORROW_READ","BORROW_WRITE").contains(qualifier))throw invalid("Exact ordinary view or unique borrow control required");
        Reg typeIndex=env.index(b,type),id=source.single();Reference ref=reference(b,directory,id,typeIndex,denied,invalid);R8NativeManagedLowering.liveIdentity(b,ref,type,env,directory,denied,invalid);
        Reg allocationKind=field(b,ref.allocation(),a,"kind"),allocationScope=field(b,ref.allocation(),a,"scope_id"),allocationActor=field(b,ref.allocation(),a,"owner_actor_id");
        constant(b,eq(b,allocationKind,code(b,"ENUM_ALLOCATION_KIND","EXTERN_REGION")),0,denied);
        expectedField(b,ref.allocation(),a,"shared_mode",R8NativeSidecars.enumCode("ENUM_SHARED_MODE","EXCLUSIVE"),denied);
        Table scopes=table(b,directory,"OwnerScopeRecord",invalid);Reg original=lookup(b,scopes,rt.scope(),invalid),owner=lookup(b,scopes,scope,invalid);
        equal(b,field(b,owner,"OwnerScopeRecord","actor_id"),actor,denied);nonzero(b,field(b,owner,"OwnerScopeRecord","lifetime_id"),invalid);
        Reg sourceFrame=eq(b,field(b,original,"OwnerScopeRecord","scope_kind"),code(b,"ENUM_SCOPE_KIND","FUNCTION_FRAME"));
        if(frameBoundary){
            nonzero(b,grouped,denied);constant(b,sourceFrame,1,denied);
            expectedField(b,owner,"OwnerScopeRecord","scope_kind",R8NativeSidecars.enumCode("ENUM_SCOPE_KIND","FUNCTION_FRAME"),denied);
            constant(b,eq(b,scope,rt.scope()),0,denied);
            Reg backing=lookup(b,scopes,allocationScope,invalid);equal(b,field(b,backing,"OwnerScopeRecord","actor_id"),allocationActor,invalid);equal(b,field(b,backing,"OwnerScopeRecord","lifetime_id"),ref.life(),invalid);
            if(!sourceFrameSurvives)constant(b,eq(b,allocationScope,rt.scope()),0,denied);
        }else{
            Label notStack=b.label("registered-view-not-stack");b.branchZero(eq(b,allocationKind,code(b,"ENUM_ALLOCATION_KIND","STACK")),notStack);equal(b,allocationScope,scope,denied);equal(b,allocationActor,actor,denied);b.mark(notStack);
            constant(b,and(b,sourceFrame,eq(b,allocationScope,rt.scope())),0,denied);
        }
        boolean borrowed=!"NONOWNING".equals(qualifier),move=type.linear();
        if(borrowed){
            nonzero(b,lease,denied);equal(b,source.single(),id,invalid);equal(b,lease,ref.leaseId(),denied);
            Reg access=code(b,"ENUM_LEASE_ACCESS","BORROW_READ".equals(qualifier)?"READ":"WRITE");BorrowRetirement prior=prepareBorrowReleaseLocked(b,rt,directory,id,typeIndex,access,denied,denied,invalid);
            equal(b,prior.lower(),ref.lower(),denied);equal(b,prior.upper(),ref.upper(),denied);preflightStoredLinearReference(b,rt,directory,id,typeIndex,sourceCell,denied,invalid);
            // Without the independently prepared complete group, the dependent population must be closed.
            Label aliasesReady=b.label("registered-borrow-exact-group");b.branchZero(not(b,grouped),aliasesReady);
            Table descriptors=table(b,directory,"DescriptorHeader",invalid);Reg i=b.fresh();b.literal(i,0);Label scan=b.label("registered-borrow-alias-scan"),next=b.label("registered-borrow-alias-next"),done=b.label("registered-borrow-alias-clear");
            b.mark(scan);b.branchZero(ult(b,i,descriptors.used()),done);Reg row=row(b,descriptors,i,invalid),state=field(b,row,"DescriptorHeader","state");
            b.branchZero(eq(b,field(b,row,"DescriptorHeader","value_kind"),code(b,"TYPE_KIND_CODE","reference")),next);
            b.branchZero(binary(b,"OR",eq(b,state,code(b,"ENUM_VALUE_STATE","LIVE")),eq(b,state,code(b,"ENUM_VALUE_STATE","UNKNOWN"))),next);
            Reg payload=fixedPayload(b,directory,row,"REFERENCE_PAYLOAD",invalid);b.branchZero(eq(b,field(b,payload,"ReferencePayload","lease_id"),lease),next);
            equal(b,field(b,row,"DescriptorHeader","descriptor_id"),id,denied);constant(b,state,R8NativeSidecars.enumCode("ENUM_VALUE_STATE","LIVE"),invalid);b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);b.mark(aliasesReady);
            stageAliasBacking(b,directory,ref,id,arenaDirectory(b,rt,invalid),invalid);
            Table leases=table(b,directory,l,invalid);Reg parent=b.fresh(),visited=b.fresh();b.move(parent,field(b,prior.lease(),l,"parent_lease"));b.literal(visited,0);
            Label parents=b.label("registered-borrow-parent-check"),ready=b.label("registered-borrow-parents-live");b.mark(parents);b.branchZero(parent,ready);require(b,ult(b,visited,leases.used()),invalid);Reg rowParent=lookup(b,leases,parent,invalid);
            expectedField(b,rowParent,l,"state",R8NativeSidecars.enumCode("ENUM_LEASE_STATE","ACTIVE"),denied);equal(b,field(b,rowParent,l,"allocation_id"),ref.allocationId(),invalid);equal(b,field(b,rowParent,l,"generation"),ref.generation(),invalid);
            if(!sourceFrameSurvives)constant(b,eq(b,field(b,rowParent,l,"holder_scope"),rt.scope()),0,denied);b.move(parent,field(b,rowParent,l,"parent_lease"));b.move(visited,add(b,visited,b.literal(1)));b.jump(parents);b.mark(ready);
        }else{
            Label unleased=b.label("registered-view-target-unleased"),ready=b.label("registered-view-target-authorized");b.branchZero(lease,unleased);
            Reg recipientLease=lookup(b,table(b,directory,l,invalid),lease,denied);expectedField(b,recipientLease,l,"state",R8NativeSidecars.enumCode("ENUM_LEASE_STATE","ACTIVE"),denied);
            equal(b,field(b,recipientLease,l,"allocation_id"),ref.allocationId(),invalid);equal(b,field(b,recipientLease,l,"generation"),ref.generation(),invalid);
            Reg expectedHolder=b.fresh();b.move(expectedHolder,scope);Label holderReady=b.label("registered-view-holder-exact");b.branchZero(grouped,holderReady);equal(b,lease,ref.leaseId(),denied);b.move(expectedHolder,rt.scope());b.mark(holderReady);equal(b,field(b,recipientLease,l,"holder_scope"),expectedHolder,denied);
            constant(b,field(b,recipientLease,l,"shared_scope"),0,denied);nonzero(b,sharedListContains(b,directory,field(b,ref.allocation(),a,"lease_table_ref"),lease,invalid),invalid);
            atMost(b,field(b,recipientLease,l,"lower"),ref.lower(),denied);atMost(b,ref.upper(),field(b,recipientLease,l,"upper"),denied);
            Reg access=field(b,recipientLease,l,"access");if("RW".equals(type.field("rights")))constant(b,access,R8NativeSidecars.enumCode("ENUM_LEASE_ACCESS","WRITE"),denied);
            else require(b,binary(b,"OR",eq(b,access,code(b,"ENUM_LEASE_ACCESS","READ")),eq(b,access,code(b,"ENUM_LEASE_ACCESS","WRITE"))),denied);b.jump(ready);
            b.mark(unleased);equal(b,allocationActor,actor,denied);b.mark(ready);
            if(move)stageOrdinaryViewMoveLocked(b,rt,directory,ref,id,sourceCell,denied,invalid);
        }
        return new RegisteredOrdinary(ref,id,typeIndex,actor,scope,lease,borrowed,move);
    }
    private record RegisteredProjection(Derived derived,PreparedInsertion view,Reg viewId){}
    private static RegisteredProjection prepareRegisteredOrdinary(R8WordBuilder b,Runtime rt,Reg directory,RegisteredOrdinary actual,IdentityRange identities,Label capacity,Label invalid){
        Reference ref=actual.reference();Ids ids=rangeIds(b,identities,invalid);Reg reservedView=identities.next(b,invalid),prior=field(b,ref.payload(),"ReferencePayload","logical_view_id"),view=b.fresh();b.literal(view,0);
        Label noView=b.label("registered-view-no-logical-index"),owner=b.label("registered-view-allocation-owner"),ready=b.label("registered-view-owner-ready");b.branchZero(prior,noView);
        Table views=table(b,directory,"LogicalViewRecord",invalid);String k=views.kind();Reg old=lookup(b,views,prior,invalid),ownerKind=b.fresh(),ownerId=b.fresh();
        b.branchZero(actual.lease(),owner);b.move(ownerKind,code(b,"ENUM_OWNER_KIND","LEASE"));b.move(ownerId,actual.lease());b.jump(ready);
        b.mark(owner);b.move(ownerKind,code(b,"ENUM_OWNER_KIND","OWNER_SCOPE"));b.move(ownerId,field(b,ref.allocation(),"AllocationHeader","scope_id"));b.mark(ready);
        capacity(b,views,1,capacity,invalid);NewRecord successor=record(k,"view_id",reservedView,"element_type",field(b,old,k,"element_type"),"count",field(b,old,k,"count"),"index",field(b,old,k,"index"),"stride_bytes",field(b,old,k,"stride_bytes"),
                "allocation_id",ref.allocationId(),"generation",ref.generation(),"owner_kind",ownerKind,"owner_or_lease_id",ownerId,"charge_id",field(b,views.descriptor(),"TableDescriptor","charge_id"));
        PreparedInsertion insertion=insert(b,views,"view_id",List.of(successor),invalid);b.move(view,reservedView);b.mark(noView);
        RefPlan plan=new RefPlan(ref,actual.type(),ref.offset(),ref.lower(),ref.upper(),ref.rights(),actual.actor(),actual.scope(),actual.lease(),view,ref.life(),referencePath(b,directory,ref,invalid),null);
        // Successor metadata must be reachable throughout the actual recipient scope, including after the source frame/escrow closes.
        Runtime recipient=new Runtime(rt.context(),rt.arenaDirectory(),actual.actor(),actual.scope());
        Derived derived=prepareDerived(b,recipient,directory,arenaDirectory(b,rt,invalid),plan,ids,null,capacity,invalid);return new RegisteredProjection(derived,insertion,view);
    }
    static Reg stageOrdinaryRegisteredLocked(R8WordBuilder b,Runtime rt,Reg directory,R8NativeManagedLowering.Environment env,R8NativeManagedLowering.ValueShape source,
                                             Reg actor,Reg scope,Reg lease,Reg sourceCell,IdentityRange identities,Label capacity,Label denied,Label invalid){
        RegisteredOrdinary actual=registeredOrdinary(b,rt,directory,env,source,actor,scope,lease,sourceCell,denied,invalid);
        Reg cursor=b.fresh();b.move(cursor,identities.cursor());IdentityRange shadow=new IdentityRange(cursor,identities.end());
        return prepareRegisteredOrdinary(b,rt,directory,actual,shadow,capacity,invalid).derived().ids().descriptor();
    }
    static Reg stageOrdinaryGroupedLocked(R8WordBuilder b,Runtime rt,Reg directory,R8NativeManagedLowering.Environment env,OrdinaryGroupProof group,OrdinaryGroupMember member,Label capacity,Label denied,Label invalid){
        RegisteredOrdinary actual=registeredOrdinary(b,rt,directory,env,member.source(),member.actor(),member.scope(),member.lease(),member.sourceCell(),group,member,denied,invalid);
        Reg cursor=b.fresh();b.move(cursor,member.identities().cursor());return prepareRegisteredOrdinary(b,rt,directory,actual,new IdentityRange(cursor,member.identities().end()),capacity,invalid).derived().ids().descriptor();
    }
    static Reg publishOrdinaryRegisteredLocked(R8WordBuilder b,Runtime rt,Reg directory,R8NativeManagedLowering.Environment env,R8NativeManagedLowering.ValueShape source,
                                                Reg actor,Reg scope,Reg lease,Reg sourceCell,IdentityRange identities,Label unknown){
        RegisteredOrdinary actual=registeredOrdinary(b,rt,directory,env,source,actor,scope,lease,sourceCell,unknown,unknown);
        RegisteredProjection staged=prepareRegisteredOrdinary(b,rt,directory,actual,identities,unknown,unknown);publishDerived(b,staged.derived());
        Label noView=b.label("registered-view-publish-no-logical-index");b.branchZero(staged.viewId(),noView);R8NativeMemoryTransaction.applyInsertion(b,staged.view());b.mark(noView);
        if(actual.move())commitScopedAliasMoveLocked(b,rt,directory,actual.descriptor(),actual.type(),unknown);
        if(actual.borrowed()){
            Reg holder=lookup(b,table(b,directory,"LeaseRecord",unknown),actual.lease(),unknown);setField(b,holder,"LeaseRecord","holder_scope",actual.scope());
        }
        return staged.derived().ids().descriptor();
    }
    static Reg publishOrdinaryGroupedLocked(R8WordBuilder b,Runtime rt,Reg directory,R8NativeManagedLowering.Environment env,OrdinaryGroupProof group,OrdinaryGroupMember member,Label unknown){
        RegisteredOrdinary actual=registeredOrdinary(b,rt,directory,env,member.source(),member.actor(),member.scope(),member.lease(),member.sourceCell(),group,member,unknown,unknown);
        RegisteredProjection staged=prepareRegisteredOrdinary(b,rt,directory,actual,member.identities(),unknown,unknown);publishDerived(b,staged.derived());Label noView=b.label("grouped-view-publish-no-logical-index");b.branchZero(staged.viewId(),noView);R8NativeMemoryTransaction.applyInsertion(b,staged.view());b.mark(noView);
        if(actual.move()){
            Label deferred=b.label("grouped-view-defer-retirement");if(!actual.borrowed())b.branchZero(not(b,group.enabled(b,member)),deferred);
            commitScopedAliasMoveLocked(b,rt,directory,actual.descriptor(),actual.type(),unknown);b.mark(deferred);
        }
        if(actual.borrowed()){Reg holder=lookup(b,table(b,directory,"LeaseRecord",unknown),actual.lease(),unknown);setField(b,holder,"LeaseRecord","holder_scope",actual.scope());}
        return staged.derived().ids().descriptor();
    }
    /** All target views and the unique control have now published under the same directory gate. Retire each selected old dependent once. */
    static void retireOrdinaryGroupedDependentsLocked(R8WordBuilder b,Runtime rt,Reg directory,R8NativeManagedLowering.Environment env,OrdinaryGroupProof proof,Label unknown){
        List<OrdinaryGroupMember> prior=new ArrayList<>();for(var member:proof.members){if(borrowControl(member))continue;Label done=b.label("grouped-dependent-retired");b.branchZero(proof.enabled(b,member),done);
            for(var earlier:prior){Reg duplicate=and(b,sameGroup(b,member,earlier),eq(b,member.source().single(),earlier.source().single()));b.branchZero(not(b,duplicate),done);}
            commitScopedAliasMoveLocked(b,rt,directory,member.source().single(),env.index(b,member.source().type()),unknown);b.mark(done);prior.add(member);
        }
    }
    /** Stage a runtime-variable complete external stored group independently of owner-forest discovery order. */
    static void stageNestedBorrowGroupLocked(R8WordBuilder b,Runtime rt,Reg directory,R8NativeManagedLowering.Environment env,R8NativeNestedBorrowGroup.Proof proof,Label capacity,Label denied,Label invalid){
        stageNestedBorrowGroupLocked(b,rt,directory,env,proof,false,capacity,denied,invalid);
    }
    static void stageNestedBorrowGroupLocked(R8WordBuilder b,Runtime rt,Reg directory,R8NativeManagedLowering.Environment env,R8NativeNestedBorrowGroup.Proof proof,boolean reobserved,Label capacity,Label denied,Label invalid){
        stageNestedBorrowGroupLocked(b,rt,directory,env,proof,reobserved,List.of(),capacity,denied,invalid);
    }
    /** Complete ordinary publication prefix: all selected mixed group members then independent registered projections in caller order. */
    static void stageNestedBorrowGroupLocked(R8WordBuilder b,Runtime rt,Reg directory,R8NativeManagedLowering.Environment env,R8NativeNestedBorrowGroup.Proof proof,boolean reobserved,
                                             List<OrdinaryGroupMember> trailingOrdinary,Label capacity,Label denied,Label invalid){
        if(proof==null){if(!trailingOrdinary.isEmpty())throw invalid("Actual combined ordinary metadata shadow required");return;}
        var plan=proof.plan();Reg count=b.fresh();b.move(count,plan.count());
        for(var member:trailingOrdinary)b.move(count,checkedAdd(b,count,and(b,member.active(),not(b,groupEnabled(b,member))),invalid));
        Label empty=b.label("nested-borrow-group-no-members");b.branchZero(count,empty);
        RetirementShadow shadow=prepareRetirementShadow(b,directory,plan.material().freeScratch(),capacity,invalid);Directory arenas=arenaDirectory(b,rt,invalid);Reg views=b.fresh();b.literal(views,0);
        for(boolean controls:List.of(false,true))R8NativeNestedBorrowGroup.members(b,env,directory,proof,controls,member->{
            RegisteredOrdinary actual=registeredOrdinary(b,rt,directory,env,member.value(),member.actor(),member.scope(),member.lease(),member.sourceCell(),b.literal(1),plan.frameBoundary(),plan.sourceFrameSurvives(),denied,invalid);Reference ref=actual.reference();
            Reg cellId=b.fresh();b.literal(cellId,0);Label ssa=b.label("nested-borrow-group-ssa-cleanup");b.branchZero(member.sourceCell(),ssa);b.move(cellId,field(b,member.sourceCell(),"TypedCellRecord","cell_id"));b.mark(ssa);
            R8NativeManagedLowering.guardCleanup(b,directory,actual.descriptor(),cellId,denied,invalid);stageAliasBacking(b,directory,ref,actual.descriptor(),arenas,invalid);
            Reg cursor=b.fresh();b.move(cursor,member.identities().cursor());RegisteredProjection projection=prepareRegisteredOrdinary(b,rt,directory,actual,new IdentityRange(cursor,member.identities().end()),capacity,invalid);if(reobserved)R8NativeNestedBorrowGroup.reobservePrediction(b,member,projection.derived().ids().descriptor(),invalid);else R8NativeNestedBorrowGroup.prediction(b,member,projection.derived().ids().descriptor());
            Reg pathBytes=checkedMultiply(b,referencePath(b,directory,ref,invalid).used(),R8NativeSidecars.stride("PathStepRecord"),invalid),total=checkedAdd(b,b.literal(R8NativeSidecars.stride("ReferencePayload")),pathBytes,invalid);
            Request metadata=new Request("HEAP",actual.type(),actual.type(),total,b.literal(8),8,0,false,false);Runtime recipient=new Runtime(rt.context(),rt.arenaDirectory(),actual.actor(),actual.scope());Fit fit=firstFit(b,retirementShadowTable(b,shadow),arenas,recipient,metadata,total,b.literal(8),capacity,invalid);applyInterval(b,fit,prepareInterval(b,fit,projection.derived().ids(),capacity,invalid));
            b.move(views,checkedAdd(b,views,not(b,eq(b,projection.viewId(),b.literal(0))),invalid));
        },invalid);
        for(OrdinaryGroupMember member:trailingOrdinary){
            Label inactive=b.label("nested-borrow-trailing-inactive");b.branchZero(and(b,member.active(),not(b,groupEnabled(b,member))),inactive);
            RegisteredOrdinary actual=registeredOrdinary(b,rt,directory,env,member.source(),member.actor(),member.scope(),member.lease(),member.sourceCell(),denied,invalid);Reference ref=actual.reference();
            Reg cursor=b.fresh();b.move(cursor,member.identities().cursor());var projection=prepareRegisteredOrdinary(b,rt,directory,actual,new IdentityRange(cursor,member.identities().end()),capacity,invalid);
            Reg pathBytes=checkedMultiply(b,referencePath(b,directory,ref,invalid).used(),R8NativeSidecars.stride("PathStepRecord"),invalid),total=checkedAdd(b,b.literal(R8NativeSidecars.stride("ReferencePayload")),pathBytes,invalid);
            Request metadata=new Request("HEAP",actual.type(),actual.type(),total,b.literal(8),8,0,false,false);Runtime recipient=new Runtime(rt.context(),rt.arenaDirectory(),actual.actor(),actual.scope());Fit fit=firstFit(b,retirementShadowTable(b,shadow),arenas,recipient,metadata,total,b.literal(8),capacity,invalid);applyInterval(b,fit,prepareInterval(b,fit,projection.derived().ids(),capacity,invalid));
            b.move(views,checkedAdd(b,views,not(b,eq(b,projection.viewId(),b.literal(0))),invalid));b.mark(inactive);
        }
        for(var check:List.of(Map.entry("DescriptorHeader",count),Map.entry("SliceDescriptor",checkedMultiply(b,count,2,invalid)),Map.entry("LogicalViewRecord",views))){Table table=table(b,directory,check.getKey(),invalid);atMost(b,check.getValue(),checkedSubtract(b,table.capacity(),table.used(),invalid),capacity);}b.mark(empty);
    }
    /** Recipient views publish while the original unique lease remains live; the exact holder changes only after all dependent successors. */
    static void publishNestedBorrowGroupLocked(R8WordBuilder b,Runtime rt,Reg directory,R8NativeManagedLowering.Environment env,R8NativeNestedBorrowGroup.Proof proof,OwnerGrant owner,Reg observation,Label unknown){
        if(proof==null)return;nonzero(b,observation,unknown);
        for(boolean controls:List.of(false,true))R8NativeNestedBorrowGroup.members(b,env,directory,proof,controls,member->{
            RegisteredOrdinary actual=registeredOrdinary(b,rt,directory,env,member.value(),member.actor(),member.scope(),member.lease(),member.sourceCell(),b.literal(1),proof.plan().frameBoundary(),proof.plan().sourceFrameSurvives(),unknown,unknown);RegisteredProjection projection=prepareRegisteredOrdinary(b,rt,directory,actual,member.identities(),unknown,unknown);publishDerived(b,projection.derived());Label noView=b.label("nested-group-publish-no-view");b.branchZero(projection.viewId(),noView);R8NativeMemoryTransaction.applyInsertion(b,projection.view());b.mark(noView);
            if(actual.borrowed()){commitScopedAliasMoveLocked(b,rt,directory,actual.descriptor(),actual.type(),unknown);Reg holder=lookup(b,table(b,directory,"LeaseRecord",unknown),actual.lease(),unknown);setField(b,holder,"LeaseRecord","holder_scope",actual.scope());}
            R8NativeNestedBorrowGroup.published(b,directory,member,projection.derived().ids().descriptor(),observation,owner,unknown);
        },unknown);
        R8NativeNestedBorrowGroup.members(b,env,directory,proof,false,member->{Label done=b.label("nested-group-dependent-retired");b.branchZero(R8NativeNestedBorrowGroup.needsRetirement(b,proof,member,unknown),done);commitScopedAliasMoveLocked(b,rt,directory,member.value().single(),env.index(b,member.value().type()),unknown);b.mark(done);},unknown);
    }
    private record ControlMovePlan(SharedCurrent current,Reg lease,Reg targetType){}
    /** Exact live stored carrier or SSA ownership for a linear reference boundary. */
    private static void preflightStoredLinearReference(R8WordBuilder b,Runtime rt,Reg directory,R8NativeManagedLowering.ValueShape source,Reg typeIndex,Reg sourceCell,Label denied,Label invalid){
        preflightStoredLinearReference(b,rt,directory,source.single(),typeIndex,sourceCell,denied,invalid);
    }
    private static void preflightStoredLinearReference(R8WordBuilder b,Runtime rt,Reg directory,Reg descriptorId,Reg typeIndex,Reg sourceCell,Label denied,Label invalid){
        Reg sourceCellId=b.fresh();b.literal(sourceCellId,0);Label ssa=b.label("linear-reference-move-source-ssa");b.branchZero(sourceCell,ssa);
        String c="TypedCellRecord",a="AllocationHeader";b.move(sourceCellId,field(b,sourceCell,c,"cell_id"));
        Reg actualCell=lookup(b,table(b,directory,c,invalid),sourceCellId,denied);equal(b,actualCell,sourceCell,denied);
        expectedField(b,sourceCell,c,"value_state",R8NativeSidecars.enumCode("ENUM_VALUE_STATE","VALID"),denied);equal(b,field(b,sourceCell,c,"descriptor_id"),descriptorId,denied);
        equal(b,field(b,sourceCell,c,"type_index"),typeIndex,denied);equal(b,field(b,sourceCell,c,"owner_scope"),rt.scope(),denied);
        Reg backing=lookup(b,table(b,directory,a,invalid),field(b,sourceCell,c,"allocation_id"),denied);expectedField(b,backing,a,"state",R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","LIVE"),denied);
        equal(b,field(b,backing,a,"generation"),field(b,sourceCell,c,"generation"),invalid);equal(b,field(b,backing,a,"owner_actor_id"),rt.actor(),denied);equal(b,field(b,backing,a,"scope_id"),rt.scope(),denied);
        nonzero(b,sharedListContains(b,directory,field(b,backing,a,"cell_table_ref"),sourceCellId,invalid),invalid);
        Reg from=field(b,sourceCell,c,"lower"),upper=field(b,sourceCell,c,"upper"),size=b.literal(8);atMost(b,checkedAdd(b,from,size,invalid),upper,invalid);atMost(b,upper,field(b,backing,a,"size_bytes"),invalid);
        Reg base=field(b,backing,a,"physical_base"),address=checkedAdd(b,base,from,invalid);pointer(b,base,1,invalid);checkedAdd(b,address,size,invalid);
        Reg init=lookup(b,table(b,directory,"InitMapRecord",invalid),field(b,backing,a,"init_bitmap_ref"),invalid);initialized(b,directory,new R8NativeGuardLowering.Access(address,from,size,backing,init),invalid);
        Reg stored=b.fresh();b.literal(stored,0);for(int i=0;i<8;i++){Reg octet=loadByte(b,address,i);if(i!=0)octet=binary(b,"SHL",octet,b.literal(i*8));b.move(stored,binary(b,"OR",stored,octet));}equal(b,stored,descriptorId,denied);b.mark(ssa);
        R8NativeManagedLowering.guardStoredOwner(b,directory,descriptorId,sourceCell,denied,invalid);
        R8NativeManagedLowering.guardCleanup(b,directory,descriptorId,sourceCellId,denied,invalid);
    }
    /** Separate from a nonowner view. No descriptor creation or holder change during complete preflight. */
    private static ControlMovePlan controlMovePlan(R8WordBuilder b,Runtime rt,Reg directory,R8NativeManagedLowering.Environment env,
                                                   R8NativeManagedLowering.ValueShape source,R8TypedCore.Type target,SharedTransportGrant grant,
                                                   Label denied,Label stale,Label invalid){
        return controlMovePlan(b,rt,directory,env,source,target,grant,b.literal(0),denied,stale,invalid);
    }
    private static ControlMovePlan controlMovePlan(R8WordBuilder b,Runtime rt,Reg directory,R8NativeManagedLowering.Environment env,
                                                   R8NativeManagedLowering.ValueShape source,R8TypedCore.Type target,SharedTransportGrant grant,Reg sourceCell,
                                                   Label denied,Label stale,Label invalid){
        var type=source.type();if(type.kind()!=R8TypedCore.TypeKind.REFERENCE||!"SHARED_SYNC".equals(type.field("ownership"))||!type.linear()||!type.movable()||!type.equals(target)||grant.sourceUse().initial()!=null)
            throw invalid("Unique shared lease control MOVE requires its exact original TypeId and explicit move authority");
        Reg typeIndex=env.index(b,type);equal(b,source.single(),grant.sourceDescriptor(),denied);equal(b,typeIndex,grant.sourceType(),denied);equal(b,typeIndex,grant.targetType(),denied);
        nonzero(b,grant.authorityEvidence(),denied);nonzero(b,grant.recipientActorGeneration(),denied);nonzero(b,grant.recipientLifetime(),denied);
        Reg recipient=lookup(b,table(b,directory,"OwnerScopeRecord",invalid),grant.recipientScope(),denied);
        equal(b,field(b,recipient,"OwnerScopeRecord","actor_id"),grant.recipientActor(),denied);
        equal(b,field(b,recipient,"OwnerScopeRecord","scope_kind"),grant.recipientScopeKind(),denied);
        equal(b,field(b,recipient,"OwnerScopeRecord","scope_identity"),grant.recipientScopeIdentity(),denied);equal(b,field(b,recipient,"OwnerScopeRecord","lifetime_id"),grant.recipientLifetime(),denied);
        Table identities=table(b,directory,"IdentityRecord",invalid);lookup(b,identities,grant.recipientScopeIdentity(),invalid);lookup(b,identities,grant.boundaryIdentity(),invalid);
        require(b,not(b,eq(b,rt.scope(),grant.recipientScope())),denied);
        SharedCurrent current=sharedCurrent(b,rt,directory,source.single(),typeIndex,true,grant.sourceUse(),denied,stale,invalid);Reference ref=current.ref();
        Reg lease=lookup(b,table(b,directory,"LeaseRecord",invalid),ref.leaseId(),invalid),payloadId=field(b,ref.descriptor(),"DescriptorHeader","payload_ref");
        constant(b,field(b,lease,"LeaseRecord","pin_count"),0,denied);constant(b,field(b,ref.allocation(),"AllocationHeader","pin_count"),0,denied);
        preflightStoredLinearReference(b,rt,directory,source,typeIndex,sourceCell,denied,invalid);
        // Exactly this live descriptor is the nondependent control. Inspect unresolved references as well: their ownership cannot be guessed.
        Table all=table(b,directory,"DescriptorHeader",invalid);Reg index=b.literal(0),present=b.literal(0);
        Label scan=b.label("control-move-identity-scan"),next=b.label("control-move-identity-next"),done=b.label("control-move-identity-unique");
        b.mark(scan);b.branchZero(ult(b,index,all.used()),done);Reg item=row(b,all,index,invalid),state=field(b,item,"DescriptorHeader","state"),id=field(b,item,"DescriptorHeader","descriptor_id");
        b.branchZero(eq(b,field(b,item,"DescriptorHeader","value_kind"),code(b,"TYPE_KIND_CODE","reference")),next);
        b.branchZero(binary(b,"OR",eq(b,state,code(b,"ENUM_VALUE_STATE","LIVE")),eq(b,state,code(b,"ENUM_VALUE_STATE","UNKNOWN"))),next);
        Label otherPayload=b.label("control-move-separate-payload");b.branchZero(eq(b,field(b,item,"DescriptorHeader","payload_ref"),payloadId),otherPayload);
        equal(b,id,source.single(),invalid);expectedField(b,item,"DescriptorHeader","state",R8NativeSidecars.enumCode("ENUM_VALUE_STATE","LIVE"),invalid);constant(b,present,0,invalid);b.literal(present,1);b.jump(next);
        b.mark(otherPayload);Reg payload=fixedPayload(b,directory,item,"REFERENCE_PAYLOAD",invalid);
        b.branchZero(eq(b,field(b,payload,"ReferencePayload","lease_id"),ref.leaseId()),next);
        equal(b,field(b,payload,"ReferencePayload","allocation_id"),ref.allocationId(),invalid);equal(b,field(b,payload,"ReferencePayload","generation"),ref.generation(),invalid);
        expectedField(b,item,"DescriptorHeader","state",R8NativeSidecars.enumCode("ENUM_VALUE_STATE","LIVE"),invalid);
        constant(b,sharedListContains(b,directory,field(b,current.scope(),"SharedScopeRecord","dependent_views"),id,invalid),1,invalid);
        b.jump(next);b.mark(next);b.move(index,add(b,index,b.literal(1)));b.jump(scan);b.mark(done);constant(b,present,1,invalid);
        return new ControlMovePlan(current,lease,typeIndex);
    }
    static void stageSharedControlMoveLocked(R8WordBuilder b,Runtime rt,Reg directory,R8NativeManagedLowering.Environment env,
                                            R8NativeManagedLowering.ValueShape source,R8TypedCore.Type target,SharedTransportGrant pending,
                                            R8NativeSharedTransport.FrameAdmission frame,Label denied,Label stale,Label invalid){
        for(Reg absent:List.of(pending.sourceClock(),pending.recipientClock(),pending.handoffEvent()))constant(b,absent,0,invalid);
        if(frame!=null)frame.verify(b,rt,directory,pending,denied,invalid);
        controlMovePlan(b,rt,directory,env,source,target,pending,denied,stale,invalid);
    }
    private static SharedViewTransition moveSharedControl(R8WordBuilder b,Reg directory,ControlMovePlan plan,SharedTransportGrant grant,
                                                          IdentityRange identities,Label grow,Label invalid){
        SharedCurrent current=plan.current();Reference ref=current.ref();Reg lease=plan.lease();String h="DescriptorHeader",l="LeaseRecord";
        Table descriptors=table(b,directory,h,invalid);capacity(b,descriptors,1,grow,invalid);Reg previous=field(b,ref.descriptor(),h,"descriptor_id"),successor=identities.next(b,invalid);
        require(b,ult(b,previous,successor),invalid);
        NewRecord replacement=record(h,"descriptor_id",successor,"value_kind",code(b,"TYPE_KIND_CODE","reference"),"type_registry_index",plan.targetType(),
                "state",code(b,"ENUM_VALUE_STATE","LIVE"),"owner_actor_id",grant.recipientActor(),"scope_id",grant.recipientScope(),
                "payload_ref",field(b,ref.descriptor(),h,"payload_ref"),"charge_id",field(b,descriptors.descriptor(),"TableDescriptor","charge_id"));
        PreparedInsertion insertion=insert(b,descriptors,"descriptor_id",List.of(replacement),invalid);
        // Gate-owned contiguous publication. Intermediate unresolved lease admits neither old nor new control. All dependent lists and original allocation owner remain unchanged.
        setField(b,lease,l,"state",code(b,"ENUM_LEASE_STATE","UNKNOWN"));setField(b,ref.descriptor(),h,"state",code(b,"ENUM_VALUE_STATE","MOVED"));
        setField(b,ref.payload(),"ReferencePayload","owner_actor_id",grant.recipientActor());setField(b,lease,l,"holder_scope",grant.recipientScope());
        R8NativeMemoryTransaction.applyInsertion(b,insertion);setField(b,lease,l,"state",code(b,"ENUM_LEASE_STATE","ACTIVE"));
        return new SharedViewTransition(successor,ref.leaseId(),current.id(),ref.allocationId(),ref.generation(),b.literal(0),b.literal(0),true);
    }
    static SharedViewTransition sharedSpawnControlMoveLocked(R8WordBuilder b,Runtime rt,Reg directory,R8NativeManagedLowering.Environment env,
                                                              R8NativeManagedLowering.ValueShape source,R8TypedCore.Type target,SharedTransportGrant pending,
                                                              R8NativeActorServices.StartProof start,IdentityRange range,Label grow,Label denied,Label stale,Label invalid){
        for(Reg absent:List.of(pending.sourceClock(),pending.recipientClock(),pending.handoffEvent()))constant(b,absent,0,invalid);
        start.verify(b,rt,directory,pending,invalid);return moveSharedControl(b,directory,controlMovePlan(b,rt,directory,env,source,target,pending,denied,stale,invalid),pending,range,grow,invalid);
    }
    static void stageSharedSpawnControlMoveLocked(R8WordBuilder b,Runtime rt,Reg directory,R8NativeManagedLowering.Environment env,
                                                  R8NativeManagedLowering.ValueShape source,R8TypedCore.Type target,SharedTransportGrant pending,
                                                  Reg sourceCell,Label denied,Label stale,Label invalid){
        for(Reg absent:List.of(pending.sourceClock(),pending.recipientClock(),pending.handoffEvent()))constant(b,absent,0,invalid);
        controlMovePlan(b,rt,directory,env,source,target,pending,sourceCell,denied,stale,invalid);
    }
    static SharedViewTransition sharedSpawnControlMoveLocked(R8WordBuilder b,Runtime rt,Reg directory,R8NativeManagedLowering.Environment env,
                                                            R8NativeManagedLowering.ValueShape source,R8TypedCore.Type target,SharedTransportGrant pending,
                                                            R8NativeActorServices.StartProof start,Reg sourceCell,IdentityRange range,Label grow,Label denied,Label stale,Label invalid){
        start.verify(b,rt,directory,pending,invalid);stageSharedSpawnControlMoveLocked(b,rt,directory,env,source,target,pending,sourceCell,denied,stale,invalid);
        return moveSharedControl(b,directory,controlMovePlan(b,rt,directory,env,source,target,pending,sourceCell,denied,stale,invalid),pending,range,grow,invalid);
    }
    static SharedViewTransition sharedFrameControlMoveLocked(R8WordBuilder b,Runtime rt,Reg directory,R8NativeManagedLowering.Environment env,
                                                              R8NativeManagedLowering.ValueShape source,R8TypedCore.Type target,SharedTransportGrant pending,
                                                              R8NativeSharedTransport.FrameAdmission admission,IdentityRange range,Label grow,Label denied,Label stale,Label invalid){
        for(Reg absent:List.of(pending.sourceClock(),pending.recipientClock(),pending.handoffEvent()))constant(b,absent,0,invalid);
        admission.verify(b,rt,directory,pending,denied,invalid);return moveSharedControl(b,directory,controlMovePlan(b,rt,directory,env,source,target,pending,denied,stale,invalid),pending,range,grow,invalid);
    }
    static void stageSharedScopedControlMoveLocked(R8WordBuilder b,Runtime rt,Reg directory,R8NativeManagedLowering.Environment env,
                                                  R8NativeManagedLowering.ValueShape source,R8TypedCore.Type target,SharedTransportGrant pending,
                                                  R8NativeSharedTransport.ScopeAdmission admission,Reg sourceCell,Label denied,Label stale,Label invalid){
        for(Reg absent:List.of(pending.sourceClock(),pending.recipientClock(),pending.handoffEvent()))constant(b,absent,0,invalid);
        admission.verify(b,rt,directory,pending,denied,invalid);controlMovePlan(b,rt,directory,env,source,target,pending,sourceCell,denied,stale,invalid);
    }
    static SharedViewTransition sharedScopedControlMoveLocked(R8WordBuilder b,Runtime rt,Reg directory,R8NativeManagedLowering.Environment env,
                                                              R8NativeManagedLowering.ValueShape source,R8TypedCore.Type target,SharedTransportGrant pending,
                                                              R8NativeSharedTransport.ScopeAdmission admission,Reg sourceCell,IdentityRange range,Label grow,Label denied,Label stale,Label invalid){
        for(Reg absent:List.of(pending.sourceClock(),pending.recipientClock(),pending.handoffEvent()))constant(b,absent,0,invalid);
        admission.verify(b,rt,directory,pending,denied,invalid);return moveSharedControl(b,directory,controlMovePlan(b,rt,directory,env,source,target,pending,sourceCell,denied,stale,invalid),pending,range,grow,invalid);
    }
    /** Actual provider emits checked lookup of the independently admitted tagged storage for this exact location. */
    interface TaggedRetirementAuthority {
        R8NativeTaggedAtomic.RetirementStorage storage(R8WordBuilder b,Reg locationId,Reg nativeCarrierPlan,Label denied,Label invalid);
    }
    record SharedRetirementGrant(Reg atomicGate,Reg actorGeneration,Reg sharedScopeId,Reg syncBindingId,Reg authorityEvidence,
                                 Reg quiescenceEvidence,Reg terminalClock,Reg releaseClock,Reg hbEvent,Reg observationDirectory,
                                 Reg expectedViews,Reg expectedActors,Reg expectedLocations,R8NativeRaceLowering.Region scratch,
                                 TaggedRetirementAuthority tagged){}
    record ShareRetirement(Reg descriptorId,Reg leaseId,Reg sharedScopeId,Reg allocationId,Reg generation,Reg releaseClock,Reg hbEvent,Reg atomicCount){}
    private static Reg listContains(R8WordBuilder b,Table ids,Reg sought,Label invalid){
        Reg cursor=b.fresh(),found=b.fresh(),prior=b.fresh();b.literal(cursor,0);b.literal(found,0);b.literal(prior,0);
        Label loop=b.label("shared-dependency-membership"),done=b.label("shared-dependency-membership-ready");b.mark(loop);b.branchZero(ult(b,cursor,ids.used()),done);
        Reg id=loadWord(b,row(b,ids,cursor,invalid),0);require(b,ult(b,prior,id),invalid);b.move(prior,id);
        b.move(found,binary(b,"OR",found,eq(b,id,sought)));b.move(cursor,add(b,cursor,b.literal(1)));b.jump(loop);b.mark(done);return found;
    }
    private static void retireActorClocks(R8WordBuilder b,Runtime rt,Reg directory,Table actorIds,SharedRetirementGrant grant,Label denied,Label invalid){
        nonzero(b,grant.quiescenceEvidence(),denied);nonzero(b,grant.authorityEvidence(),denied);nonzero(b,grant.releaseClock(),denied);
        clockHasActor(b,directory,grant.releaseClock(),rt.actor(),grant.actorGeneration(),denied,invalid);
        Label noActors=b.label("shared-retire-no-dependent-actors");b.branchZero(actorIds.used(),noActors);
        nonzero(b,grant.terminalClock(),denied);nonzero(b,grant.hbEvent(),denied);clockBefore(b,directory,grant.terminalClock(),grant.releaseClock(),denied,invalid);
        Reg terminal=lookup(b,table(b,directory,"ClockRecord",invalid),grant.terminalClock(),invalid);
        Table clocks=R8NativeGuardLowering.slice(b,directory,field(b,terminal,"ClockRecord","clock_entries"),"CLOCK_ENTRY",invalid);
        equal(b,clocks.used(),field(b,terminal,"ClockRecord","entry_count"),invalid);
        Reg i=b.fresh(),previous=b.fresh();b.literal(i,0);b.literal(previous,0);Label actors=b.label("shared-retire-actor-list"),ready=b.label("shared-retire-clock-list-ready");
        b.mark(actors);b.branchZero(ult(b,i,actorIds.used()),ready);Reg actor=loadWord(b,row(b,actorIds,i,invalid),0);require(b,ult(b,previous,actor),invalid);b.move(previous,actor);
        Reg j=b.fresh(),present=b.fresh();b.literal(j,0);b.literal(present,0);Label entries=b.label("shared-retire-clock-actor"),next=b.label("shared-retire-clock-next"),found=b.label("shared-retire-clock-found");
        b.mark(entries);b.branchZero(ult(b,j,clocks.used()),found);Reg entry=row(b,clocks,j,invalid);
        b.branchZero(eq(b,field(b,entry,"ClockEntryRecord","actor_id"),actor),next);constant(b,present,0,invalid);
        nonzero(b,field(b,entry,"ClockEntryRecord","actor_generation"),invalid);nonzero(b,field(b,entry,"ClockEntryRecord","tick"),denied);b.literal(present,1);
        b.mark(next);b.move(j,add(b,j,b.literal(1)));b.jump(entries);b.mark(found);nonzero(b,present,denied);b.move(i,add(b,i,b.literal(1)));b.jump(actors);
        b.mark(ready);b.mark(noActors);
    }
    private static void verifyShareDependencies(R8WordBuilder b,Reg directory,Directory arenas,Reference ref,Reg leaseId,Reg scopeId,Table views,Table actors,Table locations,
                                                 Label denied,Label invalid){
        String h="DescriptorHeader",l="LeaseRecord",a="AllocationHeader",k="AtomicLocationRecord";
        Table leases=table(b,directory,l,invalid),leaseIds=R8NativeGuardLowering.slice(b,directory,field(b,ref.allocation(),a,"lease_table_ref"),"ID_WORD",invalid),descriptors=table(b,directory,h,invalid);
        Reg i=b.fresh(),present=b.fresh();b.literal(i,0);b.literal(present,0);
        Label scan=b.label("shared-retire-lease-list"),next=b.label("shared-retire-lease-next"),ready=b.label("shared-retire-leases-ready");
        b.mark(scan);b.branchZero(ult(b,i,leaseIds.used()),ready);Reg id=loadWord(b,row(b,leaseIds,i,invalid),0),lease=lookup(b,leases,id,invalid);
        equal(b,field(b,lease,l,"allocation_id"),ref.allocationId(),invalid);equal(b,field(b,lease,l,"generation"),ref.generation(),invalid);
        constant(b,field(b,lease,l,"pin_count"),0,denied);b.branchZero(eq(b,id,leaseId),next);
        b.literal(present,1);b.move(i,add(b,i,b.literal(1)));b.jump(scan);
        b.mark(next);expectedField(b,lease,l,"state",R8NativeSidecars.enumCode("ENUM_LEASE_STATE","RELEASED"),denied);b.move(i,add(b,i,b.literal(1)));b.jump(scan);
        b.mark(ready);constant(b,present,1,invalid);
        b.literal(i,0);Label viewScan=b.label("shared-retire-view-list"),viewNext=b.label("shared-retire-view-next"),viewReady=b.label("shared-retire-views-ready");
        b.mark(viewScan);b.branchZero(ult(b,i,views.used()),viewReady);Reg viewId=loadWord(b,row(b,views,i,invalid),0),descriptor=lookup(b,descriptors,viewId,invalid),state=field(b,descriptor,h,"state");
        constant(b,eq(b,state,code(b,"ENUM_VALUE_STATE","UNKNOWN")),0,invalid);
        b.branchZero(eq(b,state,code(b,"ENUM_VALUE_STATE","LIVE")),viewNext);
        Reg payload=fixedPayload(b,directory,descriptor,"REFERENCE_PAYLOAD",invalid);
        equal(b,field(b,payload,"ReferencePayload","allocation_id"),ref.allocationId(),invalid);equal(b,field(b,payload,"ReferencePayload","generation"),ref.generation(),invalid);
        equal(b,field(b,payload,"ReferencePayload","lease_id"),leaseId,denied);
        constant(b,listContains(b,actors,field(b,descriptor,h,"owner_actor_id"),invalid),1,invalid);
        b.mark(viewNext);b.move(i,add(b,i,b.literal(1)));b.jump(viewScan);b.mark(viewReady);
        matchingReferences(b,directory,allocationOf(ref),(aliasDescriptor,aliasPayload,payloadSlice,path)->{
            Label other=b.label("shared-retire-other-reference");b.branchZero(eq(b,field(b,aliasPayload,"ReferencePayload","lease_id"),leaseId),other);
            Reg isControl=eq(b,aliasDescriptor,ref.descriptor());require(b,binary(b,"OR",isControl,listContains(b,views,field(b,aliasDescriptor,h,"descriptor_id"),invalid)),invalid);
            noCleanupForDescriptor(b,directory,aliasDescriptor,denied,invalid);preflightSliceRange(b,arenas,payloadSlice,invalid);preflightSliceRange(b,arenas,path,invalid);
            b.mark(other);
        },invalid);
        Table atomic=table(b,directory,k,invalid);b.literal(i,0);Label locationScan=b.label("shared-retire-location-closure"),locationNext=b.label("shared-retire-location-other"),locationReady=b.label("shared-retire-location-closure-ready");
        b.mark(locationScan);b.branchZero(ult(b,i,atomic.used()),locationReady);Reg row=row(b,atomic,i,invalid);
        b.branchZero(eq(b,field(b,row,k,"scope"),scopeId),locationNext);equal(b,field(b,row,k,"allocation_id"),ref.allocationId(),invalid);equal(b,field(b,row,k,"generation"),ref.generation(),invalid);
        Reg locationState=field(b,row,k,"location_state");constant(b,eq(b,locationState,code(b,"ENUM_ALLOC_STATE","UNKNOWN")),0,invalid);
        b.branchZero(eq(b,locationState,code(b,"ENUM_ALLOC_STATE","LIVE")),locationNext);
        constant(b,listContains(b,locations,field(b,row,k,"atomic_location_id"),invalid),1,invalid);
        b.mark(locationNext);b.move(i,add(b,i,b.literal(1)));b.jump(locationScan);b.mark(locationReady);
    }
    private static final int RETIREMENT_WORDS=7,RETIREMENT_STRIDE=RETIREMENT_WORDS*8;
    private record RetirementStage(Reg base,Reg count){}
    private record RawWords(Reg low,Reg high){}
    private static RawWords readRuntimeAtomic(R8WordBuilder b,Reg address,Reg bytes){
        Reg i=b.fresh(),low=b.fresh(),high=b.fresh();b.literal(i,0);b.literal(low,0);b.literal(high,0);
        Label loop=b.label("shared-retire-read-bits"),upper=b.label("shared-retire-read-high"),next=b.label("shared-retire-read-next"),done=b.label("shared-retire-read-ready");
        b.mark(loop);b.branchZero(ult(b,i,bytes),done);Reg octet=loadByte(b,add(b,address,i),0),shift=binary(b,"SHL",and(b,i,b.literal(7)),b.literal(3));
        Reg part=binary(b,"SHL",octet,shift);b.branchZero(ult(b,i,b.literal(8)),upper);b.move(low,binary(b,"OR",low,part));b.jump(next);
        b.mark(upper);b.move(high,binary(b,"OR",high,part));b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(loop);b.mark(done);return new RawWords(low,high);
    }
    /** Actual bounded protected scratch contains final witnessed values before any tagged carrier can be restored. */
    private static RetirementStage stageSharedLocations(R8WordBuilder b,Runtime rt,Reg directory,Reference ref,Reg scope,Table ids,
                                                         SharedRetirementGrant grant,Label grow,Label denied,Label hb,Label unavailable,Label invalid){
        R8NativeRaceLowering.Region scratch=grant.scratch();Objects.requireNonNull(scratch,"Actual native retirement scratch reservation required");
        Reg base=scratch.base(),used=b.fresh(),cursor=b.fresh();b.literal(used,0);b.literal(cursor,0);
        equal(b,scratch.extent(),checkedMultiply(b,scratch.capacity(),RETIREMENT_STRIDE,invalid),invalid);
        atMost(b,ids.used(),scratch.capacity(),grow);
        Label ready=b.label("shared-retire-location-stage-ready");b.branchZero(ids.used(),ready);
        pointer(b,base,8,invalid);nonzero(b,scratch.chargeId(),invalid);Reg scratchEnd=checkedAdd(b,base,scratch.extent(),invalid);
        String a="AllocationHeader",k="AtomicLocationRecord";Reg allocation=ref.allocation(),userBase=field(b,allocation,a,"physical_base"),
                userSize=field(b,allocation,a,"size_bytes"),userEnd=checkedAdd(b,userBase,userSize,invalid);
        constant(b,and(b,not(b,eq(b,userSize,b.literal(0))),and(b,ult(b,base,userEnd),ult(b,userBase,scratchEnd))),0,invalid);
        for(String name:List.of("AllocationHeader","DescriptorHeader","LeaseRecord","SharedScopeRecord","SliceDescriptor","TypedCellRecord","AtomicLocationRecord","ClockRecord")){
            Table table=table(b,directory,name,invalid);Label empty=b.label("shared-retire-stage-empty-table");b.branchZero(table.extent(),empty);
            Reg end=checkedAdd(b,table.base(),table.extent(),invalid);constant(b,and(b,ult(b,base,end),ult(b,table.base(),scratchEnd)),0,invalid);b.mark(empty);
        }
        Table locations=table(b,directory,k,invalid);Reg map=lookup(b,table(b,directory,"InitMapRecord",invalid),field(b,allocation,a,"init_bitmap_ref"),invalid);
        equal(b,field(b,map,"InitMapRecord","byte_size"),userSize,invalid);
        Reg prior=b.fresh();b.literal(prior,0);Label loop=b.label("shared-retire-location-stage"),next=b.label("shared-retire-location-stage-next"),tagged=b.label("shared-retire-tagged"),witness=b.label("shared-retire-witness");
        b.mark(loop);b.branchZero(ult(b,cursor,ids.used()),ready);Reg id=loadWord(b,row(b,ids,cursor,invalid),0);require(b,ult(b,prior,id),invalid);b.move(prior,id);
        Reg location=lookup(b,locations,id,invalid);equal(b,field(b,location,k,"scope"),scope,invalid);
        equal(b,field(b,location,k,"allocation_id"),ref.allocationId(),invalid);equal(b,field(b,location,k,"generation"),ref.generation(),invalid);
        Reg state=field(b,location,k,"location_state");b.branchZero(not(b,eq(b,state,code(b,"ENUM_ALLOC_STATE","RETIRED"))),next);
        equal(b,state,code(b,"ENUM_ALLOC_STATE","LIVE"),invalid);
        Reg lower=field(b,location,k,"lower"),upper=field(b,location,k,"upper"),bytes=checkedSubtract(b,upper,lower,invalid),width=binary(b,"SHL",bytes,b.literal(3));
        atMost(b,ref.lower(),lower,invalid);atMost(b,upper,ref.upper(),invalid);
        Reg widthValid=b.literal(0);for(long size:List.of(1L,2L,4L,8L,16L))widthValid=binary(b,"OR",widthValid,eq(b,bytes,b.literal(size)));require(b,widthValid,invalid);
        Reg address=checkedAdd(b,userBase,lower,invalid);pointer(b,address,1,invalid);
        initialized(b,directory,new R8NativeGuardLowering.Access(address,lower,bytes,allocation,map),invalid);
        Reg mode=field(b,location,k,"mode"),rawLow=b.fresh(),rawHigh=b.fresh(),event=b.fresh();
        b.branchZero(eq(b,mode,code(b,"ENUM_ATOMIC_MODE","MANAGED_GATE")),tagged);
        RawWords managed=readRuntimeAtomic(b,address,bytes);b.move(rawLow,managed.low());b.move(rawHigh,managed.high());b.move(event,field(b,location,k,"current_modification_id"));
        b.jump(witness);b.mark(tagged);equal(b,mode,code(b,"ENUM_ATOMIC_MODE","TAGGED_NATIVE"),invalid);
        if(grant.tagged()==null)b.jump(unavailable);
        else{
            var storage=grant.tagged().storage(b,id,field(b,location,k,"native_carrier_plan"),unavailable,invalid);
            equal(b,storage.carrier(),field(b,location,k,"physical_carrier"),invalid);equal(b,storage.nativeCarrierPlan(),field(b,location,k,"native_carrier_plan"),invalid);
            var actual=R8NativeTaggedAtomic.retirementValue(b,storage,width,id,field(b,location,k,"generation"),invalid);
            b.move(rawLow,actual.raw());b.literal(rawHigh,0);b.move(event,actual.event());
        }
        b.mark(witness);R8NativeAtomicWitness.verifyFinal(b,rt.context(),directory,grant.atomicGate(),grant.observationDirectory(),location,event,width,rawLow,rawHigh,grant.releaseClock(),mode,hb,invalid);
        Reg dst=add(b,base,binary(b,"MULLO",used,b.literal(RETIREMENT_STRIDE)));
        List<Reg> fields=List.of(location,address,bytes,rawLow,rawHigh,event,mode);for(int word=0;word<fields.size();word++)b.storeWord(dst,word*8,fields.get(word));
        b.move(used,add(b,used,b.literal(1)));b.mark(next);b.move(cursor,add(b,cursor,b.literal(1)));b.jump(loop);b.mark(ready);
        return new RetirementStage(base,used);
    }
    private static void commitSharedLocations(R8WordBuilder b,RetirementStage stage){
        Reg cursor=b.fresh();b.literal(cursor,0);Label loop=b.label("shared-retire-location-commit"),managed=b.label("shared-retire-managed-location"),done=b.label("shared-retire-location-committed");
        b.mark(loop);b.branchZero(ult(b,cursor,stage.count()),done);Reg row=add(b,stage.base(),binary(b,"MULLO",cursor,b.literal(RETIREMENT_STRIDE))),
                location=loadWord(b,row,0),address=loadWord(b,row,8),bytes=loadWord(b,row,16),raw=loadWord(b,row,24),event=loadWord(b,row,40),mode=loadWord(b,row,48);
        b.branchZero(eq(b,mode,code(b,"ENUM_ATOMIC_MODE","TAGGED_NATIVE")),managed);
        // The final tagged value, not potentially stale logical backing bytes, is the authoritative value after observed quiescence.
        Reg i=b.fresh();b.literal(i,0);Label restore=b.label("shared-retire-tagged-restore"),restored=b.label("shared-retire-tagged-restored");
        b.mark(restore);b.branchZero(ult(b,i,bytes),restored);Reg shift=binary(b,"SHL",i,b.literal(3));b.storeByte(add(b,address,i),0,binary(b,"LSHR",raw,shift));b.move(i,add(b,i,b.literal(1)));b.jump(restore);b.mark(restored);
        b.mark(managed);setField(b,location,"AtomicLocationRecord","current_modification_id",event);
        setField(b,location,"AtomicLocationRecord","location_state",code(b,"ENUM_ALLOC_STATE","RETIRED"));b.move(cursor,add(b,cursor,b.literal(1)));b.jump(loop);b.mark(done);
    }
    /** Actual final release after the trusted scope supervisor has closed admission and observed every dependent user. */
    static ShareRetirement sharedReleaseLocked(R8WordBuilder b,Runtime rt,Reg directory,Reg descriptorId,Reg sourceType,SharedRetirementGrant grant,
                                                IdentityRange ids,Label grow,Label token,Label busy,Label missingHb,Label unavailable,Label invalid){
        String a="AllocationHeader",l="LeaseRecord",s="SharedScopeRecord",h="DescriptorHeader";
        Reference ref=reference(b,directory,descriptorId,sourceType,token,invalid);holder(b,directory,rt,ref,token);
        Reg leaseId=ref.leaseId();nonzero(b,leaseId,token);Reg lease=lookup(b,table(b,directory,l,invalid),leaseId,token);
        expectedField(b,lease,l,"state",R8NativeSidecars.enumCode("ENUM_LEASE_STATE","ACTIVE"),token);expectedField(b,lease,l,"access",R8NativeSidecars.enumCode("ENUM_LEASE_ACCESS","SHARED_SYNC"),token);
        equal(b,field(b,lease,l,"holder_scope"),rt.scope(),token);equal(b,field(b,lease,l,"shared_scope"),grant.sharedScopeId(),token);constant(b,field(b,lease,l,"pin_count"),0,busy);
        Reg allocation=ref.allocation(),scope=lookup(b,table(b,directory,s,invalid),grant.sharedScopeId(),token);
        expectedField(b,scope,s,"quiescence",R8NativeSidecars.enumCode("ENUM_QUIESCENCE","QUIESCENT"),busy);
        equal(b,field(b,allocation,a,"shared_mode"),field(b,scope,s,"mode"),invalid);equal(b,field(b,allocation,a,"sync_binding_id"),grant.syncBindingId(),token);
        equal(b,field(b,allocation,a,"scope_id"),field(b,scope,s,"original_owner"),invalid);constant(b,field(b,allocation,a,"pin_count"),0,busy);
        Table views=R8NativeGuardLowering.slice(b,directory,field(b,scope,s,"dependent_views"),"ID_WORD",invalid),
                actors=R8NativeGuardLowering.slice(b,directory,field(b,scope,s,"dependent_actors"),"ID_WORD",invalid),
                locations=R8NativeGuardLowering.slice(b,directory,field(b,scope,s,"atomic_locations"),"ID_WORD",invalid),
                priorHb=R8NativeGuardLowering.slice(b,directory,field(b,scope,s,"hb_events"),"ID_WORD",invalid);
        equal(b,views.used(),grant.expectedViews(),busy);equal(b,actors.used(),grant.expectedActors(),busy);equal(b,locations.used(),grant.expectedLocations(),busy);
        constant(b,listContains(b,views,descriptorId,invalid),0,token);
        Directory arenas=arenaDirectory(b,rt,invalid);verifyShareDependencies(b,directory,arenas,ref,leaseId,grant.sharedScopeId(),views,actors,locations,busy,invalid);
        retireActorClocks(b,rt,directory,actors,grant,missingHb,invalid);
        RetirementStage staged=stageSharedLocations(b,rt,directory,ref,grant.sharedScopeId(),locations,grant,grow,busy,missingHb,unavailable,invalid);
        IdList hb=mergeList(b,priorHb,grant.hbEvent(),false,invalid);Reg hbSliceId=ids.next(b,invalid),intervalId=ids.next(b,invalid);
        Table slices=table(b,directory,"SliceDescriptor",invalid);capacity(b,slices,1,grow,invalid);preflightSliceRange(b,arenas,priorHb,invalid);
        // The retired shared scope retains its final happens-before evidence independently of the releasing holder.
        Runtime metadata=new Runtime(rt.context(),rt.arenaDirectory(),rt.actor(),b.literal(0));
        MetadataBacking backing=prepareMetadataBacking(b,metadata,directory,hb.bytes(),intervalId,grow,invalid);Label noHbBacking=b.label("shared-retire-empty-hb-backing");
        b.branchZero(hb.bytes(),noHbBacking);Label noPriorHb=b.label("shared-retire-no-prior-hb");b.branchZero(priorHb.extent(),noPriorHb);
        Reg dstEnd=checkedAdd(b,backing.address(),hb.bytes(),invalid),priorEnd=checkedAdd(b,priorHb.base(),priorHb.extent(),invalid);
        constant(b,and(b,ult(b,backing.address(),priorEnd),ult(b,priorHb.base(),dstEnd)),0,invalid);b.mark(noPriorHb);b.mark(noHbBacking);
        PreparedInsertion hbInsertion=insert(b,slices,"slice_id",List.of(slice(b,hbSliceId,"ID_WORD",hb.count(),backing.address(),hb.bytes(),backing.charge())),invalid);
        // Restore actual tagged values and retire every location before making original exclusive access possible.
        writeMergedList(b,hb,backing.address());commitMetadataBacking(b,backing);R8NativeMemoryTransaction.applyInsertion(b,hbInsertion);
        commitSharedLocations(b,staged);Label unresolved=b.label("shared-retire-quarantine"),done=b.label("shared-retire-published");
        matchingReferences(b,directory,allocationOf(ref),(descriptor,payload,payloadSlice,path)->{
            Label other=b.label("shared-retire-unrelated-live-reference");b.branchZero(eq(b,field(b,payload,"ReferencePayload","lease_id"),leaseId),other);
            setField(b,descriptor,h,"state",code(b,"ENUM_VALUE_STATE","CLOSED"));retireIndependentSlice(b,payloadSlice);retireIndependentSlice(b,path);b.mark(other);
        },unresolved);
        setField(b,scope,s,"hb_events",hbSliceId);retireIndependentSlice(b,priorHb);
        setField(b,lease,l,"state",code(b,"ENUM_LEASE_STATE","RELEASED"));setField(b,allocation,a,"sync_binding_id",b.literal(0));
        setField(b,allocation,a,"shared_mode",code(b,"ENUM_SHARED_MODE","EXCLUSIVE"));b.jump(done);
        b.mark(unresolved);setField(b,allocation,a,"state",code(b,"ENUM_ALLOC_STATE","UNKNOWN"));setField(b,scope,s,"quiescence",code(b,"ENUM_QUIESCENCE","UNKNOWN"));
        setField(b,lease,l,"state",code(b,"ENUM_LEASE_STATE","UNKNOWN"));b.jump(invalid);b.mark(done);
        return new ShareRetirement(descriptorId,leaseId,grant.sharedScopeId(),ref.allocationId(),ref.generation(),grant.releaseClock(),grant.hbEvent(),staged.count());
    }
    private static R8NativeManagedLowering.ValueShape recipientField(R8NativeManagedLowering.Environment env,R8NativeManagedLowering.ValueShape recipient,String name){
        var field=recipient.type().components().stream().filter(c->c.id().equals(name)).findFirst().orElseThrow(()->invalid("Exact OwnerRecipient field absent"));
        var slot=env.layouts().get(recipient.type().id()).slots().stream().filter(s->s.id().equals(name)).findFirst().orElseThrow(()->invalid("Exact OwnerRecipient layout field absent"));
        long offset=slot.offset().multiply(java.math.BigInteger.valueOf(8)).longValueExact();List<R8NativeManagedLowering.Piece> pieces=new ArrayList<>();
        for(var piece:recipient.pieces())if(!piece.path().isEmpty()&&piece.path().get(0).kind().equals("RECORD_FIELD")&&piece.path().get(0).id().equals(name))
            pieces.add(new R8NativeManagedLowering.Piece(piece.register(),Math.subtractExact(piece.bitOffset(),offset),piece.bitWidth(),piece.path().subList(1,piece.path().size())));
        return new R8NativeManagedLowering.ValueShape(env.graph().types().get(field.typeId()),pieces);
    }
    private static void ownerRecipient(R8WordBuilder b,Runtime rt,Reg directory,R8NativeManagedLowering.Environment env,
                                       R8NativeManagedLowering.ValueShape recipient,R8NativeDirectOwnerTransfer.Reservation reservation,Label denied,Label invalid){
        OwnerGrant grant=reservation.grant();
        if(!recipient.type().id().equals("r8.h.68ffb7bcb7c3015a1c9e7909d88a1c20e617c4db51e61ab3e95d4454c8f89e01"))throw invalid("Adopted nominal OwnerRecipient required");
        var run=recipientField(env,recipient,"run_id");var scope=recipientField(env,recipient,"scope_id");
        var kind=recipientField(env,recipient,"scope_kind");var generation=recipientField(env,recipient,"generation");
        var runView=R8NativeManagedLowering.immutable(b,run,env,directory,invalid);var scopeView=R8NativeManagedLowering.immutable(b,scope,env,directory,invalid);
        R8NativeManagedLowering.validateUtf8(b,runView,invalid);R8NativeManagedLowering.validateUtf8(b,scopeView,invalid);
        for(var pair:List.of(Map.entry(run.word(0,64),grant.runDescriptor()),Map.entry(run.word(8,64),grant.runLength()),
                Map.entry(scope.word(0,64),grant.scopeDescriptor()),Map.entry(scope.word(8,64),grant.scopeLength()),Map.entry(kind.single(),grant.scopeKindTag()),
                Map.entry(generation.single(),grant.recipientGeneration())))equal(b,pair.getKey(),pair.getValue(),denied);
        nonzero(b,grant.authorityEvidence(),denied);nonzero(b,grant.recipientGeneration(),denied);nonzero(b,grant.recipientActorGeneration(),denied);
        nonzero(b,grant.runLength(),denied);nonzero(b,grant.scopeLength(),denied);
        nonzero(b,grant.sourceActorGeneration(),denied);atMost(b,grant.scopeKindTag(),b.literal(3),denied);
        Table owners=table(b,directory,"OwnerScopeRecord",invalid);String o=owners.kind();Reg owner=lookup(b,owners,grant.recipientScope(),denied);
        equal(b,field(b,owner,o,"actor_id"),grant.recipientActor(),denied);equal(b,field(b,owner,o,"scope_kind"),grant.recipientScopeKind(),denied);
        equal(b,field(b,owner,o,"scope_identity"),grant.recipientScopeIdentity(),denied);equal(b,field(b,owner,o,"lifetime_id"),grant.recipientLifetime(),denied);
        nonzero(b,grant.recipientLifetime(),denied);
        Table identities=table(b,directory,"IdentityRecord",invalid);lookup(b,identities,grant.recipientScopeIdentity(),invalid);lookup(b,identities,grant.boundaryIdentity(),invalid);
        R8NativeDirectOwnerTransfer.verifyNominal(b,env,directory,reservation,runView,scopeView,denied,invalid);
        Label sameActor=b.label("owner-handoff-same-actor");b.branchZero(not(b,eq(b,grant.recipientActor(),rt.actor())),sameActor);
        nonzero(b,grant.handoffEvent(),denied);nonzero(b,grant.sourceClock(),denied);nonzero(b,grant.recipientClock(),denied);
        clockHasActor(b,directory,grant.sourceClock(),rt.actor(),grant.sourceActorGeneration(),denied,invalid);
        clockHasActor(b,directory,grant.recipientClock(),grant.recipientActor(),grant.recipientActorGeneration(),denied,invalid);
        clockBefore(b,directory,grant.sourceClock(),grant.recipientClock(),denied,invalid);b.mark(sameActor);
    }
    private static void clockHasActor(R8WordBuilder b,Reg directory,Reg clock,Reg actor,Reg generation,Label denied,Label invalid){
        Reg actual=lookup(b,table(b,directory,"ClockRecord",invalid),clock,invalid);
        Table entries=R8NativeGuardLowering.slice(b,directory,field(b,actual,"ClockRecord","clock_entries"),"CLOCK_ENTRY",invalid);
        equal(b,entries.used(),field(b,actual,"ClockRecord","entry_count"),invalid);
        Reg i=b.fresh(),found=b.fresh();b.literal(i,0);b.literal(found,0);Label scan=b.label("owner-clock-actor-scan"),next=b.label("owner-clock-next"),done=b.label("owner-clock-actor-ready");
        b.mark(scan);b.branchZero(ult(b,i,entries.used()),done);Reg row=row(b,entries,i,invalid);
        b.branchZero(and(b,eq(b,field(b,row,"ClockEntryRecord","actor_id"),actor),eq(b,field(b,row,"ClockEntryRecord","actor_generation"),generation)),next);
        nonzero(b,field(b,row,"ClockEntryRecord","tick"),denied);b.literal(found,1);b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(scan);
        b.mark(done);nonzero(b,found,denied);
    }
    private static void ownerCellHandoff(R8WordBuilder b,Reg directory,Reference ref,R8NativeManagedLowering.Environment env,Reg oldScope,Reg newScope,boolean commit,Label complex,Label invalid){
        Table ids=R8NativeGuardLowering.slice(b,directory,field(b,ref.allocation(),"AllocationHeader","cell_table_ref"),"ID_WORD",invalid),cells=table(b,directory,"TypedCellRecord",invalid),types=table(b,directory,"TypeLayoutRecord",invalid);
        String c=cells.kind();Reg i=b.fresh();b.literal(i,0);Label scan=b.label("owner-forest-cell-scan"),next=b.label("owner-forest-cell-next"),noDescriptor=b.label("owner-forest-no-live-descriptor"),done=b.label("owner-forest-cells-ready");
        b.mark(scan);b.branchZero(ult(b,i,ids.used()),done);Reg cell=lookup(b,cells,loadWord(b,row(b,ids,i,invalid),0),invalid);
        equal(b,field(b,cell,c,"allocation_id"),ref.allocationId(),invalid);equal(b,field(b,cell,c,"generation"),ref.generation(),invalid);
        Reg state=field(b,cell,c,"value_state");constant(b,eq(b,state,code(b,"ENUM_VALUE_STATE","UNKNOWN")),0,invalid);
        b.branchZero(eq(b,state,code(b,"ENUM_VALUE_STATE","VALID")),next);
        Reg descriptorId=field(b,cell,c,"descriptor_id"),typeIndex=field(b,cell,c,"type_index");
        Reg layout=lookup(b,types,typeIndex,invalid),kind=field(b,layout,"TypeLayoutRecord","kind");
        Label other=b.label("direct-owner-cell-not-raw");b.branchZero(eq(b,kind,code(b,"TYPE_KIND_CODE","raw_ptr")),other);
        // Crossing a raw value's scope needs the protected per-cell grouped unsafe-domain receipt.
        equal(b,oldScope,newScope,complex);constant(b,descriptorId,0,invalid);constant(b,field(b,cell,c,"owner_scope"),0,invalid);Reg found=b.literal(0);
        for(var declared:env.graph().types().values())if(declared.kind()==R8TypedCore.TypeKind.RAW_PTR&&env.nativeTypeIndices().containsKey(declared.id()))b.move(found,binary(b,"OR",found,eq(b,typeIndex,env.index(b,declared))));nonzero(b,found,invalid);
        Reg lower=field(b,cell,c,"lower"),upper=field(b,cell,c,"upper"),size=b.literal(8),allocation=ref.allocation();constant(b,checkedSubtract(b,upper,lower,invalid),8,invalid);atMost(b,upper,field(b,allocation,"AllocationHeader","size_bytes"),invalid);
        Reg base=field(b,allocation,"AllocationHeader","physical_base"),address=checkedAdd(b,base,lower,invalid);pointer(b,base,1,invalid);Reg init=lookup(b,table(b,directory,"InitMapRecord",invalid),field(b,allocation,"AllocationHeader","init_bitmap_ref"),invalid);initialized(b,directory,new R8NativeGuardLowering.Access(address,lower,size,allocation,init),invalid);R8NativeGuardLowering.slice(b,directory,field(b,cell,c,"path_slice"),"PATH_STEP",invalid);b.jump(next);
        b.mark(other);b.branchZero(descriptorId,noDescriptor);
        Reg immutable=binary(b,"OR",eq(b,kind,code(b,"TYPE_KIND_CODE","bytes")),eq(b,kind,code(b,"TYPE_KIND_CODE","string")));
        // Forests with contained managed owners or scoped references require the separate grouped owner-forest transition.
        require(b,immutable,complex);Reg descriptor=lookup(b,table(b,directory,"DescriptorHeader",invalid),descriptorId,invalid);
        equal(b,field(b,descriptor,"DescriptorHeader","type_registry_index"),field(b,cell,c,"type_index"),invalid);
        expectedField(b,descriptor,"DescriptorHeader","state",R8NativeSidecars.enumCode("ENUM_VALUE_STATE","LIVE"),invalid);
        constant(b,field(b,cell,c,"owner_scope"),0,invalid);
        b.mark(noDescriptor);Reg owner=field(b,cell,c,"owner_scope");b.branchZero(owner,next);equal(b,owner,oldScope,invalid);
        if(commit)setField(b,cell,c,"owner_scope",newScope);
        b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);
    }
    /** Explicit owner transfer: all known checks precede the actual start, and grouped contained custody uses that same observation. */
    static R8NativeDirectOwnerTransfer.Outcome transferOwnerLocked(R8WordBuilder b,Runtime rt,Reg directory,Reg descriptorId,Reg sourceType,
                                             R8NativeManagedLowering.Environment env,R8NativeManagedLowering.ValueShape recipient,
                                             R8NativeDirectOwnerTransfer.Reservation reservation,long sourceSite,IdentityRange range,R8NativeDirectOwnerTransfer.Begin begin,
                                             Label growth,Label denied,Label stale,Label conflict,Label complex,Label invalid){
        OwnerGrant grant=reservation.grant();
        R8NativeDirectOwnerTransfer.verify(b,rt,sourceSite,descriptorId,sourceType,reservation,complex,invalid);
        ownerRecipient(b,rt,directory,env,recipient,reservation,denied,invalid);
        Label actorReady=b.label("direct-owner-recipient-actor-ready");
        b.branchZero(eq(b,rt.actor(),grant.recipientActor()),actorReady);equal(b,grant.sourceActorGeneration(),grant.recipientActorGeneration(),denied);b.mark(actorReady);
        Reference ref=reference(b,directory,descriptorId,sourceType,stale,invalid);holder(b,directory,rt,ref,denied);
        String a="AllocationHeader",h="DescriptorHeader";Reg allocation=ref.allocation(),kind=field(b,allocation,a,"kind");
        constant(b,ref.offset(),0,denied);constant(b,ref.lower(),0,denied);constant(b,ref.leaseId(),0,denied);
        equal(b,ref.upper(),field(b,allocation,a,"size_bytes"),denied);equal(b,field(b,allocation,a,"owner_actor_id"),rt.actor(),denied);
        equal(b,field(b,allocation,a,"scope_id"),rt.scope(),denied);constant(b,field(b,allocation,a,"pin_count"),0,conflict);
        expectedField(b,allocation,a,"shared_mode",R8NativeSidecars.enumCode("ENUM_SHARED_MODE","EXCLUSIVE"),conflict);
        Reg heap=eq(b,kind,code(b,"ENUM_ALLOCATION_KIND","HEAP")),stack=eq(b,kind,code(b,"ENUM_ALLOCATION_KIND","STACK"));
        require(b,binary(b,"OR",heap,stack),complex);Label heapOrSame=b.label("owner-handoff-heap-or-same-actor");
        b.branchZero(not(b,heap),heapOrSame);equal(b,grant.recipientActor(),rt.actor(),denied);b.mark(heapOrSame);
        noLeases(b,directory,ref,conflict,invalid);noLiveAtomic(b,directory,allocationOf(ref),conflict,invalid);noCleanup(b,directory,ref,denied,invalid);
        if(grant.forest()!=null){
            List<R8NativeOwnerForest.Root> roots=List.of(new R8NativeOwnerForest.Root(descriptorId,sourceType,b.literal(1),null));
            var scope=new R8NativeDirectOwnerTransfer.ScopeAdmission(sourceSite,descriptorId,sourceType,reservation);
            var pending=R8NativeScopedForestShares.stageLocked(b,env,rt,directory,roots,grant,range,reservation.atomicGate(),reservation.sharedCells(),scope,List.of(),true,growth,denied,complex,invalid);
            var start=begin.start(complex,invalid);
            var rebound=R8NativeScopedForestShares.publishLocked(b,pending,start.observation(),invalid);
            var prepared=R8NativeOwnerForest.stageLocked(b,env,rt,directory,roots,rebound,range,true,invalid,invalid,invalid,invalid,invalid);
            equal(b,prepared.observation().owners(),pending.owners(),invalid);
            equal(b,prepared.replacements().get(0),pending.replacements().get(0),invalid);
            R8NativeOwnerForest.commitLocked(b,prepared);
            var handoff=new OwnerHandoff(descriptorId,prepared.replacements().get(0),ref.allocationId(),ref.generation(),rt.actor(),rt.scope(),grant.recipientActor(),
                    grant.recipientActorGeneration(),grant.recipientScope(),grant.recipientLifetime(),grant.handoffEvent(),prepared.observation());
            return new R8NativeDirectOwnerTransfer.Outcome(handoff,start);
        }
        ownerCellHandoff(b,directory,ref,env,rt.scope(),grant.recipientScope(),false,complex,invalid);
        Directory arenas=arenaDirectory(b,rt,invalid);Arena original=arena(b,arenas,field(b,allocation,a,"region_contract_id"),invalid);
        Reg lower=checkedSubtract(b,field(b,allocation,a,"physical_base"),original.base(),invalid),
                upper=checkedAdd(b,lower,field(b,allocation,a,"charged_extent_bytes"),invalid);atMost(b,upper,original.extent(),invalid);
        matchingReferences(b,directory,allocationOf(ref),(descriptor,payload,payloadSlice,path)->{
            noCleanupForDescriptor(b,directory,descriptor,denied,invalid);preflightSliceRange(b,arenas,payloadSlice,invalid);preflightSliceRange(b,arenas,path,invalid);
        },invalid);
        Reg viewId=field(b,ref.payload(),"ReferencePayload","logical_view_id"),view=b.fresh();b.literal(view,0);Label noView=b.label("owner-handoff-no-logical-view");
        b.branchZero(viewId,noView);b.move(view,lookup(b,table(b,directory,"LogicalViewRecord",invalid),viewId,invalid));
        expectedField(b,view,"LogicalViewRecord","owner_kind",R8NativeSidecars.enumCode("ENUM_OWNER_KIND","OWNER_SCOPE"),denied);
        equal(b,field(b,view,"LogicalViewRecord","owner_or_lease_id"),rt.scope(),denied);equal(b,field(b,view,"LogicalViewRecord","allocation_id"),ref.allocationId(),invalid);
        equal(b,field(b,view,"LogicalViewRecord","generation"),ref.generation(),invalid);b.mark(noView);
        Ids ids=rangeIds(b,range,invalid);Table path=referencePath(b,directory,ref,invalid);
        RefPlan plan=new RefPlan(ref,sourceType,ref.offset(),ref.lower(),ref.upper(),ref.rights(),grant.recipientActor(),grant.recipientScope(),b.literal(0),viewId,grant.recipientLifetime(),path,null);
        Derived prepared=prepareDerived(b,rt,directory,arenas,plan,ids,null,growth,invalid);
        var start=begin.start(complex,invalid);
        // Retire every old descriptor and its authority. All old path storage stays charged and physically retained under the gate until publication.
        Label unknown=b.label("owner-handoff-quarantine"),done=b.label("owner-handoff-published");
        matchingReferences(b,directory,allocationOf(ref),(descriptor,payload,payloadSlice,aliasPath)->{
            setField(b,descriptor,h,"state",code(b,"ENUM_VALUE_STATE","MOVED"));retireSlice(b,payloadSlice,original,lower,upper,unknown);retireSlice(b,aliasPath,original,lower,upper,unknown);
        },unknown);
        ownerCellHandoff(b,directory,ref,env,rt.scope(),grant.recipientScope(),true,unknown,unknown);
        setField(b,allocation,a,"owner_actor_id",grant.recipientActor());setField(b,allocation,a,"scope_id",grant.recipientScope());
        setField(b,allocation,a,"lifetime_id",grant.recipientLifetime());Label viewDone=b.label("owner-handoff-view-ready");b.branchZero(view,viewDone);
        setField(b,view,"LogicalViewRecord","owner_or_lease_id",grant.recipientScope());b.mark(viewDone);
        publishDerived(b,prepared);b.jump(done);b.mark(unknown);setField(b,allocation,a,"state",code(b,"ENUM_ALLOC_STATE","UNKNOWN"));
        setField(b,ref.descriptor(),h,"state",code(b,"ENUM_VALUE_STATE","UNKNOWN"));b.jump(invalid);b.mark(done);
        var handoff=new OwnerHandoff(descriptorId,ids.descriptor(),ref.allocationId(),ref.generation(),rt.actor(),rt.scope(),grant.recipientActor(),grant.recipientActorGeneration(),grant.recipientScope(),grant.recipientLifetime(),grant.handoffEvent());
        return new R8NativeDirectOwnerTransfer.Outcome(handoff,start);
    }
    private static Ids rangeIds(R8WordBuilder b,IdentityRange range,Label invalid){
        return new Ids(range.next(b,invalid),range.next(b,invalid),range.next(b,invalid),range.next(b,invalid),range.next(b,invalid),range.next(b,invalid),
                range.next(b,invalid),range.next(b,invalid),range.next(b,invalid),range.next(b,invalid),range.next(b,invalid));
    }
    /** The retained view publisher reserves the 11 arena IDs and four shared-list/location IDs. */
    static Reg reservedSharedViewDescriptor(R8WordBuilder b,IdentityRange range,Label unavailable,Label invalid){
        atMost(b,checkedAdd(b,range.cursor(),b.literal(15),invalid),range.end(),unavailable);Reg descriptor=checkedAdd(b,range.cursor(),b.literal(1),invalid);nonzero(b,descriptor,invalid);return descriptor;
    }
    static Reg reservedSharedControlDescriptor(R8WordBuilder b,IdentityRange range,Label unavailable,Label invalid){
        require(b,ult(b,range.cursor(),range.end()),unavailable);Reg descriptor=b.fresh();b.move(descriptor,range.cursor());nonzero(b,descriptor,invalid);return descriptor;
    }
    /** Forest preflight is over an actual protected allocation and its unique already-proven owner descriptor. */
    static void verifyForestOwnerLocked(R8WordBuilder b,Runtime rt,Reg directory,Reg descriptor,Reg allocation,Reg allocationId,Reg generation,
                                        Reg ownerLeaseId,Label denied,Label conflict,Label invalid){
        String a="AllocationHeader",l="LeaseRecord";equal(b,field(b,allocation,a,"allocation_id"),allocationId,invalid);equal(b,field(b,allocation,a,"generation"),generation,invalid);
        expectedField(b,allocation,a,"state",R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","LIVE"),denied);
        equal(b,field(b,allocation,a,"owner_actor_id"),rt.actor(),denied);equal(b,field(b,allocation,a,"scope_id"),rt.scope(),denied);
        Reg owner=lookup(b,table(b,directory,"OwnerScopeRecord",invalid),rt.scope(),invalid);
        equal(b,field(b,owner,"OwnerScopeRecord","actor_id"),rt.actor(),denied);equal(b,field(b,owner,"OwnerScopeRecord","lifetime_id"),field(b,allocation,a,"lifetime_id"),invalid);
        constant(b,field(b,allocation,a,"pin_count"),0,conflict);expectedField(b,allocation,a,"shared_mode",R8NativeSidecars.enumCode("ENUM_SHARED_MODE","EXCLUSIVE"),conflict);
        Table ids=R8NativeGuardLowering.slice(b,directory,field(b,allocation,a,"lease_table_ref"),"ID_WORD",invalid),leases=table(b,directory,l,invalid);
        Reg i=b.fresh(),present=b.fresh();b.literal(i,0);b.literal(present,0);Label scan=b.label("forest-owner-leases"),other=b.label("forest-owner-other-lease"),next=b.label("forest-owner-lease-next"),done=b.label("forest-owner-leases-ready");
        b.mark(scan);b.branchZero(ult(b,i,ids.used()),done);Reg id=loadWord(b,row(b,ids,i,invalid),0),lease=lookup(b,leases,id,invalid);
        equal(b,field(b,lease,l,"allocation_id"),allocationId,invalid);equal(b,field(b,lease,l,"generation"),generation,invalid);
        constant(b,field(b,lease,l,"pin_count"),0,conflict);b.branchZero(eq(b,id,ownerLeaseId),other);
        expectedField(b,lease,l,"state",R8NativeSidecars.enumCode("ENUM_LEASE_STATE","ACTIVE"),denied);b.literal(present,1);b.jump(next);
        b.mark(other);expectedField(b,lease,l,"state",R8NativeSidecars.enumCode("ENUM_LEASE_STATE","RELEASED"),conflict);
        b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);equal(b,present,not(b,eq(b,ownerLeaseId,b.literal(0))),invalid);
        noLiveAtomic(b,directory,new AllocationIdentity(allocation,allocationId,generation),conflict,invalid);noCleanup(b,directory,descriptor,allocationId,generation,denied,invalid);
    }
    static Reg forestRetiredSliceState(R8WordBuilder b,Runtime rt,Reg directory,Reg allocation,Table slice,Label invalid){
        Directory arenas=arenaDirectory(b,rt,invalid);preflightSliceRange(b,arenas,slice,invalid);
        Reg state=b.fresh();Label ordinary=b.label("forest-ordinary-backing"),done=b.label("forest-retirement-selected");b.branchZero(slice.extent(),ordinary);
        Arena metadata=arenaForCharge(b,arenas,field(b,slice.descriptor(),"SliceDescriptor","charge_id"),invalid);
        // A bootstrap STATIC metadata arena is precharged as a whole and has
        // no allocator free intervals. Replacing one cell index retires its
        // identity; its bytes remain held until the controller retires the arena.
        b.branchZero(eq(b,metadata.kind(),code(b,"ENUM_ALLOCATION_KIND","STATIC")),ordinary);constant(b,metadata.owner(),0,invalid);b.move(state,code(b,"ENUM_ALLOC_STATE","RETIRED"));b.jump(done);
        b.mark(ordinary);b.move(state,ownedSliceRetirementState(b,allocation,slice,arenas,invalid));b.mark(done);return state;
    }
    static void verifyForestAliasCleanup(R8WordBuilder b,Reg directory,Reg descriptor,Label denied,Label invalid){noCleanupForDescriptor(b,directory,descriptor,denied,invalid);}
    /** Resolve the exact live scope selected by the adopted extent Id from trusted scoped metadata. */
    private static void currentScope(R8WordBuilder b,Runtime rt,Reg directory,String extent,Label denied,Label invalid){
        byte[] name=extent.getBytes(StandardCharsets.US_ASCII);
        if(name.length==0||!extent.equals(new String(name,StandardCharsets.US_ASCII)))throw invalid("Exact ASCII scope selector required");
        Reg owner=lookup(b,table(b,directory,"OwnerScopeRecord",invalid),rt.scope(),invalid);
        equal(b,field(b,owner,"OwnerScopeRecord","actor_id"),rt.actor(),invalid);
        Reg identity=lookup(b,table(b,directory,"IdentityRecord",invalid),field(b,owner,"OwnerScopeRecord","scope_identity"),invalid);
        String k="IdentityRecord";Reg namespace=field(b,identity,k,"namespace_kind");
        Reg admitted=binary(b,"OR",eq(b,namespace,code(b,"ENUM_ID_NAMESPACE","SCOPE")),
                binary(b,"OR",eq(b,namespace,code(b,"ENUM_ID_NAMESPACE","FUNCTION")),eq(b,namespace,code(b,"ENUM_ID_NAMESPACE","OWNER_SCOPE"))));
        require(b,admitted,denied);constant(b,field(b,identity,k,"byte_count"),name.length,denied);
        Table bytes=R8NativeGuardLowering.slice(b,directory,field(b,identity,k,"exact_ascii_bytes"),"BYTE",invalid);
        constant(b,bytes.used(),name.length,invalid);
        for(int i=0;i<name.length;i++)constant(b,loadByte(b,bytes.base(),i),name[i]&255,denied);
        nonzero(b,field(b,owner,"OwnerScopeRecord","lifetime_id"),invalid);
    }
    private static void borrowConflicts(R8WordBuilder b,Reg directory,Reference reference,Table ids,boolean write,Label conflict,Label invalid){
        String k="LeaseRecord";Table leases=table(b,directory,k,invalid);
        Reg i=b.fresh(),prior=b.fresh();b.literal(i,0);b.literal(prior,0);
        Label scan=b.label("borrow-overlap-scan"),next=b.label("borrow-overlap-next"),done=b.label("borrow-overlap-clear");
        b.mark(scan);b.branchZero(ult(b,i,ids.used()),done);
        Reg id=loadWord(b,row(b,ids,i,invalid),0);require(b,ult(b,prior,id),invalid);b.move(prior,id);
        Reg lease=lookup(b,leases,id,invalid);
        equal(b,field(b,lease,k,"allocation_id"),reference.allocationId(),invalid);
        equal(b,field(b,lease,k,"generation"),reference.generation(),invalid);
        Reg lo=field(b,lease,k,"lower"),hi=field(b,lease,k,"upper"),state=field(b,lease,k,"state");
        atMost(b,lo,hi,invalid);atMost(b,hi,field(b,reference.allocation(),"AllocationHeader","size_bytes"),invalid);
        b.branchZero(not(b,eq(b,state,code(b,"ENUM_LEASE_STATE","RELEASED"))),next);
        equal(b,state,code(b,"ENUM_LEASE_STATE","ACTIVE"),invalid);
        Reg overlap=and(b,ult(b,lo,reference.upper()),and(b,ult(b,reference.lower(),hi),
                and(b,ult(b,reference.lower(),reference.upper()),ult(b,lo,hi))));
        b.branchZero(overlap,next);
        if(write)b.jump(conflict);else expectedField(b,lease,k,"access",R8NativeSidecars.enumCode("ENUM_LEASE_ACCESS","READ"),conflict);
        b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);
    }
    private static void writeIndexPath(R8WordBuilder b,Reg address,Reg index){
        String k="PathStepRecord";
        setField(b,address,k,"step_kind",code(b,"ENUM_PATH_KIND","INDEX"));
        setField(b,address,k,"value_lo",index);setField(b,address,k,"value_hi",b.literal(0));setField(b,address,k,"tag_type_index",b.literal(0));
    }
    private static Reg dynamicElementCell(R8WordBuilder b,Reg directory,R8NativeDynamicLowering.View view,Table ids,
                                          Reg index,Reg lower,Reg upper,Reg elementType,boolean protectedElement,boolean aggregateElement,Label invalid){
        String k="TypedCellRecord";Table cells=table(b,directory,k,invalid);Reg i=b.fresh(),found=b.fresh();b.literal(i,0);b.literal(found,0);
        Label scan=b.label("array-element-cell-scan"),next=b.label("array-element-cell-next"),done=b.label("array-element-cell-found");
        b.mark(scan);b.branchZero(ult(b,i,ids.used()),done);
        Reg cell=lookup(b,cells,loadWord(b,row(b,ids,i,invalid),0),invalid);
        equal(b,field(b,cell,k,"allocation_id"),view.allocationId(),invalid);equal(b,field(b,cell,k,"generation"),view.generation(),invalid);
        b.branchZero(eq(b,field(b,cell,k,"type_index"),elementType),next);
        b.branchZero(and(b,eq(b,field(b,cell,k,"lower"),lower),eq(b,field(b,cell,k,"upper"),upper)),next);
        Table path=R8NativeGuardLowering.slice(b,directory,field(b,cell,k,"path_slice"),"PATH_STEP",invalid);
        b.branchZero(eq(b,path.used(),b.literal(1)),next);Reg step=row(b,path,b.literal(0),invalid);
        b.branchZero(eq(b,field(b,step,"PathStepRecord","step_kind"),code(b,"ENUM_PATH_KIND","INDEX")),next);
        b.branchZero(eq(b,field(b,step,"PathStepRecord","value_lo"),index),next);
        constant(b,field(b,step,"PathStepRecord","value_hi"),0,invalid);constant(b,field(b,step,"PathStepRecord","tag_type_index"),0,invalid);
        Reg state=field(b,cell,k,"value_state");constant(b,eq(b,state,code(b,"ENUM_VALUE_STATE","UNKNOWN")),0,invalid);
        if(aggregateElement)b.branchZero(eq(b,state,code(b,"ENUM_VALUE_STATE","VALID")),next);
        else expectedField(b,cell,k,"value_state",R8NativeSidecars.enumCode("ENUM_VALUE_STATE","VALID"),invalid);
        expectedField(b,cell,k,"initialized",R8NativeSidecars.enumCode("ENUM_INIT_STATE","INITIALIZED"),invalid);
        if(!protectedElement){constant(b,field(b,cell,k,"descriptor_id"),0,invalid);constant(b,field(b,cell,k,"owner_scope"),0,invalid);}
        if(!aggregateElement){constant(b,field(b,cell,k,"tag_present"),0,invalid);constant(b,field(b,cell,k,"active_member"),0,invalid);}
        constant(b,found,0,invalid);b.move(found,cell);
        b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);return found;
    }
    private record ElementLeaseIds(Reg descriptor,Reg payload,Reg path,Reg lease,Reg leaseList,Reg view,
                                   Reg cell,Reg cellPath,Reg cellList,Reg interval){}
    private static LeaseTransition borrowElementOne(R8WordBuilder b,Runtime rt,Reg directory,R8NativeDynamicLowering.View view,
                                                    Reg targetType,Reg elementType,Reg index,Reg lower,Reg upper,long stride,boolean write,
                                                    ElementLeaseIds ids,Directory arenas,Table priorLeases,Table priorCells,boolean newCell,
                                                    Label grow,Label invalid){
        String a="AllocationHeader",h="DescriptorHeader",l="LeaseRecord",v="LogicalViewRecord",c="TypedCellRecord";
        Reg one=b.literal(1),zero=b.literal(0),leaseCount=checkedAdd(b,priorLeases.used(),one,invalid),leaseBytes=checkedMultiply(b,leaseCount,8,invalid);
        Reg priorLeaseBytes=checkedMultiply(b,priorLeases.used(),8,invalid);
        Reg cellCount=newCell?checkedAdd(b,priorCells.used(),one,invalid):zero,cellBytes=checkedMultiply(b,cellCount,8,invalid);
        Reg priorCellBytes=checkedMultiply(b,priorCells.used(),8,invalid);
        int payloadSize=R8NativeSidecars.stride("ReferencePayload"),pathSize=R8NativeSidecars.stride("PathStepRecord");
        Reg total=checkedAdd(b,b.literal(payloadSize+pathSize),leaseBytes,invalid);
        if(newCell)total=checkedAdd(b,checkedAdd(b,total,b.literal(pathSize),invalid),cellBytes,invalid);
        Table descriptors=table(b,directory,h,invalid),slices=table(b,directory,"SliceDescriptor",invalid),leases=table(b,directory,l,invalid),
                views=table(b,directory,v,invalid),cells=table(b,directory,c,invalid);
        capacity(b,descriptors,1,grow,invalid);capacity(b,slices,newCell?5:3,grow,invalid);capacity(b,leases,1,grow,invalid);
        capacity(b,views,1,grow,invalid);if(newCell)capacity(b,cells,1,grow,invalid);
        Request request=new Request("HEAP",targetType,elementType,total,b.literal(8),8,0,false,false);
        Fit fit=firstFit(b,directory,arenas,leaseMetadataRuntime(b,rt),request,total,b.literal(8),grow,invalid);
        Reg payload=fit.address(),path=checkedAdd(b,payload,b.literal(payloadSize),invalid),
                leaseList=checkedAdd(b,path,b.literal(pathSize),invalid),cellPath=checkedAdd(b,leaseList,leaseBytes,invalid),
                cellList=checkedAdd(b,cellPath,b.literal(pathSize),invalid),charge=fit.arena().charge();
        Reg newEnd=checkedAdd(b,payload,total,invalid);
        for(Table old:List.of(priorLeases,priorCells)){
            Label empty=b.label("array-borrow-empty-list");b.branchZero(old.extent(),empty);
            Reg end=checkedAdd(b,old.base(),old.extent(),invalid);
            constant(b,and(b,ult(b,payload,end),ult(b,old.base(),newEnd)),0,invalid);b.mark(empty);
        }
        List<NewRecord> sliceRows=new ArrayList<>();
        sliceRows.add(slice(b,ids.payload(),"REFERENCE_PAYLOAD",one,payload,b.literal(payloadSize),charge));
        sliceRows.add(slice(b,ids.path(),"PATH_STEP",one,path,b.literal(pathSize),charge));
        sliceRows.add(slice(b,ids.leaseList(),"ID_WORD",leaseCount,leaseList,leaseBytes,charge));
        if(newCell){
            sliceRows.add(slice(b,ids.cellPath(),"PATH_STEP",one,cellPath,b.literal(pathSize),charge));
            sliceRows.add(slice(b,ids.cellList(),"ID_WORD",cellCount,cellList,cellBytes,charge));
        }
        PreparedInsertion sliceInsertion=insert(b,slices,"slice_id",sliceRows,invalid);
        Reg parent=b.fresh();Label direct=b.label("array-borrow-direct-owner"),parentReady=b.label("array-borrow-parent-ready");
        b.branchZero(not(b,eq(b,view.ownerBinding(),field(b,view.descriptor(),h,"descriptor_id"))),direct);
        b.move(parent,view.ownerBinding());b.jump(parentReady);b.mark(direct);b.literal(parent,0);b.mark(parentReady);
        Reg access=code(b,"ENUM_LEASE_ACCESS",write?"WRITE":"READ");
        NewRecord lease=record(l,"lease_id",ids.lease(),"allocation_id",view.allocationId(),"generation",view.generation(),"holder_scope",rt.scope(),
                "lower",lower,"upper",upper,"access",access,"parent_lease",parent,"state",code(b,"ENUM_LEASE_STATE","ACTIVE"),"pin_count",zero,"shared_scope",zero,
                "charge_id",field(b,leases.descriptor(),"TableDescriptor","charge_id"));
        PreparedInsertion leaseInsertion=insert(b,leases,"lease_id",List.of(lease),invalid);
        NewRecord logical=record(v,"view_id",ids.view(),"element_type",elementType,"count",view.length(),"index",index,"stride_bytes",b.literal(stride),
                "allocation_id",view.allocationId(),"generation",view.generation(),"owner_kind",code(b,"ENUM_OWNER_KIND","LEASE"),
                "owner_or_lease_id",ids.lease(),"charge_id",field(b,views.descriptor(),"TableDescriptor","charge_id"));
        PreparedInsertion viewInsertion=insert(b,views,"view_id",List.of(logical),invalid);
        NewRecord descriptor=record(h,"descriptor_id",ids.descriptor(),"value_kind",code(b,"TYPE_KIND_CODE","reference"),"type_registry_index",targetType,
                "state",code(b,"ENUM_VALUE_STATE","LIVE"),"owner_actor_id",rt.actor(),"scope_id",rt.scope(),"payload_ref",ids.payload(),
                "charge_id",field(b,descriptors.descriptor(),"TableDescriptor","charge_id"));
        PreparedInsertion descriptorInsertion=insert(b,descriptors,"descriptor_id",List.of(descriptor),invalid);
        PreparedInsertion cellInsertion=null;
        if(newCell){
            NewRecord cell=record(c,"cell_id",ids.cell(),"allocation_id",view.allocationId(),"generation",view.generation(),"type_index",elementType,
                    "path_slice",ids.cellPath(),"lower",lower,"upper",upper,"value_state",code(b,"ENUM_VALUE_STATE","VALID"),
                    "initialized",code(b,"ENUM_INIT_STATE","INITIALIZED"),"active_member",zero,"tag_present",zero,"tag_type",zero,
                    "tag_lo",zero,"tag_hi",zero,"owner_scope",zero,"descriptor_id",zero,"charge_id",field(b,cells.descriptor(),"TableDescriptor","charge_id"));
            cellInsertion=insert(b,cells,"cell_id",List.of(cell),invalid);
        }
        IntervalChange interval=prepareInterval(b,fit,ids.interval(),grow,invalid);
        Arena original=arena(b,arenas,field(b,view.allocation(),a,"region_contract_id"),invalid);
        Reg originalLo=checkedSubtract(b,view.base(),original.base(),invalid),
                originalHi=checkedAdd(b,originalLo,field(b,view.allocation(),a,"charged_extent_bytes"),invalid);
        atMost(b,originalHi,original.extent(),invalid);
        Reg lifetime=field(b,view.allocation(),a,"lifetime_id");nonzero(b,lifetime,invalid);
        // One actual protected transaction publishes the view, lease, root typed cell if absent, and both indexes.
        writeIndexPath(b,path,index);copy(b,leaseList,priorLeases.base(),priorLeaseBytes);b.storeWord(add(b,leaseList,priorLeaseBytes),0,ids.lease());
        if(newCell){writeIndexPath(b,cellPath,index);copy(b,cellList,priorCells.base(),priorCellBytes);b.storeWord(add(b,cellList,priorCellBytes),0,ids.cell());}
        Map<String,Reg> payloadFields=Map.ofEntries(Map.entry("allocation_id",view.allocationId()),Map.entry("generation",view.generation()),
                Map.entry("offset",lower),Map.entry("lower_bound",lower),Map.entry("upper_bound",upper),Map.entry("logical_view_id",ids.view()),
                Map.entry("lease_id",ids.lease()),Map.entry("reference_identity",ids.path()),Map.entry("rights_mask",b.literal(write?3:1)),
                Map.entry("lifetime_id",lifetime),Map.entry("owner_actor_id",rt.actor()));
        for(var field:payloadFields.entrySet())setField(b,payload,"ReferencePayload",field.getKey(),field.getValue());
        applyInterval(b,fit,interval);R8NativeMemoryTransaction.applyInsertion(b,sliceInsertion);
        R8NativeMemoryTransaction.applyInsertion(b,leaseInsertion);R8NativeMemoryTransaction.applyInsertion(b,viewInsertion);
        if(cellInsertion!=null){R8NativeMemoryTransaction.applyInsertion(b,cellInsertion);setField(b,view.allocation(),a,"cell_table_ref",ids.cellList());retireSlice(b,priorCells,original,originalLo,originalHi,invalid);}
        setField(b,view.allocation(),a,"lease_table_ref",ids.leaseList());retireSlice(b,priorLeases,original,originalLo,originalHi,invalid);
        R8NativeMemoryTransaction.applyInsertion(b,descriptorInsertion);
        return new LeaseTransition(ids.descriptor(),ids.lease(),view.allocationId(),view.generation(),rt.scope(),lower,upper,access,false);
    }
    /** Exact borrowed dynamic element, with lazily materialized typed-cell identity even when stride is zero. */
    static LeaseTransition borrowElementLocked(R8WordBuilder b,Runtime rt,Reg directory,R8NativeDynamicLowering.View view,
                                               Reg index,Reg targetType,Reg elementType,long stride,long size,boolean write,
                                               IdentityRange range,Label grow,Label bounds,Label conflict,Label invalid){
        return borrowElementLocked(b,rt,directory,view,index,targetType,elementType,stride,size,write,false,false,range,grow,bounds,conflict,invalid);
    }
    static LeaseTransition borrowElementLocked(R8WordBuilder b,Runtime rt,Reg directory,R8NativeDynamicLowering.View view,
                                               Reg index,Reg targetType,Reg elementType,long stride,long size,boolean write,boolean protectedElement,boolean aggregateElement,
                                               IdentityRange range,Label grow,Label bounds,Label conflict,Label invalid){
        require(b,ult(b,index,view.length()),bounds);
        Reg lower=checkedMultiply(b,index,stride,invalid),upper=checkedAdd(b,lower,b.literal(size),invalid);
        atMost(b,upper,field(b,view.allocation(),"AllocationHeader","size_bytes"),invalid);
        constant(b,field(b,view.allocation(),"AllocationHeader","pin_count"),0,conflict);
        R8NativeDynamicLowering.leaseAccess(b,view,directory,lower,b.literal(size),index,checkedAdd(b,index,b.literal(1),invalid),stride,write,conflict,invalid);
        initialized(b,directory,new R8NativeGuardLowering.Access(add(b,view.base(),lower),lower,b.literal(size),view.allocation(),view.initMap()),invalid);
        Reg target=lookup(b,table(b,directory,"TypeLayoutRecord",invalid),targetType,invalid);
        expectedField(b,target,"TypeLayoutRecord","kind",R8NativeSidecars.enumCode("TYPE_KIND_CODE","reference"),invalid);
        Reg element=lookup(b,table(b,directory,"TypeLayoutRecord",invalid),elementType,invalid);
        constant(b,field(b,element,"TypeLayoutRecord","size_bytes"),size,invalid);constant(b,field(b,element,"TypeLayoutRecord","stride_bytes"),stride,invalid);
        ElementLeaseIds ids=new ElementLeaseIds(range.next(b,invalid),range.next(b,invalid),range.next(b,invalid),range.next(b,invalid),range.next(b,invalid),
                range.next(b,invalid),range.next(b,invalid),range.next(b,invalid),range.next(b,invalid),range.next(b,invalid));
        Directory arenas=arenaDirectory(b,rt,invalid);
        Table leases=R8NativeGuardLowering.slice(b,directory,field(b,view.allocation(),"AllocationHeader","lease_table_ref"),"ID_WORD",invalid),
                cells=R8NativeGuardLowering.slice(b,directory,field(b,view.allocation(),"AllocationHeader","cell_table_ref"),"ID_WORD",invalid);
        preflightSliceRange(b,arenas,leases,invalid);preflightSliceRange(b,arenas,cells,invalid);
        Reg existing=dynamicElementCell(b,directory,view,cells,index,lower,upper,elementType,protectedElement,aggregateElement,invalid),access=b.fresh();
        if(protectedElement){
            nonzero(b,existing,invalid);
            return borrowElementOne(b,rt,directory,view,targetType,elementType,index,lower,upper,stride,write,ids,arenas,leases,cells,false,grow,invalid);
        }
        Label makeCell=b.label("array-borrow-new-cell"),done=b.label("array-borrow-published");
        b.branchZero(existing,makeCell);
        LeaseTransition reuse=borrowElementOne(b,rt,directory,view,targetType,elementType,index,lower,upper,stride,write,ids,arenas,leases,cells,false,grow,invalid);
        b.move(access,reuse.access());b.jump(done);
        b.mark(makeCell);
        LeaseTransition created=borrowElementOne(b,rt,directory,view,targetType,elementType,index,lower,upper,stride,write,ids,arenas,leases,cells,true,grow,invalid);
        b.move(access,created.access());b.mark(done);
        return new LeaseTransition(ids.descriptor(),ids.lease(),view.allocationId(),view.generation(),rt.scope(),lower,upper,access,false);
    }
    /** Exact ordinary private frame loan candidate; neither the source descriptor nor backing is consumed. */
    record CallBorrowCandidate(Reference source,Reg sourceId,Reg typeIndex,Reg recipientActor,Reg recipientScope,
                               Reg rights,Reg access,Reg parent){}
    /** The actual gated actor will receive an ordinary child lease even when the parent's source was an unleased nonowner. */
    static CallBorrowCandidate preflightActorOrdinaryLoanLocked(R8WordBuilder b,Runtime rt,Reg directory,Reg sourceId,Reg typeIndex,
            Reg recipientActor,Reg recipientScope,boolean write,boolean linear,boolean moving,Label denied,Label invalid){
        Reference ref=reference(b,directory,sourceId,typeIndex,denied,invalid);holder(b,directory,rt,ref,denied);
        String a="AllocationHeader",l="LeaseRecord";Reg allocation=ref.allocation(),parent=ref.leaseId(),rights=b.literal(write?3:1),access=code(b,"ENUM_LEASE_ACCESS",write?"WRITE":"READ");
        equal(b,field(b,ref.payload(),"ReferencePayload","owner_actor_id"),rt.actor(),denied);equal(b,and(b,ref.rights(),rights),rights,denied);
        expectedField(b,allocation,a,"shared_mode",R8NativeSidecars.enumCode("ENUM_SHARED_MODE","EXCLUSIVE"),denied);constant(b,field(b,allocation,a,"pin_count"),0,denied);
        Reg kind=field(b,allocation,a,"kind");constant(b,eq(b,kind,code(b,"ENUM_ALLOCATION_KIND","EXTERN_REGION")),0,denied);
        Reg recipient=lookup(b,table(b,directory,"OwnerScopeRecord",invalid),recipientScope,invalid);
        equal(b,field(b,recipient,"OwnerScopeRecord","actor_id"),recipientActor,denied);require(b,not(b,eq(b,recipientActor,rt.actor())),denied);
        expectedField(b,recipient,"OwnerScopeRecord","scope_kind",R8NativeSidecars.enumCode("ENUM_SCOPE_KIND","FUNCTION_FRAME"),denied);nonzero(b,field(b,recipient,"OwnerScopeRecord","lifetime_id"),invalid);
        Label unleased=b.label("actor-loan-unleased-source"),ready=b.label("actor-loan-source-proven"),registered=b.label("actor-loan-registered-source");b.branchZero(parent,unleased);
        Reg prior=lookup(b,table(b,directory,l,invalid),parent,invalid);constant(b,field(b,prior,l,"shared_scope"),0,denied);constant(b,field(b,prior,l,"pin_count"),0,denied);
        atMost(b,field(b,prior,l,"lower"),ref.lower(),denied);atMost(b,ref.upper(),field(b,prior,l,"upper"),denied);
        Reg priorAccess=field(b,prior,l,"access");if(write)equal(b,priorAccess,access,denied);else require(b,binary(b,"OR",eq(b,priorAccess,access),eq(b,priorAccess,code(b,"ENUM_LEASE_ACCESS","WRITE"))),denied);b.jump(ready);
        b.mark(unleased);b.branchZero(not(b,binary(b,"OR",eq(b,kind,code(b,"ENUM_ALLOCATION_KIND","STATIC")),eq(b,kind,code(b,"ENUM_ALLOCATION_KIND","TLS")))),registered);
        equal(b,field(b,allocation,a,"owner_actor_id"),rt.actor(),denied);b.mark(registered);b.mark(ready);
        if(write)noCleanup(b,directory,ref,denied,invalid);if(linear)R8NativeManagedLowering.guardStoredOwner(b,directory,sourceId,b.literal(0),denied,invalid);
        if(moving)stageOrdinaryViewMoveLocked(b,rt,directory,ref,sourceId,b.literal(0),denied,invalid);
        Table ids=R8NativeGuardLowering.slice(b,directory,field(b,allocation,a,"lease_table_ref"),"ID_WORD",invalid);Directory arenas=arenaDirectory(b,rt,invalid);
        rawPinConflicts(b,directory,ref,ids,ref.lower(),ref.upper(),parent,rights,denied,invalid);
        actorLogicalLoanConflicts(b,directory,ref,ids,write,denied,invalid);preflightSliceRange(b,arenas,ids,invalid);ownedSliceRetirementState(b,allocation,ids,arenas,invalid);
        return new CallBorrowCandidate(ref,sourceId,typeIndex,recipientActor,recipientScope,rights,access,parent);
    }
    /** A copied stored RO reference is validated as an observation of its actual source holder. The current borrower remains the allocation runtime actor. */
    static CallBorrowCandidate preflightStoredOrdinaryReadLocked(R8WordBuilder b,Runtime rt,Reg directory,Reg sourceId,Reg typeIndex,
                                                                Reg sourceActor,Reg sourceScope,Label denied,Label invalid){
        Reference ref=reference(b,directory,sourceId,typeIndex,denied,invalid);String h="DescriptorHeader",p="ReferencePayload",a="AllocationHeader",l="LeaseRecord",o="OwnerScopeRecord";
        equal(b,field(b,ref.descriptor(),h,"owner_actor_id"),sourceActor,denied);equal(b,field(b,ref.descriptor(),h,"scope_id"),sourceScope,denied);equal(b,field(b,ref.payload(),p,"owner_actor_id"),sourceActor,denied);
        Table scopes=table(b,directory,o,invalid);Reg holder=lookup(b,scopes,sourceScope,invalid),recipient=lookup(b,scopes,rt.scope(),invalid),backing=lookup(b,scopes,field(b,ref.allocation(),a,"scope_id"),invalid);
        equal(b,field(b,holder,o,"actor_id"),sourceActor,invalid);nonzero(b,field(b,holder,o,"lifetime_id"),invalid);equal(b,field(b,recipient,o,"actor_id"),rt.actor(),invalid);
        expectedField(b,recipient,o,"scope_kind",R8NativeSidecars.enumCode("ENUM_SCOPE_KIND","FUNCTION_FRAME"),denied);nonzero(b,field(b,recipient,o,"lifetime_id"),invalid);constant(b,eq(b,sourceScope,rt.scope()),0,denied);
        equal(b,field(b,backing,o,"actor_id"),field(b,ref.allocation(),a,"owner_actor_id"),invalid);equal(b,field(b,backing,o,"lifetime_id"),ref.life(),invalid);
        constant(b,ref.rights(),1,denied);expectedField(b,ref.allocation(),a,"shared_mode",R8NativeSidecars.enumCode("ENUM_SHARED_MODE","EXCLUSIVE"),denied);constant(b,field(b,ref.allocation(),a,"pin_count"),0,denied);
        Reg kind=field(b,ref.allocation(),a,"kind"),parent=ref.leaseId();constant(b,eq(b,kind,code(b,"ENUM_ALLOCATION_KIND","EXTERN_REGION")),0,denied);
        Label unleased=b.label("nested-copy-unleased-source"),registered=b.label("nested-copy-registered-source"),ready=b.label("nested-copy-source-proven"),notTls=b.label("nested-copy-not-tls");
        b.branchZero(parent,unleased);Reg prior=lookup(b,table(b,directory,l,invalid),parent,invalid);expectedField(b,prior,l,"state",R8NativeSidecars.enumCode("ENUM_LEASE_STATE","ACTIVE"),denied);
        equal(b,field(b,prior,l,"allocation_id"),ref.allocationId(),invalid);equal(b,field(b,prior,l,"generation"),ref.generation(),invalid);equal(b,field(b,prior,l,"holder_scope"),sourceScope,denied);
        constant(b,field(b,prior,l,"shared_scope"),0,denied);constant(b,field(b,prior,l,"pin_count"),0,denied);atMost(b,field(b,prior,l,"lower"),ref.lower(),denied);atMost(b,ref.upper(),field(b,prior,l,"upper"),denied);
        Reg priorAccess=field(b,prior,l,"access");require(b,binary(b,"OR",eq(b,priorAccess,code(b,"ENUM_LEASE_ACCESS","READ")),eq(b,priorAccess,code(b,"ENUM_LEASE_ACCESS","WRITE"))),denied);b.jump(ready);
        b.mark(unleased);b.branchZero(not(b,binary(b,"OR",eq(b,kind,code(b,"ENUM_ALLOCATION_KIND","STATIC")),eq(b,kind,code(b,"ENUM_ALLOCATION_KIND","TLS")))),registered);
        equal(b,field(b,ref.allocation(),a,"owner_actor_id"),sourceActor,denied);b.mark(registered);b.mark(ready);
        b.branchZero(eq(b,kind,code(b,"ENUM_ALLOCATION_KIND","TLS")),notTls);var current=R8NativeActorLowering.currentIdentity(b,rt.context(),invalid);
        equal(b,field(b,ref.allocation(),a,"scope_id"),current.workerScope(),denied);equal(b,ref.life(),current.workerLifetime(),denied);b.mark(notTls);
        Table ids=R8NativeGuardLowering.slice(b,directory,field(b,ref.allocation(),a,"lease_table_ref"),"ID_WORD",invalid);Directory arenas=arenaDirectory(b,rt,invalid);
        Label noParent=b.label("nested-copy-no-source-lease");b.branchZero(parent,noParent);nonzero(b,sharedListContains(b,directory,field(b,ref.allocation(),a,"lease_table_ref"),parent,invalid),invalid);b.mark(noParent);
        rawPinConflicts(b,directory,ref,ids,ref.lower(),ref.upper(),parent,b.literal(1),denied,invalid);
        actorLogicalLoanConflicts(b,directory,ref,ids,false,denied,invalid);preflightSliceRange(b,arenas,ids,invalid);ownedSliceRetirementState(b,ref.allocation(),ids,arenas,invalid);
        return new CallBorrowCandidate(ref,sourceId,typeIndex,rt.actor(),rt.scope(),b.literal(1),code(b,"ENUM_LEASE_ACCESS","READ"),parent);
    }
    private static void actorLogicalLoanConflicts(R8WordBuilder b,Reg directory,Reference ref,Table ids,boolean write,Label denied,Label invalid){
        Label done=b.label("actor-logical-loans-clear"),scan=b.label("actor-logical-loans-scan"),next=b.label("actor-logical-loans-next");
        b.branchZero(eq(b,ref.lower(),ref.upper()),done);String v="LogicalViewRecord",l="LeaseRecord";
        Table views=table(b,directory,v,invalid),leases=table(b,directory,l,invalid);Reg selected=field(b,ref.payload(),"ReferencePayload","logical_view_id");
        Reg sourceType=b.fresh(),sourceCount=b.fresh(),sourceIndex=b.fresh(),hasView=b.fresh();for(Reg value:List.of(sourceType,sourceCount,sourceIndex,hasView))b.literal(value,0);
        Label sourceReady=b.label("actor-logical-loan-source-ready");b.branchZero(selected,sourceReady);
        Reg original=lookup(b,views,selected,invalid);equal(b,field(b,original,v,"allocation_id"),ref.allocationId(),invalid);equal(b,field(b,original,v,"generation"),ref.generation(),invalid);
        b.branchZero(eq(b,field(b,original,v,"stride_bytes"),b.literal(0)),done);b.move(sourceType,field(b,original,v,"element_type"));b.move(sourceCount,field(b,original,v,"count"));b.move(sourceIndex,field(b,original,v,"index"));
        require(b,ult(b,sourceIndex,sourceCount),denied);b.literal(hasView,1);b.mark(sourceReady);
        Reg i=b.fresh();b.literal(i,0);b.mark(scan);b.branchZero(ult(b,i,ids.used()),done);
        Reg id=loadWord(b,row(b,ids,i,invalid),0),lease=lookup(b,leases,id,invalid);equal(b,field(b,lease,l,"allocation_id"),ref.allocationId(),invalid);equal(b,field(b,lease,l,"generation"),ref.generation(),invalid);
        b.branchZero(not(b,eq(b,field(b,lease,l,"state"),code(b,"ENUM_LEASE_STATE","RELEASED"))),next);expectedField(b,lease,l,"state",R8NativeSidecars.enumCode("ENUM_LEASE_STATE","ACTIVE"),invalid);
        b.branchZero(not(b,R8NativeOrdinaryStorageView.ancestor(b,directory,ref,id,invalid)),next);
        if(!write)b.branchZero(not(b,eq(b,field(b,lease,l,"access"),code(b,"ENUM_LEASE_ACCESS","READ"))),next);
        // A conflicting whole-array lease or an unclassified zero-byte lease cannot be treated as disjoint.
        b.branchZero(hasView,denied);Reg j=b.fresh(),found=b.fresh();b.literal(j,0);b.literal(found,0);
        Label viewScan=b.label("actor-logical-loan-view-scan"),viewNext=b.label("actor-logical-loan-other-view"),viewDone=b.label("actor-logical-loan-view-done");
        b.mark(viewScan);b.branchZero(ult(b,j,views.used()),viewDone);Reg row=row(b,views,j,invalid);
        b.branchZero(and(b,eq(b,field(b,row,v,"owner_kind"),code(b,"ENUM_OWNER_KIND","LEASE")),eq(b,field(b,row,v,"owner_or_lease_id"),id)),viewNext);
        equal(b,field(b,row,v,"allocation_id"),ref.allocationId(),invalid);equal(b,field(b,row,v,"generation"),ref.generation(),invalid);constant(b,field(b,row,v,"stride_bytes"),0,denied);
        equal(b,field(b,row,v,"element_type"),sourceType,denied);equal(b,field(b,row,v,"count"),sourceCount,denied);require(b,ult(b,field(b,row,v,"index"),sourceCount),invalid);
        constant(b,eq(b,field(b,row,v,"index"),sourceIndex),0,denied);b.literal(found,1);
        b.mark(viewNext);b.move(j,add(b,j,b.literal(1)));b.jump(viewScan);b.mark(viewDone);nonzero(b,found,denied);
        b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);
    }
    static CallBorrowCandidate preflightCallBorrowLocked(R8WordBuilder b,Runtime rt,Reg directory,Reg sourceId,Reg typeIndex,
                                                         Reg recipientScope,boolean write,boolean linear,Label denied,Label invalid){
        Reference ref=reference(b,directory,sourceId,typeIndex,denied,invalid);holder(b,directory,rt,ref,denied);
        String a="AllocationHeader",l="LeaseRecord";Reg allocation=ref.allocation(),rights=b.literal(write?3:1),parent=ref.leaseId();
        equal(b,and(b,ref.rights(),rights),rights,denied);
        expectedField(b,allocation,a,"shared_mode",R8NativeSidecars.enumCode("ENUM_SHARED_MODE","EXCLUSIVE"),denied);
        constant(b,field(b,allocation,a,"pin_count"),0,denied);
        Reg kind=field(b,allocation,a,"kind");
        require(b,not(b,eq(b,kind,code(b,"ENUM_ALLOCATION_KIND","EXTERN_REGION"))),denied);
        Reg recipient=lookup(b,table(b,directory,"OwnerScopeRecord",invalid),recipientScope,invalid);
        equal(b,field(b,recipient,"OwnerScopeRecord","actor_id"),rt.actor(),denied);
        expectedField(b,recipient,"OwnerScopeRecord","scope_kind",R8NativeSidecars.enumCode("ENUM_SCOPE_KIND","FUNCTION_FRAME"),denied);
        nonzero(b,field(b,recipient,"OwnerScopeRecord","lifetime_id"),invalid);
        require(b,not(b,eq(b,recipientScope,rt.scope())),denied);
        Label leased=b.label("call-borrow-source-lease"),leaseReady=b.label("call-borrow-source-ready");
        b.branchZero(eq(b,parent,b.literal(0)),leased);
        equal(b,field(b,allocation,a,"owner_actor_id"),rt.actor(),denied);b.jump(leaseReady);
        b.mark(leased);Reg actual=lookup(b,table(b,directory,l,invalid),parent,invalid);
        constant(b,field(b,actual,l,"shared_scope"),0,denied);constant(b,field(b,actual,l,"pin_count"),0,denied);
        atMost(b,field(b,actual,l,"lower"),ref.lower(),denied);atMost(b,ref.upper(),field(b,actual,l,"upper"),denied);
        Reg access=field(b,actual,l,"access");
        if(write)equal(b,access,code(b,"ENUM_LEASE_ACCESS","WRITE"),denied);
        else require(b,binary(b,"OR",eq(b,access,code(b,"ENUM_LEASE_ACCESS","READ")),eq(b,access,code(b,"ENUM_LEASE_ACCESS","WRITE"))),denied);
        b.mark(leaseReady);
        if(write)noCleanup(b,directory,ref,denied,invalid);
        if(linear)R8NativeManagedLowering.guardStoredOwner(b,directory,sourceId,b.literal(0),denied,invalid);
        Directory arenas=arenaDirectory(b,rt,invalid);Table prior=R8NativeGuardLowering.slice(b,directory,field(b,allocation,a,"lease_table_ref"),"ID_WORD",invalid);
        rawPinConflicts(b,directory,ref,prior,ref.lower(),ref.upper(),parent,rights,denied,invalid);
        preflightSliceRange(b,arenas,prior,invalid);ownedSliceRetirementState(b,allocation,prior,arenas,invalid);
        return new CallBorrowCandidate(ref,sourceId,typeIndex,rt.actor(),recipientScope,rights,code(b,"ENUM_LEASE_ACCESS",write?"WRITE":"READ"),parent);
    }
    static CallBorrowCandidate preflightCallCopyLocked(R8WordBuilder b,Runtime rt,Reg directory,Reg sourceId,Reg typeIndex,Reg recipientScope,Label denied,Label invalid){
        Reference ref=reference(b,directory,sourceId,typeIndex,denied,invalid);holder(b,directory,rt,ref,denied);String a="AllocationHeader",l="LeaseRecord";
        Reg rights=ref.rights(),parent=ref.leaseId(),access=b.fresh();b.literal(access,0);
        require(b,binary(b,"OR",eq(b,rights,b.literal(1)),eq(b,rights,b.literal(3))),denied);
        expectedField(b,ref.allocation(),a,"shared_mode",R8NativeSidecars.enumCode("ENUM_SHARED_MODE","EXCLUSIVE"),denied);
        require(b,not(b,eq(b,field(b,ref.allocation(),a,"kind"),code(b,"ENUM_ALLOCATION_KIND","EXTERN_REGION"))),denied);
        Reg owner=lookup(b,table(b,directory,"OwnerScopeRecord",invalid),recipientScope,invalid);
        equal(b,field(b,owner,"OwnerScopeRecord","actor_id"),rt.actor(),denied);expectedField(b,owner,"OwnerScopeRecord","scope_kind",R8NativeSidecars.enumCode("ENUM_SCOPE_KIND","FUNCTION_FRAME"),denied);
        require(b,not(b,eq(b,recipientScope,rt.scope())),denied);nonzero(b,field(b,owner,"OwnerScopeRecord","lifetime_id"),invalid);
        Label unleased=b.label("private-copy-unleased-view"),read=b.label("private-copy-read-lease"),check=b.label("private-copy-child-conflicts");
        b.branchZero(parent,unleased);
        Reg source=lookup(b,table(b,directory,l,invalid),parent,invalid);constant(b,field(b,source,l,"shared_scope"),0,denied);
        constant(b,field(b,source,l,"pin_count"),0,denied);constant(b,field(b,ref.allocation(),a,"pin_count"),0,denied);
        atMost(b,field(b,source,l,"lower"),ref.lower(),denied);atMost(b,ref.upper(),field(b,source,l,"upper"),denied);
        b.branchZero(eq(b,rights,b.literal(3)),read);expectedField(b,source,l,"access",R8NativeSidecars.enumCode("ENUM_LEASE_ACCESS","WRITE"),denied);
        noCleanup(b,directory,ref,denied,invalid);b.move(access,code(b,"ENUM_LEASE_ACCESS","WRITE"));b.jump(check);b.mark(read);
        Reg priorAccess=field(b,source,l,"access");require(b,binary(b,"OR",eq(b,priorAccess,code(b,"ENUM_LEASE_ACCESS","READ")),eq(b,priorAccess,code(b,"ENUM_LEASE_ACCESS","WRITE"))),denied);
        b.move(access,code(b,"ENUM_LEASE_ACCESS","READ"));b.mark(check);
        Directory arenas=arenaDirectory(b,rt,invalid);Table prior=R8NativeGuardLowering.slice(b,directory,field(b,ref.allocation(),a,"lease_table_ref"),"ID_WORD",invalid);
        rawPinConflicts(b,directory,ref,prior,ref.lower(),ref.upper(),parent,rights,denied,invalid);
        preflightSliceRange(b,arenas,prior,invalid);ownedSliceRetirementState(b,ref.allocation(),prior,arenas,invalid);b.mark(unleased);
        return new CallBorrowCandidate(ref,sourceId,typeIndex,rt.actor(),recipientScope,rights,access,parent);
    }
    static void preflightCallBorrowCapacity(R8WordBuilder b,Reg directory,Reg active,Reg loanCount,Label growth,Label invalid){
        Table leases=table(b,directory,"LeaseRecord",invalid),descriptors=table(b,directory,"DescriptorHeader",invalid),slices=table(b,directory,"SliceDescriptor",invalid);
        atMost(b,checkedAdd(b,leases.used(),loanCount,invalid),leases.capacity(),growth);
        atMost(b,checkedAdd(b,descriptors.used(),active,invalid),descriptors.capacity(),growth);
        Reg needed=checkedAdd(b,checkedMultiply(b,active,2,invalid),loanCount,invalid);
        atMost(b,checkedAdd(b,slices.used(),needed,invalid),slices.capacity(),growth);
    }
    record CopyViewPrepared(CallBorrowCandidate candidate,Derived derived){}
    static CopyViewPrepared prepareCallCopyViewLocked(R8WordBuilder b,Runtime rt,Reg directory,CallBorrowCandidate candidate,IdentityRange identities,Label growth,Label invalid){
        Reference ref=candidate.source();constant(b,ref.leaseId(),0,invalid);
        RefPlan plan=new RefPlan(ref,candidate.typeIndex(),ref.offset(),ref.lower(),ref.upper(),candidate.rights(),candidate.recipientActor(),
                candidate.recipientScope(),b.literal(0),field(b,ref.payload(),"ReferencePayload","logical_view_id"),ref.life(),referencePath(b,directory,ref,invalid),null);
        Runtime recipient=new Runtime(rt.context(),rt.arenaDirectory(),candidate.recipientActor(),candidate.recipientScope());
        Derived next=prepareDerived(b,recipient,directory,arenaDirectory(b,rt,invalid),plan,rangeIds(b,identities,invalid),null,growth,invalid);
        return new CopyViewPrepared(candidate,next);
    }
    static LeaseTransition commitCallCopyViewLocked(R8WordBuilder b,CopyViewPrepared prepared){
        Reference ref=prepared.candidate().source();publishDerived(b,prepared.derived());
        return new LeaseTransition(prepared.derived().ids().descriptor(),b.literal(0),ref.allocationId(),ref.generation(),prepared.candidate().recipientScope(),ref.lower(),ref.upper(),b.literal(0),false);
    }
    record CallBorrowPrepared(CallBorrowCandidate candidate,Derived derived,PreparedInsertion leaseInsertion,Table prior,Reg priorBytes,
                              Reg priorState,Reg leaseId,Reg listId,PreparedInsertion logicalInsertion,Reg logicalView){
        Reg descriptorId(){return derived.ids().descriptor();}
        Reg metadataAddress(){return derived.fit().address();}
        Reg metadataCharge(){return derived.fit().arena().charge();}
    }
    /** Same directory gate; a preceding independent loan may have updated the allocation's current lease list. */
    static CallBorrowPrepared prepareCallBorrowLocked(R8WordBuilder b,Runtime rt,Reg directory,CallBorrowCandidate candidate,
                                                       IdentityRange identities,Label growth,Label invalid){
        return prepareCallBorrowLocked(b,rt,directory,candidate,identities,false,growth,invalid);
    }
    static CallBorrowPrepared prepareActorCallBorrowLocked(R8WordBuilder b,Runtime rt,Reg directory,CallBorrowCandidate candidate,
                                                            IdentityRange identities,Label growth,Label invalid){
        return prepareCallBorrowLocked(b,rt,directory,candidate,identities,true,growth,invalid);
    }
    private static CallBorrowPrepared prepareCallBorrowLocked(R8WordBuilder b,Runtime rt,Reg directory,CallBorrowCandidate candidate,
                                                               IdentityRange identities,boolean actor,Label growth,Label invalid){
        Reference ref=candidate.source();Reg allocation=ref.allocation(),leaseId,listId;String a="AllocationHeader";
        Ids ids=rangeIds(b,identities,invalid);leaseId=ids.init();listId=ids.cells();
        Directory arenas=arenaDirectory(b,rt,invalid);Table prior=R8NativeGuardLowering.slice(b,directory,field(b,allocation,a,"lease_table_ref"),"ID_WORD",invalid);
        Reg priorState=ownedSliceRetirementState(b,allocation,prior,arenas,invalid);Reg priorBytes=checkedMultiply(b,prior.used(),8,invalid);
        Reg count=checkedAdd(b,prior.used(),b.literal(1),invalid),listBytes=checkedMultiply(b,count,8,invalid),zero=b.literal(0);
        Table leases=table(b,directory,"LeaseRecord",invalid);capacity(b,leases,1,growth,invalid);
        NewRecord loan=record("LeaseRecord","lease_id",leaseId,"allocation_id",ref.allocationId(),"generation",ref.generation(),
                "holder_scope",candidate.recipientScope(),"lower",ref.lower(),"upper",ref.upper(),"access",candidate.access(),"parent_lease",candidate.parent(),
                "state",code(b,"ENUM_LEASE_STATE","ACTIVE"),"pin_count",zero,"shared_scope",zero,
                "charge_id",field(b,leases.descriptor(),"TableDescriptor","charge_id"));
        PreparedInsertion insertion=insert(b,leases,"lease_id",List.of(loan),invalid);
        Table path=referencePath(b,directory,ref,invalid);
        Reg priorView=field(b,ref.payload(),"ReferencePayload","logical_view_id"),view=priorView,logicalView=b.literal(0);PreparedInsertion logicalInsertion=null;
        if(actor){
            view=b.fresh();b.literal(view,0);Label absent=b.label("actor-loan-no-logical-view");b.branchZero(priorView,absent);
            Table views=table(b,directory,"LogicalViewRecord",invalid);String v=views.kind();Reg original=lookup(b,views,priorView,invalid),identity=identities.next(b,invalid);
            equal(b,field(b,original,v,"allocation_id"),ref.allocationId(),invalid);equal(b,field(b,original,v,"generation"),ref.generation(),invalid);
            atMost(b,field(b,original,v,"index"),field(b,original,v,"count"),invalid);
            NewRecord successor=record(v,"view_id",identity,"element_type",field(b,original,v,"element_type"),"count",field(b,original,v,"count"),"index",field(b,original,v,"index"),
                    "stride_bytes",field(b,original,v,"stride_bytes"),"allocation_id",ref.allocationId(),"generation",ref.generation(),"owner_kind",code(b,"ENUM_OWNER_KIND","LEASE"),
                    "owner_or_lease_id",leaseId,"charge_id",field(b,views.descriptor(),"TableDescriptor","charge_id"));
            capacity(b,views,1,growth,invalid);logicalInsertion=insert(b,views,"view_id",List.of(successor),invalid);b.move(view,identity);b.move(logicalView,identity);b.mark(absent);
        }
        RefPlan plan=new RefPlan(ref,candidate.typeIndex(),ref.offset(),ref.lower(),ref.upper(),candidate.rights(),candidate.recipientActor(),candidate.recipientScope(),
                leaseId,view,ref.life(),path,null);
        Derived derived=prepareDerived(b,leaseMetadataRuntime(b,rt),directory,arenas,plan,ids,new ExtraSlice(listId,"ID_WORD",count,listBytes),growth,invalid);
        Label empty=b.label("call-borrow-empty-prior-list");b.branchZero(priorBytes,empty);
        Reg priorEnd=checkedAdd(b,prior.base(),priorBytes,invalid),newEnd=checkedAdd(b,derived.extraBase(),listBytes,invalid);
        constant(b,and(b,ult(b,prior.base(),newEnd),ult(b,derived.extraBase(),priorEnd)),0,invalid);b.mark(empty);
        // Identity reservations are monotone; the new lease ID appends to the existing sorted list.
        return new CallBorrowPrepared(candidate,derived,insertion,prior,priorBytes,priorState,leaseId,listId,logicalInsertion,logicalView);
    }
    static LeaseTransition commitCallBorrowLocked(R8WordBuilder b,CallBorrowPrepared prepared){
        Reference ref=prepared.candidate().source();Derived derived=prepared.derived();
        copy(b,derived.extraBase(),prepared.prior().base(),prepared.priorBytes());b.storeWord(add(b,derived.extraBase(),prepared.priorBytes()),0,prepared.leaseId());
        if(prepared.logicalInsertion()!=null){Label noView=b.label("actor-loan-no-published-logical-view");b.branchZero(prepared.logicalView(),noView);R8NativeMemoryTransaction.applyInsertion(b,prepared.logicalInsertion());b.mark(noView);}
        publishDerived(b,derived);R8NativeMemoryTransaction.applyInsertion(b,prepared.leaseInsertion());
        setField(b,ref.allocation(),"AllocationHeader","lease_table_ref",prepared.listId());setField(b,prepared.prior().descriptor(),"SliceDescriptor","state",prepared.priorState());
        return new LeaseTransition(derived.ids().descriptor(),prepared.leaseId(),ref.allocationId(),ref.generation(),prepared.candidate().recipientScope(),
                ref.lower(),ref.upper(),prepared.candidate().access(),false);
    }
    /** Returned ordinary lease scope rebind: existing restricted lease survives only if its actual source lifetime survives. */
    private record ElementParent(Reg first,Reg whole,Reg surviving,Reg canonicalView,Reg rebindView,Reg descriptorView,PreparedInsertion insertedView,Reg insertView){}
    record ReturnBorrowPrepared(Runtime runtime,Reg directory,Reference source,Reg sourceId,Reg recipientScope,
                                BorrowRetirement lease,Derived derived,ElementParent reparent){
        Reg descriptorId(){return derived.ids().descriptor();}
    }
    static ReturnBorrowPrepared prepareReturnBorrowLocked(R8WordBuilder b,Runtime rt,Reg directory,Reg sourceId,Reg typeIndex,
                                                           Reg recipientScope,Reg rights,boolean leased,IdentityRange identities,
                                                           Label growth,Label denied,Label invalid){
        return prepareReturnBorrowLocked(b,rt,directory,sourceId,typeIndex,recipientScope,rights,leased,identities,null,growth,denied,invalid);
    }
    static void verifyOrdinaryReturnSourceLocked(R8WordBuilder b,Runtime rt,Reg directory,Reg enteredSource,Reg typeIndex,Reg callerSource,
                                                 Reg enteredLease,Reg survivingParent,Reg ownerScope,Reg recipientScope,Reg sourceLifetime,Reg rights,
                                                 boolean callerMoved,Label denied,Label invalid){
        Reference entered=reference(b,directory,enteredSource,typeIndex,denied,invalid);
        holder(b,directory,rt,entered,denied);equal(b,entered.leaseId(),enteredLease,denied);equal(b,entered.life(),sourceLifetime,denied);
        if(callerMoved){
            // Caller MOVE consumed only the original view; its retained shell identifies the actual caller and no stale payload is read.
            String h="DescriptorHeader";Reg previous=lookup(b,table(b,directory,h,invalid),callerSource,invalid);
            expectedField(b,previous,h,"value_kind",R8NativeSidecars.enumCode("TYPE_KIND_CODE","reference"),invalid);
            expectedField(b,previous,h,"state",R8NativeSidecars.enumCode("ENUM_VALUE_STATE","MOVED"),denied);
            equal(b,field(b,previous,h,"type_registry_index"),typeIndex,denied);equal(b,field(b,previous,h,"scope_id"),recipientScope,denied);
            equal(b,field(b,previous,h,"owner_actor_id"),rt.actor(),denied);
        }else{
            Reference caller=reference(b,directory,callerSource,typeIndex,denied,invalid);equal(b,caller.leaseId(),survivingParent,denied);
            equal(b,entered.allocationId(),caller.allocationId(),denied);equal(b,entered.generation(),caller.generation(),denied);equal(b,caller.life(),sourceLifetime,denied);
            equal(b,field(b,caller.descriptor(),"DescriptorHeader","scope_id"),recipientScope,denied);
            equal(b,field(b,caller.descriptor(),"DescriptorHeader","owner_actor_id"),rt.actor(),denied);equal(b,field(b,caller.payload(),"ReferencePayload","owner_actor_id"),rt.actor(),denied);
            atMost(b,caller.lower(),entered.lower(),denied);atMost(b,entered.upper(),caller.upper(),denied);equal(b,and(b,caller.rights(),rights),rights,denied);
        }
        equal(b,field(b,entered.allocation(),"AllocationHeader","scope_id"),ownerScope,denied);require(b,not(b,eq(b,ownerScope,rt.scope())),denied);
        equal(b,and(b,entered.rights(),rights),rights,denied);
        Label unleased=b.label("ordinary-return-entered-unleased"),leaseReady=b.label("ordinary-return-entered-lease-proven");b.branchZero(enteredLease,unleased);
        String l="LeaseRecord";Table leases=table(b,directory,l,invalid);Reg original=lookup(b,leases,enteredLease,invalid);
        expectedField(b,original,l,"state",R8NativeSidecars.enumCode("ENUM_LEASE_STATE","ACTIVE"),denied);equal(b,field(b,original,l,"holder_scope"),rt.scope(),denied);
        equal(b,field(b,original,l,"allocation_id"),entered.allocationId(),invalid);equal(b,field(b,original,l,"generation"),entered.generation(),invalid);
        equal(b,field(b,original,l,"parent_lease"),survivingParent,denied);constant(b,field(b,original,l,"shared_scope"),0,denied);constant(b,field(b,original,l,"pin_count"),0,denied);
        b.jump(leaseReady);b.mark(unleased);constant(b,survivingParent,0,denied);b.mark(leaseReady);
        Label parentless=b.label("ordinary-return-surviving-unleased-source"),read=b.label("ordinary-return-surviving-read"),done=b.label("ordinary-return-source-proven");b.branchZero(survivingParent,parentless);
        Reg parent=lookup(b,leases,survivingParent,invalid);expectedField(b,parent,l,"state",R8NativeSidecars.enumCode("ENUM_LEASE_STATE","ACTIVE"),denied);
        equal(b,field(b,parent,l,"holder_scope"),recipientScope,denied);equal(b,field(b,parent,l,"allocation_id"),entered.allocationId(),invalid);equal(b,field(b,parent,l,"generation"),entered.generation(),invalid);
        constant(b,field(b,parent,l,"shared_scope"),0,denied);constant(b,field(b,parent,l,"pin_count"),0,denied);
        atMost(b,field(b,parent,l,"lower"),entered.lower(),denied);atMost(b,entered.upper(),field(b,parent,l,"upper"),denied);
        Reg access=field(b,parent,l,"access");b.branchZero(eq(b,rights,b.literal(3)),read);equal(b,access,code(b,"ENUM_LEASE_ACCESS","WRITE"),denied);b.jump(done);
        b.mark(read);require(b,binary(b,"OR",eq(b,access,code(b,"ENUM_LEASE_ACCESS","READ")),eq(b,access,code(b,"ENUM_LEASE_ACCESS","WRITE"))),denied);b.jump(done);
        b.mark(parentless);String a="AllocationHeader",o="OwnerScopeRecord";Reg owner=lookup(b,table(b,directory,o,invalid),ownerScope,invalid);
        equal(b,field(b,owner,o,"lifetime_id"),sourceLifetime,invalid);Reg ownerActor=field(b,entered.allocation(),a,"owner_actor_id"),kind=field(b,entered.allocation(),a,"kind");
        equal(b,field(b,owner,o,"actor_id"),ownerActor,invalid);
        Label module=b.label("ordinary-return-surviving-module-source"),sameActor=b.label("ordinary-return-surviving-actor-source");
        b.branchZero(eq(b,kind,code(b,"ENUM_ALLOCATION_KIND","TLS")),module);var current=R8NativeActorLowering.currentIdentity(b,rt.context(),invalid);
        expectedField(b,owner,o,"scope_kind",R8NativeSidecars.enumCode("ENUM_SCOPE_KIND","THREAD"),denied);
        equal(b,ownerScope,current.workerScope(),denied);equal(b,sourceLifetime,current.workerLifetime(),denied);
        var nativeActor=R8NativeActorLowering.nativeActorIdentity(b,rt.context(),ownerActor,current.workerGeneration(),invalid);
        equal(b,nativeActor.scope(),ownerScope,denied);equal(b,nativeActor.ownerWorker(),current.workerId(),denied);equal(b,nativeActor.ownerWorkerGeneration(),current.workerGeneration(),denied);b.jump(done);
        b.mark(module);b.branchZero(eq(b,kind,code(b,"ENUM_ALLOCATION_KIND","STATIC")),sameActor);
        expectedField(b,owner,o,"scope_kind",R8NativeSidecars.enumCode("ENUM_SCOPE_KIND","MODULE"),denied);b.jump(done);
        b.mark(sameActor);equal(b,ownerActor,rt.actor(),denied);b.mark(done);
    }
    private static ReturnBorrowPrepared prepareReturnBorrowLocked(R8WordBuilder b,Runtime rt,Reg directory,Reg sourceId,Reg typeIndex,
                                                           Reg recipientScope,Reg rights,boolean leased,IdentityRange identities,ElementParent reparent,
                                                           Label growth,Label denied,Label invalid){
        Runtime metadata=new Runtime(rt.context(),rt.arenaDirectory(),rt.actor(),recipientScope);
        return prepareReturnBorrowLocked(b,rt,metadata,directory,sourceId,typeIndex,recipientScope,rights,leased,identities,reparent,growth,denied,invalid);
    }
    private static ReturnBorrowPrepared prepareReturnBorrowLocked(R8WordBuilder b,Runtime rt,Runtime metadata,Reg directory,Reg sourceId,Reg typeIndex,
                                                           Reg recipientScope,Reg rights,boolean leased,IdentityRange identities,ElementParent reparent,
                                                           Label growth,Label denied,Label invalid){
        Reference source=reference(b,directory,sourceId,typeIndex,denied,invalid);holder(b,directory,rt,source,denied);
        equal(b,and(b,source.rights(),rights),rights,denied);
        require(b,not(b,eq(b,field(b,source.allocation(),"AllocationHeader","scope_id"),rt.scope())),denied);
        Reg owner=lookup(b,table(b,directory,"OwnerScopeRecord",invalid),recipientScope,invalid);
        equal(b,field(b,owner,"OwnerScopeRecord","actor_id"),rt.actor(),denied);
        expectedField(b,owner,"OwnerScopeRecord","scope_kind",R8NativeSidecars.enumCode("ENUM_SCOPE_KIND","FUNCTION_FRAME"),denied);
        require(b,not(b,eq(b,recipientScope,rt.scope())),denied);nonzero(b,field(b,owner,"OwnerScopeRecord","lifetime_id"),invalid);
        BorrowRetirement retirement=null;String l="LeaseRecord";
        if(leased){
            nonzero(b,source.leaseId(),denied);Reg lease=lookup(b,table(b,directory,l,invalid),source.leaseId(),invalid);
            Reg access=field(b,lease,l,"access");
            Label readOnly=b.label("returned-borrow-read-only"),rightsReady=b.label("returned-borrow-rights-ready");
            b.branchZero(eq(b,rights,b.literal(3)),readOnly);equal(b,access,code(b,"ENUM_LEASE_ACCESS","WRITE"),denied);b.jump(rightsReady);b.mark(readOnly);
            require(b,binary(b,"OR",eq(b,access,code(b,"ENUM_LEASE_ACCESS","READ")),eq(b,access,code(b,"ENUM_LEASE_ACCESS","WRITE"))),denied);b.mark(rightsReady);
            retirement=prepareBorrowReleaseLocked(b,rt,directory,sourceId,typeIndex,access,denied,denied,invalid);
            prepareBorrowLeaseOnlyLocked(b,rt,directory,source.allocationId(),source.generation(),source.leaseId(),access,denied,invalid);
            matchingReferences(b,directory,allocationOf(source),(descriptor,payload,payloadSlice,path)->{
                Label unrelated=b.label("returned-borrow-source-dependent");b.branchZero(eq(b,field(b,payload,"ReferencePayload","lease_id"),source.leaseId()),unrelated);
                equal(b,field(b,descriptor,"DescriptorHeader","scope_id"),rt.scope(),denied);b.mark(unrelated);
            },invalid);
            Reg parent=b.fresh(),visited=b.fresh();b.move(parent,field(b,lease,l,"parent_lease"));b.literal(visited,0);
            if(reparent!=null){equal(b,parent,reparent.first(),denied);b.move(parent,reparent.surviving());}
            Table leases=table(b,directory,l,invalid);Label ancestors=b.label("returned-borrow-parent-check"),clear=b.label("returned-borrow-parents-live");
            b.mark(ancestors);b.branchZero(parent,clear);require(b,ult(b,visited,leases.used()),invalid);Reg ancestor=lookup(b,leases,parent,invalid);
            equal(b,field(b,ancestor,l,"allocation_id"),source.allocationId(),invalid);equal(b,field(b,ancestor,l,"generation"),source.generation(),invalid);
            expectedField(b,ancestor,l,"state",R8NativeSidecars.enumCode("ENUM_LEASE_STATE","ACTIVE"),denied);
            require(b,not(b,eq(b,field(b,ancestor,l,"holder_scope"),rt.scope())),denied);
            b.move(parent,field(b,ancestor,l,"parent_lease"));b.move(visited,add(b,visited,b.literal(1)));b.jump(ancestors);b.mark(clear);
        }else constant(b,source.leaseId(),0,denied);
        Directory arenas=arenaDirectory(b,rt,invalid);Table path=referencePath(b,directory,source,invalid);
        RefPlan plan=new RefPlan(source,typeIndex,source.offset(),source.lower(),source.upper(),rights,rt.actor(),recipientScope,source.leaseId(),
                reparent==null?field(b,source.payload(),"ReferencePayload","logical_view_id"):reparent.descriptorView(),source.life(),path,null);
        Derived next=prepareDerived(b,metadata,directory,arenas,plan,rangeIds(b,identities,invalid),null,growth,invalid);
        return new ReturnBorrowPrepared(rt,directory,source,sourceId,recipientScope,retirement,next,reparent);
    }
    /** Exact nested ordinary source-lifetime return. The selected ending source chain is consumed, not extended past its real caller parent. */
    static ReturnBorrowPrepared prepareOrdinaryDescendantReturnLocked(R8WordBuilder b,Runtime rt,Reg directory,Reg returnedId,Reg returnedType,
            Reg enteredId,Reg enteredType,Reg enteredLease,Reg surviving,Reg recipient,Reg rights,IdentityRange identities,Label growth,Label denied,Label invalid){
        String l="LeaseRecord";Table leases=table(b,directory,l,invalid);
        Reference returned=reference(b,directory,returnedId,returnedType,denied,invalid),entered=reference(b,directory,enteredId,enteredType,denied,invalid);
        holder(b,directory,rt,returned,denied);holder(b,directory,rt,entered,denied);equal(b,entered.leaseId(),enteredLease,denied);
        equal(b,returned.allocationId(),entered.allocationId(),denied);equal(b,returned.generation(),entered.generation(),denied);equal(b,returned.life(),entered.life(),denied);
        atMost(b,entered.lower(),returned.lower(),denied);atMost(b,returned.upper(),entered.upper(),denied);nonzero(b,returned.leaseId(),denied);
        require(b,not(b,eq(b,returned.leaseId(),enteredLease)),denied);Reg returnedRow=lookup(b,leases,returned.leaseId(),invalid);
        Reg first=field(b,returnedRow,l,"parent_lease"),parent=b.fresh(),child=b.fresh(),childLo=b.fresh(),childHi=b.fresh(),childAccess=b.fresh(),visited=b.fresh();
        b.move(parent,first);b.move(child,returned.leaseId());b.move(childLo,field(b,returnedRow,l,"lower"));b.move(childHi,field(b,returnedRow,l,"upper"));
        b.move(childAccess,field(b,returnedRow,l,"access"));b.literal(visited,0);
        Label chain=b.label("ordinary-return-ending-chain"),clear=b.label("ordinary-return-ending-source-proven"),ancestorRead=b.label("ordinary-return-ending-parent-read"),advance=b.label("ordinary-return-ending-chain-next");
        b.mark(chain);nonzero(b,parent,denied);require(b,ult(b,visited,leases.used()),invalid);Reg ancestor=lookup(b,leases,parent,invalid),access=field(b,ancestor,l,"access");
        prepareBorrowLeaseOnlyLocked(b,rt,directory,returned.allocationId(),returned.generation(),parent,access,child,denied,invalid);
        Reg lower=field(b,ancestor,l,"lower"),upper=field(b,ancestor,l,"upper");atMost(b,lower,childLo,denied);atMost(b,childHi,upper,denied);
        b.branchZero(eq(b,childAccess,code(b,"ENUM_LEASE_ACCESS","WRITE")),ancestorRead);equal(b,access,code(b,"ENUM_LEASE_ACCESS","WRITE"),denied);b.mark(ancestorRead);
        b.branchZero(eq(b,parent,enteredLease),advance);equal(b,field(b,ancestor,l,"parent_lease"),surviving,denied);b.jump(clear);
        b.mark(advance);b.move(child,parent);b.move(childLo,lower);b.move(childHi,upper);b.move(childAccess,access);b.move(parent,field(b,ancestor,l,"parent_lease"));
        b.move(visited,add(b,visited,b.literal(1)));b.jump(chain);b.mark(clear);
        ElementParent transition=ordinaryReturnView(b,directory,returned,entered,first,surviving,identities,growth,denied,invalid);
        return prepareReturnBorrowLocked(b,rt,directory,returnedId,returnedType,recipient,rights,true,identities,transition,growth,denied,invalid);
    }
    private static ElementParent ordinaryReturnView(R8WordBuilder b,Reg directory,Reference returned,Reference entered,Reg first,Reg surviving,
                                                    IdentityRange identities,Label growth,Label denied,Label invalid){
        return ordinaryReturnViewFromProof(b,directory,returned,field(b,entered.payload(),"ReferencePayload","logical_view_id"),first,surviving,identities,growth,denied,invalid);
    }
    private static ElementParent ordinaryReturnViewFromProof(R8WordBuilder b,Reg directory,Reference returned,Reg inherited,Reg first,Reg surviving,
                                                    IdentityRange identities,Label growth,Label denied,Label invalid){
        Reg prior=field(b,returned.payload(),"ReferencePayload","logical_view_id"),proofId=b.fresh(),descriptorView=b.fresh(),insertView=b.fresh();
        b.move(proofId,prior);b.literal(descriptorView,0);b.literal(insertView,0);
        Label fallback=b.label("ordinary-return-inherited-logical-view"),proofReady=b.label("ordinary-return-logical-proof"),done=b.label("ordinary-return-no-logical-proof");
        b.branchZero(prior,fallback);b.jump(proofReady);b.mark(fallback);b.move(proofId,inherited);b.mark(proofReady);
        b.branchZero(proofId,done);String v="LogicalViewRecord",l="LeaseRecord";Table views=table(b,directory,v,invalid),leases=table(b,directory,l,invalid);Reg proof=lookup(b,views,proofId,invalid);
        equal(b,field(b,proof,v,"allocation_id"),returned.allocationId(),invalid);equal(b,field(b,proof,v,"generation"),returned.generation(),invalid);
        atMost(b,field(b,proof,v,"index"),field(b,proof,v,"count"),denied);
        Reg ownerKind=field(b,proof,v,"owner_kind"),owner=field(b,proof,v,"owner_or_lease_id");
        Label allocationOwner=b.label("ordinary-return-view-owned-by-allocation"),chainFound=b.label("ordinary-return-view-owner-proven");
        b.branchZero(eq(b,ownerKind,code(b,"ENUM_OWNER_KIND","LEASE")),allocationOwner);
        Reg cursor=b.fresh(),visited=b.fresh();b.move(cursor,returned.leaseId());b.literal(visited,0);Label scanOwner=b.label("ordinary-return-view-owner-chain");
        b.mark(scanOwner);nonzero(b,cursor,denied);require(b,ult(b,visited,leases.used()),invalid);Reg lease=lookup(b,leases,cursor,invalid);
        equal(b,field(b,lease,l,"allocation_id"),returned.allocationId(),invalid);equal(b,field(b,lease,l,"generation"),returned.generation(),invalid);
        expectedField(b,lease,l,"state",R8NativeSidecars.enumCode("ENUM_LEASE_STATE","ACTIVE"),denied);
        b.branchZero(not(b,eq(b,cursor,owner)),chainFound);b.move(cursor,field(b,lease,l,"parent_lease"));b.move(visited,add(b,visited,b.literal(1)));b.jump(scanOwner);
        b.mark(allocationOwner);equal(b,ownerKind,code(b,"ENUM_OWNER_KIND","OWNER_SCOPE"),denied);equal(b,owner,field(b,returned.allocation(),"AllocationHeader","scope_id"),denied);b.mark(chainFound);
        // Retain or publish one actual exact selected logical view owned by the returned lease. Existing surviving owners keep their original view.
        Reg selected=b.fresh(),index=b.fresh();b.literal(selected,0);b.literal(index,0);
        Label scan=b.label("ordinary-return-existing-logical-view"),next=b.label("ordinary-return-other-logical-view"),ready=b.label("ordinary-return-existing-view-ready"),insert=b.label("ordinary-return-insert-logical-view"),chosen=b.label("ordinary-return-logical-view-chosen");
        b.mark(scan);b.branchZero(ult(b,index,views.used()),ready);Reg actual=row(b,views,index,invalid);
        b.branchZero(and(b,eq(b,field(b,actual,v,"owner_kind"),code(b,"ENUM_OWNER_KIND","LEASE")),eq(b,field(b,actual,v,"owner_or_lease_id"),returned.leaseId())),next);
        for(String fieldName:List.of("allocation_id","generation","element_type","count","index","stride_bytes"))equal(b,field(b,actual,v,fieldName),field(b,proof,v,fieldName),denied);
        constant(b,selected,0,denied);b.move(selected,field(b,actual,v,"view_id"));b.mark(next);b.move(index,add(b,index,b.literal(1)));b.jump(scan);b.mark(ready);
        b.branchZero(selected,insert);b.jump(chosen);b.mark(insert);Reg viewId=identities.next(b,invalid);capacity(b,views,1,growth,invalid);
        NewRecord successor=record(v,"view_id",viewId,"element_type",field(b,proof,v,"element_type"),"count",field(b,proof,v,"count"),"index",field(b,proof,v,"index"),
                "stride_bytes",field(b,proof,v,"stride_bytes"),"allocation_id",returned.allocationId(),"generation",returned.generation(),"owner_kind",code(b,"ENUM_OWNER_KIND","LEASE"),
                "owner_or_lease_id",returned.leaseId(),"charge_id",field(b,views.descriptor(),"TableDescriptor","charge_id"));
        PreparedInsertion insertion=insert(b,views,"view_id",List.of(successor),invalid);b.move(selected,viewId);b.literal(insertView,1);b.mark(chosen);
        b.branchZero(prior,done);b.move(descriptorView,selected);b.mark(done);
        return new ElementParent(first,surviving,surviving,b.literal(0),b.literal(0),descriptorView,insertion,insertView);
    }
    /** Exact retained ordinary-read referent loan; the original dynamic array is separate from this backing and keeps its original whole loan. */
    static ReturnBorrowPrepared prepareNestedReadReturnLocked(R8WordBuilder b,Runtime rt,Reg directory,Reg returnedId,Reg returnedType,Reg recipient,Reg rights,
                                                               R8NativeDynamicReadLoans.Origin origin,R8NativeCallBorrow.NestedReadReturnSource grant,Reg arrayOwnerActor,Reg arrayOwnerScope,
                                                               IdentityRange identities,Label growth,Label denied,Label invalid){
        String l="LeaseRecord",a="AllocationHeader",h="DescriptorHeader",o="OwnerScopeRecord";Table leases=table(b,directory,l,invalid);
        Reference returned=reference(b,directory,returnedId,returnedType,denied,invalid);holder(b,directory,rt,returned,denied);constant(b,rights,1,denied);constant(b,returned.rights(),1,denied);
        equal(b,returned.allocationId(),origin.referentAllocation(),denied);equal(b,returned.generation(),origin.referentGeneration(),denied);equal(b,returned.life(),grant.referentLifetime(),denied);
        equal(b,field(b,returned.allocation(),a,"scope_id"),grant.referentOwnerScope(),denied);require(b,not(b,eq(b,grant.referentOwnerScope(),rt.scope())),denied);
        constant(b,field(b,returned.allocation(),a,"pin_count"),0,denied);expectedField(b,returned.allocation(),a,"shared_mode",R8NativeSidecars.enumCode("ENUM_SHARED_MODE","EXCLUSIVE"),denied);
        Reg original=lookup(b,table(b,directory,h,invalid),origin.originalDescriptor(),invalid),state=field(b,original,h,"state");
        expectedField(b,original,h,"value_kind",R8NativeSidecars.enumCode("TYPE_KIND_CODE","reference"),invalid);equal(b,field(b,original,h,"type_registry_index"),origin.originalType(),invalid);
        equal(b,field(b,original,h,"owner_actor_id"),arrayOwnerActor,denied);equal(b,field(b,original,h,"scope_id"),arrayOwnerScope,denied);
        Label historical=b.label("nested-return-historical-read-source"),sourceProven=b.label("nested-return-original-referent-proven");
        b.branchZero(eq(b,state,code(b,"ENUM_VALUE_STATE","LIVE")),historical);
        Reference source=reference(b,directory,origin.originalDescriptor(),origin.originalType(),denied,invalid);
        equal(b,source.allocationId(),returned.allocationId(),denied);equal(b,source.generation(),returned.generation(),denied);equal(b,source.life(),returned.life(),denied);
        equal(b,source.leaseId(),origin.originalParent(),denied);equal(b,source.lower(),origin.lower(),denied);equal(b,source.upper(),origin.upper(),denied);constant(b,source.rights(),1,denied);b.jump(sourceProven);
        b.mark(historical);require(b,binary(b,"OR",eq(b,state,code(b,"ENUM_VALUE_STATE","MOVED")),eq(b,state,code(b,"ENUM_VALUE_STATE","CLOSED"))),denied);nonzero(b,grant.lifetimeEvidence(),invalid);nonzero(b,grant.leaseEvidence(),invalid);b.mark(sourceProven);
        Reg root=lookup(b,leases,origin.rootLease(),invalid),selected=lookup(b,leases,returned.leaseId(),invalid);
        for(Reg item:List.of(root,selected)){
            equal(b,field(b,item,l,"allocation_id"),returned.allocationId(),invalid);equal(b,field(b,item,l,"generation"),returned.generation(),invalid);
            expectedField(b,item,l,"state",R8NativeSidecars.enumCode("ENUM_LEASE_STATE","ACTIVE"),denied);expectedField(b,item,l,"access",R8NativeSidecars.enumCode("ENUM_LEASE_ACCESS","READ"),denied);
            equal(b,field(b,item,l,"holder_scope"),rt.scope(),denied);constant(b,field(b,item,l,"shared_scope"),0,denied);constant(b,field(b,item,l,"pin_count"),0,denied);
        }
        Reg surviving=origin.originalParent();equal(b,field(b,root,l,"parent_lease"),surviving,denied);
        equal(b,field(b,root,l,"lower"),origin.lower(),denied);equal(b,field(b,root,l,"upper"),origin.upper(),denied);
        atMost(b,field(b,root,l,"lower"),returned.lower(),denied);atMost(b,returned.upper(),field(b,root,l,"upper"),denied);
        Table allocationLeases=R8NativeGuardLowering.slice(b,directory,field(b,returned.allocation(),a,"lease_table_ref"),"ID_WORD",invalid);
        nonzero(b,sharedListContains(b,directory,field(b,returned.allocation(),a,"lease_table_ref"),origin.rootLease(),invalid),invalid);
        Label owner=b.label("nested-return-surviving-referent-owner"),scopeReady=b.label("nested-return-surviving-scope-proven");
        b.branchZero(surviving,owner);Reg parent=lookup(b,leases,surviving,invalid);
        expectedField(b,parent,l,"state",R8NativeSidecars.enumCode("ENUM_LEASE_STATE","ACTIVE"),denied);equal(b,field(b,parent,l,"allocation_id"),returned.allocationId(),invalid);equal(b,field(b,parent,l,"generation"),returned.generation(),invalid);
        constant(b,field(b,parent,l,"shared_scope"),0,denied);constant(b,field(b,parent,l,"pin_count"),0,denied);equal(b,field(b,parent,l,"holder_scope"),grant.survivingScope(),denied);equal(b,grant.survivingScope(),arrayOwnerScope,denied);
        Reg access=field(b,parent,l,"access");require(b,binary(b,"OR",eq(b,access,code(b,"ENUM_LEASE_ACCESS","READ")),eq(b,access,code(b,"ENUM_LEASE_ACCESS","WRITE"))),denied);
        atMost(b,field(b,parent,l,"lower"),origin.lower(),denied);atMost(b,origin.upper(),field(b,parent,l,"upper"),denied);
        R8NativeAddressLowering.contains(b,allocationLeases,surviving,invalid);b.jump(scopeReady);
        b.mark(owner);equal(b,grant.survivingScope(),grant.referentOwnerScope(),denied);b.mark(scopeReady);
        require(b,not(b,eq(b,grant.survivingScope(),rt.scope())),denied);Reg holder=lookup(b,table(b,directory,o,invalid),grant.survivingScope(),invalid);
        equal(b,field(b,holder,o,"scope_identity"),grant.survivingScopeIdentity(),denied);equal(b,field(b,holder,o,"lifetime_id"),grant.survivingScopeLifetime(),denied);
        nonzero(b,grant.survivingScopeIdentity(),invalid);nonzero(b,grant.survivingScopeLifetime(),invalid);
        Reg allocationOwner=lookup(b,table(b,directory,o,invalid),grant.referentOwnerScope(),invalid);
        equal(b,field(b,allocationOwner,o,"actor_id"),field(b,returned.allocation(),a,"owner_actor_id"),invalid);equal(b,field(b,allocationOwner,o,"lifetime_id"),grant.referentLifetime(),invalid);
        Label notTls=b.label("nested-return-not-tls");b.branchZero(eq(b,field(b,returned.allocation(),a,"kind"),code(b,"ENUM_ALLOCATION_KIND","TLS")),notTls);
        var current=R8NativeActorLowering.currentIdentity(b,rt.context(),invalid);equal(b,grant.referentOwnerScope(),current.workerScope(),denied);equal(b,grant.referentLifetime(),current.workerLifetime(),denied);b.mark(notTls);
        Reg first=field(b,selected,l,"parent_lease"),cursor=b.fresh(),child=b.fresh(),lo=b.fresh(),hi=b.fresh(),visited=b.literal(0);
        b.move(cursor,first);b.move(child,returned.leaseId());b.move(lo,field(b,selected,l,"lower"));b.move(hi,field(b,selected,l,"upper"));
        Label chain=b.label("nested-return-ending-referent-chain"),clear=b.label("nested-return-ending-referent-checked");
        b.mark(chain);b.branchZero(not(b,eq(b,child,origin.rootLease())),clear);nonzero(b,cursor,denied);require(b,ult(b,visited,leases.used()),invalid);
        Reg ancestor=lookup(b,leases,cursor,invalid);expectedField(b,ancestor,l,"access",R8NativeSidecars.enumCode("ENUM_LEASE_ACCESS","READ"),denied);
        prepareBorrowLeaseOnlyLocked(b,rt,directory,returned.allocationId(),returned.generation(),cursor,field(b,ancestor,l,"access"),child,denied,invalid);
        atMost(b,field(b,ancestor,l,"lower"),lo,denied);atMost(b,hi,field(b,ancestor,l,"upper"),denied);
        b.move(lo,field(b,ancestor,l,"lower"));b.move(hi,field(b,ancestor,l,"upper"));b.move(child,cursor);b.move(cursor,field(b,ancestor,l,"parent_lease"));b.move(visited,checkedAdd(b,visited,b.literal(1),invalid));b.jump(chain);b.mark(clear);
        equal(b,cursor,surviving,denied);
        // first == surviving for a direct read-root return: no ending ancestor is released. For a descendant, retire the proven chain only.
        ElementParent transition=ordinaryReturnViewFromProof(b,directory,returned,b.literal(0),first,surviving,identities,growth,denied,invalid);
        Runtime metadata=new Runtime(rt.context(),rt.arenaDirectory(),rt.actor(),recipient);
        return prepareReturnBorrowLocked(b,rt,metadata,directory,returnedId,returnedType,recipient,rights,true,identities,transition,growth,denied,invalid);
    }
    /** Explicit source-lifetime dynamic element escape: replace only the ending whole-array loan parent with its actual surviving parent. */
    static ReturnBorrowPrepared prepareDynamicElementReturnLocked(R8WordBuilder b,Runtime rt,Reg directory,R8NativeManagedLowering.Environment env,
                                                                   ValueShape dynamicSource,Reg sourceReceipt,Reg sourceId,Reg typeIndex,
                                                                   Reg recipientScope,Reg rights,Reg wholeLoan,Reg survivingParent,Reg sourceOwnerScope,Reg chainEvidence,
                                                                   IdentityRange identities,Label growth,Label denied,Label invalid){
        nonzero(b,sourceReceipt,denied);
        var view=R8NativeDynamicLowering.view(b,dynamicSource,env,directory,invalid);constant(b,view.borrowed(),1,denied);
        equal(b,view.ownerBinding(),wholeLoan,denied);
        Reference returned=reference(b,directory,sourceId,typeIndex,denied,invalid);nonzero(b,returned.leaseId(),denied);
        equal(b,returned.allocationId(),view.allocationId(),denied);equal(b,returned.generation(),view.generation(),denied);
        equal(b,field(b,view.allocation(),"AllocationHeader","scope_id"),sourceOwnerScope,denied);
        require(b,not(b,eq(b,sourceOwnerScope,rt.scope())),denied);
        String l="LeaseRecord",v="LogicalViewRecord";Table leases=table(b,directory,l,invalid);
        Reg whole=lookup(b,leases,wholeLoan,invalid),element=lookup(b,leases,returned.leaseId(),invalid);
        equal(b,field(b,whole,l,"parent_lease"),survivingParent,denied);
        equal(b,field(b,whole,l,"holder_scope"),rt.scope(),denied);equal(b,field(b,element,l,"holder_scope"),rt.scope(),denied);
        for(Reg item:List.of(whole,element)){
            equal(b,field(b,item,l,"allocation_id"),view.allocationId(),invalid);equal(b,field(b,item,l,"generation"),view.generation(),invalid);
            expectedField(b,item,l,"state",R8NativeSidecars.enumCode("ENUM_LEASE_STATE","ACTIVE"),denied);
            constant(b,field(b,item,l,"shared_scope"),0,denied);constant(b,field(b,item,l,"pin_count"),0,denied);
        }
        Reg elementAccess=field(b,element,l,"access"),wholeAccess=field(b,whole,l,"access");
        require(b,binary(b,"OR",eq(b,elementAccess,code(b,"ENUM_LEASE_ACCESS","READ")),eq(b,elementAccess,code(b,"ENUM_LEASE_ACCESS","WRITE"))),denied);
        Label sourceRead=b.label("dynamic-return-child-source-access");b.branchZero(eq(b,elementAccess,code(b,"ENUM_LEASE_ACCESS","WRITE")),sourceRead);
        equal(b,wholeAccess,code(b,"ENUM_LEASE_ACCESS","WRITE"),denied);b.mark(sourceRead);
        Label read=b.label("dynamic-return-element-read"),rightsReady=b.label("dynamic-return-element-rights");
        b.branchZero(eq(b,rights,b.literal(3)),read);equal(b,elementAccess,code(b,"ENUM_LEASE_ACCESS","WRITE"),denied);equal(b,wholeAccess,code(b,"ENUM_LEASE_ACCESS","WRITE"),denied);
        b.jump(rightsReady);b.mark(read);require(b,binary(b,"OR",eq(b,wholeAccess,code(b,"ENUM_LEASE_ACCESS","READ")),eq(b,wholeAccess,code(b,"ENUM_LEASE_ACCESS","WRITE"))),denied);b.mark(rightsReady);
        Reg lower=field(b,element,l,"lower"),upper=field(b,element,l,"upper");
        atMost(b,lower,returned.lower(),denied);atMost(b,returned.upper(),upper,denied);atMost(b,field(b,whole,l,"lower"),lower,invalid);atMost(b,upper,field(b,whole,l,"upper"),invalid);
        // Traverse exactly the ending chain. A sibling, unresolved state, foreign holder, or unrelated allocation cannot be retired by this return.
        Reg first=field(b,element,l,"parent_lease"),rootElementId=b.fresh(),rootElement=b.fresh(),ancestorId=b.fresh(),childId=b.fresh(),childLo=b.fresh(),childHi=b.fresh(),childAccess=b.fresh(),visited=b.fresh();
        b.move(rootElementId,returned.leaseId());b.move(rootElement,element);b.move(ancestorId,first);b.move(childId,returned.leaseId());
        b.move(childLo,lower);b.move(childHi,upper);b.move(childAccess,elementAccess);b.literal(visited,0);
        Label chain=b.label("dynamic-return-ending-ancestors"),chainDone=b.label("dynamic-return-whole-ancestor"),ancestorRead=b.label("dynamic-return-ending-ancestor-read");
        b.mark(chain);b.branchZero(not(b,eq(b,ancestorId,wholeLoan)),chainDone);nonzero(b,ancestorId,denied);nonzero(b,chainEvidence,invalid);
        require(b,ult(b,visited,leases.used()),invalid);Reg ancestor=lookup(b,leases,ancestorId,invalid),ancestorAccess=field(b,ancestor,l,"access");
        prepareBorrowLeaseOnlyLocked(b,rt,directory,view.allocationId(),view.generation(),ancestorId,ancestorAccess,childId,denied,invalid);
        Reg ancestorLo=field(b,ancestor,l,"lower"),ancestorHi=field(b,ancestor,l,"upper");
        atMost(b,ancestorLo,childLo,denied);atMost(b,childHi,ancestorHi,denied);
        b.branchZero(eq(b,childAccess,code(b,"ENUM_LEASE_ACCESS","WRITE")),ancestorRead);equal(b,ancestorAccess,code(b,"ENUM_LEASE_ACCESS","WRITE"),denied);b.mark(ancestorRead);
        b.move(rootElementId,ancestorId);b.move(rootElement,ancestor);b.move(childId,ancestorId);b.move(childLo,ancestorLo);b.move(childHi,ancestorHi);b.move(childAccess,ancestorAccess);
        b.move(ancestorId,field(b,ancestor,l,"parent_lease"));b.move(visited,add(b,visited,b.literal(1)));b.jump(chain);b.mark(chainDone);
        atMost(b,field(b,whole,l,"lower"),childLo,denied);atMost(b,childHi,field(b,whole,l,"upper"),denied);
        Label wholeRead=b.label("dynamic-return-ending-whole-read");b.branchZero(eq(b,childAccess,code(b,"ENUM_LEASE_ACCESS","WRITE")),wholeRead);equal(b,wholeAccess,code(b,"ENUM_LEASE_ACCESS","WRITE"),denied);b.mark(wholeRead);
        // Preserve actual logical element identity even when a later sub-reference has an empty byte extent.
        var type=env.graph().type(dynamicSource.type().elementTypeId());var layout=env.layouts().get(type.id());long stride=layout.stride().longValueExact(),size=layout.size().longValueExact();
        Table views=table(b,directory,v,invalid);Reg index=b.fresh(),rootView=b.fresh(),childView=b.fresh(),rootLogical=b.fresh(),childLogical=b.fresh();
        for(Reg value:List.of(index,rootView,childView,rootLogical,childLogical))b.literal(value,0);
        Label scan=b.label("dynamic-return-element-view"),next=b.label("dynamic-return-other-view"),ready=b.label("dynamic-return-element-proven"),returnedView=b.label("dynamic-return-existing-child-view");
        b.mark(scan);b.branchZero(ult(b,index,views.used()),ready);Reg actual=row(b,views,index,invalid);
        b.branchZero(eq(b,field(b,actual,v,"owner_kind"),code(b,"ENUM_OWNER_KIND","LEASE")),next);Reg ownerId=field(b,actual,v,"owner_or_lease_id");
        b.branchZero(binary(b,"OR",eq(b,ownerId,rootElementId),eq(b,ownerId,returned.leaseId())),next);
        equal(b,field(b,actual,v,"allocation_id"),view.allocationId(),invalid);equal(b,field(b,actual,v,"generation"),view.generation(),invalid);
        equal(b,field(b,actual,v,"element_type"),env.index(b,type),denied);equal(b,field(b,actual,v,"count"),view.length(),denied);
        equal(b,field(b,actual,v,"stride_bytes"),b.literal(stride),denied);
        Reg logical=field(b,actual,v,"index");require(b,ult(b,logical,view.length()),denied);
        Reg offset=checkedMultiply(b,logical,stride,invalid);equal(b,offset,field(b,rootElement,l,"lower"),denied);
        equal(b,checkedAdd(b,offset,b.literal(size),invalid),field(b,rootElement,l,"upper"),denied);
        b.branchZero(eq(b,ownerId,rootElementId),returnedView);constant(b,rootView,0,denied);b.move(rootView,actual);b.move(rootLogical,logical);b.jump(next);
        b.mark(returnedView);constant(b,childView,0,denied);b.move(childView,actual);b.move(childLogical,logical);
        b.mark(next);b.move(index,add(b,index,b.literal(1)));b.jump(scan);b.mark(ready);nonzero(b,rootView,denied);
        Reg canonical=b.fresh(),rebindView=b.fresh(),descriptorView=b.fresh();b.move(canonical,rootView);b.literal(rebindView,0);b.literal(descriptorView,0);
        Label noChild=b.label("dynamic-return-rebind-element-view"),selectedView=b.label("dynamic-return-element-view-selected"),sameLease=b.label("dynamic-return-original-element-lease"),noDescriptorView=b.label("dynamic-return-no-descriptor-view");
        b.branchZero(not(b,eq(b,rootElementId,returned.leaseId())),sameLease);b.branchZero(childView,noChild);
        equal(b,childLogical,rootLogical,denied);b.move(canonical,childView);b.jump(selectedView);
        b.mark(noChild);b.literal(rebindView,1);b.mark(sameLease);b.mark(selectedView);
        Reg prior=field(b,returned.payload(),"ReferencePayload","logical_view_id");b.branchZero(prior,noDescriptorView);
        require(b,binary(b,"OR",eq(b,prior,field(b,rootView,v,"view_id")),eq(b,prior,field(b,canonical,v,"view_id"))),denied);
        b.move(descriptorView,field(b,canonical,v,"view_id"));b.mark(noDescriptorView);
        Label parentless=b.label("dynamic-return-surviving-owner"),survives=b.label("dynamic-return-surviving-scope");
        b.branchZero(survivingParent,parentless);Reg parent=lookup(b,leases,survivingParent,invalid);
        equal(b,field(b,parent,l,"holder_scope"),recipientScope,denied);equal(b,field(b,parent,l,"allocation_id"),view.allocationId(),invalid);
        equal(b,field(b,parent,l,"generation"),view.generation(),invalid);expectedField(b,parent,l,"state",R8NativeSidecars.enumCode("ENUM_LEASE_STATE","ACTIVE"),denied);
        constant(b,field(b,parent,l,"shared_scope"),0,denied);atMost(b,field(b,parent,l,"lower"),lower,denied);atMost(b,upper,field(b,parent,l,"upper"),denied);
        Label parentRead=b.label("dynamic-return-parent-read"),parentRights=b.label("dynamic-return-parent-rights");
        b.branchZero(eq(b,rights,b.literal(3)),parentRead);expectedField(b,parent,l,"access",R8NativeSidecars.enumCode("ENUM_LEASE_ACCESS","WRITE"),denied);b.jump(parentRights);
        b.mark(parentRead);Reg parentAccess=field(b,parent,l,"access");require(b,binary(b,"OR",eq(b,parentAccess,code(b,"ENUM_LEASE_ACCESS","READ")),eq(b,parentAccess,code(b,"ENUM_LEASE_ACCESS","WRITE"))),denied);
        b.mark(parentRights);b.jump(survives);b.mark(parentless);equal(b,sourceOwnerScope,recipientScope,denied);b.mark(survives);
        return prepareReturnBorrowLocked(b,rt,directory,sourceId,typeIndex,recipientScope,rights,true,identities,new ElementParent(first,wholeLoan,survivingParent,canonical,rebindView,descriptorView,null,b.literal(0)),growth,denied,invalid);
    }
    static LeaseTransition commitReturnBorrowLocked(R8WordBuilder b,ReturnBorrowPrepared prepared,Label unknown){
        Reference reference=prepared.source();Derived next=prepared.derived();BorrowRetirement old=prepared.lease();
        if(prepared.reparent()!=null&&prepared.reparent().insertedView()!=null){
            Label noInsertion=b.label("returned-borrow-no-view-insertion");b.branchZero(prepared.reparent().insertView(),noInsertion);
            R8NativeMemoryTransaction.applyInsertion(b,prepared.reparent().insertedView());b.mark(noInsertion);
        }
        // Copy path and publish the exact recipient view while the source path is still live.
        publishDerived(b,next);
        if(old!=null){
            Directory arenas=arenaDirectory(b,prepared.runtime(),unknown);
            matchingReferences(b,prepared.directory(),allocationOf(reference),(descriptor,payload,payloadSlice,path)->{
                Label skip=b.label("returned-borrow-other-view");
                b.branchZero(eq(b,field(b,payload,"ReferencePayload","lease_id"),old.leaseId()),skip);
                b.branchZero(not(b,eq(b,field(b,descriptor,"DescriptorHeader","descriptor_id"),next.ids().descriptor())),skip);
                equal(b,field(b,descriptor,"DescriptorHeader","scope_id"),prepared.runtime().scope(),unknown);
                Reg payloadState=ownedSliceRetirementState(b,reference.allocation(),payloadSlice,arenas,unknown),pathState=ownedSliceRetirementState(b,reference.allocation(),path,arenas,unknown);
                setField(b,descriptor,"DescriptorHeader","state",code(b,"ENUM_VALUE_STATE","CLOSED"));setField(b,payloadSlice.descriptor(),"SliceDescriptor","state",payloadState);setField(b,path.descriptor(),"SliceDescriptor","state",pathState);b.mark(skip);
            },unknown);
            if(prepared.reparent()!=null){
                ElementParent parent=prepared.reparent();setField(b,old.lease(),"LeaseRecord","parent_lease",parent.surviving());
                Label noViewRebind=b.label("dynamic-return-view-already-owned");b.branchZero(parent.rebindView(),noViewRebind);
                setField(b,parent.canonicalView(),"LogicalViewRecord","owner_or_lease_id",old.leaseId());b.mark(noViewRebind);
                // Child has actually left the ending chain; release each exact intermediate in nearest-first order.
                Reg current=b.fresh();b.move(current,parent.first());String l="LeaseRecord";Table leases=table(b,prepared.directory(),l,unknown);
                Label chain=b.label("dynamic-return-retire-ending-parent"),chainDone=b.label("dynamic-return-ending-parents-retired");
                b.mark(chain);b.branchZero(not(b,eq(b,current,parent.whole())),chainDone);Reg ending=lookup(b,leases,current,unknown),nextParent=field(b,ending,l,"parent_lease");
                commitBorrowReleaseLocked(b,prepared.runtime(),prepared.directory(),reference.allocation(),reference.allocationId(),reference.generation(),ending,current,unknown);
                b.move(current,nextParent);b.jump(chain);b.mark(chainDone);
            }
            setField(b,old.lease(),"LeaseRecord","holder_scope",prepared.recipientScope());
            // Narrow the existing lease to the actual returned rights and extent; no ancestor scope is changed.
            setField(b,old.lease(),"LeaseRecord","lower",reference.lower());setField(b,old.lease(),"LeaseRecord","upper",reference.upper());
            Label read=b.label("returned-borrow-lease-read"),done=b.label("returned-borrow-lease-rights");
            b.branchZero(eq(b,next.plan().rights(),b.literal(3)),read);setField(b,old.lease(),"LeaseRecord","access",code(b,"ENUM_LEASE_ACCESS","WRITE"));b.jump(done);
            b.mark(read);setField(b,old.lease(),"LeaseRecord","access",code(b,"ENUM_LEASE_ACCESS","READ"));b.mark(done);
        }
        return new LeaseTransition(next.ids().descriptor(),reference.leaseId(),reference.allocationId(),reference.generation(),prepared.recipientScope(),
                reference.lower(),reference.upper(),old==null?b.literal(0):field(b,old.lease(),"LeaseRecord","access"),false);
    }
    /** COPY return uses a surviving actual recipient ancestor lease, or an unleased surviving allocation view. */
    record CopyReturnCandidate(Reference source,Reg sourceId,Reg typeIndex,Reg recipientActor,Reg recipientScope,Reg recipientLease){}
    static CopyReturnCandidate preflightCopyReturnLocked(R8WordBuilder b,Runtime rt,Reg directory,Reg sourceId,Reg typeIndex,
                                                         Reg recipientScope,Reg recipientLease,Label denied,Label invalid){
        Reference source=reference(b,directory,sourceId,typeIndex,denied,invalid);holder(b,directory,rt,source,denied);String l="LeaseRecord";
        require(b,not(b,eq(b,field(b,source.allocation(),"AllocationHeader","scope_id"),rt.scope())),denied);
        require(b,not(b,eq(b,field(b,source.allocation(),"AllocationHeader","kind"),code(b,"ENUM_ALLOCATION_KIND","EXTERN_REGION"))),denied);
        expectedField(b,source.allocation(),"AllocationHeader","shared_mode",R8NativeSidecars.enumCode("ENUM_SHARED_MODE","EXCLUSIVE"),denied);
        require(b,binary(b,"OR",eq(b,source.rights(),b.literal(1)),eq(b,source.rights(),b.literal(3))),denied);
        Reg owner=lookup(b,table(b,directory,"OwnerScopeRecord",invalid),recipientScope,invalid);
        equal(b,field(b,owner,"OwnerScopeRecord","actor_id"),rt.actor(),denied);
        expectedField(b,owner,"OwnerScopeRecord","scope_kind",R8NativeSidecars.enumCode("ENUM_SCOPE_KIND","FUNCTION_FRAME"),denied);
        require(b,not(b,eq(b,recipientScope,rt.scope())),denied);nonzero(b,field(b,owner,"OwnerScopeRecord","lifetime_id"),invalid);
        Label unleased=b.label("copy-return-unleased"),found=b.label("copy-return-surviving-parent"),done=b.label("copy-return-candidate");
        b.branchZero(source.leaseId(),unleased);nonzero(b,recipientLease,denied);Table leases=table(b,directory,l,invalid);
        Reg original=lookup(b,leases,source.leaseId(),invalid),parent=b.fresh(),visited=b.fresh();
        constant(b,field(b,original,l,"shared_scope"),0,denied);b.move(parent,field(b,original,l,"parent_lease"));b.literal(visited,0);
        Label chain=b.label("copy-return-parent-chain");b.mark(chain);nonzero(b,parent,denied);require(b,ult(b,visited,leases.used()),invalid);
        Reg ancestor=lookup(b,leases,parent,invalid);equal(b,field(b,ancestor,l,"allocation_id"),source.allocationId(),invalid);equal(b,field(b,ancestor,l,"generation"),source.generation(),invalid);
        expectedField(b,ancestor,l,"state",R8NativeSidecars.enumCode("ENUM_LEASE_STATE","ACTIVE"),denied);
        b.branchZero(not(b,eq(b,parent,recipientLease)),found);
        b.move(parent,field(b,ancestor,l,"parent_lease"));b.move(visited,add(b,visited,b.literal(1)));b.jump(chain);
        b.mark(found);equal(b,field(b,ancestor,l,"holder_scope"),recipientScope,denied);constant(b,field(b,ancestor,l,"shared_scope"),0,denied);
        atMost(b,field(b,ancestor,l,"lower"),source.lower(),denied);atMost(b,source.upper(),field(b,ancestor,l,"upper"),denied);
        Label read=b.label("copy-return-read-rights");b.branchZero(eq(b,source.rights(),b.literal(3)),read);
        expectedField(b,ancestor,l,"access",R8NativeSidecars.enumCode("ENUM_LEASE_ACCESS","WRITE"),denied);b.jump(done);
        b.mark(read);Reg access=field(b,ancestor,l,"access");require(b,binary(b,"OR",eq(b,access,code(b,"ENUM_LEASE_ACCESS","READ")),eq(b,access,code(b,"ENUM_LEASE_ACCESS","WRITE"))),denied);b.jump(done);
        b.mark(unleased);constant(b,recipientLease,0,denied);b.mark(done);
        return new CopyReturnCandidate(source,sourceId,typeIndex,rt.actor(),recipientScope,recipientLease);
    }
    record CopyReturnPrepared(CopyReturnCandidate candidate,Derived derived){}
    static CopyReturnPrepared prepareCopyReturnLocked(R8WordBuilder b,Runtime rt,Reg directory,CopyReturnCandidate candidate,IdentityRange identities,Label growth,Label invalid){
        Reference ref=candidate.source();
        RefPlan plan=new RefPlan(ref,candidate.typeIndex(),ref.offset(),ref.lower(),ref.upper(),ref.rights(),candidate.recipientActor(),candidate.recipientScope(),
                candidate.recipientLease(),field(b,ref.payload(),"ReferencePayload","logical_view_id"),ref.life(),referencePath(b,directory,ref,invalid),null);
        Runtime recipient=new Runtime(rt.context(),rt.arenaDirectory(),candidate.recipientActor(),candidate.recipientScope());
        return new CopyReturnPrepared(candidate,prepareDerived(b,recipient,directory,arenaDirectory(b,rt,invalid),plan,rangeIds(b,identities,invalid),null,growth,invalid));
    }
    static LeaseTransition commitCopyReturnLocked(R8WordBuilder b,CopyReturnPrepared prepared){
        Reference ref=prepared.candidate().source();publishDerived(b,prepared.derived());
        return new LeaseTransition(prepared.derived().ids().descriptor(),prepared.candidate().recipientLease(),ref.allocationId(),ref.generation(),
                prepared.candidate().recipientScope(),ref.lower(),ref.upper(),b.literal(0),false);
    }

    record DynamicBorrowCandidate(R8NativeDynamicLowering.View view,Reg sourceId,Reg typeIndex,Reg recipientActor,Reg recipientScope,
                                  Reg access,Reg parent,Reg extent){}
    static DynamicBorrowCandidate preflightDynamicBorrowLocked(R8WordBuilder b,Runtime rt,Reg directory,R8NativeManagedLowering.Environment env,
                                                               ValueShape source,Reg recipientScope,boolean write,Label denied,Label invalid){
        return preflightDynamicBorrowLocked(b,rt,directory,env,source,rt.actor(),recipientScope,write,denied,invalid);
    }
    static DynamicBorrowCandidate preflightDynamicBorrowLocked(R8WordBuilder b,Runtime rt,Reg directory,R8NativeManagedLowering.Environment env,
                                                               ValueShape source,Reg recipientActor,Reg recipientScope,boolean write,Label denied,Label invalid){
        var view=R8NativeDynamicLowering.view(b,source,env,directory,invalid);Reg sourceId=source.word(0,64),type=env.index(b,source.type());
        Reg recipient=lookup(b,table(b,directory,"OwnerScopeRecord",invalid),recipientScope,invalid);
        equal(b,field(b,recipient,"OwnerScopeRecord","actor_id"),recipientActor,denied);
        expectedField(b,recipient,"OwnerScopeRecord","scope_kind",R8NativeSidecars.enumCode("ENUM_SCOPE_KIND","FUNCTION_FRAME"),denied);
        require(b,not(b,eq(b,recipientScope,rt.scope())),denied);nonzero(b,field(b,recipient,"OwnerScopeRecord","lifetime_id"),invalid);
        R8NativeManagedLowering.guardStoredOwner(b,directory,sourceId,b.literal(0),denied,invalid);
        constant(b,field(b,view.allocation(),"AllocationHeader","pin_count"),0,denied);
        if(write)R8NativeManagedLowering.guardCleanup(b,directory,sourceId,b.literal(0),denied,invalid);
        long stride=env.layouts().get(source.type().elementTypeId()).stride().longValueExact();
        Reg extent=checkedMultiply(b,view.capacity(),stride,invalid);
        R8NativeDynamicLowering.leaseAccess(b,view,directory,b.literal(0),extent,b.literal(0),view.capacity(),stride,write,denied,invalid);
        Reg parent=b.fresh();b.literal(parent,0);Label direct=b.label("dynamic-frame-loan-parent");b.branchZero(not(b,eq(b,view.ownerBinding(),sourceId)),direct);b.move(parent,view.ownerBinding());b.mark(direct);
        Table prior=R8NativeGuardLowering.slice(b,directory,field(b,view.allocation(),"AllocationHeader","lease_table_ref"),"ID_WORD",invalid);Directory arenas=arenaDirectory(b,rt,invalid);
        // Whole-array loans conflict independently of physical byte/element extent, even at zero capacity.
        Table leases=table(b,directory,"LeaseRecord",invalid);Reg index=b.fresh(),last=b.fresh();b.literal(index,0);b.literal(last,0);
        Label scan=b.label("dynamic-whole-loan-conflicts"),next=b.label("dynamic-whole-loan-next"),ready=b.label("dynamic-whole-loan-clear");
        b.mark(scan);b.branchZero(ult(b,index,prior.used()),ready);Reg id=loadWord(b,row(b,prior,index,invalid),0);require(b,ult(b,last,id),invalid);b.move(last,id);
        Reg actual=lookup(b,leases,id,invalid);equal(b,field(b,actual,"LeaseRecord","allocation_id"),view.allocationId(),invalid);equal(b,field(b,actual,"LeaseRecord","generation"),view.generation(),invalid);
        Reg state=field(b,actual,"LeaseRecord","state");b.branchZero(not(b,eq(b,state,code(b,"ENUM_LEASE_STATE","RELEASED"))),next);
        equal(b,state,code(b,"ENUM_LEASE_STATE","ACTIVE"),invalid);b.branchZero(not(b,R8NativeDynamicLowering.ancestor(b,view,directory,leases,id,invalid)),next);
        b.branchZero(R8NativeDynamicLowering.wholeLease(b,view,directory,id,invalid),next);
        if(write)b.jump(denied);else expectedField(b,actual,"LeaseRecord","access",R8NativeSidecars.enumCode("ENUM_LEASE_ACCESS","READ"),denied);
        b.mark(next);b.move(index,add(b,index,b.literal(1)));b.jump(scan);b.mark(ready);
        preflightSliceRange(b,arenas,prior,invalid);ownedSliceRetirementState(b,view.allocation(),prior,arenas,invalid);
        return new DynamicBorrowCandidate(view,sourceId,type,recipientActor,recipientScope,code(b,"ENUM_LEASE_ACCESS",write?"WRITE":"READ"),parent,extent);
    }
    record DynamicBorrowPrepared(DynamicBorrowCandidate candidate,MetadataBacking backing,Reg payload,Reg list,Reg listId,Reg descriptorId,Reg leaseId,
                                 Table prior,Reg priorBytes,Reg priorState,PreparedInsertion slices,PreparedInsertion leases,PreparedInsertion descriptors){}
    static DynamicBorrowPrepared prepareDynamicBorrowLocked(R8WordBuilder b,Runtime rt,Reg directory,DynamicBorrowCandidate candidate,
                                                             IdentityRange identities,Label growth,Label invalid){
        var view=candidate.view();String a="AllocationHeader",l="LeaseRecord",h="DescriptorHeader";Reg allocation=view.allocation();
        Ids ids=rangeIds(b,identities,invalid);Reg leaseId=ids.init(),listId=ids.cells(),zero=b.literal(0);
        Table prior=R8NativeGuardLowering.slice(b,directory,field(b,allocation,a,"lease_table_ref"),"ID_WORD",invalid);
        Directory arenas=arenaDirectory(b,rt,invalid);preflightSliceRange(b,arenas,prior,invalid);
        Reg priorState=ownedSliceRetirementState(b,allocation,prior,arenas,invalid),priorBytes=checkedMultiply(b,prior.used(),8,invalid);
        Reg count=checkedAdd(b,prior.used(),b.literal(1),invalid),listBytes=checkedMultiply(b,count,8,invalid);
        long payloadSize=R8NativeSidecars.stride("DynamicArrayPayload");Reg total=checkedAdd(b,b.literal(payloadSize),listBytes,invalid);
        MetadataBacking backing=prepareMetadataBacking(b,leaseMetadataRuntime(b,rt),directory,total,ids.remainder(),growth,invalid);
        Reg payload=backing.address(),list=checkedAdd(b,payload,b.literal(payloadSize),invalid);
        Table slices=table(b,directory,"SliceDescriptor",invalid),leases=table(b,directory,l,invalid),descriptors=table(b,directory,h,invalid);
        capacity(b,slices,2,growth,invalid);capacity(b,leases,1,growth,invalid);capacity(b,descriptors,1,growth,invalid);
        Label empty=b.label("dynamic-frame-loan-empty-prior");b.branchZero(priorBytes,empty);
        Reg end=checkedAdd(b,prior.base(),priorBytes,invalid),newEnd=checkedAdd(b,payload,total,invalid);
        constant(b,and(b,ult(b,prior.base(),newEnd),ult(b,payload,end)),0,invalid);b.mark(empty);
        PreparedInsertion sliceRows=insert(b,slices,"slice_id",List.of(slice(b,ids.payload(),"DYNAMIC_ARRAY_PAYLOAD",b.literal(1),payload,b.literal(payloadSize),backing.charge()),
                slice(b,listId,"ID_WORD",count,list,listBytes,backing.charge())),invalid);
        NewRecord lease=record(l,"lease_id",leaseId,"allocation_id",view.allocationId(),"generation",view.generation(),"holder_scope",candidate.recipientScope(),
                "lower",zero,"upper",candidate.extent(),"access",candidate.access(),"parent_lease",candidate.parent(),
                "state",code(b,"ENUM_LEASE_STATE","ACTIVE"),"pin_count",zero,"shared_scope",zero,"charge_id",field(b,leases.descriptor(),"TableDescriptor","charge_id"));
        PreparedInsertion leaseRows=insert(b,leases,"lease_id",List.of(lease),invalid);
        NewRecord descriptor=record(h,"descriptor_id",ids.descriptor(),"value_kind",code(b,"TYPE_KIND_CODE","dynamic_array"),"type_registry_index",candidate.typeIndex(),
                "state",code(b,"ENUM_VALUE_STATE","LIVE"),"owner_actor_id",candidate.recipientActor(),"scope_id",candidate.recipientScope(),"payload_ref",ids.payload(),
                "charge_id",field(b,descriptors.descriptor(),"TableDescriptor","charge_id"));
        return new DynamicBorrowPrepared(candidate,backing,payload,list,listId,ids.descriptor(),leaseId,prior,priorBytes,priorState,sliceRows,leaseRows,
                insert(b,descriptors,"descriptor_id",List.of(descriptor),invalid));
    }
    static LeaseTransition commitDynamicBorrowLocked(R8WordBuilder b,DynamicBorrowPrepared prepared){
        var view=prepared.candidate().view();String p="DynamicArrayPayload";
        setField(b,prepared.payload(),p,"allocation_id",view.allocationId());setField(b,prepared.payload(),p,"generation",view.generation());
        setField(b,prepared.payload(),p,"length",view.length());setField(b,prepared.payload(),p,"capacity",view.capacity());
        setField(b,prepared.payload(),p,"owner_lease",prepared.leaseId());
        copy(b,prepared.list(),prepared.prior().base(),prepared.priorBytes());b.storeWord(add(b,prepared.list(),prepared.priorBytes()),0,prepared.leaseId());
        commitMetadataBacking(b,prepared.backing());R8NativeMemoryTransaction.applyInsertion(b,prepared.slices());R8NativeMemoryTransaction.applyInsertion(b,prepared.leases());
        R8NativeMemoryTransaction.applyInsertion(b,prepared.descriptors());
        setField(b,view.allocation(),"AllocationHeader","lease_table_ref",prepared.listId());setField(b,prepared.prior().descriptor(),"SliceDescriptor","state",prepared.priorState());
        return new LeaseTransition(prepared.descriptorId(),prepared.leaseId(),view.allocationId(),view.generation(),prepared.candidate().recipientScope(),
                b.literal(0),prepared.candidate().extent(),prepared.candidate().access(),false);
    }
    record DynamicBorrowRetirement(R8NativeDynamicLowering.View view,Reg descriptor,Reg lease,Reg leaseId,Table payload,Reg payloadState){}
    static DynamicBorrowRetirement prepareDynamicBorrowReleaseLocked(R8WordBuilder b,Runtime rt,Reg directory,R8NativeManagedLowering.Environment env,
                                                                     ValueShape borrowed,Reg expectedLease,Label denied,Label invalid){
        var view=R8NativeDynamicLowering.view(b,borrowed,env,directory,invalid);constant(b,view.borrowed(),1,denied);
        Reg descriptor=borrowed.word(0,64),leaseId=view.ownerBinding();equal(b,leaseId,expectedLease,denied);
        String l="LeaseRecord",h="DescriptorHeader";Table leases=table(b,directory,l,invalid);
        Reg lease=lookup(b,leases,leaseId,invalid);constant(b,field(b,lease,l,"pin_count"),0,denied);
        constant(b,field(b,view.allocation(),"AllocationHeader","pin_count"),0,denied);
        R8NativeManagedLowering.guardStoredOwner(b,directory,descriptor,b.literal(0),denied,invalid);
        R8NativeManagedLowering.guardCleanup(b,directory,descriptor,b.literal(0),denied,invalid);
        Table ids=R8NativeGuardLowering.slice(b,directory,field(b,view.allocation(),"AllocationHeader","lease_table_ref"),"ID_WORD",invalid);
        Reg index=b.fresh(),found=b.fresh();b.literal(index,0);b.literal(found,0);
        Label children=b.label("dynamic-loan-child-scan"),next=b.label("dynamic-loan-child-next"),done=b.label("dynamic-loan-children-clear");
        b.mark(children);b.branchZero(ult(b,index,ids.used()),done);Reg id=loadWord(b,row(b,ids,index,invalid),0),actual=lookup(b,leases,id,invalid);
        equal(b,field(b,actual,l,"allocation_id"),view.allocationId(),invalid);equal(b,field(b,actual,l,"generation"),view.generation(),invalid);
        b.move(found,binary(b,"OR",found,eq(b,id,leaseId)));b.branchZero(eq(b,field(b,actual,l,"parent_lease"),leaseId),next);
        expectedField(b,actual,l,"state",R8NativeSidecars.enumCode("ENUM_LEASE_STATE","RELEASED"),denied);
        b.mark(next);b.move(index,add(b,index,b.literal(1)));b.jump(children);b.mark(done);constant(b,found,1,invalid);
        Table descriptors=table(b,directory,h,invalid);b.literal(index,0);
        Label scan=b.label("dynamic-loan-private-payload"),other=b.label("dynamic-loan-private-payload-next"),ready=b.label("dynamic-loan-private-payload-proven");
        b.mark(scan);b.branchZero(ult(b,index,descriptors.used()),ready);Reg candidate=row(b,descriptors,index,invalid);
        b.branchZero(and(b,not(b,eq(b,field(b,candidate,h,"descriptor_id"),descriptor)),eq(b,field(b,candidate,h,"state"),code(b,"ENUM_VALUE_STATE","LIVE"))),other);
        constant(b,eq(b,field(b,candidate,h,"payload_ref"),field(b,view.descriptor(),h,"payload_ref")),0,invalid);
        Label nonDynamic=b.label("dynamic-loan-other-carrier");b.branchZero(eq(b,field(b,candidate,h,"value_kind"),code(b,"TYPE_KIND_CODE","dynamic_array")),nonDynamic);
        Reg candidatePayload=fixedPayload(b,directory,candidate,"DYNAMIC_ARRAY_PAYLOAD",invalid);
        constant(b,eq(b,field(b,candidatePayload,"DynamicArrayPayload","owner_lease"),leaseId),0,invalid);b.mark(nonDynamic);
        b.mark(other);b.move(index,add(b,index,b.literal(1)));b.jump(scan);b.mark(ready);
        Table payload=R8NativeGuardLowering.slice(b,directory,field(b,view.descriptor(),h,"payload_ref"),"DYNAMIC_ARRAY_PAYLOAD",invalid);Directory arenas=arenaDirectory(b,rt,invalid);
        preflightSliceRange(b,arenas,payload,invalid);Reg payloadState=ownedSliceRetirementState(b,view.allocation(),payload,arenas,invalid);
        return new DynamicBorrowRetirement(view,descriptor,lease,leaseId,payload,payloadState);
    }
    static void commitDynamicBorrowReleaseLocked(R8WordBuilder b,DynamicBorrowRetirement prepared){
        setField(b,prepared.view().descriptor(),"DescriptorHeader","state",code(b,"ENUM_VALUE_STATE","CLOSED"));
        setField(b,prepared.payload().descriptor(),"SliceDescriptor","state",prepared.payloadState());
        setField(b,prepared.lease(),"LeaseRecord","state",code(b,"ENUM_LEASE_STATE","RELEASED"));
    }
    /** Issue an ordinary reference lease and its protected reference descriptor in one directory transaction. */
    static LeaseTransition borrow(R8WordBuilder b,Runtime rt,Reg descriptorId,Reg sourceType,Reg targetType,String extent,boolean write,
                                  Label growth,Label rights,Label lifetime,Label conflict,Label invalid){
        Reg ledger=ledger(b,rt.context(),invalid);Ids ids=ids(b,ledger,invalid);
        Reg directory=directory(b,rt.context(),invalid),gate=directoryLock(b,directory);acquire(b,gate);
        Label grow=b.label("borrow-growth"),right=b.label("borrow-rights"),life=b.label("borrow-lifetime"),
                clash=b.label("borrow-conflict"),bad=b.label("borrow-invalid"),done=b.label("borrow-published");
        currentScope(b,rt,directory,extent,life,bad);
        Reference ref=reference(b,directory,descriptorId,sourceType,right);
        holder(b,directory,rt,ref,right);
        String a="AllocationHeader";Reg allocation=ref.allocation(),zero=b.literal(0);
        constant(b,ref.leaseId(),0,right);constant(b,and(b,ref.rights(),b.literal(write?3:1)),write?3:1,right);
        equal(b,field(b,allocation,a,"owner_actor_id"),rt.actor(),right);equal(b,field(b,allocation,a,"scope_id"),rt.scope(),life);
        expectedField(b,allocation,a,"shared_mode",R8NativeSidecars.enumCode("ENUM_SHARED_MODE","EXCLUSIVE"),clash);
        constant(b,field(b,allocation,a,"pin_count"),0,clash);
        if(write)noCleanup(b,directory,ref,clash,bad);
        Directory arenas=arenaDirectory(b,rt,bad);
        Table prior=R8NativeGuardLowering.slice(b,directory,field(b,allocation,a,"lease_table_ref"),"ID_WORD",bad);
        borrowConflicts(b,directory,ref,prior,write,clash,bad);preflightSliceRange(b,arenas,prior,bad);
        Table path=R8NativeGuardLowering.slice(b,directory,field(b,ref.payload(),"ReferencePayload","reference_identity"),"PATH_STEP",bad);
        Reg leaseId=ids.init(),listId=ids.cells(),access=code(b,"ENUM_LEASE_ACCESS",write?"WRITE":"READ");
        Reg nextCount=checkedAdd(b,prior.used(),b.literal(1),bad),nextBytes=checkedMultiply(b,nextCount,8,bad);
        Reg previousBytes=checkedMultiply(b,prior.used(),8,bad);
        Reg parent=ref.leaseId();
        Table leases=table(b,directory,"LeaseRecord",bad);capacity(b,leases,1,grow,bad);
        NewRecord leaseRecord=record("LeaseRecord","lease_id",leaseId,"allocation_id",ref.allocationId(),"generation",ref.generation(),
                "holder_scope",rt.scope(),"lower",ref.lower(),"upper",ref.upper(),"access",access,"parent_lease",parent,
                "state",code(b,"ENUM_LEASE_STATE","ACTIVE"),"pin_count",zero,"shared_scope",zero,
                "charge_id",field(b,leases.descriptor(),"TableDescriptor","charge_id"));
        PreparedInsertion leaseInsertion=insert(b,leases,"lease_id",List.of(leaseRecord),bad);
        RefPlan plan=new RefPlan(ref,targetType,ref.offset(),ref.lower(),ref.upper(),b.literal(write?3:1),rt.actor(),rt.scope(),
                leaseId,field(b,ref.payload(),"ReferencePayload","logical_view_id"),ref.life(),path,null);
        Derived derived=prepareDerived(b,leaseMetadataRuntime(b,rt),directory,arenas,plan,ids,new ExtraSlice(listId,"ID_WORD",nextCount,nextBytes),grow,bad);
        Arena original=arena(b,arenas,field(b,allocation,a,"region_contract_id"),bad);
        Reg originalLo=checkedSubtract(b,field(b,allocation,a,"physical_base"),original.base(),bad);
        Reg originalHi=checkedAdd(b,originalLo,field(b,allocation,a,"charged_extent_bytes"),bad);
        atMost(b,originalHi,original.extent(),bad);
        // Old lease ID slice is immutable until the replacement list and all metadata are ready.
        Label noPrior=b.label("borrow-empty-prior-list");b.branchZero(previousBytes,noPrior);
        Reg priorEnd=checkedAdd(b,prior.base(),previousBytes,bad),nextEnd=checkedAdd(b,derived.extraBase(),nextBytes,bad);
        constant(b,and(b,ult(b,prior.base(),nextEnd),ult(b,derived.extraBase(),priorEnd)),0,bad);b.mark(noPrior);
        copy(b,derived.extraBase(),prior.base(),previousBytes);
        b.storeWord(add(b,derived.extraBase(),previousBytes),0,leaseId);
        publishDerived(b,derived);R8NativeMemoryTransaction.applyInsertion(b,leaseInsertion);
        setField(b,allocation,a,"lease_table_ref",listId);
        retireSlice(b,prior,original,originalLo,originalHi,bad);
        release(b,gate);b.jump(done);
        b.mark(grow);release(b,gate);b.jump(growth);b.mark(right);release(b,gate);b.jump(rights);
        b.mark(life);release(b,gate);b.jump(lifetime);b.mark(clash);release(b,gate);b.jump(conflict);
        b.mark(bad);release(b,gate);b.jump(invalid);b.mark(done);
        return new LeaseTransition(ids.descriptor(),leaseId,ref.allocationId(),ref.generation(),rt.scope(),ref.lower(),ref.upper(),access,false);
    }
    private static void noCleanupForDescriptor(R8WordBuilder b,Reg directory,Reg descriptor,Label conflict,Label invalid){
        Table reservations=table(b,directory,"CleanupReservationRecord",invalid),resources=table(b,directory,"CleanupResourceRecord",invalid);
        String r=reservations.kind();Reg i=b.fresh();b.literal(i,0);
        Label scan=b.label("borrow-cleanup-scan"),next=b.label("borrow-cleanup-next"),done=b.label("borrow-cleanup-ready");
        b.mark(scan);b.branchZero(ult(b,i,reservations.used()),done);
        Reg entry=row(b,reservations,i,invalid),state=field(b,entry,r,"state");
        Reg unresolved=eq(b,state,code(b,"ENUM_CLEANUP_STATE","UNKNOWN"));
        Reg armed=binary(b,"OR",unresolved,binary(b,"OR",eq(b,state,code(b,"ENUM_CLEANUP_STATE","REGISTERED")),eq(b,state,code(b,"ENUM_CLEANUP_STATE","RUNNING"))));
        b.branchZero(armed,next);
        Reg resource=lookup(b,resources,field(b,entry,r,"resource_identity"),invalid);
        Reg related=eq(b,field(b,resource,"CleanupResourceRecord","descriptor_id"),field(b,descriptor,"DescriptorHeader","descriptor_id"));
        constant(b,and(b,related,unresolved),0,invalid);constant(b,related,0,conflict);
        b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);
    }
    /** Retire an ordinary live lease once, preserving allocation generation and invalidating every actual dependent reference. */
    record BorrowRetirement(Reference reference,Reg descriptorId,Reg lease,Reg leaseId,Reg lower,Reg upper,Reg access){}
    static LeaseTransition releaseBorrow(R8WordBuilder b,Runtime rt,Reg descriptorId,Reg typeIndex,boolean write,
                                         Label token,Label conflict,Label invalid){
        Reg directory=directory(b,rt.context(),invalid),gate=directoryLock(b,directory);acquire(b,gate);
        Label bad=b.label("release-borrow-invalid"),denied=b.label("release-borrow-token"),busy=b.label("release-borrow-conflict"),done=b.label("release-borrow-published");
        BorrowRetirement prepared=prepareBorrowReleaseLocked(b,rt,directory,descriptorId,typeIndex,b.literal(R8NativeSidecars.enumCode("ENUM_LEASE_ACCESS",write?"WRITE":"READ")),denied,busy,bad);
        Label unknown=b.label("release-borrow-publication-unknown");
        commitBorrowReleaseLocked(b,rt,directory,prepared.reference().allocation(),prepared.reference().allocationId(),prepared.reference().generation(),prepared.lease(),prepared.leaseId(),unknown);
        release(b,gate);b.jump(done);
        b.mark(unknown);setField(b,prepared.lease(),"LeaseRecord","state",code(b,"ENUM_LEASE_STATE","UNKNOWN"));
        setField(b,prepared.reference().allocation(),"AllocationHeader","state",code(b,"ENUM_ALLOC_STATE","UNKNOWN"));
        setField(b,prepared.reference().descriptor(),"DescriptorHeader","state",code(b,"ENUM_VALUE_STATE","UNKNOWN"));release(b,gate);b.jump(invalid);
        b.mark(denied);release(b,gate);b.jump(token);b.mark(busy);release(b,gate);b.jump(conflict);
        b.mark(bad);release(b,gate);b.jump(invalid);b.mark(done);
        return new LeaseTransition(descriptorId,prepared.leaseId(),prepared.reference().allocationId(),prepared.reference().generation(),rt.scope(),prepared.lower(),prepared.upper(),prepared.access(),true);
    }
    /** Complete ordinary lease release preflight without changing access or returning physical backing; directory gate held. */
    static BorrowRetirement prepareBorrowReleaseLocked(R8WordBuilder b,Runtime rt,Reg directory,Reg descriptorId,Reg typeIndex,Reg expectedAccess,
                                                       Label denied,Label busy,Label bad){
        return prepareBorrowReleaseLocked(b,rt,directory,descriptorId,typeIndex,expectedAccess,false,denied,busy,bad);
    }
    /** Retained frame lease survives a MOVED final view. Exact lease identity, not a stale reference, authorizes closure. */
    record LeaseOnlyRetirement(Reg allocation,Reg allocationId,Reg generation,Reg lease,Reg leaseId,Reg access){}
    static LeaseOnlyRetirement prepareBorrowLeaseOnlyLocked(R8WordBuilder b,Runtime rt,Reg directory,Reg allocationId,Reg generation,
                                                            Reg leaseId,Reg access,Label denied,Label invalid){
        return prepareBorrowLeaseOnlyLocked(b,rt,directory,allocationId,generation,leaseId,access,null,denied,invalid);
    }
    private static LeaseOnlyRetirement prepareBorrowLeaseOnlyLocked(R8WordBuilder b,Runtime rt,Reg directory,Reg allocationId,Reg generation,
                                                            Reg leaseId,Reg access,Reg permittedActiveChild,Label denied,Label invalid){
        String a="AllocationHeader",l="LeaseRecord";Reg allocation=lookup(b,table(b,directory,a,invalid),allocationId,invalid);
        equal(b,field(b,allocation,a,"generation"),generation,invalid);expectedField(b,allocation,a,"state",R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","LIVE"),denied);
        constant(b,field(b,allocation,a,"pin_count"),0,denied);Table leases=table(b,directory,l,invalid);Reg lease=lookup(b,leases,leaseId,invalid);
        equal(b,field(b,lease,l,"allocation_id"),allocationId,invalid);equal(b,field(b,lease,l,"generation"),generation,invalid);
        equal(b,field(b,lease,l,"holder_scope"),rt.scope(),denied);expectedField(b,lease,l,"state",R8NativeSidecars.enumCode("ENUM_LEASE_STATE","ACTIVE"),denied);
        equal(b,field(b,lease,l,"access"),access,denied);require(b,binary(b,"OR",eq(b,access,code(b,"ENUM_LEASE_ACCESS","READ")),eq(b,access,code(b,"ENUM_LEASE_ACCESS","WRITE"))),denied);
        constant(b,field(b,lease,l,"shared_scope"),0,denied);constant(b,field(b,lease,l,"pin_count"),0,denied);
        atMost(b,field(b,lease,l,"lower"),field(b,lease,l,"upper"),invalid);atMost(b,field(b,lease,l,"upper"),field(b,allocation,a,"size_bytes"),invalid);
        Table ids=R8NativeGuardLowering.slice(b,directory,field(b,allocation,a,"lease_table_ref"),"ID_WORD",invalid);
        Reg index=b.fresh(),found=b.fresh(),activeChild=b.fresh();b.literal(index,0);b.literal(found,0);b.literal(activeChild,0);
        Label scan=b.label("frame-lease-only-children"),next=b.label("frame-lease-only-child-next"),done=b.label("frame-lease-only-clear");
        b.mark(scan);b.branchZero(ult(b,index,ids.used()),done);Reg id=loadWord(b,row(b,ids,index,invalid),0),actual=lookup(b,leases,id,invalid);
        equal(b,field(b,actual,l,"allocation_id"),allocationId,invalid);equal(b,field(b,actual,l,"generation"),generation,invalid);
        b.move(found,binary(b,"OR",found,eq(b,id,leaseId)));b.branchZero(eq(b,field(b,actual,l,"parent_lease"),leaseId),next);
        if(permittedActiveChild!=null){
            Label otherChild=b.label("frame-lease-only-unpermitted-child");b.branchZero(eq(b,id,permittedActiveChild),otherChild);
            constant(b,activeChild,0,invalid);expectedField(b,actual,l,"state",R8NativeSidecars.enumCode("ENUM_LEASE_STATE","ACTIVE"),denied);b.literal(activeChild,1);b.jump(next);b.mark(otherChild);
        }
        expectedField(b,actual,l,"state",R8NativeSidecars.enumCode("ENUM_LEASE_STATE","RELEASED"),denied);b.mark(next);b.move(index,add(b,index,b.literal(1)));b.jump(scan);b.mark(done);constant(b,found,1,invalid);
        if(permittedActiveChild!=null)constant(b,activeChild,1,invalid);
        Table descriptors=table(b,directory,"DescriptorHeader",invalid);b.literal(index,0);
        Label dynamicScan=b.label("frame-lease-only-dynamic-kind"),dynamicNext=b.label("frame-lease-only-other-kind"),dynamicDone=b.label("frame-lease-only-dynamic-clear");
        b.mark(dynamicScan);b.branchZero(ult(b,index,descriptors.used()),dynamicDone);Reg dynamic=row(b,descriptors,index,invalid);
        b.branchZero(and(b,eq(b,field(b,dynamic,"DescriptorHeader","value_kind"),code(b,"TYPE_KIND_CODE","dynamic_array")),
                eq(b,field(b,dynamic,"DescriptorHeader","state"),code(b,"ENUM_VALUE_STATE","LIVE"))),dynamicNext);
        Reg dynamicPayload=fixedPayload(b,directory,dynamic,"DYNAMIC_ARRAY_PAYLOAD",invalid);
        constant(b,eq(b,field(b,dynamicPayload,"DynamicArrayPayload","owner_lease"),leaseId),0,denied);
        b.mark(dynamicNext);b.move(index,add(b,index,b.literal(1)));b.jump(dynamicScan);b.mark(dynamicDone);
        Directory arenas=arenaDirectory(b,rt,invalid);
        matchingReferences(b,directory,new AllocationIdentity(allocation,allocationId,generation),(descriptor,payload,payloadSlice,path)->{
            Label other=b.label("frame-lease-only-other-reference");b.branchZero(eq(b,field(b,payload,"ReferencePayload","lease_id"),leaseId),other);
            equal(b,field(b,descriptor,"DescriptorHeader","scope_id"),rt.scope(),denied);preflightSliceRange(b,arenas,payloadSlice,invalid);preflightSliceRange(b,arenas,path,invalid);
            ownedSliceRetirementState(b,allocation,payloadSlice,arenas,invalid);ownedSliceRetirementState(b,allocation,path,arenas,invalid);noCleanupForDescriptor(b,directory,descriptor,denied,invalid);
            Table cells=table(b,directory,"TypedCellRecord",invalid);Reg c=b.fresh();b.literal(c,0);
            Label cellScan=b.label("frame-lease-only-stored-owner"),cellNext=b.label("frame-lease-only-cell-next"),cellDone=b.label("frame-lease-only-cells-clear");
            b.mark(cellScan);b.branchZero(ult(b,c,cells.used()),cellDone);Reg cell=row(b,cells,c,invalid);
            b.branchZero(eq(b,field(b,cell,"TypedCellRecord","descriptor_id"),field(b,descriptor,"DescriptorHeader","descriptor_id")),cellNext);
            Reg state=field(b,cell,"TypedCellRecord","value_state");constant(b,eq(b,state,code(b,"ENUM_VALUE_STATE","UNKNOWN")),0,invalid);
            b.branchZero(eq(b,state,code(b,"ENUM_VALUE_STATE","VALID")),cellNext);constant(b,field(b,cell,"TypedCellRecord","owner_scope"),0,denied);
            b.mark(cellNext);b.move(c,add(b,c,b.literal(1)));b.jump(cellScan);b.mark(cellDone);b.mark(other);
        },invalid);
        return new LeaseOnlyRetirement(allocation,allocationId,generation,lease,leaseId,access);
    }
    /** Group staging defers active child validation until every exact member and its commit order are available. */
    static BorrowRetirement prepareBorrowReleaseLocked(R8WordBuilder b,Runtime rt,Reg directory,Reg descriptorId,Reg typeIndex,Reg expectedAccess,
                                                       boolean grouped,Label denied,Label busy,Label bad){
        Reference ref=reference(b,directory,descriptorId,typeIndex,denied,bad);holder(b,directory,rt,ref,denied);
        Reg leaseId=ref.leaseId();nonzero(b,leaseId,denied);
        String k="LeaseRecord",a="AllocationHeader";Table leases=table(b,directory,k,bad);
        Reg lease=lookup(b,leases,leaseId,bad),access=field(b,lease,k,"access"),leaseLo=field(b,lease,k,"lower"),leaseHi=field(b,lease,k,"upper");
        equal(b,access,expectedAccess,denied);
        require(b,binary(b,"OR",eq(b,access,code(b,"ENUM_LEASE_ACCESS","WRITE")),eq(b,access,code(b,"ENUM_LEASE_ACCESS","READ"))),denied);
        constant(b,field(b,lease,k,"shared_scope"),0,denied);
        equal(b,field(b,lease,k,"allocation_id"),ref.allocationId(),bad);
        equal(b,field(b,lease,k,"generation"),ref.generation(),bad);
        equal(b,field(b,lease,k,"holder_scope"),rt.scope(),denied);
        expectedField(b,lease,k,"state",R8NativeSidecars.enumCode("ENUM_LEASE_STATE","ACTIVE"),denied);
        constant(b,field(b,lease,k,"pin_count"),0,busy);
        constant(b,field(b,ref.allocation(),a,"pin_count"),0,busy);
        Table ids=R8NativeGuardLowering.slice(b,directory,field(b,ref.allocation(),a,"lease_table_ref"),"ID_WORD",bad);
        Reg i=b.fresh(),present=b.fresh();b.literal(i,0);b.literal(present,0);
        Label scan=b.label("release-child-scan"),next=b.label("release-child-next"),ready=b.label("release-child-clear");
        b.mark(scan);b.branchZero(ult(b,i,ids.used()),ready);
        Reg id=loadWord(b,row(b,ids,i,bad),0),entry=lookup(b,leases,id,bad);
        equal(b,field(b,entry,k,"allocation_id"),ref.allocationId(),bad);equal(b,field(b,entry,k,"generation"),ref.generation(),bad);
        b.move(present,binary(b,"OR",present,eq(b,id,leaseId)));
        b.branchZero(eq(b,field(b,entry,k,"parent_lease"),leaseId),next);
        if(grouped){Reg state=field(b,entry,k,"state");
            require(b,binary(b,"OR",eq(b,state,code(b,"ENUM_LEASE_STATE","RELEASED")),eq(b,state,code(b,"ENUM_LEASE_STATE","ACTIVE"))),bad);
        }else expectedField(b,entry,k,"state",R8NativeSidecars.enumCode("ENUM_LEASE_STATE","RELEASED"),busy);
        b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(ready);constant(b,present,1,bad);
        Directory arenas=arenaDirectory(b,rt,bad);
        matchingReferences(b,directory,allocationOf(ref),(descriptor,payload,payloadSlice,path)->{
            Label other=b.label("release-other-reference");
            b.branchZero(eq(b,field(b,payload,"ReferencePayload","lease_id"),leaseId),other);
            preflightSliceRange(b,arenas,payloadSlice,bad);preflightSliceRange(b,arenas,path,bad);
            ownedSliceRetirementState(b,ref.allocation(),payloadSlice,arenas,bad);ownedSliceRetirementState(b,ref.allocation(),path,arenas,bad);
            noCleanupForDescriptor(b,directory,descriptor,busy,bad);b.mark(other);
        },bad);
        return new BorrowRetirement(ref,descriptorId,lease,leaseId,leaseLo,leaseHi,access);
    }
    /** All guards precede the first dependent closure; allocation generation and underlying physical region remain intact. */
    static void commitBorrowReleaseLocked(R8WordBuilder b,Runtime rt,Reg directory,Reg allocation,Reg allocationId,Reg generation,Reg lease,Reg leaseId,Label unknown){
        Directory arenas=arenaDirectory(b,rt,unknown);String l="LeaseRecord",a="AllocationHeader";
        equal(b,field(b,allocation,a,"allocation_id"),allocationId,unknown);equal(b,field(b,allocation,a,"generation"),generation,unknown);
        expectedField(b,allocation,a,"state",R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","LIVE"),unknown);
        equal(b,field(b,lease,l,"lease_id"),leaseId,unknown);equal(b,field(b,lease,l,"allocation_id"),allocationId,unknown);equal(b,field(b,lease,l,"generation"),generation,unknown);
        equal(b,field(b,lease,l,"holder_scope"),rt.scope(),unknown);expectedField(b,lease,l,"state",R8NativeSidecars.enumCode("ENUM_LEASE_STATE","ACTIVE"),unknown);
        constant(b,field(b,lease,l,"shared_scope"),0,unknown);constant(b,field(b,lease,l,"pin_count"),0,unknown);constant(b,field(b,allocation,a,"pin_count"),0,unknown);
        Table ids=R8NativeGuardLowering.slice(b,directory,field(b,allocation,a,"lease_table_ref"),"ID_WORD",unknown),leases=table(b,directory,l,unknown);
        Reg i=b.fresh();b.literal(i,0);Label loop=b.label("release-ordered-children"),next=b.label("release-ordered-child-next"),ready=b.label("release-ordered-children-cleared");
        b.mark(loop);b.branchZero(ult(b,i,ids.used()),ready);Reg child=lookup(b,leases,loadWord(b,row(b,ids,i,unknown),0),unknown);
        equal(b,field(b,child,l,"allocation_id"),allocationId,unknown);equal(b,field(b,child,l,"generation"),generation,unknown);
        b.branchZero(eq(b,field(b,child,l,"parent_lease"),leaseId),next);expectedField(b,child,l,"state",R8NativeSidecars.enumCode("ENUM_LEASE_STATE","RELEASED"),unknown);
        b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(loop);b.mark(ready);
        matchingReferences(b,directory,new AllocationIdentity(allocation,allocationId,generation),(descriptor,payload,payloadSlice,path)->{
            Label other=b.label("release-other-live-reference");
            b.branchZero(eq(b,field(b,payload,"ReferencePayload","lease_id"),leaseId),other);
            Reg payloadState=ownedSliceRetirementState(b,allocation,payloadSlice,arenas,unknown),pathState=ownedSliceRetirementState(b,allocation,path,arenas,unknown);
            setField(b,descriptor,"DescriptorHeader","state",code(b,"ENUM_VALUE_STATE","CLOSED"));
            setField(b,payloadSlice.descriptor(),"SliceDescriptor","state",payloadState);setField(b,path.descriptor(),"SliceDescriptor","state",pathState);b.mark(other);
        },unknown);
        setField(b,lease,"LeaseRecord","state",code(b,"ENUM_LEASE_STATE","RELEASED"));
    }
    record IdentityRange(Reg cursor,Reg end){
        Reg next(R8WordBuilder b,Label fail){
            require(b,ult(b,cursor,end),fail);Reg result=b.fresh();b.move(result,cursor);b.move(cursor,add(b,cursor,b.literal(1)));return result;
        }
        Reg block(R8WordBuilder b,Reg count,Label fail){
            Reg result=b.fresh();b.move(result,cursor);Reg after=checkedAdd(b,cursor,count,fail);
            atMost(b,after,end,fail);b.move(cursor,after);return result;
        }
    }
    static IdentityRange reserveIdentityRange(R8WordBuilder b,Runtime runtime,Reg count,Label invalid){
        nonzero(b,count,invalid);Reg ledger=ledger(b,runtime.context(),invalid),gate=ledgerLock(b,ledger);acquire(b,gate);
        Label fail=b.label("reserve-native-ids-invalid"),done=b.label("reserve-native-ids-ready");
        Reg first=field(b,ledger,"LedgerDirectoryPrefix","next_identity");nonzero(b,first,fail);
        Reg end=checkedAdd(b,first,count,fail);setField(b,ledger,"LedgerDirectoryPrefix","next_identity",end);release(b,gate);b.jump(done);
        b.mark(fail);release(b,gate);b.jump(invalid);b.mark(done);
        Reg cursor=b.fresh();b.move(cursor,first);return new IdentityRange(cursor,end);
    }
    static final class MetadataBacking {
        private final Reg address,bytes,arenaId,charge,intervalId;private final Fit fit;private final IntervalChange interval;private boolean committed;
        private MetadataBacking(Reg address,Reg bytes,Reg arenaId,Reg charge,Reg intervalId,Fit fit,IntervalChange interval){
            this.address=address;this.bytes=bytes;this.arenaId=arenaId;this.charge=charge;this.intervalId=intervalId;this.fit=fit;this.interval=interval;
        }
        Reg address(){return address;}Reg bytes(){return bytes;}Reg arenaId(){return arenaId;}Reg charge(){return charge;}
    }
    /** Directory gate held. Select but do not consume the exact backing interval until transaction publication. */
    static MetadataBacking prepareMetadataBacking(R8WordBuilder b,Runtime rt,Reg directory,Reg bytes,Reg intervalId,Label unavailable,Label invalid){
        Reg address=b.fresh(),arenaId=b.fresh(),charge=b.fresh();Label empty=b.label("metadata-no-backing"),done=b.label("metadata-backing-ready");
        b.branchZero(bytes,empty);Directory arenas=arenaDirectory(b,rt,invalid);
        Request request=new Request("HEAP",b.literal(0),b.literal(0),bytes,b.literal(8),8,0,false,false);
        Fit fit=firstFit(b,directory,arenas,rt,request,bytes,b.literal(8),unavailable,invalid);
        IntervalChange interval=prepareInterval(b,fit,intervalId,unavailable,invalid);
        b.move(address,fit.address());b.move(arenaId,fit.arena().id());b.move(charge,fit.arena().charge());b.jump(done);
        b.mark(empty);b.literal(address,0);b.literal(arenaId,0);b.literal(charge,0);b.mark(done);
        return new MetadataBacking(address,bytes,arenaId,charge,intervalId,fit,interval);
    }
    /** Reserve metadata from the same private free-table simulation as a contained owner retirement. */
    static MetadataBacking prepareMetadataBackingShadow(R8WordBuilder b,Runtime rt,Reg bytes,Reg intervalId,RetirementShadow shadow,Label unavailable,Label invalid){
        nonzero(b,bytes,invalid);Directory arenas=arenaDirectory(b,rt,invalid);
        Request request=new Request("HEAP",b.literal(0),b.literal(0),bytes,b.literal(8),8,0,false,false);
        Fit fit=firstFit(b,retirementShadowTable(b,shadow),arenas,rt,request,bytes,b.literal(8),unavailable,invalid);
        IntervalChange change=prepareInterval(b,fit,intervalId,unavailable,invalid);applyInterval(b,fit,change);
        MetadataBacking backing=new MetadataBacking(fit.address(),bytes,fit.arena().id(),fit.arena().charge(),intervalId,fit,change);backing.committed=true;return backing;
    }
    /** Seed a later publisher prefix with the exact earlier staged metadata interval without publishing either. */
    static void previewPreparedMetadataLocked(R8WordBuilder b,Runtime rt,MetadataBacking actual,RetirementShadow shadow,Label grow,Label unknown){
        Label empty=b.label("metadata-prefix-predecessor-empty");b.branchZero(actual.bytes,empty);
        var expected=prepareMetadataBackingShadow(b,rt,actual.bytes,actual.intervalId,shadow,grow,unknown);
        equal(b,expected.address(),actual.address(),unknown);equal(b,expected.arenaId(),actual.arenaId(),unknown);equal(b,expected.charge(),actual.charge(),unknown);
        b.mark(empty);
    }
    static void commitMetadataBacking(R8WordBuilder b,MetadataBacking staged){
        if(staged.committed)throw invalid("Actual metadata backing publication emitted twice");staged.committed=true;
        Label done=b.label("metadata-backing-committed");b.branchZero(staged.bytes,done);applyInterval(b,staged.fit,staged.interval);b.mark(done);
    }

    /** Ordinary memory access to managed storage must refer to the actually charged native arena extent. */
    static void verifyManagedArenaLocked(R8WordBuilder b,Runtime rt,Reg allocation,Label denied,Label invalid){
        String a="AllocationHeader";Directory arenas=arenaDirectory(b,rt,invalid);Arena found=arena(b,arenas,field(b,allocation,a,"region_contract_id"),invalid);
        constant(b,found.state(),R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","LIVE"),invalid);
        equal(b,found.kind(),field(b,allocation,a,"kind"),denied);equal(b,found.charge(),field(b,allocation,a,"charge_id"),invalid);
        Reg base=field(b,allocation,a,"physical_base"),charged=field(b,allocation,a,"charged_extent_bytes"),size=field(b,allocation,a,"size_bytes");
        nonzero(b,charged,invalid);atMost(b,size,charged,invalid);atMost(b,found.base(),base,invalid);
        atMost(b,checkedAdd(b,checkedSubtract(b,base,found.base(),invalid),charged,invalid),found.extent(),invalid);
        Label heap=b.label("managed-arena-heap-scope");b.branchZero(eq(b,found.kind(),code(b,"ENUM_ALLOCATION_KIND","STACK")),heap);
        equal(b,found.owner(),field(b,allocation,a,"scope_id"),denied);b.mark(heap);
    }

    /** Return exact private, already-consumed scratch after its last use, under the memory directory gate.
     * The caller owns the scratch runtime reservation and has retained every required observation. */
    static void releaseMetadataBackingLocked(R8WordBuilder b,Runtime rt,Reg directory,MetadataBacking actual,Reg intervalId,Label capacity,Label invalid){
        if(!actual.committed)throw invalid("Actual metadata scratch was not committed");
        nonzero(b,actual.bytes(),invalid);Arena found=arena(b,arenaDirectory(b,rt,invalid),actual.arenaId(),invalid);
        constant(b,found.state(),R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","LIVE"),invalid);equal(b,found.charge(),actual.charge(),invalid);
        Reg lower=checkedSubtract(b,actual.address(),found.base(),invalid),upper=checkedAdd(b,lower,actual.bytes(),invalid);
        ReturnedExtent returned=prepareReturn(b,directory,found,lower,upper,intervalId,capacity,invalid);applyReturn(b,returned);
    }

    /** External registration cannot alias any live or unresolved reserved native arena, including unused intervals. Directory gate held. */
    static void requireExternalDisjointArenaLocked(R8WordBuilder b,Runtime runtime,Reg address,Reg extent,Label overlap,Label invalid){
        Directory directory=arenaDirectory(b,runtime,invalid);Reg end=checkedAdd(b,address,extent,invalid),index=b.fresh("extern-arena-index");b.literal(index,0);
        Reg rootEnd=checkedAdd(b,runtime.arenaDirectory(),b.literal(DIRECTORY_BYTES),invalid),directoryEnd=checkedAdd(b,directory.base(),directory.extent(),invalid);
        constant(b,and(b,not(b,eq(b,extent,b.literal(0))),and(b,ult(b,address,rootEnd),ult(b,runtime.arenaDirectory(),end))),0,overlap);
        constant(b,and(b,and(b,not(b,eq(b,extent,b.literal(0))),not(b,eq(b,directory.extent(),b.literal(0)))),and(b,ult(b,address,directoryEnd),ult(b,directory.base(),end))),0,overlap);
        Label scan=b.label("extern-arena-overlap-scan"),next=b.label("extern-arena-overlap-next"),done=b.label("extern-arenas-disjoint");b.mark(scan);b.branchZero(ult(b,index,directory.used()),done);
        Reg item=checkedAdd(b,directory.base(),checkedMultiply(b,index,ARENA_BYTES,invalid),invalid),id=loadWord(b,item,0);nonzero(b,id,invalid);Arena actual=arena(b,directory,id,invalid);
        Reg state=actual.state();Reg known=binary(b,"OR",eq(b,state,code(b,"ENUM_ALLOC_STATE","LIVE")),binary(b,"OR",eq(b,state,code(b,"ENUM_ALLOC_STATE","RELEASE_PENDING")),eq(b,state,code(b,"ENUM_ALLOC_STATE","UNKNOWN"))));
        Label nonretired=b.label("extern-arena-nonretired");b.branchZero(eq(b,state,code(b,"ENUM_ALLOC_STATE","RETIRED")),nonretired);b.jump(next);b.mark(nonretired);require(b,known,invalid);Reg otherEnd=checkedAdd(b,actual.base(),actual.extent(),invalid);
        Reg intersects=and(b,and(b,not(b,eq(b,extent,b.literal(0))),not(b,eq(b,actual.extent(),b.literal(0)))),and(b,ult(b,address,otherEnd),ult(b,actual.base(),end)));constant(b,intersects,0,overlap);
        b.mark(next);b.move(index,add(b,index,b.literal(1)));b.jump(scan);b.mark(done);
    }
    /** Reuse the adopted ownership, lease, atomic and cleanup checks for an actual external region. Directory gate held. */
    static void verifyExternalQuiescenceLocked(R8WordBuilder b,Reg directory,Reference reference,Label conflict,Label invalid){
        constant(b,field(b,reference.allocation(),"AllocationHeader","pin_count"),0,conflict);expectedField(b,reference.allocation(),"AllocationHeader","shared_mode",R8NativeSidecars.enumCode("ENUM_SHARED_MODE","EXCLUSIVE"),conflict);
        noLeases(b,directory,reference,conflict,invalid);noLiveAtomic(b,directory,allocationOf(reference),conflict,invalid);noStoredOwners(b,directory,allocationOf(reference),conflict,invalid);noCleanup(b,directory,reference,conflict,invalid);
        Table descriptors=table(b,directory,"DescriptorHeader",invalid);Reg i=b.fresh("extern-unknown-descriptor-index");b.literal(i,0);Label scan=b.label("extern-unknown-reference-scan"),next=b.label("extern-reference-next"),done=b.label("extern-reference-clear");b.mark(scan);b.branchZero(ult(b,i,descriptors.used()),done);Reg d=row(b,descriptors,i,invalid);
        b.branchZero(eq(b,field(b,d,"DescriptorHeader","value_kind"),code(b,"TYPE_KIND_CODE","reference")),next);b.branchZero(eq(b,field(b,d,"DescriptorHeader","state"),code(b,"ENUM_VALUE_STATE","UNKNOWN")),next);
        Reg payload=fixedPayload(b,directory,d,"REFERENCE_PAYLOAD",invalid);constant(b,eq(b,field(b,payload,"ReferencePayload","allocation_id"),reference.allocationId()),0,invalid);
        b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);
    }
    /** Observed external release or proved-unstarted registration cleanup. Returns only compiler-owned metadata backing; never returns external physical bytes to an arena. */
    static void retireExternalMetadataLocked(R8WordBuilder b,Runtime rt,Reg directory,Reference reference,Reg metadataBase,Reg metadataExtent,Reg metadataArena,Reg metadataCharge,
                                              Reg returnIdentity,boolean published,Label growth,Label invalid,Label unknown){
        AllocationIdentity identity=allocationOf(reference);String a="AllocationHeader",d="DescriptorHeader";
        Directory arenas=arenaDirectory(b,rt,invalid);Arena backing=arena(b,arenas,metadataArena,invalid);constant(b,backing.kind(),R8NativeSidecars.enumCode("ENUM_ALLOCATION_KIND","HEAP"),invalid);constant(b,backing.state(),R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","LIVE"),invalid);equal(b,backing.charge(),metadataCharge,invalid);
        nonzero(b,metadataExtent,invalid);Reg lower=checkedSubtract(b,metadataBase,backing.base(),invalid),upper=checkedAdd(b,lower,metadataExtent,invalid);atMost(b,upper,backing.extent(),invalid);
        expectedField(b,reference.allocation(),a,"kind",R8NativeSidecars.enumCode("ENUM_ALLOCATION_KIND","EXTERN_REGION"),invalid);
        expectedField(b,reference.allocation(),a,"state",published?R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","RELEASE_PENDING"):R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","UNKNOWN"),invalid);
        ReturnedExtent returned=prepareReturn(b,directory,backing,lower,upper,returnIdentity,growth,invalid);RetireSlices slices=retireSlices(b,directory,identity,arenas,invalid);
        if(published){matchingReferences(b,directory,identity,(descriptor,payload,payloadSlice,path)->{preflightSliceRange(b,arenas,payloadSlice,invalid);preflightSliceRange(b,arenas,path,invalid);},invalid);}
        else{expectedField(b,reference.descriptor(),d,"state",R8NativeSidecars.enumCode("ENUM_VALUE_STATE","UNKNOWN"),invalid);Table payload=R8NativeGuardLowering.slice(b,directory,field(b,reference.descriptor(),d,"payload_ref"),"REFERENCE_PAYLOAD",invalid),path=R8NativeGuardLowering.slice(b,directory,field(b,reference.payload(),"ReferencePayload","reference_identity"),"PATH_STEP",invalid);preflightSliceRange(b,arenas,payload,invalid);preflightSliceRange(b,arenas,path,invalid);}
        cellPaths(b,directory,slices.cellIds(),identity,arenas,backing,lower,upper,false,invalid);
        Table races=table(b,directory,"RaceIntervalRecord",invalid),views=table(b,directory,"LogicalViewRecord",invalid);
        // All table/backing checks precede descriptor/slice retirement. Unknown after any mutation retains metadata backing.
        cellPaths(b,directory,slices.cellIds(),identity,arenas,backing,lower,upper,true,unknown);
        if(published){matchingReferences(b,directory,identity,(descriptor,payload,payloadSlice,path)->{setField(b,descriptor,d,"state",code(b,"ENUM_VALUE_STATE","INVALIDATED"));retireSlice(b,payloadSlice,backing,lower,upper,unknown);retireSlice(b,path,backing,lower,upper,unknown);},unknown);}
        else{Table payload=R8NativeGuardLowering.slice(b,directory,field(b,reference.descriptor(),d,"payload_ref"),"REFERENCE_PAYLOAD",unknown),path=R8NativeGuardLowering.slice(b,directory,field(b,reference.payload(),"ReferencePayload","reference_identity"),"PATH_STEP",unknown);setField(b,reference.descriptor(),d,"state",code(b,"ENUM_VALUE_STATE","INVALIDATED"));retireSlice(b,payload,backing,lower,upper,unknown);retireSlice(b,path,backing,lower,upper,unknown);}
        retireSlice(b,slices.bitmap(),backing,lower,upper,unknown);Label noKnown=b.label("extern-retire-no-known-bitmap");b.branchZero(slices.known().descriptor(),noKnown);retireSlice(b,slices.known(),backing,lower,upper,unknown);b.mark(noKnown);
        retireSlice(b,slices.cellIds(),backing,lower,upper,unknown);retireSlice(b,slices.leaseIds(),backing,lower,upper,unknown);setField(b,slices.initRecord(),"InitMapRecord","evidence",code(b,"ENUM_INIT_EVIDENCE","UNKNOWN"));
        compactAllocationRecords(b,races,"allocation_id","generation",identity);compactAllocationRecords(b,views,"allocation_id","generation",identity);setField(b,reference.allocation(),a,"state",code(b,"ENUM_ALLOC_STATE","RETIRED"));applyReturn(b,returned);
    }

    /** Private ValueFrames occupy raw runtime-only storage, not user-visible reference descriptors.
     * Each role has its own AllocationHeader. Alignment padding belongs to the preceding role so that
     * returning all four disjoint allocations returns precisely the consumed arena interval. */
    record PrivatePacketRole(R8NativePrivateReceipts.Role role,long extent,long alignment,Reg allocation,Reg exclusiveReservation,Reg observation){
        PrivatePacketRole{if(extent<=0||alignment<=0||(alignment&(alignment-1))!=0)throw invalid("Invalid private packet role geometry");for(Object v:List.of(role,allocation,exclusiveReservation,observation))Objects.requireNonNull(v);}
    }
    private static long alignPacket(long bytes,long alignment){return Math.addExact(bytes,alignment-1)&-alignment;}
    static List<R8NativePrivateReceipts.RoleBacking> allocatePrivatePacketLocked(R8WordBuilder b,Runtime rt,Reg directory,
                             List<PrivatePacketRole> roles,String ownerKind,Reg ownerIdentity,Reg lifetime,Reg intervalIdentity,
                             NewRecord recipientScope,Label capacityFailure,Label unknown){
        if(roles.isEmpty())throw invalid("Actual private frame packet requires a nonempty role population");
        long alignment=8,extent=0;List<Long> starts=new ArrayList<>();Set<R8NativePrivateReceipts.Role> seen=new java.util.HashSet<>();
        for(PrivatePacketRole role:roles){if(!seen.add(role.role()))throw invalid("Duplicate private frame backing role");alignment=Math.max(alignment,role.alignment());extent=alignPacket(extent,Math.max(8,role.alignment()));starts.add(extent);extent=Math.addExact(extent,role.extent());}
        extent=alignPacket(extent,8);
        var scopes=table(b,directory,"OwnerScopeRecord",unknown);Reg owner=lookup(b,scopes,rt.scope(),unknown);
        equal(b,field(b,owner,"OwnerScopeRecord","actor_id"),rt.actor(),unknown);equal(b,field(b,owner,"OwnerScopeRecord","scope_identity"),ownerIdentity,unknown);
        equal(b,field(b,owner,"OwnerScopeRecord","lifetime_id"),lifetime,unknown);constant(b,field(b,owner,"OwnerScopeRecord","scope_kind"),R8NativeSidecars.enumCode("ENUM_SCOPE_KIND",ownerKind),unknown);
        Table allocations=table(b,directory,"AllocationHeader",unknown);capacity(b,allocations,roles.size(),capacityFailure,unknown);
        PreparedInsertion scopeInsertion=null;
        if(recipientScope!=null){capacity(b,scopes,1,capacityFailure,unknown);scopeInsertion=insert(b,scopes,"owner_scope_id",List.of(recipientScope),unknown);}
        Directory arenas=arenaDirectory(b,rt,unknown);Reg bytes=b.literal(extent),align=b.literal(alignment),zero=b.literal(0),one=b.literal(1);
        Request request=new Request("HEAP",zero,zero,bytes,align,alignment,0,false,false);
        Fit fit=firstFit(b,directory,arenas,rt,request,bytes,align,capacityFailure,unknown);
        IntervalChange interval=prepareInterval(b,fit,intervalIdentity,capacityFailure,unknown);
        List<NewRecord> records=new ArrayList<>();List<R8NativePrivateReceipts.RoleBacking> result=new ArrayList<>();
        for(int i=0;i<roles.size();i++){
            PrivatePacketRole role=roles.get(i);long offset=starts.get(i),next=i+1==starts.size()?extent:starts.get(i+1),charged=next-offset;
            Reg address=checkedAdd(b,fit.address(),b.literal(offset),unknown),id=role.allocation();
            nonzero(b,id,unknown);nonzero(b,role.exclusiveReservation(),unknown);nonzero(b,role.observation(),unknown);
            records.add(record("AllocationHeader","allocation_id",id,"generation",one,"kind",code(b,"ENUM_ALLOCATION_KIND","HEAP"),"state",code(b,"ENUM_ALLOC_STATE","LIVE"),
                    "size_bytes",b.literal(role.extent()),"alignment_bytes",b.literal(role.alignment()),"physical_base",address,"charged_extent_bytes",b.literal(charged),
                    "owner_actor_id",rt.actor(),"scope_id",rt.scope(),"rights_mask",b.literal(3),"shared_mode",code(b,"ENUM_SHARED_MODE","EXCLUSIVE"),
                    "sync_binding_id",zero,"init_bitmap_ref",zero,"cell_table_ref",zero,"lease_table_ref",zero,"pin_count",zero,"charge_id",fit.arena().charge(),"region_contract_id",fit.arena().id(),"lifetime_id",lifetime));
            var region=new R8NativeFrameAdmission.Region("HEAP",ownerKind,address,id,one,rt.scope(),ownerIdentity,lifetime,fit.arena().charge(),fit.arena().id(),role.observation());
            result.add(new R8NativePrivateReceipts.RoleBacking(role.role(),region,role.extent(),role.alignment(),b.literal(3),role.exclusiveReservation()));
        }
        PreparedInsertion insertion=insert(b,allocations,"allocation_id",records,unknown);
        // All capacity and typed table checks precede even the first storage mutation.
        fill(b,fit.address(),bytes,zero);applyInterval(b,fit,interval);if(scopeInsertion!=null)R8NativeMemoryTransaction.applyInsertion(b,scopeInsertion);
        R8NativeMemoryTransaction.applyInsertion(b,insertion);physicalFence(b);
        for(var role:result){var region=role.region();Reg allocation=lookup(b,table(b,directory,"AllocationHeader",unknown),region.allocation(),unknown);
            equal(b,field(b,allocation,"AllocationHeader","physical_base"),region.address(),unknown);equal(b,field(b,allocation,"AllocationHeader","region_contract_id"),region.regionContract(),unknown);equal(b,field(b,allocation,"AllocationHeader","charge_id"),region.charge(),unknown);
        }
        return List.copyOf(result);
    }

    /** Return only the exact exclusive runtime packet allocation, never an ordinary managed value. */
    static void releasePrivatePacketLocked(R8WordBuilder b,Runtime rt,Reg directory,R8NativePrivateReceipts.RoleBacking role,Reg returnIdentity,Label unknown){
        var region=role.region();String kind="AllocationHeader";
        Reg row=lookup(b,table(b,directory,kind,unknown),region.allocation(),unknown);
        equal(b,field(b,row,kind,"generation"),region.generation(),unknown);expectedField(b,row,kind,"kind",R8NativeSidecars.enumCode("ENUM_ALLOCATION_KIND","HEAP"),unknown);
        expectedField(b,row,kind,"state",R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","LIVE"),unknown);expectedField(b,row,kind,"shared_mode",R8NativeSidecars.enumCode("ENUM_SHARED_MODE","EXCLUSIVE"),unknown);
        equal(b,field(b,row,kind,"owner_actor_id"),rt.actor(),unknown);equal(b,field(b,row,kind,"scope_id"),region.scope(),unknown);equal(b,field(b,row,kind,"lifetime_id"),region.lifetime(),unknown);
        equal(b,field(b,row,kind,"physical_base"),region.address(),unknown);constant(b,field(b,row,kind,"size_bytes"),role.extent(),unknown);constant(b,field(b,row,kind,"alignment_bytes"),role.alignment(),unknown);
        equal(b,field(b,row,kind,"region_contract_id"),region.regionContract(),unknown);equal(b,field(b,row,kind,"charge_id"),region.charge(),unknown);constant(b,field(b,row,kind,"rights_mask"),3,unknown);constant(b,role.rights(),3,unknown);
        for(String name:List.of("init_bitmap_ref","cell_table_ref","lease_table_ref","pin_count","sync_binding_id"))constant(b,field(b,row,kind,name),0,unknown);
        AllocationIdentity identity=new AllocationIdentity(row,region.allocation(),region.generation());noLiveAtomic(b,directory,identity,unknown,unknown);
        matchingReferences(b,directory,identity,(d,p,s,path)->b.jump(unknown),unknown);
        Arena backing=arena(b,arenaDirectory(b,rt,unknown),region.regionContract(),unknown);equal(b,backing.charge(),region.charge(),unknown);
        constant(b,backing.kind(),R8NativeSidecars.enumCode("ENUM_ALLOCATION_KIND","HEAP"),unknown);constant(b,backing.state(),R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","LIVE"),unknown);
        Reg bytes=field(b,row,kind,"charged_extent_bytes"),lower=checkedSubtract(b,region.address(),backing.base(),unknown),upper=checkedAdd(b,lower,bytes,unknown);
        atMost(b,b.literal(role.extent()),bytes,unknown);atMost(b,upper,backing.extent(),unknown);
        ReturnedExtent returned=prepareReturn(b,directory,backing,lower,upper,returnIdentity,unknown,unknown);
        fill(b,region.address(),bytes,b.literal(0));setField(b,row,kind,"state",code(b,"ENUM_ALLOC_STATE","RETIRED"));applyReturn(b,returned);physicalFence(b);
    }

}
