package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeGuardLowering.NativeContext;
import aic.R8NativeGuardLowering.Table;
import aic.R8NativeGuardLowering.Reference;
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
import static aic.R8NativeGuardLowering.*;

/** Product-owned native first-fit storage and protected metadata publication. */
final class R8NativeArenaAllocator {
    private static final int DIRECTORY_BYTES=112, ARENA_BYTES=80;
    record Runtime(NativeContext context,Reg arenaDirectory,Reg actor,Reg scope){
        Runtime{Objects.requireNonNull(context);Objects.requireNonNull(arenaDirectory);Objects.requireNonNull(actor);Objects.requireNonNull(scope);}
    }
    record Request(String kind,Reg referenceType,Reg pointeeType,Reg size,Reg alignment,long requiredAlignment,long pointeeSize,
                   boolean zeroInit,boolean exactPlainZero){
        Request{
            if(!List.of("HEAP","STACK").contains(kind)||requiredAlignment<=0||(requiredAlignment&(requiredAlignment-1))!=0||pointeeSize<0)throw invalid("Exact managed allocation type/geometry required");
            Objects.requireNonNull(referenceType);Objects.requireNonNull(pointeeType);Objects.requireNonNull(size);Objects.requireNonNull(alignment);
        }
    }
    record Allocation(Reg descriptorId,Reg allocationId,Reg address,Reg size,Reg arenaId,Reg arenaCharge){}
    private record Directory(Reg base,Reg used,Reg capacity,Reg extent){}
    private record Arena(Reg id,Reg generation,Reg kind,Reg state,Reg base,Reg extent,Reg charge,Reg authority,Reg rights,Reg owner){}
    private record Fit(Table table,Reg row,Reg index,Arena arena,Reg lo,Reg hi,Reg start,Reg end,Reg address){}
    private record Geometry(Reg user,Reg payloadOffset,Reg bitmapOffset,Reg bitmapBytes,Reg cellListOffset,Reg total){}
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
    private static Geometry geometry(R8WordBuilder b,Request request,boolean hasCell,Label overflow){
        Reg user=request.size(),payload=alignDynamic(b,user,b.literal(8),overflow);
        Reg bitmap=checkedAdd(b,payload,b.literal(R8NativeSidecars.stride("ReferencePayload")),overflow);
        Reg bitmapBytes=add(b,binary(b,"LSHR",user,b.literal(3)),not(b,eq(b,and(b,user,b.literal(7)),b.literal(0))));
        Reg list=alignDynamic(b,checkedAdd(b,bitmap,bitmapBytes,overflow),b.literal(8),overflow);
        Reg total=checkedAdd(b,list,b.literal(hasCell?8:0),overflow);
        return new Geometry(user,payload,bitmap,bitmapBytes,list,total);
    }
    private static Fit firstFit(R8WordBuilder b,Reg directory,Directory arenas,Runtime rt,Request request,Reg total,Reg align,Label unavailable,Label invalid){
        Table table=table(b,directory,"FreeIntervalRecord",invalid);String k=table.kind();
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
    private static Allocation allocateOne(R8WordBuilder b,Runtime rt,Request request,Reg directory,Directory arenas,Reg align,Ids ids,boolean hasCell,
                                          Label grow,Label overflow,Label invalid){
        Reg lifetime=ownerLifetime(b,directory,rt,request,invalid);
        Geometry g=geometry(b,request,hasCell,overflow);Rows rows=rows(b,directory,hasCell,grow,invalid);
        Fit fit=firstFit(b,directory,arenas,rt,request,g.total(),align,grow,invalid);
        Reg base=fit.address(),payload=checkedAdd(b,base,g.payloadOffset(),invalid),
                bitmap=checkedAdd(b,base,g.bitmapOffset(),invalid),cellList=checkedAdd(b,base,g.cellListOffset(),invalid);
        Arena arena=fit.arena();Reg one=b.literal(1),zero=b.literal(0),live=code(b,"ENUM_ALLOC_STATE","LIVE");
        List<NewRecord> slices=new ArrayList<>();
        slices.add(slice(b,ids.payload(),"REFERENCE_PAYLOAD",one,payload,b.literal(R8NativeSidecars.stride("ReferencePayload")),arena.charge()));
        slices.add(slice(b,ids.path(),"PATH_STEP",zero,zero,zero,arena.charge()));
        slices.add(slice(b,ids.bitmap(),"INIT_BITMAP",g.bitmapBytes(),bitmap,g.bitmapBytes(),arena.charge()));
        Reg cellCount=b.literal(hasCell?1:0),cellBytes=b.literal(hasCell?8:0);
        slices.add(slice(b,ids.cells(),"ID_WORD",cellCount,cellList,cellBytes,arena.charge()));
        slices.add(slice(b,ids.leases(),"ID_WORD",zero,zero,zero,arena.charge()));
        if(hasCell)slices.add(slice(b,ids.cellPath(),"PATH_STEP",zero,zero,zero,arena.charge()));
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
        if(hasCell){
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
        if(request.zeroInit())fill(b,base,request.size(),zero);
        initializeBitmap(b,bitmap,g.bitmapBytes(),g.user(),request.zeroInit());
        if(hasCell)b.storeWord(cellList,0,ids.cell());
        String p="ReferencePayload";
        Map<String,Reg> fields=Map.ofEntries(Map.entry("allocation_id",ids.allocation()),Map.entry("generation",one),Map.entry("offset",zero),
                Map.entry("lower_bound",zero),Map.entry("upper_bound",request.size()),Map.entry("logical_view_id",zero),Map.entry("lease_id",zero),
                Map.entry("reference_identity",ids.path()),Map.entry("rights_mask",b.literal(3)),Map.entry("lifetime_id",lifetime),Map.entry("owner_actor_id",rt.actor()));
        for(var field:fields.entrySet())setField(b,payload,p,field.getKey(),field.getValue());
        applyInterval(b,fit,interval);R8NativeMemoryTransaction.applyInsertion(b,sliceInsertion);R8NativeMemoryTransaction.applyInsertion(b,initInsertion);
        if(cellInsertion!=null)R8NativeMemoryTransaction.applyInsertion(b,cellInsertion);
        R8NativeMemoryTransaction.applyInsertion(b,allocationInsertion);R8NativeMemoryTransaction.applyInsertion(b,descriptorInsertion);
        return new Allocation(ids.descriptor(),ids.allocation(),base,request.size(),arena.id(),arena.charge());
    }
    /** Common generated allocating operation. Growth is reached only before user storage or table publication. */
    static Allocation allocate(R8WordBuilder b,Runtime rt,Request request,Label growth,Label badAlignment,Label overflow,Label invalid){
        Reg align=alignment(b,request,badAlignment),ledger=ledger(b,rt.context(),invalid);
        Ids ids=ids(b,ledger,invalid);Reg directory=directory(b,rt.context(),invalid),gate=directoryLock(b,directory);
        acquire(b,gate);
        Label growLocked=b.label("arena-growth-before-effect"),overflowLocked=b.label("arena-size-overflow"),invalidLocked=b.label("arena-invalid"),noCell=b.label("arena-no-initial-cell"),done=b.label("arena-allocation-done");
        Directory arenas=arenaDirectory(b,rt,invalidLocked);
        Reg addr=b.fresh(),arena=b.fresh(),charge=b.fresh();
        b.branchZero(not(b,ult(b,request.size(),b.literal(request.pointeeSize()))),noCell);
        Allocation yes=allocateOne(b,rt,request,directory,arenas,align,ids,true,growLocked,overflowLocked,invalidLocked);
        b.move(addr,yes.address());b.move(arena,yes.arenaId());b.move(charge,yes.arenaCharge());release(b,gate);b.jump(done);
        b.mark(noCell);Allocation no=allocateOne(b,rt,request,directory,arenas,align,ids,false,growLocked,overflowLocked,invalidLocked);
        b.move(addr,no.address());b.move(arena,no.arenaId());b.move(charge,no.arenaCharge());release(b,gate);b.jump(done);
        b.mark(growLocked);release(b,gate);b.jump(growth);
        b.mark(overflowLocked);release(b,gate);b.jump(overflow);
        b.mark(invalidLocked);release(b,gate);b.jump(invalid);
        b.mark(done);return new Allocation(ids.descriptor(),ids.allocation(),addr,request.size(),arena,charge);
    }
    private record ReturnedExtent(Table table,Reg lower,Reg upper,Reg left,Reg right,Reg rightUpper,Reg removeSource,Reg removeBytes,Reg reducedCount,
                                  PreparedInsertion insertion){}
    private static ReturnedExtent prepareReturn(R8WordBuilder b,Reg directory,Arena arena,Reg lower,Reg upper,Reg newId,Label grow,Label fail){
        require(b,ult(b,lower,upper),fail);atMost(b,upper,arena.extent(),fail);
        Table table=table(b,directory,"FreeIntervalRecord",fail);String k=table.kind();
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
    private static void applyReturn(R8WordBuilder b,ReturnedExtent r){
        Label withoutLeft=b.label("return-without-left"),leftOnly=b.label("return-left-only"),insert=b.label("return-new-interval"),done=b.label("return-interval-observed");
        String k="FreeIntervalRecord";b.branchZero(r.left(),withoutLeft);b.branchZero(r.right(),leftOnly);
        setField(b,r.left(),k,"upper",r.rightUpper());copy(b,r.right(),r.removeSource(),r.removeBytes());setField(b,r.table().descriptor(),"TableDescriptor","used_count",r.reducedCount());b.jump(done);
        b.mark(leftOnly);setField(b,r.left(),k,"upper",r.upper());b.jump(done);
        b.mark(withoutLeft);b.branchZero(r.right(),insert);setField(b,r.right(),k,"lower",r.lower());b.jump(done);
        b.mark(insert);R8NativeMemoryTransaction.applyInsertion(b,r.insertion());b.mark(done);
    }
    private static void noLeases(R8WordBuilder b,Reg directory,Reference reference,Label borrow,Label invalid){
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
        Table reservations=table(b,directory,"CleanupReservationRecord",invalid),resources=table(b,directory,"CleanupResourceRecord",invalid);
        Reg i=b.fresh();b.literal(i,0);String k=reservations.kind(),r=resources.kind();
        Label scan=b.label("retire-cleanup-scan"),next=b.label("retire-cleanup-next"),done=b.label("retire-cleanup-clear");
        b.mark(scan);b.branchZero(ult(b,i,reservations.used()),done);
        Reg item=row(b,reservations,i,invalid),state=field(b,item,k,"state");
        Reg active=binary(b,"OR",eq(b,state,code(b,"ENUM_CLEANUP_STATE","REGISTERED")),eq(b,state,code(b,"ENUM_CLEANUP_STATE","RUNNING")));
        b.branchZero(active,next);
        Reg resource=lookup(b,resources,field(b,item,k,"resource_identity"),invalid);
        Reg ownsAllocation=and(b,eq(b,field(b,resource,r,"allocation_id"),reference.allocationId()),eq(b,field(b,resource,r,"allocation_generation"),reference.generation()));
        Reg ownsDescriptor=eq(b,field(b,resource,r,"descriptor_id"),field(b,reference.descriptor(),"DescriptorHeader","descriptor_id"));
        constant(b,binary(b,"OR",ownsAllocation,ownsDescriptor),0,ownership);
        b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);
    }
    private static void noLiveAtomic(R8WordBuilder b,Reg directory,Reference reference,Label conflict,Label invalid){
        Table locations=table(b,directory,"AtomicLocationRecord",invalid);Reg i=b.fresh();b.literal(i,0);String k=locations.kind();
        Label scan=b.label("retire-atomic-scan"),next=b.label("retire-atomic-next"),done=b.label("retire-atomic-clear");
        b.mark(scan);b.branchZero(ult(b,i,locations.used()),done);Reg row=row(b,locations,i,invalid);
        b.branchZero(eq(b,field(b,row,k,"allocation_id"),reference.allocationId()),next);
        b.branchZero(eq(b,field(b,row,k,"generation"),reference.generation()),next);
        Reg state=field(b,row,k,"location_state");constant(b,eq(b,state,code(b,"ENUM_ALLOC_STATE","LIVE")),0,conflict);
        equal(b,state,code(b,"ENUM_ALLOC_STATE","RETIRED"),invalid);
        b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);
    }
    private static void noStoredOwners(R8WordBuilder b,Reg directory,Reference reference,Label ownership,Label invalid){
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
    private static void matchingReferences(R8WordBuilder b,Reg directory,Reference reference,ReferenceAction handler,Label invalid){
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
    private static RetireSlices retireSlices(R8WordBuilder b,Reg directory,Reference reference,Directory arenas,Label invalid){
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
    private static void cellPaths(R8WordBuilder b,Reg directory,Table ids,Reference reference,Directory arenas,Arena backing,Reg lower,Reg upper,
                                  boolean mutate,Label invalid){
        String k="TypedCellRecord";Table cells=table(b,directory,k,invalid);Reg i=b.fresh();b.literal(i,0);
        Label scan=b.label("retire-cell-paths"),done=b.label("retire-cell-paths-ready");b.mark(scan);b.branchZero(ult(b,i,ids.used()),done);
        Reg cell=lookup(b,cells,loadWord(b,row(b,ids,i,invalid),0),invalid);
        equal(b,field(b,cell,k,"allocation_id"),reference.allocationId(),invalid);equal(b,field(b,cell,k,"generation"),reference.generation(),invalid);
        Table path=R8NativeGuardLowering.slice(b,directory,field(b,cell,k,"path_slice"),"PATH_STEP",invalid);
        if(mutate){
            setField(b,cell,k,"value_state",code(b,"ENUM_VALUE_STATE","INVALIDATED"));setField(b,cell,k,"initialized",code(b,"ENUM_INIT_STATE","UNINITIALIZED"));
            setField(b,cell,k,"owner_scope",b.literal(0));retireSlice(b,path,backing,lower,upper,invalid);
        }else preflightSliceRange(b,arenas,path,invalid);
        b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);
    }
    /** Stable compaction of actual records for retired allocation generation; their immutable prior observations retain identity. */
    private static void compactAllocationRecords(R8WordBuilder b,Table table,String allocationField,String generationField,Reference reference){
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
    record Retirement(Reg allocationId,Reg generation,Reg arenaId,Reg lower,Reg upper,Reg arenaCharge){}
    /** Actual heap owner retirement and immediate return of the complete owned arena subextent. */
    static Retirement free(R8WordBuilder b,Runtime rt,Reg descriptorId,Reg ownerReferenceType,Label growth,Label stale,
                           Label doubleFree,Label nonbase,Label ownership,Label borrow,Label invalid,Label unknown){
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
        noLeases(b,directory,reference,borrowLocked,invalidLocked);noLiveAtomic(b,directory,reference,borrowLocked,invalidLocked);
        noStoredOwners(b,directory,reference,ownershipLocked,invalidLocked);noCleanup(b,directory,reference,ownershipLocked,invalidLocked);
        Directory arenas=arenaDirectory(b,rt,invalidLocked);
        Arena arena=arena(b,arenas,field(b,record,a,"region_contract_id"),invalidLocked);
        constant(b,arena.kind(),R8NativeSidecars.enumCode("ENUM_ALLOCATION_KIND","HEAP"),invalidLocked);
        constant(b,arena.state(),R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","LIVE"),invalidLocked);
        equal(b,arena.charge(),field(b,record,a,"charge_id"),invalidLocked);
        Reg lower=checkedSubtract(b,field(b,record,a,"physical_base"),arena.base(),invalidLocked);
        Reg size=field(b,record,a,"charged_extent_bytes"),upper=checkedAdd(b,lower,size,invalidLocked);
        atMost(b,field(b,record,a,"size_bytes"),size,invalidLocked);atMost(b,upper,arena.extent(),invalidLocked);
        ReturnedExtent returned=prepareReturn(b,directory,arena,lower,upper,ids.remainder(),growLocked,invalidLocked);
        RetireSlices slices=retireSlices(b,directory,reference,arenas,invalidLocked);
        matchingReferences(b,directory,reference,(descriptor,payload,payloadSlice,path)->{
            preflightSliceRange(b,arenas,payloadSlice,invalidLocked);preflightSliceRange(b,arenas,path,invalidLocked);
        },invalidLocked);
        cellPaths(b,directory,slices.cellIds(),reference,arenas,arena,lower,upper,false,invalidLocked);
        Table races=table(b,directory,"RaceIntervalRecord",invalidLocked),views=table(b,directory,"LogicalViewRecord",invalidLocked);
        // Complete preflight. A later unexpected evidence/state loss preserves UNKNOWN and does not return the interval.
        cellPaths(b,directory,slices.cellIds(),reference,arenas,arena,lower,upper,true,unknownLocked);
        matchingReferences(b,directory,reference,(descriptor,payload,payloadSlice,path)->{
            setField(b,descriptor,"DescriptorHeader","state",code(b,"ENUM_VALUE_STATE","INVALIDATED"));
            retireSlice(b,payloadSlice,arena,lower,upper,unknownLocked);retireSlice(b,path,arena,lower,upper,unknownLocked);
        },unknownLocked);
        retireSlice(b,slices.bitmap(),arena,lower,upper,unknownLocked);
        Label noKnown=b.label("free-no-known-bitmap");
        b.branchZero(slices.known().descriptor(),noKnown);retireSlice(b,slices.known(),arena,lower,upper,unknownLocked);b.mark(noKnown);
        retireSlice(b,slices.cellIds(),arena,lower,upper,unknownLocked);retireSlice(b,slices.leaseIds(),arena,lower,upper,unknownLocked);
        setField(b,slices.initRecord(),"InitMapRecord","evidence",code(b,"ENUM_INIT_EVIDENCE","UNKNOWN"));
        compactAllocationRecords(b,races,"allocation_id","generation",reference);compactAllocationRecords(b,views,"allocation_id","generation",reference);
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
        b.mark(done);return new Retirement(reference.allocationId(),reference.generation(),arena.id(),lower,upper,arena.charge());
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
    private record Derived(RefPlan plan,Fit fit,Ids ids,Reg payload,Reg path,Reg oldPathBytes,Reg pathCount,Reg pathBytes,
                           PreparedInsertion slices,PreparedInsertion descriptor,IntervalChange interval,Reg extraBase){}
    private record ExtraSlice(Reg id,String element,Reg count,Reg bytes){}
    private static Derived prepareDerived(R8WordBuilder b,Runtime rt,Reg directory,Directory arenas,RefPlan plan,Ids ids,ExtraSlice additional,
                                           Label unavailable,Label invalid){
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
        Table descriptors=table(b,directory,"DescriptorHeader",invalid),slices=table(b,directory,"SliceDescriptor",invalid);
        capacity(b,descriptors,1,unavailable,invalid);capacity(b,slices,additional==null?2:3,unavailable,invalid);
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
        PreparedInsertion sliceInsert=insert(b,slices,"slice_id",records,invalid);
        NewRecord descriptor=record("DescriptorHeader","descriptor_id",ids.descriptor(),"value_kind",code(b,"TYPE_KIND_CODE","reference"),
                "type_registry_index",plan.targetType(),"state",code(b,"ENUM_VALUE_STATE","LIVE"),"owner_actor_id",plan.holderActor(),"scope_id",plan.holderScope(),
                "payload_ref",ids.payload(),"charge_id",field(b,descriptors.descriptor(),"TableDescriptor","charge_id"));
        PreparedInsertion descInsert=insert(b,descriptors,"descriptor_id",List.of(descriptor),invalid);
        return new Derived(plan,fit,ids,payload,path,oldBytes,count,pathBytes,sliceInsert,descInsert,prepareInterval(b,fit,ids,unavailable,invalid),extra);
    }
    private static void publishDerived(R8WordBuilder b,Derived prepared){
        RefPlan plan=prepared.plan();Ids ids=prepared.ids();String k="ReferencePayload";
        copy(b,prepared.path(),plan.oldPath().base(),prepared.oldPathBytes());
        if(plan.append()!=null){
            Reg start=add(b,prepared.path(),prepared.oldPathBytes());String p="PathStepRecord";
            setField(b,start,p,"step_kind",plan.append().kind());setField(b,start,p,"value_lo",plan.append().low());
            setField(b,start,p,"value_hi",plan.append().high());setField(b,start,p,"tag_type_index",plan.append().tagType());
        }
        Map<String,Reg> values=Map.ofEntries(Map.entry("allocation_id",plan.source().allocationId()),Map.entry("generation",plan.source().generation()),
                Map.entry("offset",plan.offset()),Map.entry("lower_bound",plan.lower()),Map.entry("upper_bound",plan.upper()),
                Map.entry("logical_view_id",plan.view()),Map.entry("lease_id",plan.lease()),Map.entry("reference_identity",ids.path()),
                Map.entry("rights_mask",plan.rights()),Map.entry("lifetime_id",plan.lifetime()),Map.entry("owner_actor_id",plan.holderActor()));
        for(var e:values.entrySet())setField(b,prepared.payload(),k,e.getKey(),e.getValue());
        applyInterval(b,prepared.fit(),prepared.interval());R8NativeMemoryTransaction.applyInsertion(b,prepared.slices());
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
        Reg cell=typedCell(b,directory,reference,request.sourcePointee(),field(b,layout,"TypeLayoutRecord","size_bytes"),true,invalid);
        equal(b,field(b,cell,"TypedCellRecord","active_member"),identity,invalid);b.jump(ready);
        b.mark(tag);b.branchZero(eq(b,kind,code(b,"ENUM_PATH_KIND","VARIANT_TAG")),ordinary);
        Reg variantCell=typedCell(b,directory,reference,request.sourcePointee(),field(b,layout,"TypeLayoutRecord","size_bytes"),true,invalid);
        b.move(tagType,field(b,match,k,"tag_type_index"));b.move(low,field(b,match,k,"tag_lo"));b.move(high,field(b,match,k,"tag_hi"));
        expectedField(b,variantCell,"TypedCellRecord","tag_present",1,invalid);equal(b,field(b,variantCell,"TypedCellRecord","tag_type"),tagType,invalid);
        equal(b,field(b,variantCell,"TypedCellRecord","tag_lo"),low,invalid);equal(b,field(b,variantCell,"TypedCellRecord","tag_hi"),high,invalid);b.jump(ready);
        b.mark(ordinary);require(b,binary(b,"OR",eq(b,kind,code(b,"ENUM_PATH_KIND","FIELD")),eq(b,kind,code(b,"ENUM_PATH_KIND","POSITION"))),invalid);b.mark(ready);
        return new Component(offset,extent,kind,low,high,tagType);
    }
    private static Reg identity(R8WordBuilder b,Reg directory,Reg nominalParent,Reg typeKind,String name,Label invalid){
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
        Reg bytes=field(b,r,k,"exact_ascii_bytes");pointer(b,bytes,1,invalid);checkedAdd(b,bytes,b.literal(ascii.length),invalid);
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
    private record Indexed(RefPlan plan,PreparedInsertion view){}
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
                ids.init(),ref.life(),oldPath,append),insertion);
    }
    /** Actual reference descriptor/path publication, with zero-stride index identity preserved. */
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
            Derived prepared=prepareDerived(b,rt,directory,arenas,indexed.plan(),ids,null,growLocked,invalidLocked);
            R8NativeMemoryTransaction.applyInsertion(b,indexed.view());publishDerived(b,prepared);release(b,gate);b.jump(done);
            b.mark(noView);
        }
        if(request.kind()!=DeriveKind.INDEX||request.stride()!=0){
            RefPlan plan=simplePlan(b,rt,directory,reference,request,rangeLocked,overflowLocked,invalidLocked);
            Derived prepared=prepareDerived(b,rt,directory,arenas,plan,ids,null,growLocked,invalidLocked);
            publishDerived(b,prepared);release(b,gate);b.jump(done);
        }else b.jump(rangeLocked);
        b.mark(growLocked);release(b,gate);b.jump(growth);b.mark(rangeLocked);release(b,gate);b.jump(range);
        b.mark(overflowLocked);release(b,gate);b.jump(overflow);b.mark(staleLocked);release(b,gate);b.jump(stale);
        b.mark(invalidLocked);release(b,gate);b.jump(invalid);b.mark(done);return ids.descriptor();
    }
    record IdentityRange(Reg cursor,Reg end){
        Reg next(R8WordBuilder b,Label fail){
            require(b,ult(b,cursor,end),fail);Reg result=b.fresh();b.move(result,cursor);b.move(cursor,add(b,cursor,b.literal(1)));return result;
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
        private final Reg address,bytes,arenaId,charge;private final Fit fit;private final IntervalChange interval;private boolean committed;
        private MetadataBacking(Reg address,Reg bytes,Reg arenaId,Reg charge,Fit fit,IntervalChange interval){
            this.address=address;this.bytes=bytes;this.arenaId=arenaId;this.charge=charge;this.fit=fit;this.interval=interval;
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
        return new MetadataBacking(address,bytes,arenaId,charge,fit,interval);
    }
    static void commitMetadataBacking(R8WordBuilder b,MetadataBacking staged){
        if(staged.committed)throw invalid("Actual metadata backing publication emitted twice");staged.committed=true;
        Label done=b.label("metadata-backing-committed");b.branchZero(staged.bytes,done);applyInterval(b,staged.fit,staged.interval);b.mark(done);
    }
}
