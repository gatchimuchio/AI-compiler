package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeArenaAllocator.IdentityRange;
import aic.R8NativeArenaAllocator.RetirementShadow;
import aic.R8NativeArenaAllocator.Runtime;
import aic.R8NativeGuardLowering.Reference;
import aic.R8NativeGuardLowering.Table;
import aic.R8NativeManagedLowering.Environment;
import aic.R8NativeRaceLowering.Region;
import aic.R8TypedCore.Type;
import aic.R8TypedCore.TypeKind;
import java.util.List;
import java.util.Objects;
import static aic.R8NativeGuardLowering.*;

/** Pre-reserved grouped nonfailing managed owner retirement, with a private simulation of the real free-interval table. */
final class R8NativeContainedRetirement {
    static final int OWNER_STRIDE=10*8;
    private static final int ROOT=0,DESCRIPTOR_ID=8,DESCRIPTOR=16,ALLOCATION_ID=24,GENERATION=32,ALLOCATION=40,KIND=48,OWNER_LEASE=56,CELL=64,TYPE=72;
    private static final String A="AllocationHeader",D="DescriptorHeader",C="TypedCellRecord";
    record Reservation(Region owners,Region intervalShadow,Reg reservation,Reg admissionEvidence){
        Reservation{for(Object value:List.of(owners,intervalShadow,reservation,admissionEvidence))Objects.requireNonNull(value);}
    }
    record Work(Reservation reservation,IdentityRange identities,Reg count,RetirementShadow shadow){}
    record Prepared(Reg count,Reg intervalCount,Reg intervalBytes){}
    private R8NativeContainedRetirement(){}
    private static Reg state(R8WordBuilder b,String name){return b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE",name));}
    private static Reg kind(R8WordBuilder b,String name){return b.literal(R8NativeSidecars.enumCode("TYPE_KIND_CODE",name));}
    private static Reg address(R8WordBuilder b,Work work,Reg index){return add(b,work.reservation().owners().base(),binary(b,"MULLO",index,b.literal(OWNER_STRIDE)));}
    private static Reg read(R8WordBuilder b,Reg row,int column){return loadWord(b,row,column);}
    private static void disjoint(R8WordBuilder b,Region scratch,Reg base,Reg extent,Label invalid){
        Label done=b.label("contained-retirement-disjoint");b.branchZero(scratch.extent(),done);b.branchZero(extent,done);
        Reg end=checkedAdd(b,scratch.base(),scratch.extent(),invalid),other=checkedAdd(b,base,extent,invalid);
        constant(b,and(b,ult(b,scratch.base(),other),ult(b,base,end)),0,invalid);b.mark(done);
    }
    static Work begin(R8WordBuilder b,Runtime rt,Reg directory,Reservation reservation,IdentityRange identities,Label growth,Label invalid){
        nonzero(b,reservation.reservation(),invalid);nonzero(b,reservation.admissionEvidence(),invalid);
        Region owners=reservation.owners(),shadow=reservation.intervalShadow();
        equal(b,owners.extent(),checkedMultiply(b,owners.capacity(),OWNER_STRIDE,invalid),invalid);
        for(Region region:List.of(owners,shadow)){
            Label empty=b.label("contained-retirement-empty-scratch");b.branchZero(region.extent(),empty);
            pointer(b,region.base(),8,invalid);nonzero(b,region.chargeId(),invalid);checkedAdd(b,region.base(),region.extent(),invalid);b.mark(empty);
            disjoint(b,region,directory,b.literal(R8NativeSidecars.stride("MemoryDirectoryPrefix")+19L*R8NativeSidecars.stride("TableDescriptor")),invalid);
            for(var definition:R8Product.current().linesAsset("DP08_FinalNativeSidecarLayout.jsonl"))if(definition.containsKey("table_ordinal")){
                Table table=table(b,directory,Json.text(definition.get("id")),invalid);disjoint(b,region,table.base(),table.extent(),invalid);
            }
            R8NativeArenaAllocator.requireRetirementScratchDisjointFreeLocked(b,rt,directory,region,invalid);
        }
        disjoint(b,owners,shadow.base(),shadow.extent(),invalid);
        Table allocations=table(b,directory,A,invalid),slices=table(b,directory,"SliceDescriptor",invalid);Reg i=b.fresh();b.literal(i,0);
        Label scan=b.label("contained-retirement-user-scratch"),next=b.label("contained-retirement-user-next"),after=b.label("contained-retirement-user-clear");
        b.mark(scan);b.branchZero(ult(b,i,allocations.used()),after);Reg row=row(b,allocations,i,invalid);
        b.branchZero(not(b,eq(b,field(b,row,A,"state"),b.literal(R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","RETIRED")))),next);
        for(Region region:List.of(owners,shadow))disjoint(b,region,field(b,row,A,"physical_base"),field(b,row,A,"charged_extent_bytes"),invalid);
        b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(after);b.literal(i,0);
        Label sliceLoop=b.label("contained-retirement-sidecar-scratch"),sliceNext=b.label("contained-retirement-sidecar-next"),sliceDone=b.label("contained-retirement-sidecar-clear");
        b.mark(sliceLoop);b.branchZero(ult(b,i,slices.used()),sliceDone);Reg slice=row(b,slices,i,invalid);
        b.branchZero(not(b,eq(b,field(b,slice,"SliceDescriptor","state"),b.literal(R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","RETIRED")))),sliceNext);
        for(Region region:List.of(owners,shadow))disjoint(b,region,field(b,slice,"SliceDescriptor","base"),field(b,slice,"SliceDescriptor","backing_extent"),invalid);
        b.mark(sliceNext);b.move(i,add(b,i,b.literal(1)));b.jump(sliceLoop);b.mark(sliceDone);
        Reg count=b.fresh();b.literal(count,0);
        return new Work(reservation,identities,count,R8NativeArenaAllocator.prepareRetirementShadow(b,directory,shadow,growth,invalid));
    }
    /** Resolve actual nominal owner type from the compiled TypeIds. Dynamic element stride never comes from the handle bits. */
    private static Reg ownerStride(R8WordBuilder b,Environment env,Reg type,Label unavailable){
        Reg stride=b.fresh();Label done=b.label("contained-retirement-owner-type");
        for(Type declared:env.graph().types().values())if(env.nativeTypeIndices().containsKey(declared.id())&&
                (declared.kind()==TypeKind.DYNAMIC_ARRAY||declared.kind()==TypeKind.REFERENCE&&declared.field("ownership").equals("OWNER")&&declared.field("access_mode").equals("ORDINARY"))){
            Label next=b.label("contained-retirement-owner-type-next");b.branchZero(eq(b,type,env.index(b,declared)),next);
            b.literal(stride,declared.kind()==TypeKind.DYNAMIC_ARRAY?env.layouts().get(declared.elementTypeId()).stride().longValueExact():0L);
            b.jump(done);b.mark(next);
        }
        b.jump(unavailable);b.mark(done);return stride;
    }
    private static Reg multiply(R8WordBuilder b,Reg first,Reg second,Label invalid){
        Reg mask=b.literal(0xffff_ffffL),a0=and(b,first,mask),a1=binary(b,"LSHR",first,b.literal(32)),b0=and(b,second,mask),b1=binary(b,"LSHR",second,b.literal(32));
        constant(b,binary(b,"MULLO",a1,b1),0,invalid);Reg low=binary(b,"MULLO",a0,b0),cross=checkedAdd(b,binary(b,"MULLO",a0,b1),binary(b,"MULLO",a1,b0),invalid);
        atMost(b,checkedAdd(b,cross,binary(b,"LSHR",low,b.literal(32)),invalid),mask,invalid);return binary(b,"MULLO",first,second);
    }
    private static Reg carrier(R8WordBuilder b,Reg directory,Reg allocation,Reg cell,long size,Label invalid){
        Reg lower=field(b,cell,C,"lower"),upper=field(b,cell,C,"upper"),bytes=b.literal(size);
        atMost(b,bytes,checkedSubtract(b,upper,lower,invalid),invalid);atMost(b,upper,field(b,allocation,A,"size_bytes"),invalid);
        Reg address=checkedAdd(b,field(b,allocation,A,"physical_base"),lower,invalid);
        Reg init=lookup(b,table(b,directory,"InitMapRecord",invalid),field(b,allocation,A,"init_bitmap_ref"),invalid);
        initialized(b,directory,new Access(address,lower,bytes,allocation,init),invalid);return address;
    }
    private static Reg carrierWord(R8WordBuilder b,Reg address,int offset){
        Reg value=b.literal(0);for(int i=0;i<8;i++)value=binary(b,"OR",value,binary(b,"SHL",loadByte(b,address,offset+i),b.literal(i*8)));return value;
    }
    private static void append(R8WordBuilder b,Runtime rt,Environment env,Reg directory,Work work,Reg group,Reg cell,Reg containingAllocation,Reg forbiddenAllocation,
                               Label growth,Label conflict,Label unavailable,Label invalid){
        Reg descriptorId=field(b,cell,C,"descriptor_id"),type=field(b,cell,C,"type_index");nonzero(b,descriptorId,invalid);
        equal(b,field(b,cell,C,"owner_scope"),rt.scope(),conflict);
        expectedField(b,cell,C,"value_state",R8NativeSidecars.enumCode("ENUM_VALUE_STATE","VALID"),invalid);
        expectedField(b,cell,C,"initialized",R8NativeSidecars.enumCode("ENUM_INIT_STATE","INITIALIZED"),invalid);
        Reg stride=ownerStride(b,env,type,unavailable);
        Reg descriptor=lookup(b,table(b,directory,D,invalid),descriptorId,invalid),valueKind=field(b,descriptor,D,"value_kind");
        Reg layout=lookup(b,table(b,directory,"TypeLayoutRecord",invalid),type,invalid);
        equal(b,field(b,layout,"TypeLayoutRecord","kind"),valueKind,invalid);constant(b,and(b,field(b,layout,"TypeLayoutRecord","lifecycle_flags"),b.literal(128)),128,invalid);
        expectedField(b,descriptor,D,"state",R8NativeSidecars.enumCode("ENUM_VALUE_STATE","LIVE"),invalid);
        equal(b,field(b,descriptor,D,"type_registry_index"),type,invalid);equal(b,field(b,descriptor,D,"owner_actor_id"),rt.actor(),conflict);
        equal(b,field(b,descriptor,D,"scope_id"),rt.scope(),conflict);
        R8NativeManagedLowering.guardStoredOwner(b,directory,descriptorId,cell,conflict,invalid);
        R8NativeManagedLowering.guardCleanup(b,directory,descriptorId,field(b,cell,C,"cell_id"),conflict,invalid);
        Reg allocation=b.fresh(),id=b.fresh(),gen=b.fresh(),lease=b.fresh(),leaseRow=b.fresh();b.literal(lease,0);b.literal(leaseRow,0);
        Label dynamic=b.label("contained-retirement-dynamic-owner"),ready=b.label("contained-retirement-owner-ready");
        b.branchZero(eq(b,valueKind,kind(b,"reference")),dynamic);
        Reference ref=reference(b,directory,descriptorId,type,conflict,invalid);constant(b,ref.leaseId(),0,unavailable);
        constant(b,ref.offset(),0,conflict);constant(b,ref.lower(),0,conflict);equal(b,ref.upper(),field(b,ref.allocation(),A,"size_bytes"),conflict);
        equal(b,ref.rights(),field(b,ref.allocation(),A,"rights_mask"),conflict);
        equal(b,carrierWord(b,carrier(b,directory,containingAllocation,cell,8,invalid),0),descriptorId,invalid);
        b.move(allocation,ref.allocation());b.move(id,ref.allocationId());b.move(gen,ref.generation());b.jump(ready);
        b.mark(dynamic);equal(b,valueKind,kind(b,"dynamic_array"),unavailable);String p="DynamicArrayPayload";
        Reg payload=fixedPayload(b,directory,descriptor,"DYNAMIC_ARRAY_PAYLOAD",invalid),length=field(b,payload,p,"length"),capacity=field(b,payload,p,"capacity");
        b.move(id,field(b,payload,p,"allocation_id"));b.move(gen,field(b,payload,p,"generation"));b.move(allocation,lookup(b,table(b,directory,A,invalid),id,invalid));
        atMost(b,length,capacity,invalid);equal(b,field(b,allocation,A,"size_bytes"),multiply(b,capacity,stride,invalid),invalid);
        Reg address=carrier(b,directory,containingAllocation,cell,24,invalid);
        equal(b,carrierWord(b,address,0),descriptorId,invalid);equal(b,carrierWord(b,address,8),length,invalid);equal(b,carrierWord(b,address,16),capacity,invalid);
        Reg binding=field(b,payload,p,"owner_lease");Label noLease=b.label("contained-retirement-direct-buffer");
        b.branchZero(not(b,eq(b,binding,descriptorId)),noLease);b.move(lease,binding);b.move(leaseRow,lookup(b,table(b,directory,"LeaseRecord",invalid),lease,invalid));
        equal(b,field(b,leaseRow,"LeaseRecord","allocation_id"),id,invalid);equal(b,field(b,leaseRow,"LeaseRecord","generation"),gen,invalid);
        constant(b,field(b,leaseRow,"LeaseRecord","parent_lease"),0,conflict);constant(b,field(b,leaseRow,"LeaseRecord","lower"),0,conflict);
        equal(b,field(b,leaseRow,"LeaseRecord","upper"),field(b,allocation,A,"size_bytes"),conflict);
        equal(b,field(b,leaseRow,"LeaseRecord","holder_scope"),rt.scope(),conflict);expectedField(b,leaseRow,"LeaseRecord","access",R8NativeSidecars.enumCode("ENUM_LEASE_ACCESS","WRITE"),conflict);
        b.mark(noLease);b.mark(ready);
        constant(b,eq(b,id,forbiddenAllocation),0,conflict);
        // Only managed heap-backed retirement; stack/static/TLS/external owners require their adopted cleanup provider.
        expectedField(b,allocation,A,"kind",R8NativeSidecars.enumCode("ENUM_ALLOCATION_KIND","HEAP"),unavailable);
        R8NativeArenaAllocator.verifyForestOwnerLocked(b,rt,directory,descriptor,allocation,id,gen,lease,conflict,conflict,invalid);
        Reg cursor=b.fresh();b.literal(cursor,0);Label scan=b.label("contained-retirement-uniqueness"),next=b.label("contained-retirement-unique");
        b.mark(scan);b.branchZero(ult(b,cursor,work.count()),next);Reg prior=address(b,work,cursor);
        constant(b,eq(b,id,read(b,prior,ALLOCATION_ID)),0,conflict);constant(b,eq(b,descriptorId,read(b,prior,DESCRIPTOR_ID)),0,conflict);
        b.move(cursor,add(b,cursor,b.literal(1)));b.jump(scan);b.mark(next);
        require(b,ult(b,work.count(),work.reservation().owners().capacity()),growth);
        Reg out=address(b,work,work.count());List<Reg> values=List.of(group,descriptorId,descriptor,id,gen,allocation,valueKind,leaseRow,cell,type);
        for(int i=0;i<values.size();i++)b.storeWord(out,i*8L,values.get(i));
        b.move(work.count(),add(b,work.count(),b.literal(1)));
    }
    /** Collect one root and its complete actual owner forest, then the next root. Root groups are already admitted in descending element order. */
    static void root(R8WordBuilder b,Runtime rt,Environment env,Reg directory,Work work,Reg cell,Reg containingAllocation,Label growth,Label conflict,Label unavailable,Label invalid){
        Reg id=field(b,cell,C,"descriptor_id");Label empty=b.label("contained-retirement-null-root");b.branchZero(id,empty);
        Reg group=b.fresh();b.move(group,work.count());Reg forbidden=field(b,containingAllocation,A,"allocation_id");
        append(b,rt,env,directory,work,group,cell,containingAllocation,forbidden,growth,conflict,unavailable,invalid);
        Reg cursor=b.fresh();b.move(cursor,group);Label ownerLoop=b.label("contained-retirement-discover-owner"),ownerDone=b.label("contained-retirement-discovered");
        b.mark(ownerLoop);b.branchZero(ult(b,cursor,work.count()),ownerDone);Reg owner=address(b,work,cursor),allocation=read(b,owner,ALLOCATION);
        Table ids=slice(b,directory,field(b,allocation,A,"cell_table_ref"),"ID_WORD",invalid),cells=table(b,directory,C,invalid),types=table(b,directory,"TypeLayoutRecord",invalid);
        Reg i=b.fresh();b.literal(i,0);Label scan=b.label("contained-retirement-discover-cell"),next=b.label("contained-retirement-discover-next"),done=b.label("contained-retirement-owner-cells-ready");
        b.mark(scan);b.branchZero(ult(b,i,ids.used()),done);Reg child=lookup(b,cells,loadWord(b,row(b,ids,i,invalid),0),invalid);
        equal(b,field(b,child,C,"allocation_id"),read(b,owner,ALLOCATION_ID),invalid);equal(b,field(b,child,C,"generation"),read(b,owner,GENERATION),invalid);
        Reg state=field(b,child,C,"value_state");constant(b,eq(b,state,state(b,"UNKNOWN")),0,invalid);b.branchZero(eq(b,state,state(b,"VALID")),next);
        Reg type=lookup(b,types,field(b,child,C,"type_index"),invalid),flags=field(b,type,"TypeLayoutRecord","lifecycle_flags"),desc=field(b,child,C,"descriptor_id");
        Reg ownerScope=field(b,child,C,"owner_scope");Label noScope=b.label("contained-retirement-no-owner-scope");b.branchZero(ownerScope,noScope);
        equal(b,ownerScope,rt.scope(),conflict);b.mark(noScope);b.branchZero(desc,next);
        Label copyable=b.label("contained-retirement-copyable-value");b.branchZero(and(b,flags,b.literal(128)),copyable);
        append(b,rt,env,directory,work,group,child,allocation,forbidden,growth,conflict,unavailable,invalid);b.jump(next);
        b.mark(copyable);constant(b,ownerScope,0,invalid);
        Reg actual=lookup(b,table(b,directory,D,invalid),desc,invalid);equal(b,field(b,actual,D,"type_registry_index"),field(b,child,C,"type_index"),invalid);
        expectedField(b,actual,D,"state",R8NativeSidecars.enumCode("ENUM_VALUE_STATE","LIVE"),invalid);
        equal(b,carrierWord(b,carrier(b,directory,allocation,child,8,invalid),0),desc,invalid);
        b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);
        b.move(cursor,add(b,cursor,b.literal(1)));b.jump(ownerLoop);b.mark(ownerDone);b.mark(empty);
    }
    static Prepared prepare(R8WordBuilder b,Runtime rt,Reg directory,Work work,Label growth,Label conflict,Label invalid){
        Reg i=b.fresh();b.literal(i,0);Label scan=b.label("contained-retirement-stage-returns"),ready=b.label("contained-retirement-prepared");
        b.mark(scan);b.branchZero(ult(b,i,work.count()),ready);Reg row=address(b,work,i);
        R8NativeArenaAllocator.stageContainedReturn(b,rt,directory,work.shadow(),read(b,row,DESCRIPTOR),read(b,row,ALLOCATION),read(b,row,ALLOCATION_ID),
                read(b,row,GENERATION),read(b,row,KIND),work.identities().next(b,invalid),growth,conflict,invalid);
        b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(ready);
        Reg count=field(b,work.shadow().descriptor(),"TableDescriptor","used_count"),bytes=checkedMultiply(b,count,work.shadow().original().stride(),invalid);
        atMost(b,count,work.shadow().original().capacity(),invalid);atMost(b,bytes,work.shadow().original().extent(),invalid);
        return new Prepared(work.count(),count,bytes);
    }
    static void commit(R8WordBuilder b,Runtime rt,Reg directory,Work work,Prepared prepared,Reg outerAllocation,Reg outerDescriptor,Label unknown){
        Reg start=b.fresh();b.literal(start,0);Label groups=b.label("contained-retirement-commit-groups"),ready=b.label("contained-retirement-committed"),
                failed=b.label("contained-retirement-publication-unknown");
        b.mark(groups);b.branchZero(ult(b,start,prepared.count()),ready);
        Reg end=b.fresh();b.move(end,add(b,start,b.literal(1)));Label find=b.label("contained-retirement-group-end"),found=b.label("contained-retirement-group-ready");
        b.mark(find);b.branchZero(ult(b,end,prepared.count()),found);Reg member=address(b,work,end);
        b.branchZero(eq(b,read(b,member,ROOT),start),found);b.move(end,add(b,end,b.literal(1)));b.jump(find);b.mark(found);
        Reg i=b.fresh();b.move(i,end);Label retire=b.label("contained-retirement-children-first"),groupDone=b.label("contained-retirement-group-committed");
        b.mark(retire);b.branchZero(ult(b,start,i),groupDone);b.move(i,sub(b,i,b.literal(1)));Reg row=address(b,work,i);
        R8NativeArenaAllocator.commitContainedOwner(b,rt,directory,read(b,row,DESCRIPTOR),read(b,row,ALLOCATION),read(b,row,ALLOCATION_ID),read(b,row,GENERATION),read(b,row,KIND),read(b,row,OWNER_LEASE),failed);
        b.jump(retire);b.mark(groupDone);b.move(start,end);b.jump(groups);
        b.mark(ready);R8NativeArenaAllocator.publishRetirementShadow(b,work.shadow(),prepared.intervalCount(),prepared.intervalBytes());Label done=b.label("contained-retirement-complete");b.jump(done);
        b.mark(failed);b.literal(start,0);Label freeze=b.label("contained-retirement-freeze"),frozen=b.label("contained-retirement-frozen");
        b.mark(freeze);b.branchZero(ult(b,start,prepared.count()),frozen);Reg frozenRow=address(b,work,start);
        setField(b,read(b,frozenRow,DESCRIPTOR),D,"state",state(b,"UNKNOWN"));setField(b,read(b,frozenRow,ALLOCATION),A,"state",b.literal(R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","UNKNOWN")));
        b.move(start,add(b,start,b.literal(1)));b.jump(freeze);b.mark(frozen);
        setField(b,outerDescriptor,D,"state",state(b,"UNKNOWN"));setField(b,outerAllocation,A,"state",b.literal(R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","UNKNOWN")));b.jump(unknown);b.mark(done);
    }
}
