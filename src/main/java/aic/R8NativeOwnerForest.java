package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeArenaAllocator.IdentityRange;
import aic.R8NativeArenaAllocator.OwnerGrant;
import aic.R8NativeArenaAllocator.OwnerHandoff;
import aic.R8NativeArenaAllocator.Runtime;
import aic.R8NativeGuardLowering.Reference;
import aic.R8NativeGuardLowering.Table;
import aic.R8NativeManagedLowering.Environment;
import aic.R8NativeRaceLowering.Region;
import aic.R8TypedCore.Type;
import aic.R8TypedCore.TypeKind;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import static aic.R8NativeGuardLowering.*;

/** Native whole-owner forest transaction using actual provider grants and independently traversed protected cells. */
final class R8NativeOwnerForest {
    // All scratch is charged and protected by the runtime before entry. The immutable permission rows are sorted by source descriptor ID.
    static final int OWNER_STRIDE=14*8,ALIAS_STRIDE=5*8,REWRITE_STRIDE=4*8,PERMISSION_STRIDE=12*8;
    private static final int OLD_ROW=0,OLD_ID=8,NEW_ID=16,ALLOC_ROW=24,ALLOC_ID=32,GEN=40,PAYLOAD=48,PAYLOAD_REF=56,
            TYPE=64,KIND=72,VIEW_ROW=80,OWNER_LEASE_ROW=88,PATH_ID=96,OWNER_SCOPE=104;
    private static final int P_DESCRIPTOR=0,P_ALLOC=8,P_GENERATION=16,P_TYPE=24,P_KIND=32,P_ELEMENT_TYPE=40,
            P_SOURCE_SCOPE=48,P_RECIPIENT_ACTOR=56,P_RECIPIENT_SCOPE=64,P_RECIPIENT_LIFETIME=72,P_AUTHORITY=80,P_HANDOFF=88;
    private static final int REFERENCE_OWNER=1,DYNAMIC_OWNER=2;
    static final int OWNER_REFERENCE=1,COPY_VIEW=2,LINEAR_VIEW=3,BORROW_CONTROL=4,SHARED_CONTROL=5;
    /** Compiler TypeId registry determines the semantic role; the protected cell lifecycle flags alone do not. */
    private static int role(Type type){
        if(type.kind()!=TypeKind.REFERENCE)throw invalid("Reference role requires exact TypeId");
        return switch(type.field("ownership")){
            case "OWNER"->OWNER_REFERENCE;case "NONOWNING"->type.copyable()?COPY_VIEW:LINEAR_VIEW;
            case "BORROW_READ","BORROW_WRITE"->BORROW_CONTROL;case "SHARED_SYNC"->SHARED_CONTROL;
            default->throw invalid("Unknown compiled reference ownership role");
        };
    }
    private static Reg referenceRole(R8WordBuilder b,Environment env,Reg type,Label invalid){
        Reg result=b.fresh();b.literal(result,0);
        for(Type candidate:env.graph().types().values())if(candidate.kind()==TypeKind.REFERENCE&&env.nativeTypeIndices().containsKey(candidate.id())){
            Label next=b.label("forest-reference-role-next");b.branchZero(eq(b,type,env.index(b,candidate)),next);constant(b,result,0,invalid);b.literal(result,role(candidate));b.mark(next);
        }
        nonzero(b,result,invalid);return result;
    }
    private static void liveReference(R8WordBuilder b,Environment env,Reg directory,Reference reference,Reg type,Label denied,Label invalid){
        Label done=b.label("forest-reference-identity-ready");
        for(Type candidate:env.graph().types().values())if(candidate.kind()==TypeKind.REFERENCE&&env.nativeTypeIndices().containsKey(candidate.id())){
            Label next=b.label("forest-reference-identity-next");b.branchZero(eq(b,type,env.index(b,candidate)),next);
            R8NativeManagedLowering.liveIdentity(b,reference,candidate,env,directory,denied,invalid);b.jump(done);b.mark(next);
        }
        b.jump(invalid);b.mark(done);
    }
    /** Read-only lookup in actual pre-admitted recipient authority while the protected directory gate is held. */
    interface NonownerRebindAuthority {
        NonownerRebindGrant lookup(R8WordBuilder b,Reg directory,Reg cell,Reg sourceDescriptor,Reg typeIndex,OwnerGrant ownerGrant,Label unavailable,Label invalid);
    }
    record NonownerRebindGrant(Reg cell,Reg sourceDescriptor,Reg targetDescriptor,Reg typeIndex,Reg sourceActor,Reg sourceScope,Reg sourceLease,
                               Reg recipientActor,Reg recipientActorGeneration,Reg recipientScope,Reg recipientLease,Reg handoffEvent,
                               Reg authorityEvidence,Reg leaseEvidence){}
    /** A moving referent needs the newly admitted recipient owner scope, not a stale pre-existing view. */
    interface SuccessorRebindAuthority {
        SuccessorRebindGrant lookup(R8WordBuilder b,Reg directory,Reg cell,Reg sourceDescriptor,Reg typeIndex,Reg referentOwner,OwnerGrant ownerGrant,Label unavailable,Label invalid);
    }
    record SuccessorRebindGrant(Reg cell,Reg sourceDescriptor,Reg typeIndex,Reg referentOwner,Reg allocation,Reg generation,
                                Reg sourceActor,Reg sourceScope,Reg sourceLease,Reg recipientActor,Reg recipientActorGeneration,Reg recipientScope,
                                Reg recipientLifetime,Reg recipientLease,Reg handoffEvent,Reg authorityEvidence,Reg scopeLeaseEvidence){}
    /** Exact active typed SSA argument/result alias; there is deliberately no stored cell authority. */
    record TopAlias(int ordinal,int piece,List<R8LegalIR.PathStep> path,String mode,Reg sourceOccurrence,Reg active,Reg descriptor,Reg typeIndex){
        TopAlias{path=List.copyOf(path);if(ordinal<0||piece<0||!Set.of("COPY","MOVE").contains(mode))throw invalid("Exact top ordinary alias pass mode required");Objects.requireNonNull(sourceOccurrence);Objects.requireNonNull(active);Objects.requireNonNull(descriptor);Objects.requireNonNull(typeIndex);}
    }
    record TopAliasGrant(int ordinal,int piece,List<R8LegalIR.PathStep> path,String mode,Reg sourceOccurrence,Reg sourceDescriptor,Reg typeIndex,
                         Reg referentOwner,Reg allocation,Reg generation,Reg sourceActor,Reg sourceGeneration,Reg sourceScope,Reg sourceLease,
                         Reg recipientActor,Reg recipientGeneration,Reg recipientScope,Reg recipientLifetime,Reg recipientLease,Reg handoffEvent,Reg authorityEvidence,Reg scopeLeaseEvidence){TopAliasGrant{path=List.copyOf(path);}}
    interface TopAliasAuthority {TopAliasGrant lookup(R8WordBuilder b,Reg directory,TopAlias alias,Reg referentOwner,OwnerGrant grant,Label unavailable,Label invalid);}
    record TopAliasResult(TopAlias alias,Reg moving,Reg replacement,Reg referentOwner,Reg allocation,Reg generation){}
    static void compareTopAliases(R8WordBuilder b,List<TopAliasResult> before,List<TopAliasResult> after,Label invalid){
        if(before.size()!=after.size())throw invalid("Exact grouped top alias population differs");for(int i=0;i<before.size();i++){
            TopAliasResult old=before.get(i),actual=after.get(i);if(old.alias()!=actual.alias())throw invalid("Exact grouped top alias path differs");List<Reg> expected=List.of(old.moving(),old.replacement(),old.referentOwner(),old.allocation(),old.generation()),found=List.of(actual.moving(),actual.replacement(),actual.referentOwner(),actual.allocation(),actual.generation());for(int j=0;j<expected.size();j++)equal(b,expected.get(j),found.get(j),invalid);
        }
    }
    /** Apply only admitted co-moving alias replacements to exact active typed argument/result paths. */
    static List<R8NativeValueLowering.Slot> replaceTop(R8WordBuilder b,Environment env,List<R8NativeValueLowering.Slot> handed,List<TopAliasResult> aliases,Label invalid){
        List<R8NativeValueLowering.Slot> result=new ArrayList<>(handed);for(TopAliasResult entry:aliases){TopAlias alias=entry.alias();var slot=result.get(alias.ordinal());var piece=slot.pieces().get(alias.piece());if(!piece.path().equals(alias.path())||piece.bitWidth()!=64)throw invalid("Grouped top alias recipient path differs");equal(b,alias.typeIndex(),env.index(b,piece.type()),invalid);
            List<Reg> values=new ArrayList<>(R8NativeValueLowering.snapshotActive(b,env.graph(),slot,invalid));var target=new R8NativeValueLowering.Slot(slot.id(),slot.type(),slot.pieces(),values);Reg present=R8NativeSharedBoundary.activePath(b,env.graph(),target,alias.path(),piece.type());if(R8TypedCore.bool(piece.type().definition(),"nullable"))present=and(b,present,not(b,eq(b,values.get(alias.piece()),b.literal(0))));equal(b,alias.active(),present,invalid);Label unchanged=b.label("forest-top-alias-independent-path");b.branchZero(entry.moving(),unchanged);equal(b,values.get(alias.piece()),alias.descriptor(),invalid);b.move(values.get(alias.piece()),entry.replacement());b.mark(unchanged);result.set(alias.ordinal(),target);
        }return List.copyOf(result);
    }
    /** Retained product receipt after actual publication of a linear dependent carrier. */
    interface LinearRebindAuthority {
        LinearReceipt lookup(R8WordBuilder b,Reg directory,Reg cell,Reg sourceDescriptor,Reg typeIndex,OwnerGrant ownerGrant,Label unavailable,Label invalid);
    }
    record LinearReceipt(Reg cell,Reg sourceDescriptor,Reg typeIndex,Reg containerAllocation,Reg containerGeneration,Reg pathSlice,Reg lower,Reg upper,
                         Reg allocation,Reg generation,Reg sourceLease,Reg offset,Reg referenceLower,Reg referenceUpper,Reg rights,Reg lifetime,
                         Reg sourceActor,Reg sourceScope,Reg recipientActor,Reg recipientGeneration,Reg recipientScope,Reg recipientLifetime,
                         Reg targetDescriptor,Reg targetLease,Reg targetPath,Reg targetView,Reg handoffEvent,Reg authorityEvidence,Reg observation){}
    record Reservation(Region owners,Region aliases,Region rewrites,Region permissions,Reg permissionCount,NonownerRebindAuthority nonowners,
                       SuccessorRebindAuthority movingNonowners,R8NativeNestedLinearViews.Material linearMaterial,LinearRebindAuthority linearRebind,
                       R8NativeContainedRawCustody.Material rawMaterial,R8NativeContainedRawCustody.Plan rawPlan){
        Reservation{Objects.requireNonNull(owners);Objects.requireNonNull(aliases);Objects.requireNonNull(rewrites);Objects.requireNonNull(permissions);Objects.requireNonNull(permissionCount);}
        Reservation(Region owners,Region aliases,Region rewrites,Region permissions,Reg permissionCount){this(owners,aliases,rewrites,permissions,permissionCount,null,null,null,null,null,null);}
        Reservation(Region owners,Region aliases,Region rewrites,Region permissions,Reg permissionCount,NonownerRebindAuthority nonowners){this(owners,aliases,rewrites,permissions,permissionCount,nonowners,null,null,null,null,null);}
        Reservation(Region owners,Region aliases,Region rewrites,Region permissions,Reg permissionCount,NonownerRebindAuthority nonowners,SuccessorRebindAuthority movingNonowners){this(owners,aliases,rewrites,permissions,permissionCount,nonowners,movingNonowners,null,null,null,null);}
        Reservation(Region owners,Region aliases,Region rewrites,Region permissions,Reg permissionCount,NonownerRebindAuthority nonowners,SuccessorRebindAuthority movingNonowners,R8NativeNestedLinearViews.Material linearMaterial,LinearRebindAuthority linearRebind){this(owners,aliases,rewrites,permissions,permissionCount,nonowners,movingNonowners,linearMaterial,linearRebind,null,null);}
    }
    private record Work(Environment env,Reservation reservation,Reg ownerCount,Reg rebindCount,Reg aliasCount,Reg rewriteCount,IdentityRange identities,boolean retainedGroups){}
    /** An exact active SSA leaf, or the exact typed source cell of a storage MOVE. */
    record Root(Reg descriptor,Reg typeIndex,Reg active,Reg sourceCell,Reg length,Reg capacity,Reg elementType){
        Root{Objects.requireNonNull(descriptor);Objects.requireNonNull(typeIndex);Objects.requireNonNull(active);if((length==null)!=(capacity==null))throw invalid("Dynamic root requires both exact extent carrier words");}
        Root(Reg descriptor,Reg typeIndex,Reg active,Reg sourceCell,Reg length,Reg capacity){this(descriptor,typeIndex,active,sourceCell,length,capacity,null);}
        Root(Reg descriptor,Reg typeIndex,Reg active,Reg sourceCell){this(descriptor,typeIndex,active,sourceCell,null,null,null);}
    }
    /** These rows and publication geometry are private until commit, under the unchanged directory gate. */
    static final class Prepared {
        private final OwnerGrant grant;private final Work work;private final R8NativeCellLowering.Block block;private final List<Reg> replacements;private final List<TopAliasResult> topAliases;
        private Prepared(OwnerGrant grant,Work work,R8NativeCellLowering.Block block,List<Reg> replacements,List<TopAliasResult> topAliases){this.grant=grant;this.work=work;this.block=block;this.replacements=List.copyOf(replacements);this.topAliases=List.copyOf(topAliases);}
        List<Reg> replacements(){return replacements;}
        List<TopAliasResult> topAliases(){return topAliases;}
        R8NativeArenaAllocator.ForestObservation observation(){return new R8NativeArenaAllocator.ForestObservation(work.ownerCount(),work.aliasCount(),work.rewriteCount(),work.rebindCount());}
    }
    private record Discovery(Work work,List<Reg> replacements){}
    record ExternalCell(Reg cellId,Reg sourceDescriptor,Reg typeIndex,Reg allocationId,Reg generation,Reg sourceLease,
                        Reg containerAllocation,Reg containerGeneration,Reg pathSlice,Reg lower,Reg upper,Reg role,
                        Reg referenceOffset,Reg referenceLower,Reg referenceUpper,Reg rights,Reg lifetime){}
    /** The visitor can only inspect a discovered actual active cell and prepare/realize its admitted recipient view. */
    interface ExternalVisitor {void visit(ExternalCell cell);}
    private R8NativeOwnerForest(){}

    private static Reg at(R8WordBuilder b,Region region,Reg index,long stride){return add(b,region.base(),binary(b,"MULLO",index,b.literal(stride)));}
    private static Reg read(R8WordBuilder b,Reg row,int field){return loadWord(b,row,field);}
    private static void write(R8WordBuilder b,Reg row,int field,Reg value){b.storeWord(row,field,value);}
    /** Read-only exact allocation membership from the already staged grouped owner rows. */
    static Reg containsMovingAllocation(R8WordBuilder b,OwnerGrant grant,Reg ownerCount,Reg allocationId,Label invalid){
        Region owners=grant.forest().owners();atMost(b,ownerCount,owners.capacity(),invalid);Reg i=b.literal(0),found=b.literal(0);Label scan=b.label("forest-moving-allocation-scan"),done=b.label("forest-moving-allocation-found");
        b.mark(scan);b.branchZero(ult(b,i,ownerCount),done);Reg row=at(b,owners,i,OWNER_STRIDE);b.move(found,binary(b,"OR",found,eq(b,read(b,row,ALLOC_ID),allocationId)));b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);return found;
    }
    private static Reg state(R8WordBuilder b,String name){return b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE",name));}
    private static Reg kind(R8WordBuilder b,String name){return b.literal(R8NativeSidecars.enumCode("TYPE_KIND_CODE",name));}
    private static Reg allocationKind(R8WordBuilder b,String name){return b.literal(R8NativeSidecars.enumCode("ENUM_ALLOCATION_KIND",name));}
    private static Reg times(R8WordBuilder b,Reg x,Reg y,Label invalid){
        Reg mask=b.literal(0xffff_ffffL),shift=b.literal(32),x0=and(b,x,mask),x1=binary(b,"LSHR",x,shift),y0=and(b,y,mask),y1=binary(b,"LSHR",y,shift);
        constant(b,binary(b,"MULLO",x1,y1),0,invalid);Reg lo=binary(b,"MULLO",x0,y0),cross=checkedAdd(b,binary(b,"MULLO",x1,y0),binary(b,"MULLO",x0,y1),invalid);
        atMost(b,checkedAdd(b,cross,binary(b,"LSHR",lo,shift),invalid),mask,invalid);return binary(b,"MULLO",x,y);
    }
    private static void disjoint(R8WordBuilder b,Reg first,Reg firstSize,Reg second,Reg secondSize,Label invalid){
        Label done=b.label("forest-empty-disjoint-range");b.branchZero(firstSize,done);b.branchZero(secondSize,done);
        Reg firstEnd=checkedAdd(b,first,firstSize,invalid),secondEnd=checkedAdd(b,second,secondSize,invalid);
        constant(b,and(b,ult(b,first,secondEnd),ult(b,second,firstEnd)),0,invalid);b.mark(done);
    }
    private static void geometry(R8WordBuilder b,Reg directory,Reservation r,Label grow,Label invalid){
        List<Region> regions=List.of(r.owners(),r.aliases(),r.rewrites(),r.permissions());List<Integer> strides=List.of(OWNER_STRIDE,ALIAS_STRIDE,REWRITE_STRIDE,PERMISSION_STRIDE);
        for(int index=0;index<regions.size();index++){
            Region region=regions.get(index);equal(b,region.extent(),checkedMultiply(b,region.capacity(),strides.get(index),invalid),invalid);
            Label empty=b.label("forest-empty-scratch");b.branchZero(region.extent(),empty);pointer(b,region.base(),8,invalid);nonzero(b,region.chargeId(),invalid);checkedAdd(b,region.base(),region.extent(),invalid);b.mark(empty);
            for(int previous=0;previous<index;previous++)disjoint(b,region.base(),region.extent(),regions.get(previous).base(),regions.get(previous).extent(),invalid);
            for(String name:List.of("AllocationHeader","DescriptorHeader","TypedCellRecord","SliceDescriptor","LeaseRecord","RawProofRecord","AtomicLocationRecord","SharedScopeRecord","ClockRecord","CleanupReservationRecord","CleanupResourceRecord")){
                Table table=table(b,directory,name,invalid);disjoint(b,region.base(),region.extent(),table.base(),table.extent(),invalid);
            }
        }
        atMost(b,r.permissionCount(),r.permissions().capacity(),invalid);atMost(b,r.permissionCount(),r.owners().capacity(),grow);
        Table allocations=table(b,directory,"AllocationHeader",invalid);Reg i=b.fresh();b.literal(i,0);Label scan=b.label("forest-scratch-user-range-scan"),next=b.label("forest-scratch-user-next"),done=b.label("forest-scratch-user-clear");
        b.mark(scan);b.branchZero(ult(b,i,allocations.used()),done);Reg allocation=row(b,allocations,i,invalid);
        b.branchZero(not(b,eq(b,field(b,allocation,"AllocationHeader","state"),b.literal(R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","RETIRED")))),next);
        Reg base=field(b,allocation,"AllocationHeader","physical_base"),size=field(b,allocation,"AllocationHeader","size_bytes");
        for(Region region:regions)disjoint(b,region.base(),region.extent(),base,size,invalid);
        b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);
        Table slices=table(b,directory,"SliceDescriptor",invalid);b.literal(i,0);
        Label sliceScan=b.label("forest-scratch-slice-scan"),sliceNext=b.label("forest-scratch-slice-next"),sliceDone=b.label("forest-scratch-slices-clear");
        b.mark(sliceScan);b.branchZero(ult(b,i,slices.used()),sliceDone);Reg slice=row(b,slices,i,invalid);
        Reg sliceState=field(b,slice,"SliceDescriptor","state");b.branchZero(not(b,eq(b,sliceState,b.literal(R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","RETIRED")))),sliceNext);
        for(Region region:regions)disjoint(b,region.base(),region.extent(),field(b,slice,"SliceDescriptor","base"),field(b,slice,"SliceDescriptor","backing_extent"),invalid);
        b.mark(sliceNext);b.move(i,add(b,i,b.literal(1)));b.jump(sliceScan);b.mark(sliceDone);
        b.literal(i,0);Reg prior=b.fresh();b.literal(prior,0);Label permissions=b.label("forest-permission-order"),permissionDone=b.label("forest-permission-order-ready");
        b.mark(permissions);b.branchZero(ult(b,i,r.permissionCount()),permissionDone);Reg row=at(b,r.permissions(),i,PERMISSION_STRIDE),key=read(b,row,P_DESCRIPTOR);
        require(b,ult(b,prior,key),invalid);b.move(prior,key);b.move(i,add(b,i,b.literal(1)));b.jump(permissions);b.mark(permissionDone);
    }
    static void externalScratchGeometry(R8WordBuilder b,Reg directory,Reservation forest,Region region,int stride,Label invalid){
        equal(b,region.extent(),checkedMultiply(b,region.capacity(),stride,invalid),invalid);Label empty=b.label("forest-external-empty-scratch");b.branchZero(region.extent(),empty);
        pointer(b,region.base(),8,invalid);nonzero(b,region.chargeId(),invalid);checkedAdd(b,region.base(),region.extent(),invalid);
        for(Region other:List.of(forest.owners(),forest.aliases(),forest.rewrites(),forest.permissions()))disjoint(b,region.base(),region.extent(),other.base(),other.extent(),invalid);
        for(String name:List.of("AllocationHeader","DescriptorHeader","TypedCellRecord","SliceDescriptor","LeaseRecord","IdentityRecord","TypeLayoutRecord","OwnerScopeRecord","RawProofRecord","AtomicLocationRecord","SharedScopeRecord","ClockRecord","CleanupReservationRecord","CleanupResourceRecord")){
            Table actual=table(b,directory,name,invalid);disjoint(b,region.base(),region.extent(),actual.base(),actual.extent(),invalid);
        }
        for(String name:List.of("AllocationHeader","SliceDescriptor")){
            Table actual=table(b,directory,name,invalid);Reg i=b.fresh();b.literal(i,0);Label scan=b.label("forest-external-scratch-scan"),next=b.label("forest-external-scratch-next"),done=b.label("forest-external-scratch-clear");
            b.mark(scan);b.branchZero(ult(b,i,actual.used()),done);Reg row=row(b,actual,i,invalid);
            b.branchZero(not(b,eq(b,field(b,row,name,"state"),b.literal(R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","RETIRED")))),next);
            disjoint(b,region.base(),region.extent(),field(b,row,name,name.equals("AllocationHeader")?"physical_base":"base"),field(b,row,name,name.equals("AllocationHeader")?"size_bytes":"backing_extent"),invalid);
            b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);
        }b.mark(empty);
    }
    private static Reg permission(R8WordBuilder b,Reservation r,Reg descriptorId,Label unavailable){
        Reg i=b.fresh(),found=b.fresh();b.literal(i,0);b.literal(found,0);Label scan=b.label("forest-grant-scan"),next=b.label("forest-grant-next"),done=b.label("forest-grant-found");
        b.mark(scan);b.branchZero(ult(b,i,r.permissionCount()),done);Reg row=at(b,r.permissions(),i,PERMISSION_STRIDE);
        b.branchZero(eq(b,read(b,row,P_DESCRIPTOR),descriptorId),next);b.move(found,row);b.jump(done);
        b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);nonzero(b,found,unavailable);return found;
    }
    private static Reg findOwner(R8WordBuilder b,Work work,Reg key,int field){
        Reg i=b.fresh(),found=b.fresh();b.literal(i,0);b.literal(found,0);Label scan=b.label("forest-owner-scan"),next=b.label("forest-owner-next"),done=b.label("forest-owner-found");
        b.mark(scan);b.branchZero(ult(b,i,work.ownerCount()),done);Reg row=at(b,work.reservation().owners(),i,OWNER_STRIDE);
        b.branchZero(eq(b,read(b,row,field),key),next);b.move(found,row);b.jump(done);b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);return found;
    }
    /** Retained successor rows occupy the same charged geometry after the independently counted owner prefix. */
    private static Reg findRebind(R8WordBuilder b,Work work,Reg key,int field){
        Reg i=b.fresh(),found=b.fresh(),end=add(b,work.ownerCount(),work.rebindCount());b.move(i,work.ownerCount());b.literal(found,0);
        Label scan=b.label("forest-rebind-scan"),next=b.label("forest-rebind-next"),done=b.label("forest-rebind-found");
        b.mark(scan);b.branchZero(ult(b,i,end),done);Reg row=at(b,work.reservation().owners(),i,OWNER_STRIDE);b.branchZero(eq(b,read(b,row,field),key),next);
        b.move(found,row);b.jump(done);b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);return found;
    }
    private static Reg readCarrier(R8WordBuilder b,Reg address,long offset){
        Reg result=b.fresh();b.literal(result,0);
        for(int i=0;i<8;i++){
            Reg value=loadByte(b,address,offset+i);if(i!=0)value=binary(b,"SHL",value,b.literal(i*8));b.move(result,binary(b,"OR",result,value));
        }return result;
    }
    private static Reg carrier(R8WordBuilder b,Reg directory,Reg allocation,Reg from,Reg to,long required,Label invalid){
        String a="AllocationHeader";Reg bytes=b.literal(required);atMost(b,bytes,checkedSubtract(b,to,from,invalid),invalid);
        atMost(b,to,field(b,allocation,a,"size_bytes"),invalid);Reg base=field(b,allocation,a,"physical_base");pointer(b,base,1,invalid);
        Reg address=checkedAdd(b,base,from,invalid);checkedAdd(b,address,bytes,invalid);
        Reg init=lookup(b,table(b,directory,"InitMapRecord",invalid),field(b,allocation,a,"init_bitmap_ref"),invalid);
        equal(b,field(b,init,"InitMapRecord","byte_size"),field(b,allocation,a,"size_bytes"),invalid);
        initialized(b,directory,new R8NativeGuardLowering.Access(address,from,bytes,allocation,init),invalid);return address;
    }
    private static void appendOwner(R8WordBuilder b,Runtime rt,Reg directory,OwnerGrant grant,Work work,Reg descriptorId,Reg expectedType,
                                    Reg storedAllocation,Reg storedLower,Reg storedUpper,boolean contained,Label grow,Label denied,Label conflict,Label unavailable,Label invalid){
        String h="DescriptorHeader",a="AllocationHeader",l="LeaseRecord";
        Reg permit=permission(b,work.reservation(),descriptorId,unavailable);equal(b,read(b,permit,P_TYPE),expectedType,denied);
        equal(b,read(b,permit,P_SOURCE_SCOPE),rt.scope(),denied);equal(b,read(b,permit,P_RECIPIENT_ACTOR),grant.recipientActor(),denied);
        equal(b,read(b,permit,P_RECIPIENT_SCOPE),grant.recipientScope(),denied);equal(b,read(b,permit,P_RECIPIENT_LIFETIME),grant.recipientLifetime(),denied);
        equal(b,read(b,permit,P_HANDOFF),grant.handoffEvent(),denied);nonzero(b,read(b,permit,P_AUTHORITY),denied);
        if(!contained)equal(b,read(b,permit,P_AUTHORITY),grant.authorityEvidence(),denied);
        Reg descriptor=lookup(b,table(b,directory,h,invalid),descriptorId,denied);expectedField(b,descriptor,h,"state",R8NativeSidecars.enumCode("ENUM_VALUE_STATE","LIVE"),denied);
        equal(b,field(b,descriptor,h,"type_registry_index"),expectedType,denied);equal(b,field(b,descriptor,h,"owner_actor_id"),rt.actor(),denied);equal(b,field(b,descriptor,h,"scope_id"),rt.scope(),denied);
        Reg type=lookup(b,table(b,directory,"TypeLayoutRecord",invalid),expectedType,invalid),valueKind=field(b,descriptor,h,"value_kind");
        equal(b,valueKind,field(b,type,"TypeLayoutRecord","kind"),invalid);constant(b,and(b,field(b,type,"TypeLayoutRecord","lifecycle_flags"),b.literal(128)),128,denied);
        Reg allocation=b.fresh(),allocationId=b.fresh(),generation=b.fresh(),payload=b.fresh(),viewRow=b.fresh(),ownerLease=b.fresh(),ownerLeaseRow=b.fresh(),pathId=b.fresh();
        for(Reg reg:List.of(viewRow,ownerLease,ownerLeaseRow,pathId))b.literal(reg,0);
        Label dynamic=b.label("forest-dynamic-owner"),geometryReady=b.label("forest-owner-geometry-ready");b.branchZero(eq(b,valueKind,kind(b,"reference")),dynamic);
        constant(b,referenceRole(b,work.env(),expectedType,invalid),OWNER_REFERENCE,denied);
        constant(b,read(b,permit,P_KIND),REFERENCE_OWNER,denied);constant(b,read(b,permit,P_ELEMENT_TYPE),0,denied);
        Reference ref=reference(b,directory,descriptorId,expectedType,denied,invalid);constant(b,ref.leaseId(),0,conflict);constant(b,ref.offset(),0,denied);constant(b,ref.lower(),0,denied);
        equal(b,ref.upper(),field(b,ref.allocation(),a,"size_bytes"),denied);equal(b,ref.rights(),field(b,ref.allocation(),a,"rights_mask"),denied);
        b.move(allocation,ref.allocation());b.move(allocationId,ref.allocationId());b.move(generation,ref.generation());b.move(payload,ref.payload());
        b.move(pathId,field(b,ref.payload(),"ReferencePayload","reference_identity"));referencePath(b,directory,ref,invalid);
        Reg view=field(b,ref.payload(),"ReferencePayload","logical_view_id");Label noView=b.label("forest-owner-no-view");b.branchZero(view,noView);
        b.move(viewRow,lookup(b,table(b,directory,"LogicalViewRecord",invalid),view,invalid));
        expectedField(b,viewRow,"LogicalViewRecord","owner_kind",R8NativeSidecars.enumCode("ENUM_OWNER_KIND","OWNER_SCOPE"),denied);
        equal(b,field(b,viewRow,"LogicalViewRecord","owner_or_lease_id"),rt.scope(),denied);equal(b,field(b,viewRow,"LogicalViewRecord","allocation_id"),allocationId,invalid);
        equal(b,field(b,viewRow,"LogicalViewRecord","generation"),generation,invalid);b.mark(noView);
        if(contained){Reg address=carrier(b,directory,storedAllocation,storedLower,storedUpper,8,invalid);equal(b,readCarrier(b,address,0),descriptorId,invalid);}
        b.jump(geometryReady);b.mark(dynamic);
        equal(b,valueKind,kind(b,"dynamic_array"),denied);constant(b,read(b,permit,P_KIND),DYNAMIC_OWNER,denied);
        b.move(payload,fixedPayload(b,directory,descriptor,"DYNAMIC_ARRAY_PAYLOAD",invalid));String p="DynamicArrayPayload";
        b.move(allocationId,field(b,payload,p,"allocation_id"));b.move(generation,field(b,payload,p,"generation"));b.move(allocation,lookup(b,table(b,directory,a,invalid),allocationId,invalid));
        Reg length=field(b,payload,p,"length"),capacity=field(b,payload,p,"capacity"),ownerBinding=field(b,payload,p,"owner_lease");atMost(b,length,capacity,invalid);
        Reg element=lookup(b,table(b,directory,"TypeLayoutRecord",invalid),read(b,permit,P_ELEMENT_TYPE),invalid);
        equal(b,field(b,allocation,a,"size_bytes"),times(b,capacity,field(b,element,"TypeLayoutRecord","stride_bytes"),invalid),invalid);
        expectedField(b,allocation,a,"kind",R8NativeSidecars.enumCode("ENUM_ALLOCATION_KIND","HEAP"),denied);
        constant(b,field(b,allocation,a,"rights_mask"),3,denied);Reg alignment=field(b,element,"TypeLayoutRecord","alignment_bytes"),base=field(b,allocation,a,"physical_base");
        nonzero(b,alignment,invalid);Reg mask=sub(b,alignment,b.literal(1));constant(b,and(b,alignment,mask),0,invalid);atMost(b,alignment,field(b,allocation,a,"alignment_bytes"),invalid);nonzero(b,base,invalid);constant(b,and(b,base,mask),0,invalid);
        checkedAdd(b,base,field(b,allocation,a,"size_bytes"),invalid);Reg init=lookup(b,table(b,directory,"InitMapRecord",invalid),field(b,allocation,a,"init_bitmap_ref"),invalid);
        equal(b,field(b,init,"InitMapRecord","byte_size"),field(b,allocation,a,"size_bytes"),invalid);
        Label direct=b.label("forest-direct-buffer-owner");b.branchZero(not(b,eq(b,ownerBinding,descriptorId)),direct);
        b.move(ownerLease,ownerBinding);b.move(ownerLeaseRow,lookup(b,table(b,directory,l,invalid),ownerBinding,invalid));
        equal(b,field(b,ownerLeaseRow,l,"allocation_id"),allocationId,invalid);equal(b,field(b,ownerLeaseRow,l,"generation"),generation,invalid);
        expectedField(b,ownerLeaseRow,l,"access",R8NativeSidecars.enumCode("ENUM_LEASE_ACCESS","WRITE"),denied);equal(b,field(b,ownerLeaseRow,l,"holder_scope"),rt.scope(),denied);
        constant(b,field(b,ownerLeaseRow,l,"lower"),0,denied);equal(b,field(b,ownerLeaseRow,l,"upper"),field(b,allocation,a,"size_bytes"),denied);
        constant(b,field(b,ownerLeaseRow,l,"parent_lease"),0,denied);b.mark(direct);
        if(contained){Reg address=carrier(b,directory,storedAllocation,storedLower,storedUpper,24,invalid);equal(b,readCarrier(b,address,0),descriptorId,invalid);
            equal(b,readCarrier(b,address,8),length,invalid);equal(b,readCarrier(b,address,16),capacity,invalid);}
        b.mark(geometryReady);equal(b,read(b,permit,P_ALLOC),allocationId,denied);equal(b,read(b,permit,P_GENERATION),generation,denied);
        Reg actualKind=field(b,allocation,a,"kind");if(contained)equal(b,actualKind,allocationKind(b,"HEAP"),denied);
        else{
            require(b,binary(b,"OR",eq(b,actualKind,allocationKind(b,"HEAP")),eq(b,actualKind,allocationKind(b,"STACK"))),unavailable);
            Label heap=b.label("forest-root-heap-owner");b.branchZero(not(b,eq(b,actualKind,allocationKind(b,"HEAP"))),heap);equal(b,grant.recipientActor(),rt.actor(),denied);b.mark(heap);
        }
        R8NativeArenaAllocator.verifyForestOwnerLocked(b,rt,directory,descriptor,allocation,allocationId,generation,ownerLease,denied,conflict,invalid);
        constant(b,findOwner(b,work,allocationId,ALLOC_ID),0,denied);constant(b,findOwner(b,work,descriptorId,OLD_ID),0,denied);
        require(b,ult(b,work.ownerCount(),work.reservation().owners().capacity()),grow);
        Reg newId=checkedAdd(b,work.identities().cursor(),work.ownerCount(),invalid);require(b,ult(b,newId,work.identities().end()),grow);
        Reg row=at(b,work.reservation().owners(),work.ownerCount(),OWNER_STRIDE);
        List<Reg> columns=List.of(descriptor,descriptorId,newId,allocation,allocationId,generation,payload,field(b,descriptor,h,"payload_ref"),expectedType,valueKind,
                viewRow,ownerLeaseRow,pathId,rt.scope());for(int field=0;field<columns.size();field++)write(b,row,field*8,columns.get(field));
        b.move(work.ownerCount(),add(b,work.ownerCount(),b.literal(1)));
    }
    private static void discover(R8WordBuilder b,Runtime rt,Reg directory,OwnerGrant grant,Work work,boolean externalPending,Label grow,Label denied,Label conflict,Label unavailable,Label invalid){
        Table cells=table(b,directory,"TypedCellRecord",invalid),types=table(b,directory,"TypeLayoutRecord",invalid),descriptors=table(b,directory,"DescriptorHeader",invalid);
        String c="TypedCellRecord",a="AllocationHeader";Reg ownerCursor=b.fresh(),rawCursor=b.literal(0);b.literal(ownerCursor,0);Label ownerLoop=b.label("forest-traverse-owners"),done=b.label("forest-discovered");
        b.mark(ownerLoop);b.branchZero(ult(b,ownerCursor,work.ownerCount()),done);Reg owner=at(b,work.reservation().owners(),ownerCursor,OWNER_STRIDE),allocation=read(b,owner,ALLOC_ROW);
        Table ids=slice(b,directory,field(b,allocation,a,"cell_table_ref"),"ID_WORD",invalid);Reg i=b.fresh();b.literal(i,0);
        Label scan=b.label("forest-traverse-cells"),next=b.label("forest-traverse-next-cell"),ownerReady=b.label("forest-traverse-next-owner"),copyable=b.label("forest-copyable-descriptor");
        b.mark(scan);b.branchZero(ult(b,i,ids.used()),ownerReady);Reg cell=lookup(b,cells,loadWord(b,row(b,ids,i,invalid),0),invalid);
        equal(b,field(b,cell,c,"allocation_id"),read(b,owner,ALLOC_ID),invalid);equal(b,field(b,cell,c,"generation"),read(b,owner,GEN),invalid);
        Reg state=field(b,cell,c,"value_state");constant(b,eq(b,state,state(b,"UNKNOWN")),0,invalid);b.branchZero(eq(b,state,state(b,"VALID")),next);
        Reg ownerScope=field(b,cell,c,"owner_scope");Label noOwner=b.label("forest-cell-without-owner");b.branchZero(ownerScope,noOwner);equal(b,ownerScope,rt.scope(),denied);b.mark(noOwner);
        Reg descriptorId=field(b,cell,c,"descriptor_id");
        Reg typeIndex=field(b,cell,c,"type_index"),type=lookup(b,types,typeIndex,invalid),kind=field(b,type,"TypeLayoutRecord","kind"),flags=field(b,type,"TypeLayoutRecord","lifecycle_flags");
        Reg lower=field(b,cell,c,"lower"),upper=field(b,cell,c,"upper");atMost(b,lower,upper,invalid);atMost(b,upper,field(b,allocation,a,"size_bytes"),invalid);
        Label notRaw=b.label("forest-cell-not-raw-bits");b.branchZero(eq(b,kind,kind(b,"raw_ptr")),notRaw);
        constant(b,descriptorId,0,invalid);constant(b,ownerScope,0,invalid);constant(b,and(b,flags,b.literal(130)),2,invalid);constant(b,checkedSubtract(b,upper,lower,invalid),8,invalid);
        if(!externalPending&&(work.reservation().rawPlan()==null||work.reservation().rawPlan().observation()==null))equal(b,rt.scope(),grant.recipientScope(),unavailable);
        Reg rawPath=field(b,cell,c,"path_slice");slice(b,directory,rawPath,"PATH_STEP",invalid);Reg bits=readCarrier(b,carrier(b,directory,allocation,lower,upper,8,invalid),0);
        R8NativeContainedRawCustody.cell(b,work.env(),rt,directory,grant,new R8NativeContainedRawCustody.RawCell(field(b,cell,c,"cell_id"),typeIndex,read(b,owner,ALLOC_ID),read(b,owner,GEN),rawPath,lower,upper,bits),rawCursor,grow,denied,unavailable,invalid);b.jump(next);
        b.mark(notRaw);b.branchZero(descriptorId,next);
        Reg linear=not(b,eq(b,and(b,flags,b.literal(128)),b.literal(0)));b.branchZero(linear,copyable);
        equal(b,ownerScope,rt.scope(),denied);require(b,binary(b,"OR",eq(b,kind,kind(b,"reference")),eq(b,kind,kind(b,"dynamic_array"))),unavailable);
        Label ownerValue=b.label("forest-linear-allocation-owner"),dependent=b.label("forest-linear-dependent-reference");
        b.branchZero(eq(b,kind,kind(b,"reference")),ownerValue);Reg role=referenceRole(b,work.env(),typeIndex,invalid);b.branchZero(eq(b,role,b.literal(OWNER_REFERENCE)),dependent);b.jump(ownerValue);
        b.mark(dependent);constant(b,eq(b,role,b.literal(COPY_VIEW)),0,invalid);
        Reg linearDescriptor=lookup(b,descriptors,descriptorId,invalid);equal(b,field(b,linearDescriptor,"DescriptorHeader","type_registry_index"),typeIndex,invalid);
        equal(b,field(b,linearDescriptor,"DescriptorHeader","owner_actor_id"),rt.actor(),invalid);equal(b,field(b,linearDescriptor,"DescriptorHeader","scope_id"),rt.scope(),invalid);
        Reg linearState=field(b,linearDescriptor,"DescriptorHeader","state");constant(b,eq(b,linearState,state(b,"UNKNOWN")),0,invalid);
        Label moved=b.label("forest-linear-dependency-retained-receipt"),dependencyValid=b.label("forest-linear-dependency-valid");b.branchZero(eq(b,linearState,state(b,"LIVE")),moved);
        liveReference(b,work.env(),directory,reference(b,directory,descriptorId,typeIndex,denied,invalid),typeIndex,denied,invalid);b.jump(dependencyValid);
        b.mark(moved);if(externalPending&&!work.retainedGroups()||work.reservation().linearRebind()==null)b.jump(unavailable);else equal(b,linearState,state(b,"MOVED"),invalid);
        b.mark(dependencyValid);equal(b,readCarrier(b,carrier(b,directory,allocation,lower,upper,8,invalid),0),descriptorId,invalid);b.jump(next);
        b.mark(ownerValue);appendOwner(b,rt,directory,grant,work,descriptorId,typeIndex,allocation,lower,upper,true,grow,denied,conflict,unavailable,invalid);b.jump(next);
        b.mark(copyable);constant(b,ownerScope,0,invalid);constant(b,and(b,flags,b.literal(2)),2,invalid);
        Reg supported=binary(b,"OR",eq(b,kind,kind(b,"bytes")),binary(b,"OR",eq(b,kind,kind(b,"string")),binary(b,"OR",eq(b,kind,kind(b,"function_ref")),eq(b,kind,kind(b,"reference")))));require(b,supported,unavailable);
        Reg descriptor=lookup(b,descriptors,descriptorId,invalid);equal(b,field(b,descriptor,"DescriptorHeader","type_registry_index"),typeIndex,invalid);
        Reg copyState=field(b,descriptor,"DescriptorHeader","state");if((!externalPending||work.retainedGroups())&&work.reservation().linearRebind()!=null){Label live=b.label("forest-copyable-live-or-group-receipt");b.branchZero(not(b,eq(b,copyState,state(b,"LIVE"))),live);equal(b,copyState,state(b,"MOVED"),invalid);equal(b,kind,kind(b,"reference"),invalid);b.mark(live);}else equal(b,copyState,state(b,"LIVE"),invalid);
        Reg address=carrier(b,directory,allocation,lower,upper,8,invalid);equal(b,readCarrier(b,address,0),descriptorId,invalid);
        b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(ownerReady);b.move(ownerCursor,add(b,ownerCursor,b.literal(1)));b.jump(ownerLoop);b.mark(done);
        equal(b,work.ownerCount(),work.reservation().permissionCount(),unavailable);R8NativeContainedRawCustody.finish(b,grant,rawCursor,invalid);
    }
    private static void referenceLease(R8WordBuilder b,Reg directory,Reference ref,Reg actor,Reg scope,boolean recipient,Label denied,Label invalid){
        String h="DescriptorHeader",p="ReferencePayload",l="LeaseRecord",a="AllocationHeader",s="SharedScopeRecord";
        equal(b,field(b,ref.descriptor(),h,"owner_actor_id"),actor,denied);equal(b,field(b,ref.descriptor(),h,"scope_id"),scope,denied);
        equal(b,field(b,ref.payload(),p,"owner_actor_id"),actor,denied);
        Reg owner=lookup(b,table(b,directory,"OwnerScopeRecord",invalid),scope,invalid);equal(b,field(b,owner,"OwnerScopeRecord","actor_id"),actor,denied);
        Label leased=b.label("forest-nonowner-leased"),ordinary=b.label("forest-nonowner-ordinary-lease"),ready=b.label("forest-nonowner-lease-ready");
        b.branchZero(eq(b,ref.leaseId(),b.literal(0)),leased);
        if(recipient)b.jump(denied);
        else{expectedField(b,ref.allocation(),a,"shared_mode",R8NativeSidecars.enumCode("ENUM_SHARED_MODE","EXCLUSIVE"),denied);b.jump(ready);}
        b.mark(leased);Reg lease=lookup(b,table(b,directory,l,invalid),ref.leaseId(),invalid),state=field(b,lease,l,"state");
        constant(b,eq(b,state,b.literal(R8NativeSidecars.enumCode("ENUM_LEASE_STATE","UNKNOWN"))),0,invalid);
        constant(b,state,R8NativeSidecars.enumCode("ENUM_LEASE_STATE","ACTIVE"),denied);
        equal(b,field(b,lease,l,"allocation_id"),ref.allocationId(),invalid);equal(b,field(b,lease,l,"generation"),ref.generation(),invalid);
        atMost(b,field(b,lease,l,"lower"),ref.lower(),denied);atMost(b,ref.upper(),field(b,lease,l,"upper"),denied);
        Reg share=field(b,lease,l,"shared_scope"),kind=field(b,lease,l,"access");
        b.branchZero(eq(b,kind,b.literal(R8NativeSidecars.enumCode("ENUM_LEASE_ACCESS","SHARED_SYNC"))),ordinary);
        Reg shared=lookup(b,table(b,directory,s,invalid),share,invalid),quiescence=field(b,shared,s,"quiescence");
        constant(b,eq(b,quiescence,b.literal(R8NativeSidecars.enumCode("ENUM_QUIESCENCE","UNKNOWN"))),0,invalid);
        constant(b,quiescence,R8NativeSidecars.enumCode("ENUM_QUIESCENCE","ACTIVE"),denied);
        equal(b,field(b,shared,s,"mode"),field(b,ref.allocation(),a,"shared_mode"),invalid);equal(b,field(b,shared,s,"original_owner"),field(b,ref.allocation(),a,"scope_id"),invalid);
        // A unique control MOVE may rebind the live controlling lease without changing the original allocation owner.
        Reg controlHolder=field(b,lease,l,"holder_scope");nonzero(b,controlHolder,invalid);lookup(b,table(b,directory,"OwnerScopeRecord",invalid),controlHolder,invalid);
        constant(b,field(b,lease,l,"parent_lease"),0,invalid);nonzero(b,field(b,ref.allocation(),a,"sync_binding_id"),invalid);
        sharedMember(b,directory,ref,shared,actor,scope,denied,invalid);b.jump(ready);
        b.mark(ordinary);expectedField(b,ref.allocation(),a,"shared_mode",R8NativeSidecars.enumCode("ENUM_SHARED_MODE","EXCLUSIVE"),denied);constant(b,share,0,invalid);
        equal(b,field(b,lease,l,"holder_scope"),scope,denied);
        Reg read=eq(b,kind,b.literal(R8NativeSidecars.enumCode("ENUM_LEASE_ACCESS","READ"))),write=eq(b,kind,b.literal(R8NativeSidecars.enumCode("ENUM_LEASE_ACCESS","WRITE")));
        require(b,binary(b,"OR",read,write),invalid);Label writable=b.label("forest-nonowner-writable-lease");b.branchZero(read,writable);constant(b,ref.rights(),1,denied);b.mark(writable);b.mark(ready);
    }
    private static void logicalPosition(R8WordBuilder b,Reg directory,Reference left,Reference right,Label denied,Label invalid){
        String p="ReferencePayload",v="LogicalViewRecord";
        Reg first=field(b,left.payload(),p,"logical_view_id"),second=field(b,right.payload(),p,"logical_view_id");Label noView=b.label("forest-nonowner-absent-view"),done=b.label("forest-nonowner-view-ready");
        b.branchZero(first,noView);nonzero(b,second,denied);Table views=table(b,directory,v,invalid);Reg a=lookup(b,views,first,invalid),c=lookup(b,views,second,invalid);
        for(String item:List.of("element_type","count","index","stride_bytes","allocation_id","generation"))equal(b,field(b,a,v,item),field(b,c,v,item),denied);
        equal(b,field(b,a,v,"allocation_id"),left.allocationId(),invalid);equal(b,field(b,a,v,"generation"),left.generation(),invalid);atMost(b,field(b,a,v,"index"),field(b,a,v,"count"),denied);
        for(var pair:List.of(java.util.Map.entry(left,a),java.util.Map.entry(right,c))){
            Reference ref=pair.getKey();Reg view=pair.getValue();Label owner=b.label("forest-nonowner-view-owner"),valid=b.label("forest-nonowner-view-authority");
            b.branchZero(ref.leaseId(),owner);expectedField(b,view,v,"owner_kind",R8NativeSidecars.enumCode("ENUM_OWNER_KIND","LEASE"),invalid);equal(b,field(b,view,v,"owner_or_lease_id"),ref.leaseId(),denied);b.jump(valid);
            b.mark(owner);expectedField(b,view,v,"owner_kind",R8NativeSidecars.enumCode("ENUM_OWNER_KIND","OWNER_SCOPE"),invalid);equal(b,field(b,view,v,"owner_or_lease_id"),field(b,ref.allocation(),"AllocationHeader","scope_id"),denied);b.mark(valid);
        }
        b.jump(done);b.mark(noView);constant(b,second,0,denied);b.mark(done);
    }
    /** A copied nonowner carrier may be rewritten to an actual already-admitted recipient view; no owner or lease is minted here. */
    private static Reg rebindExternalNonowner(R8WordBuilder b,Runtime rt,Reg directory,OwnerGrant grant,Work work,Reg cell,Reg descriptor,Reg type,Reference old,Label unavailable,Label denied,Label invalid){
        return validateExternalNonowner(b,rt,directory,grant,field(b,cell,"TypedCellRecord","cell_id"),descriptor,type,old,unavailable,denied,invalid);
    }
    static Reg validateExternalNonownerLocked(R8WordBuilder b,Runtime rt,Reg directory,OwnerGrant grant,ExternalCell cell,Label unavailable,Label denied,Label invalid){
        Reference old=reference(b,directory,cell.sourceDescriptor(),cell.typeIndex(),denied,invalid);
        return validateExternalNonowner(b,rt,directory,grant,cell.cellId(),cell.sourceDescriptor(),cell.typeIndex(),old,unavailable,denied,invalid);
    }
    private static Reg validateExternalNonowner(R8WordBuilder b,Runtime rt,Reg directory,OwnerGrant grant,Reg cellId,Reg descriptor,Reg type,Reference old,Label unavailable,Label denied,Label invalid){
        NonownerRebindAuthority authority=grant.forest().nonowners();if(authority==null){b.jump(unavailable);return b.literal(0);}
        NonownerRebindGrant permit=authority.lookup(b,directory,cellId,descriptor,type,grant,unavailable,invalid);
        Objects.requireNonNull(permit,"Actual nonowner recipient binding required");
        equal(b,permit.cell(),cellId,denied);equal(b,permit.sourceDescriptor(),descriptor,denied);equal(b,permit.typeIndex(),type,denied);
        equal(b,permit.sourceActor(),rt.actor(),denied);equal(b,permit.sourceScope(),rt.scope(),denied);equal(b,permit.recipientActor(),grant.recipientActor(),denied);
        equal(b,permit.recipientActorGeneration(),grant.recipientActorGeneration(),denied);equal(b,permit.recipientScope(),grant.recipientScope(),denied);equal(b,permit.handoffEvent(),grant.handoffEvent(),denied);
        nonzero(b,permit.authorityEvidence(),denied);nonzero(b,permit.leaseEvidence(),denied);nonzero(b,permit.targetDescriptor(),denied);nonzero(b,permit.recipientLease(),denied);
        Reference replacement=reference(b,directory,permit.targetDescriptor(),type,denied,invalid);
        List<Reg> before=List.of(old.allocationId(),old.generation(),old.offset(),old.lower(),old.upper(),old.rights(),old.life()),
                after=List.of(replacement.allocationId(),replacement.generation(),replacement.offset(),replacement.lower(),replacement.upper(),replacement.rights(),replacement.life());
        for(int i=0;i<before.size();i++)equal(b,before.get(i),after.get(i),denied);
        equal(b,old.leaseId(),permit.sourceLease(),denied);equal(b,replacement.leaseId(),permit.recipientLease(),denied);
        referenceLease(b,directory,old,rt.actor(),rt.scope(),false,denied,invalid);
        referenceLease(b,directory,replacement,grant.recipientActor(),grant.recipientScope(),true,denied,invalid);
        nonzero(b,samePath(b,referencePath(b,directory,old,invalid),referencePath(b,directory,replacement,invalid),invalid),denied);
        logicalPosition(b,directory,old,replacement,denied,invalid);return permit.targetDescriptor();
    }
    private static Reg rebindMovingNonowner(R8WordBuilder b,Runtime rt,Reg directory,OwnerGrant grant,Work work,Reg cell,Reg descriptor,Reg type,
                                            Reference old,Reg owner,Reg linear,Label grow,Label unavailable,Label denied,Label invalid){
        SuccessorRebindAuthority authority=work.reservation().movingNonowners();if(authority==null){b.jump(unavailable);return b.literal(0);}
        String c="TypedCellRecord",h="DescriptorHeader",p="ReferencePayload",v="LogicalViewRecord";Reg cellId=field(b,cell,c,"cell_id"),ownerId=read(b,owner,OLD_ID);
        SuccessorRebindGrant permit=Objects.requireNonNull(authority.lookup(b,directory,cellId,descriptor,type,ownerId,grant,unavailable,invalid),"Actual moving nonowner scope and lease admission required");
        equal(b,permit.cell(),cellId,denied);equal(b,permit.sourceDescriptor(),descriptor,denied);equal(b,permit.typeIndex(),type,denied);
        equal(b,permit.referentOwner(),ownerId,denied);equal(b,permit.allocation(),old.allocationId(),denied);equal(b,permit.generation(),old.generation(),denied);
        equal(b,permit.sourceActor(),rt.actor(),denied);equal(b,permit.sourceScope(),rt.scope(),denied);equal(b,permit.recipientActor(),grant.recipientActor(),denied);
        equal(b,permit.recipientActorGeneration(),grant.recipientActorGeneration(),denied);equal(b,permit.recipientScope(),grant.recipientScope(),denied);
        equal(b,permit.recipientLifetime(),grant.recipientLifetime(),denied);equal(b,permit.handoffEvent(),grant.handoffEvent(),denied);
        nonzero(b,permit.authorityEvidence(),denied);nonzero(b,permit.scopeLeaseEvidence(),denied);
        // The enclosing owner preflight proved EXCLUSIVE and no live borrow. This is the explicitly admitted direct owner-scope view route.
        constant(b,permit.sourceLease(),0,denied);constant(b,permit.recipientLease(),0,denied);
        return appendMovingView(b,rt,directory,work,descriptor,type,old,owner,linear,cell,cellId,grow,denied,invalid);
    }
    /** Common checked direct owner-scope projection, for an actual stored cell or actual top SSA alias. */
    private static Reg appendMovingView(R8WordBuilder b,Runtime rt,Reg directory,Work work,Reg descriptor,Reg type,Reference old,Reg owner,Reg linear,Reg cell,Reg cellId,Label grow,Label denied,Label invalid){
        String h="DescriptorHeader",p="ReferencePayload",v="LogicalViewRecord";Reg ownerId=read(b,owner,OLD_ID);constant(b,old.leaseId(),0,denied);
        atMost(b,linear,b.literal(1),invalid);equal(b,old.rights(),add(b,b.literal(1),binary(b,"SHL",linear,b.literal(1))),denied);
        equal(b,old.generation(),read(b,owner,GEN),invalid);equal(b,old.allocation(),read(b,owner,ALLOC_ROW),invalid);equal(b,read(b,owner,OWNER_SCOPE),rt.scope(),invalid);
        constant(b,eq(b,descriptor,ownerId),0,invalid);referenceLease(b,directory,old,rt.actor(),rt.scope(),false,denied,invalid);
        R8NativeArenaAllocator.verifyForestAliasCleanup(b,directory,old.descriptor(),denied,invalid);
        Label copied=b.label("forest-moving-view-copyable");b.branchZero(linear,copied);
        R8NativeManagedLowering.guardStoredOwner(b,directory,descriptor,cell,denied,invalid);R8NativeManagedLowering.guardCleanup(b,directory,descriptor,cellId,denied,invalid);b.mark(copied);
        Reg payloadRef=field(b,old.descriptor(),h,"payload_ref"),pathId=field(b,old.payload(),p,"reference_identity");
        Table payload=slice(b,directory,payloadRef,"REFERENCE_PAYLOAD",invalid),path=referencePath(b,directory,old,invalid);
        R8NativeArenaAllocator.forestRetiredSliceState(b,rt,directory,old.allocation(),payload,invalid);R8NativeArenaAllocator.forestRetiredSliceState(b,rt,directory,old.allocation(),path,invalid);
        constant(b,findOwner(b,work,payloadRef,PAYLOAD_REF),0,invalid);
        Reg view=b.fresh();b.literal(view,0);Reg viewId=field(b,old.payload(),p,"logical_view_id");Label noView=b.label("forest-moving-view-absent");
        b.branchZero(viewId,noView);b.move(view,lookup(b,table(b,directory,v,invalid),viewId,invalid));
        equal(b,field(b,view,v,"allocation_id"),old.allocationId(),invalid);equal(b,field(b,view,v,"generation"),old.generation(),invalid);
        expectedField(b,view,v,"owner_kind",R8NativeSidecars.enumCode("ENUM_OWNER_KIND","OWNER_SCOPE"),invalid);
        equal(b,field(b,view,v,"owner_or_lease_id"),rt.scope(),denied);atMost(b,field(b,view,v,"index"),field(b,view,v,"count"),denied);b.mark(noView);
        Reg saved=findRebind(b,work,descriptor,OLD_ID),result=b.fresh();Label fresh=b.label("forest-moving-view-new-successor"),done=b.label("forest-moving-view-successor-ready");
        b.branchZero(saved,fresh);equal(b,read(b,saved,ALLOC_ID),old.allocationId(),invalid);equal(b,read(b,saved,GEN),old.generation(),invalid);equal(b,read(b,saved,TYPE),type,invalid);
        equal(b,read(b,saved,PAYLOAD_REF),payloadRef,invalid);equal(b,read(b,saved,PATH_ID),pathId,invalid);equal(b,read(b,saved,OWNER_LEASE_ROW),linear,invalid);b.move(result,read(b,saved,NEW_ID));b.jump(done);
        b.mark(fresh);constant(b,findRebind(b,work,payloadRef,PAYLOAD_REF),0,invalid);
        Reg index=checkedAdd(b,work.ownerCount(),work.rebindCount(),invalid);require(b,ult(b,index,work.reservation().owners().capacity()),grow);
        Reg id=checkedAdd(b,work.identities().cursor(),index,invalid);require(b,ult(b,id,work.identities().end()),grow);
        Reg row=at(b,work.reservation().owners(),index,OWNER_STRIDE);
        // In the nonowner successor suffix, OWNER_LEASE_ROW retains the actual linear view MOVE flag.
        List<Reg> columns=List.of(old.descriptor(),descriptor,id,old.allocation(),old.allocationId(),old.generation(),old.payload(),payloadRef,type,kind(b,"reference"),view,linear,pathId,rt.scope());
        for(int field=0;field<columns.size();field++)write(b,row,field*8,columns.get(field));
        b.move(work.rebindCount(),add(b,work.rebindCount(),b.literal(1)));b.move(result,id);b.mark(done);return result;
    }
    private static Reg topRole(R8WordBuilder b,Environment env,Reg typeIndex,Label invalid){
        Reg role=b.literal(0);for(Type type:env.graph().types().values())if(type.kind()==TypeKind.REFERENCE&&"NONOWNING".equals(type.field("ownership"))&&"ORDINARY".equals(type.field("access_mode"))&&env.nativeTypeIndices().containsKey(type.id())){
            Label next=b.label("forest-top-alias-type-next");b.branchZero(eq(b,typeIndex,env.index(b,type)),next);constant(b,role,0,invalid);b.literal(role,type.copyable()?COPY_VIEW:LINEAR_VIEW);b.mark(next);
        }nonzero(b,role,invalid);return role;
    }
    private static List<TopAliasResult> stageTopAliases(R8WordBuilder b,Runtime rt,Reg directory,OwnerGrant grant,Work work,List<TopAlias> aliases,TopAliasAuthority authority,Label grow,Label denied,Label unavailable,Label invalid){
        List<TopAliasResult> staged=new ArrayList<>();for(TopAlias alias:aliases){Reg moving=b.literal(0),replacement=b.literal(0),referent=b.literal(0),allocation=b.literal(0),generation=b.literal(0);Label inactive=b.label("forest-top-alias-inactive");atMost(b,alias.active(),b.literal(1),invalid);b.branchZero(alias.active(),inactive);
            Reg role=topRole(b,work.env(),alias.typeIndex(),invalid);if(alias.mode().equals("COPY"))constant(b,role,COPY_VIEW,denied);Reg linear=eq(b,role,b.literal(LINEAR_VIEW));Reference old=reference(b,directory,alias.descriptor(),alias.typeIndex(),denied,invalid);liveReference(b,work.env(),directory,old,alias.typeIndex(),denied,invalid);Reg owner=findOwner(b,work,old.allocationId(),ALLOC_ID);b.branchZero(owner,inactive);
            for(TopAliasResult prior:staged){Label next=b.label("forest-top-linear-distinct");b.branchZero(prior.moving(),next);constant(b,and(b,linear,eq(b,prior.alias().descriptor(),alias.descriptor())),0,denied);b.mark(next);}
            if(authority==null)b.jump(unavailable);else{
                Reg ownerId=read(b,owner,OLD_ID);TopAliasGrant permit=Objects.requireNonNull(authority.lookup(b,directory,alias,ownerId,grant,unavailable,invalid));if(permit.ordinal()!=alias.ordinal()||permit.piece()!=alias.piece()||!permit.path().equals(alias.path())||!permit.mode().equals(alias.mode()))throw invalid("Exact top moving view authority path differs");
                List<Reg> actual=List.of(permit.sourceOccurrence(),permit.sourceDescriptor(),permit.typeIndex(),permit.referentOwner(),permit.allocation(),permit.generation(),permit.sourceActor(),permit.sourceGeneration(),permit.sourceScope(),permit.recipientActor(),permit.recipientGeneration(),permit.recipientScope(),permit.recipientLifetime(),permit.handoffEvent());List<Reg> expected=List.of(alias.sourceOccurrence(),alias.descriptor(),alias.typeIndex(),ownerId,old.allocationId(),old.generation(),rt.actor(),grant.sourceActorGeneration(),rt.scope(),grant.recipientActor(),grant.recipientActorGeneration(),grant.recipientScope(),grant.recipientLifetime(),grant.handoffEvent());for(int i=0;i<actual.size();i++)equal(b,actual.get(i),expected.get(i),denied);nonzero(b,permit.sourceOccurrence(),denied);nonzero(b,permit.authorityEvidence(),denied);nonzero(b,permit.scopeLeaseEvidence(),denied);constant(b,permit.sourceLease(),0,denied);constant(b,permit.recipientLease(),0,denied);
                Reg id=appendMovingView(b,rt,directory,work,alias.descriptor(),alias.typeIndex(),old,owner,linear,b.literal(0),b.literal(0),grow,denied,invalid);b.move(replacement,id);b.move(referent,ownerId);b.move(allocation,old.allocationId());b.move(generation,old.generation());b.literal(moving,1);
            }b.mark(inactive);staged.add(new TopAliasResult(alias,moving,replacement,referent,allocation,generation));}
        return List.copyOf(staged);
    }
    private static Reg rebindNonowner(R8WordBuilder b,Runtime rt,Reg directory,OwnerGrant grant,Work work,Reg cell,Reg descriptor,Reg type,
                                      boolean externalPending,Label grow,Label unavailable,Label denied,Label invalid){
        Reg result=b.fresh(),header=lookup(b,table(b,directory,"DescriptorHeader",invalid),descriptor,invalid),current=field(b,header,"DescriptorHeader","state");
        Label original=b.label("forest-copyable-original-reference"),complete=b.label("forest-copyable-rebound-receipt-ready");b.branchZero(eq(b,current,state(b,"MOVED")),original);
        if(externalPending&&!work.retainedGroups())b.jump(invalid);else b.move(result,retainedLinear(b,rt,directory,grant,work,cell,descriptor,type,b.literal(COPY_VIEW),unavailable,denied,invalid));b.jump(complete);b.mark(original);
        Reference old=reference(b,directory,descriptor,type,denied,invalid);Reg owner=findOwner(b,work,old.allocationId(),ALLOC_ID);
        Label external=b.label("forest-nonowner-external-referent"),done=b.label("forest-nonowner-rebound-descriptor");
        b.branchZero(owner,external);b.move(result,rebindMovingNonowner(b,rt,directory,grant,work,cell,descriptor,type,old,owner,b.literal(0),grow,unavailable,denied,invalid));b.jump(done);
        b.mark(external);Label crossing=b.label("forest-copyable-external-cross-scope");b.branchZero(eq(b,rt.scope(),grant.recipientScope()),crossing);
        // Same-scope direct owner transfer leaves an external reference's actual holder unchanged.
        liveReference(b,work.env(),directory,old,type,denied,invalid);b.move(result,descriptor);b.jump(done);
        b.mark(crossing);if(externalPending){referenceLease(b,directory,old,rt.actor(),rt.scope(),false,denied,invalid);b.move(result,descriptor);}
        else b.move(result,rebindExternalNonowner(b,rt,directory,grant,work,cell,descriptor,type,old,unavailable,denied,invalid));b.mark(done);b.mark(complete);return result;
    }
    private static Reg retainedLinear(R8WordBuilder b,Runtime rt,Reg directory,OwnerGrant grant,Work work,Reg cell,Reg descriptor,Reg type,Reg role,Label unavailable,Label denied,Label invalid){
        LinearRebindAuthority authority=work.reservation().linearRebind();if(authority==null){b.jump(unavailable);return b.literal(0);}
        String c="TypedCellRecord",h="DescriptorHeader",p="ReferencePayload";
        Reg id=field(b,cell,c,"cell_id");LinearReceipt receipt=Objects.requireNonNull(authority.lookup(b,directory,id,descriptor,type,grant,unavailable,invalid));
        List<Reg> found=List.of(receipt.cell(),receipt.sourceDescriptor(),receipt.typeIndex(),receipt.containerAllocation(),receipt.containerGeneration(),receipt.pathSlice(),receipt.lower(),receipt.upper(),receipt.sourceActor(),receipt.sourceScope(),receipt.recipientActor(),receipt.recipientGeneration(),receipt.recipientScope(),receipt.recipientLifetime(),receipt.handoffEvent(),receipt.authorityEvidence());
        List<Reg> expected=List.of(id,descriptor,type,field(b,cell,c,"allocation_id"),field(b,cell,c,"generation"),field(b,cell,c,"path_slice"),field(b,cell,c,"lower"),field(b,cell,c,"upper"),rt.actor(),rt.scope(),grant.recipientActor(),grant.recipientActorGeneration(),grant.recipientScope(),grant.recipientLifetime(),grant.handoffEvent(),grant.authorityEvidence());
        for(int i=0;i<found.size();i++)equal(b,found.get(i),expected.get(i),invalid);nonzero(b,receipt.observation(),invalid);
        constant(b,findOwner(b,work,receipt.allocation(),ALLOC_ID),0,invalid);Reg old=lookup(b,table(b,directory,h,invalid),descriptor,invalid);
        expectedField(b,old,h,"state",R8NativeSidecars.enumCode("ENUM_VALUE_STATE","MOVED"),invalid);equal(b,field(b,old,h,"type_registry_index"),type,invalid);
        equal(b,field(b,old,h,"owner_actor_id"),rt.actor(),invalid);equal(b,field(b,old,h,"scope_id"),rt.scope(),invalid);
        Reference target=reference(b,directory,receipt.targetDescriptor(),type,denied,invalid);
        List<Reg> original=List.of(receipt.allocation(),receipt.generation(),receipt.offset(),receipt.referenceLower(),receipt.referenceUpper(),receipt.rights(),receipt.lifetime(),receipt.targetLease(),receipt.targetPath(),receipt.targetView());
        List<Reg> successor=List.of(target.allocationId(),target.generation(),target.offset(),target.lower(),target.upper(),target.rights(),target.life(),target.leaseId(),field(b,target.payload(),p,"reference_identity"),field(b,target.payload(),p,"logical_view_id"));
        for(int i=0;i<original.size();i++)equal(b,original.get(i),successor.get(i),invalid);
        Label view=b.label("forest-linear-view-lease-checked");b.branchZero(binary(b,"OR",eq(b,role,b.literal(COPY_VIEW)),binary(b,"OR",eq(b,role,b.literal(BORROW_CONTROL)),eq(b,role,b.literal(SHARED_CONTROL)))),view);
        nonzero(b,receipt.sourceLease(),invalid);equal(b,target.leaseId(),receipt.sourceLease(),invalid);b.mark(view);
        Environment recipient=new Environment(work.env().graph(),work.env().layouts(),work.env().nativeTypeIndices(),work.env().context(),grant.recipientActor(),grant.recipientScope());
        liveReference(b,recipient,directory,target,type,denied,invalid);Label copied=b.label("forest-retained-copyable-no-owner");b.branchZero(not(b,eq(b,role,b.literal(COPY_VIEW))),copied);R8NativeManagedLowering.guardStoredOwner(b,directory,receipt.targetDescriptor(),b.literal(0),denied,invalid);b.mark(copied);
        return receipt.targetDescriptor();
    }
    private static Reg stageLinearDependency(R8WordBuilder b,Runtime rt,Reg directory,OwnerGrant grant,Work work,Reg cell,Reg descriptor,Reg type,Reg role,boolean externalPending,Label grow,Label unavailable,Label denied,Label invalid){
        Reg header=lookup(b,table(b,directory,"DescriptorHeader",invalid),descriptor,invalid),result=b.fresh(),state=field(b,header,"DescriptorHeader","state");
        constant(b,eq(b,state,state(b,"UNKNOWN")),0,invalid);Label moved=b.label("forest-linear-dependency-already-moved"),external=b.label("forest-linear-external-referent"),ready=b.label("forest-linear-rebound");
        b.branchZero(eq(b,state,state(b,"LIVE")),moved);Reference old=reference(b,directory,descriptor,type,denied,invalid);liveReference(b,work.env(),directory,old,type,denied,invalid);
        Reg referent=findOwner(b,work,old.allocationId(),ALLOC_ID);b.branchZero(referent,external);constant(b,role,LINEAR_VIEW,denied);
        b.move(result,rebindMovingNonowner(b,rt,directory,grant,work,cell,descriptor,type,old,referent,b.literal(1),grow,unavailable,denied,invalid));b.jump(ready);
        b.mark(external);if(!externalPending){Label retained=b.label("forest-linear-external-retained-scope");b.branchZero(not(b,eq(b,rt.scope(),grant.recipientScope())),retained);b.jump(unavailable);b.mark(retained);}
        R8NativeManagedLowering.guardStoredOwner(b,directory,descriptor,cell,denied,invalid);R8NativeManagedLowering.guardCleanup(b,directory,descriptor,field(b,cell,"TypedCellRecord","cell_id"),denied,invalid);b.move(result,descriptor);b.jump(ready);
        b.mark(moved);if(externalPending&&!work.retainedGroups())b.jump(invalid);else b.move(result,retainedLinear(b,rt,directory,grant,work,cell,descriptor,type,role,unavailable,denied,invalid));b.mark(ready);return result;
    }
    private static void stageAliases(R8WordBuilder b,Runtime rt,Reg directory,Work work,Label grow,Label denied,Label invalid){
        String h="DescriptorHeader",p="ReferencePayload";Table descriptors=table(b,directory,h,invalid);
        Reg i=b.fresh();b.literal(i,0);Label scan=b.label("forest-alias-scan"),next=b.label("forest-alias-next"),dynamic=b.label("forest-alias-dynamic"),done=b.label("forest-aliases-ready");
        b.mark(scan);b.branchZero(ult(b,i,descriptors.used()),done);Reg descriptor=row(b,descriptors,i,invalid),valueKind=field(b,descriptor,h,"value_kind"),current=field(b,descriptor,h,"state");
        Reg candidate=binary(b,"OR",eq(b,current,state(b,"LIVE")),eq(b,current,state(b,"UNKNOWN")));b.branchZero(candidate,next);b.branchZero(eq(b,valueKind,kind(b,"reference")),dynamic);
        Table payload= slice(b,directory,field(b,descriptor,h,"payload_ref"),"REFERENCE_PAYLOAD",invalid);constant(b,payload.used(),1,invalid);Reg payloadRow=row(b,payload,b.literal(0),invalid);
        Reg owner=findOwner(b,work,field(b,payloadRow,p,"allocation_id"),ALLOC_ID);b.branchZero(owner,next);
        constant(b,eq(b,current,state(b,"UNKNOWN")),0,invalid);
        equal(b,field(b,payloadRow,p,"generation"),read(b,owner,GEN),invalid);b.branchZero(not(b,eq(b,field(b,descriptor,h,"descriptor_id"),read(b,owner,OLD_ID))),next);
        Reg rebound=findRebind(b,work,field(b,descriptor,h,"descriptor_id"),OLD_ID);Label retire=b.label("forest-alias-retire-distinct");
        b.branchZero(rebound,retire);equal(b,read(b,rebound,ALLOC_ID),read(b,owner,ALLOC_ID),invalid);b.jump(next);b.mark(retire);
        R8NativeArenaAllocator.verifyForestAliasCleanup(b,directory,descriptor,denied,invalid);
        Reg pathId=field(b,payloadRow,p,"reference_identity"),payloadState=R8NativeArenaAllocator.forestRetiredSliceState(b,rt,directory,read(b,owner,ALLOC_ROW),payload,invalid);
        Table path=slice(b,directory,pathId,"PATH_STEP",invalid);Reg pathState=R8NativeArenaAllocator.forestRetiredSliceState(b,rt,directory,read(b,owner,ALLOC_ROW),path,invalid);
        // A retained owner path may be shared only as immutable metadata; do not retire it while the successor uses it.
        Reg pathRecord=b.fresh(),payloadRecord=b.fresh();b.move(pathRecord,path.descriptor());b.move(payloadRecord,payload.descriptor());
        Reg retainedPath=binary(b,"OR",eq(b,pathId,read(b,owner,PATH_ID)),not(b,eq(b,findRebind(b,work,pathId,PATH_ID),b.literal(0))));
        Label separatePath=b.label("forest-alias-separate-path");b.branchZero(retainedPath,separatePath);b.literal(pathRecord,0);b.mark(separatePath);
        constant(b,eq(b,field(b,descriptor,h,"payload_ref"),read(b,owner,PAYLOAD_REF)),0,invalid);
        constant(b,findRebind(b,work,field(b,descriptor,h,"payload_ref"),PAYLOAD_REF),0,invalid);
        require(b,ult(b,work.aliasCount(),work.reservation().aliases().capacity()),grow);Reg staged=at(b,work.reservation().aliases(),work.aliasCount(),ALIAS_STRIDE);
        for(int n=0;n<5;n++)write(b,staged,n*8,List.of(descriptor,payloadRecord,payloadState,pathRecord,pathState).get(n));
        b.move(work.aliasCount(),add(b,work.aliasCount(),b.literal(1)));b.jump(next);
        b.mark(dynamic);b.branchZero(eq(b,valueKind,kind(b,"dynamic_array")),next);
        Reg dynamicPayload=fixedPayload(b,directory,descriptor,"DYNAMIC_ARRAY_PAYLOAD",invalid),dynamicOwner=findOwner(b,work,field(b,dynamicPayload,"DynamicArrayPayload","allocation_id"),ALLOC_ID);
        b.branchZero(dynamicOwner,next);constant(b,eq(b,current,state(b,"UNKNOWN")),0,invalid);equal(b,field(b,descriptor,h,"descriptor_id"),read(b,dynamicOwner,OLD_ID),denied);
        b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);
    }
    private static void stageRewrites(R8WordBuilder b,Runtime rt,Reg directory,OwnerGrant grant,Work work,boolean externalPending,Label grow,Label denied,Label unavailable,Label invalid){
        Table cells=table(b,directory,"TypedCellRecord",invalid),types=table(b,directory,"TypeLayoutRecord",invalid);String c=cells.kind();Reg i=b.fresh();b.literal(i,0);Label scan=b.label("forest-rewrite-scan"),next=b.label("forest-rewrite-next"),done=b.label("forest-rewrites-ready");
        b.mark(scan);b.branchZero(ult(b,i,cells.used()),done);Reg cell=row(b,cells,i,invalid),owner=findOwner(b,work,field(b,cell,c,"allocation_id"),ALLOC_ID);
        b.branchZero(owner,next);equal(b,field(b,cell,c,"generation"),read(b,owner,GEN),invalid);b.branchZero(eq(b,field(b,cell,c,"value_state"),state(b,"VALID")),next);
        nonzero(b,sharedListContains(b,directory,field(b,read(b,owner,ALLOC_ROW),"AllocationHeader","cell_table_ref"),field(b,cell,c,"cell_id"),invalid),invalid);
        Reg ownerScope=field(b,cell,c,"owner_scope"),descriptorId=field(b,cell,c,"descriptor_id"),address=b.fresh(),replacement=b.fresh(),newScope=b.fresh();
        b.literal(address,0);b.literal(replacement,0);b.literal(newScope,0);
        Label nonowner=b.label("forest-rewrite-nonowner"),stage=b.label("forest-rewrite-stage");b.branchZero(ownerScope,nonowner);
        equal(b,ownerScope,rt.scope(),denied);b.move(newScope,grant.recipientScope());
        b.branchZero(descriptorId,stage);Reg child=findOwner(b,work,descriptorId,OLD_ID),linearType=field(b,cell,c,"type_index");
        b.move(address,carrier(b,directory,read(b,owner,ALLOC_ROW),field(b,cell,c,"lower"),field(b,cell,c,"upper"),8,invalid));equal(b,readCarrier(b,address,0),descriptorId,invalid);
        Label dependent=b.label("forest-rewrite-linear-dependent");b.branchZero(child,dependent);equal(b,linearType,read(b,child,TYPE),invalid);b.move(replacement,read(b,child,NEW_ID));b.jump(stage);
        b.mark(dependent);Reg role=referenceRole(b,work.env(),linearType,invalid);constant(b,eq(b,role,b.literal(OWNER_REFERENCE)),0,invalid);constant(b,eq(b,role,b.literal(COPY_VIEW)),0,invalid);
        b.move(replacement,stageLinearDependency(b,rt,directory,grant,work,cell,descriptorId,linearType,role,externalPending,grow,unavailable,denied,invalid));b.jump(stage);
        b.mark(nonowner);b.branchZero(descriptorId,next);Reg typeIndex=field(b,cell,c,"type_index"),type=lookup(b,types,typeIndex,invalid);
        b.branchZero(eq(b,field(b,type,"TypeLayoutRecord","kind"),kind(b,"reference")),next);
        constant(b,and(b,field(b,type,"TypeLayoutRecord","lifecycle_flags"),b.literal(130)),2,invalid);
        b.move(address,carrier(b,directory,read(b,owner,ALLOC_ROW),field(b,cell,c,"lower"),field(b,cell,c,"upper"),8,invalid));equal(b,readCarrier(b,address,0),descriptorId,invalid);
        b.move(replacement,rebindNonowner(b,rt,directory,grant,work,cell,descriptorId,typeIndex,externalPending,grow,unavailable,denied,invalid));b.mark(stage);
        require(b,ult(b,work.rewriteCount(),work.reservation().rewrites().capacity()),grow);Reg staged=at(b,work.reservation().rewrites(),work.rewriteCount(),REWRITE_STRIDE);
        write(b,staged,0,cell);write(b,staged,8,address);write(b,staged,16,replacement);write(b,staged,24,newScope);b.move(work.rewriteCount(),add(b,work.rewriteCount(),b.literal(1)));
        b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);
    }
    private static void commit(R8WordBuilder b,OwnerGrant grant,Work work,R8NativeCellLowering.Block block){
        String h="DescriptorHeader",s="SliceDescriptor",a="AllocationHeader",c="TypedCellRecord",l="LeaseRecord";
        Reg i=b.fresh();b.literal(i,0);Label aliases=b.label("forest-commit-aliases"),owners=b.label("forest-commit-owners"),rewrite=b.label("forest-commit-rewrites"),descriptorRows=b.label("forest-new-descriptors"),done=b.label("forest-commit-complete");
        b.mark(aliases);b.branchZero(ult(b,i,work.aliasCount()),owners);Reg alias=at(b,work.reservation().aliases(),i,ALIAS_STRIDE);
        setField(b,read(b,alias,0),h,"state",state(b,"INVALIDATED"));setField(b,read(b,alias,8),s,"state",read(b,alias,16));
        Label noPath=b.label("forest-retain-owner-path");b.branchZero(read(b,alias,24),noPath);setField(b,read(b,alias,24),s,"state",read(b,alias,32));b.mark(noPath);
        b.move(i,add(b,i,b.literal(1)));b.jump(aliases);b.mark(owners);b.literal(i,0);
        Label ownerLoop=b.label("forest-owner-rebind-loop"),dynamic=b.label("forest-rebind-dynamic"),ownerReady=b.label("forest-owner-rebound"),ownersDone=b.label("forest-owners-rebound");
        b.mark(ownerLoop);b.branchZero(ult(b,i,work.ownerCount()),ownersDone);Reg owner=at(b,work.reservation().owners(),i,OWNER_STRIDE),allocation=read(b,owner,ALLOC_ROW),payload=read(b,owner,PAYLOAD);
        setField(b,read(b,owner,OLD_ROW),h,"state",state(b,"MOVED"));setField(b,allocation,a,"owner_actor_id",grant.recipientActor());
        setField(b,allocation,a,"scope_id",grant.recipientScope());setField(b,allocation,a,"lifetime_id",grant.recipientLifetime());
        b.branchZero(eq(b,read(b,owner,KIND),kind(b,"reference")),dynamic);
        setField(b,payload,"ReferencePayload","owner_actor_id",grant.recipientActor());setField(b,payload,"ReferencePayload","lifetime_id",grant.recipientLifetime());
        Reg view=read(b,owner,VIEW_ROW);Label noView=b.label("forest-rebind-no-view");b.branchZero(view,noView);setField(b,view,"LogicalViewRecord","owner_or_lease_id",grant.recipientScope());b.mark(noView);b.jump(ownerReady);
        b.mark(dynamic);setField(b,payload,"DynamicArrayPayload","owner_lease",read(b,owner,NEW_ID));Reg lease=read(b,owner,OWNER_LEASE_ROW);
        Label noLease=b.label("forest-rebind-no-owner-lease");b.branchZero(lease,noLease);setField(b,lease,l,"state",b.literal(R8NativeSidecars.enumCode("ENUM_LEASE_STATE","RELEASED")));b.mark(noLease);
        b.mark(ownerReady);b.move(i,add(b,i,b.literal(1)));b.jump(ownerLoop);b.mark(ownersDone);
        Reg total=add(b,work.ownerCount(),work.rebindCount());b.move(i,work.ownerCount());
        Label successors=b.label("forest-commit-nonowner-successors"),successorsDone=b.label("forest-nonowner-successors-ready");
        b.mark(successors);b.branchZero(ult(b,i,total),successorsDone);Reg rebind=at(b,work.reservation().owners(),i,OWNER_STRIDE),reference=read(b,rebind,PAYLOAD);
        Reg terminal=b.fresh();b.move(terminal,state(b,"INVALIDATED"));Label copied=b.label("forest-rebind-copy-retirement");b.branchZero(read(b,rebind,OWNER_LEASE_ROW),copied);b.move(terminal,state(b,"MOVED"));b.mark(copied);setField(b,read(b,rebind,OLD_ROW),h,"state",terminal);
        setField(b,reference,"ReferencePayload","owner_actor_id",grant.recipientActor());setField(b,reference,"ReferencePayload","lifetime_id",grant.recipientLifetime());
        Reg reboundView=read(b,rebind,VIEW_ROW);Label noReboundView=b.label("forest-moving-reference-no-view");b.branchZero(reboundView,noReboundView);
        setField(b,reboundView,"LogicalViewRecord","owner_or_lease_id",grant.recipientScope());b.mark(noReboundView);
        b.move(i,add(b,i,b.literal(1)));b.jump(successors);b.mark(successorsDone);b.literal(i,0);
        b.mark(rewrite);b.branchZero(ult(b,i,work.rewriteCount()),descriptorRows);Reg item=at(b,work.reservation().rewrites(),i,REWRITE_STRIDE),cell=read(b,item,0),address=read(b,item,8),replacement=read(b,item,16);
        setField(b,cell,c,"owner_scope",read(b,item,24));Label noDescriptor=b.label("forest-rewrite-no-carrier");b.branchZero(address,noDescriptor);
        for(int j=0;j<8;j++)b.storeByte(address,j,j==0?replacement:binary(b,"LSHR",replacement,b.literal(j*8)));
        setField(b,cell,c,"descriptor_id",replacement);b.mark(noDescriptor);b.move(i,add(b,i,b.literal(1)));b.jump(rewrite);
        b.mark(descriptorRows);R8NativeCellLowering.shiftBlock(b,block);b.literal(i,0);Reg charge=field(b,block.table().descriptor(),"TableDescriptor","charge_id");
        Label publish=b.label("forest-descriptor-publish");b.mark(publish);b.branchZero(ult(b,i,total),done);Reg itemOwner=at(b,work.reservation().owners(),i,OWNER_STRIDE),newRow=add(b,block.start(),binary(b,"MULLO",i,b.literal(block.table().stride())));
        setField(b,newRow,h,"descriptor_id",read(b,itemOwner,NEW_ID));setField(b,newRow,h,"value_kind",read(b,itemOwner,KIND));
        setField(b,newRow,h,"type_registry_index",read(b,itemOwner,TYPE));setField(b,newRow,h,"state",state(b,"LIVE"));
        setField(b,newRow,h,"owner_actor_id",grant.recipientActor());setField(b,newRow,h,"scope_id",grant.recipientScope());
        setField(b,newRow,h,"payload_ref",read(b,itemOwner,PAYLOAD_REF));setField(b,newRow,h,"charge_id",charge);
        b.move(i,add(b,i,b.literal(1)));b.jump(publish);b.mark(done);R8NativeCellLowering.sealBlock(b,block);
    }
    static void boundaryScope(R8WordBuilder b,Runtime rt,Reg directory,OwnerGrant grant,Label denied,Label invalid){
        boundaryScope(b,rt,directory,grant,false,denied,invalid);
    }
    static void boundaryScope(R8WordBuilder b,Runtime rt,Reg directory,OwnerGrant grant,boolean explicitOwnerTransfer,Label denied,Label invalid){
        Table scopes=table(b,directory,"OwnerScopeRecord",invalid);String o=scopes.kind();Reg source=lookup(b,scopes,rt.scope(),denied),recipient=lookup(b,scopes,grant.recipientScope(),denied);
        equal(b,field(b,source,o,"actor_id"),rt.actor(),denied);equal(b,field(b,recipient,o,"actor_id"),grant.recipientActor(),denied);
        equal(b,field(b,recipient,o,"scope_kind"),grant.recipientScopeKind(),denied);equal(b,field(b,recipient,o,"scope_identity"),grant.recipientScopeIdentity(),denied);
        equal(b,field(b,recipient,o,"lifetime_id"),grant.recipientLifetime(),denied);
        for(Reg identity:List.of(grant.authorityEvidence(),grant.sourceActorGeneration(),grant.recipientActorGeneration(),grant.recipientLifetime(),grant.boundaryIdentity()))nonzero(b,identity,denied);
        if(!explicitOwnerTransfer)constant(b,eq(b,rt.scope(),grant.recipientScope()),0,denied);
        else{Label different=b.label("explicit-owner-transfer-distinct-scope");b.branchZero(eq(b,rt.scope(),grant.recipientScope()),different);equal(b,grant.recipientActor(),rt.actor(),denied);equal(b,grant.recipientActorGeneration(),grant.sourceActorGeneration(),denied);b.mark(different);}
        Table identities=table(b,directory,"IdentityRecord",invalid);lookup(b,identities,grant.recipientScopeIdentity(),invalid);lookup(b,identities,grant.boundaryIdentity(),invalid);
    }
    private static Reg rootSourceCell(R8WordBuilder b,Runtime rt,Reg directory,Root root,Label denied,Label invalid){
        Table cells=table(b,directory,"TypedCellRecord",invalid);String c=cells.kind();Reg found=b.fresh(),i=b.fresh();b.literal(found,0);b.literal(i,0);
        Label scan=b.label("forest-root-source-cell-scan"),next=b.label("forest-root-source-cell-next"),done=b.label("forest-root-source-cell-ready");
        b.mark(scan);b.branchZero(ult(b,i,cells.used()),done);Reg cell=row(b,cells,i,invalid);
        b.branchZero(eq(b,field(b,cell,c,"descriptor_id"),root.descriptor()),next);constant(b,eq(b,field(b,cell,c,"value_state"),state(b,"UNKNOWN")),0,invalid);
        b.branchZero(eq(b,field(b,cell,c,"value_state"),state(b,"VALID")),next);
        constant(b,found,0,denied);b.move(found,cell);equal(b,field(b,cell,c,"owner_scope"),rt.scope(),denied);
        equal(b,field(b,cell,c,"type_index"),root.typeIndex(),denied);
        if(root.sourceCell()==null)b.jump(denied);else equal(b,field(b,cell,c,"cell_id"),root.sourceCell(),denied);
        b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);
        if(root.sourceCell()==null)constant(b,found,0,denied);else{nonzero(b,found,denied);nonzero(b,root.sourceCell(),denied);}return found;
    }
    private static Discovery discoverRootsLocked(R8WordBuilder b,Environment env,Runtime rt,Reg directory,List<Root> roots,OwnerGrant grant,
                                                 IdentityRange identities,boolean externalPending,boolean retainedGroups,Label grow,Label denied,Label conflict,Label unavailable,Label invalid){
        Reservation reservation=grant.forest();Objects.requireNonNull(reservation);geometry(b,directory,reservation,grow,invalid);
        Reg ownerCount=b.fresh(),rebindCount=b.fresh(),aliasCount=b.fresh(),rewriteCount=b.fresh();for(Reg count:List.of(ownerCount,rebindCount,aliasCount,rewriteCount))b.literal(count,0);
        Work work=new Work(env,reservation,ownerCount,rebindCount,aliasCount,rewriteCount,identities,retainedGroups);
        List<Reg> replacements=new ArrayList<>();
        for(Root root:List.copyOf(roots)){
            Reg result=b.fresh();b.literal(result,0);replacements.add(result);Label inactive=b.label("forest-boundary-root-inactive");
            atMost(b,root.active(),b.literal(1),invalid);b.branchZero(root.active(),inactive);nonzero(b,root.descriptor(),denied);
            Reg sourceCell=rootSourceCell(b,rt,directory,root,denied,invalid);
            Reg allocation=null,lower=null,upper=null;
            if(root.sourceCell()!=null){
                String c="TypedCellRecord",a="AllocationHeader";Reg allocationId=field(b,sourceCell,c,"allocation_id");allocation=lookup(b,table(b,directory,a,invalid),allocationId,denied);
                equal(b,field(b,allocation,a,"generation"),field(b,sourceCell,c,"generation"),invalid);expectedField(b,allocation,a,"state",R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","LIVE"),denied);
                nonzero(b,sharedListContains(b,directory,field(b,allocation,a,"cell_table_ref"),root.sourceCell(),invalid),invalid);
                lower=field(b,sourceCell,c,"lower");upper=field(b,sourceCell,c,"upper");
            }
            Reg replacement=checkedAdd(b,identities.cursor(),ownerCount,invalid);
            Reg permit=permission(b,reservation,root.descriptor(),unavailable);equal(b,read(b,permit,P_AUTHORITY),grant.authorityEvidence(),denied);
            Reg header=lookup(b,table(b,directory,"DescriptorHeader",invalid),root.descriptor(),denied);
            Label notDynamic=b.label("forest-root-reference-carrier");b.branchZero(eq(b,field(b,header,"DescriptorHeader","value_kind"),kind(b,"dynamic_array")),notDynamic);
            if(root.elementType()!=null)equal(b,read(b,permit,P_ELEMENT_TYPE),root.elementType(),denied);
            if(root.length()!=null){Reg payload=fixedPayload(b,directory,header,"DYNAMIC_ARRAY_PAYLOAD",invalid);
                equal(b,field(b,payload,"DynamicArrayPayload","length"),root.length(),denied);equal(b,field(b,payload,"DynamicArrayPayload","capacity"),root.capacity(),denied);
            }else if(root.sourceCell()==null)b.jump(denied);
            b.mark(notDynamic);
            appendOwner(b,rt,directory,grant,work,root.descriptor(),root.typeIndex(),allocation,lower,upper,root.sourceCell()!=null,grow,denied,conflict,unavailable,invalid);
            b.move(result,replacement);b.mark(inactive);
        }
        discover(b,rt,directory,grant,work,externalPending,grow,denied,conflict,unavailable,invalid);
        return new Discovery(work,List.copyOf(replacements));
    }
    /** Independently enumerate actual live stored references whose referent is outside this grouped moving forest. */
    static Reg visitExternalLocked(R8WordBuilder b,Environment env,Runtime rt,Reg directory,List<Root> roots,OwnerGrant grant,IdentityRange identities,
                                    ExternalVisitor visitor,Label grow,Label denied,Label conflict,Label unavailable,Label invalid){
        return visitExternalPlanLocked(b,env,rt,directory,roots,grant,identities,visitor,grow,denied,conflict,unavailable,invalid).owners();
    }
    record DiscoveryObservation(Reg owners,Reg successors,List<Reg> replacements,List<TopAliasResult> topAliases){DiscoveryObservation{replacements=List.copyOf(replacements);topAliases=List.copyOf(topAliases);}}
    static DiscoveryObservation visitExternalPlanLocked(R8WordBuilder b,Environment env,Runtime rt,Reg directory,List<Root> roots,OwnerGrant grant,IdentityRange identities,
                                                         ExternalVisitor visitor,Label grow,Label denied,Label conflict,Label unavailable,Label invalid){
        return visitExternalPlanLocked(b,env,rt,directory,roots,grant,identities,List.of(),null,visitor,grow,denied,conflict,unavailable,invalid);
    }
    static DiscoveryObservation visitExternalPlanLocked(R8WordBuilder b,Environment env,Runtime rt,Reg directory,List<Root> roots,OwnerGrant grant,IdentityRange identities,List<TopAlias> topAliases,TopAliasAuthority topAuthority,
                                                         ExternalVisitor visitor,Label grow,Label denied,Label conflict,Label unavailable,Label invalid){
        return visitExternalPlanLocked(b,env,rt,directory,roots,grant,identities,topAliases,topAuthority,false,visitor,grow,denied,conflict,unavailable,invalid);
    }
    static DiscoveryObservation visitExternalPlanLocked(R8WordBuilder b,Environment env,Runtime rt,Reg directory,List<Root> roots,OwnerGrant grant,IdentityRange identities,List<TopAlias> topAliases,TopAliasAuthority topAuthority,boolean retainedGroups,
                                                         ExternalVisitor visitor,Label grow,Label denied,Label conflict,Label unavailable,Label invalid){
        Discovery discovery=discoverRootsLocked(b,env,rt,directory,roots,grant,identities,true,retainedGroups,grow,denied,conflict,unavailable,invalid);
        Work work=discovery.work();stageRewrites(b,rt,directory,grant,work,true,grow,denied,unavailable,invalid);List<TopAliasResult> top=stageTopAliases(b,rt,directory,grant,work,topAliases,topAuthority,grow,denied,unavailable,invalid);stageAliases(b,rt,directory,work,grow,denied,invalid);
        Reg total=checkedAdd(b,work.ownerCount(),work.rebindCount(),invalid);Label noOwners=b.label("forest-discovery-no-active-roots");b.branchZero(total,noOwners);
        R8NativeCellLowering.prepareBlock(b,table(b,directory,"DescriptorHeader",invalid),identities.cursor(),total,0,grow,invalid);b.mark(noOwners);
        Table cells=table(b,directory,"TypedCellRecord",invalid),types=table(b,directory,"TypeLayoutRecord",invalid);String c=cells.kind();
        Reg i=b.fresh();b.literal(i,0);Label scan=b.label("forest-external-cell-scan"),next=b.label("forest-external-cell-next"),done=b.label("forest-external-cells-ready");
        b.mark(scan);b.branchZero(ult(b,i,cells.used()),done);Reg cell=row(b,cells,i,invalid),owner=findOwner(b,work,field(b,cell,c,"allocation_id"),ALLOC_ID);
        b.branchZero(owner,next);equal(b,field(b,cell,c,"generation"),read(b,owner,GEN),invalid);b.branchZero(eq(b,field(b,cell,c,"value_state"),state(b,"VALID")),next);
        Reg descriptor=field(b,cell,c,"descriptor_id");b.branchZero(descriptor,next);
        Reg typeIndex=field(b,cell,c,"type_index"),type=lookup(b,types,typeIndex,invalid);b.branchZero(eq(b,field(b,type,"TypeLayoutRecord","kind"),kind(b,"reference")),next);
        Reg role=referenceRole(b,env,typeIndex,invalid);b.branchZero(not(b,eq(b,role,b.literal(OWNER_REFERENCE))),next);
        Label linear=b.label("forest-external-linear-reference"),scopeReady=b.label("forest-external-reference-owner-scope");b.branchZero(eq(b,role,b.literal(COPY_VIEW)),linear);
        constant(b,field(b,cell,c,"owner_scope"),0,invalid);constant(b,and(b,field(b,type,"TypeLayoutRecord","lifecycle_flags"),b.literal(130)),2,invalid);b.jump(scopeReady);
        b.mark(linear);equal(b,field(b,cell,c,"owner_scope"),rt.scope(),invalid);constant(b,and(b,field(b,type,"TypeLayoutRecord","lifecycle_flags"),b.literal(128)),128,invalid);b.mark(scopeReady);
        if(retainedGroups){Reg header=lookup(b,table(b,directory,"DescriptorHeader",invalid),descriptor,invalid);Label live=b.label("forest-external-original-after-group");b.branchZero(eq(b,field(b,header,"DescriptorHeader","state"),state(b,"MOVED")),live);retainedLinear(b,rt,directory,grant,work,cell,descriptor,typeIndex,role,unavailable,denied,invalid);b.jump(next);b.mark(live);}
        Reference reference=reference(b,directory,descriptor,typeIndex,denied,invalid);Reg referent=findOwner(b,work,reference.allocationId(),ALLOC_ID);
        b.branchZero(eq(b,referent,b.literal(0)),next);
        Reg cellId=field(b,cell,c,"cell_id");nonzero(b,sharedListContains(b,directory,field(b,read(b,owner,ALLOC_ROW),"AllocationHeader","cell_table_ref"),cellId,invalid),invalid);
        equal(b,readCarrier(b,carrier(b,directory,read(b,owner,ALLOC_ROW),field(b,cell,c,"lower"),field(b,cell,c,"upper"),8,invalid),0),descriptor,invalid);
        liveReference(b,env,directory,reference,typeIndex,denied,invalid);
        Reg pathSlice=field(b,cell,c,"path_slice");slice(b,directory,pathSlice,"PATH_STEP",invalid);
        // Only an actual explicit owner boundary may admit equal scopes. External references then stay in their already verified scope.
        b.branchZero(not(b,eq(b,rt.scope(),grant.recipientScope())),next);
        visitor.visit(new ExternalCell(cellId,descriptor,typeIndex,reference.allocationId(),reference.generation(),reference.leaseId(),
                field(b,cell,c,"allocation_id"),field(b,cell,c,"generation"),pathSlice,field(b,cell,c,"lower"),field(b,cell,c,"upper"),role,
                reference.offset(),reference.lower(),reference.upper(),reference.rights(),reference.life()));
        b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);return new DiscoveryObservation(work.ownerCount(),total,discovery.replacements(),top);
    }
    /** Stage the complete active root population and independently traversed descendants before consuming an owner. */
    static Prepared stageLocked(R8WordBuilder b,Environment env,Runtime rt,Reg directory,List<Root> roots,OwnerGrant grant,
                                IdentityRange identities,Label grow,Label denied,Label conflict,Label unavailable,Label invalid){
        return stageLocked(b,env,rt,directory,roots,grant,identities,false,grow,denied,conflict,unavailable,invalid);
    }
    static Prepared stageLocked(R8WordBuilder b,Environment env,Runtime rt,Reg directory,List<Root> roots,OwnerGrant grant,
                                IdentityRange identities,boolean explicitOwnerTransfer,Label grow,Label denied,Label conflict,Label unavailable,Label invalid){
        return stageLocked(b,env,rt,directory,roots,grant,identities,explicitOwnerTransfer,List.of(),null,grow,denied,conflict,unavailable,invalid);
    }
    static Prepared stageLocked(R8WordBuilder b,Environment env,Runtime rt,Reg directory,List<Root> roots,OwnerGrant grant,
                                IdentityRange identities,boolean explicitOwnerTransfer,List<TopAlias> topAliases,TopAliasAuthority topAuthority,Label grow,Label denied,Label conflict,Label unavailable,Label invalid){
        boundaryScope(b,rt,directory,grant,explicitOwnerTransfer,denied,invalid);
        Discovery discovery=discoverRootsLocked(b,env,rt,directory,roots,grant,identities,false,false,grow,denied,conflict,unavailable,invalid);
        Work work=discovery.work();Reg ownerCount=work.ownerCount(),rebindCount=work.rebindCount();
        stageRewrites(b,rt,directory,grant,work,false,grow,denied,unavailable,invalid);List<TopAliasResult> top=stageTopAliases(b,rt,directory,grant,work,topAliases,topAuthority,grow,denied,unavailable,invalid);stageAliases(b,rt,directory,work,grow,denied,invalid);
        Reg total=checkedAdd(b,ownerCount,rebindCount,invalid);
        Table descriptors=table(b,directory,"DescriptorHeader",invalid);
        Reg start=b.fresh(),source=b.fresh(),target=b.fresh(),bytes=b.fresh(),used=b.fresh();for(Reg reg:List.of(start,source,target,bytes,used))b.literal(reg,0);
        Label noOwners=b.label("forest-no-active-roots");b.branchZero(total,noOwners);
        R8NativeCellLowering.Block actual=R8NativeCellLowering.prepareBlock(b,descriptors,identities.cursor(),total,0,grow,invalid);
        b.move(start,actual.start());b.move(source,actual.suffixSource());b.move(target,actual.suffixTarget());b.move(bytes,actual.suffixBytes());b.move(used,actual.finalUsed());b.mark(noOwners);
        return new Prepared(grant,work,new R8NativeCellLowering.Block(descriptors,start,source,target,bytes,used),discovery.replacements(),top);
    }
    static void commitLocked(R8WordBuilder b,Prepared prepared){
        Label empty=b.label("forest-empty-commit");b.branchZero(prepared.work.ownerCount(),empty);
        // The owner/alias/write populations, permissions and all physical carrier extents are now known and reserved.
        commit(b,prepared.grant,prepared.work,prepared.block);b.move(prepared.work.identities().cursor(),add(b,prepared.work.identities().cursor(),add(b,prepared.work.ownerCount(),prepared.work.rebindCount())));b.mark(empty);
    }
    static OwnerHandoff transferLocked(R8WordBuilder b,Environment env,Runtime rt,Reg directory,Reference root,Reg descriptorId,Reg sourceType,OwnerGrant grant,
                                       IdentityRange identities,Label grow,Label denied,Label conflict,Label unavailable,Label invalid){
        Prepared prepared=stageLocked(b,env,rt,directory,List.of(new Root(descriptorId,sourceType,b.literal(1),null)),grant,identities,grow,denied,conflict,unavailable,invalid);
        commitLocked(b,prepared);
        return new OwnerHandoff(descriptorId,prepared.replacements().get(0),root.allocationId(),root.generation(),rt.actor(),rt.scope(),grant.recipientActor(),
                grant.recipientActorGeneration(),grant.recipientScope(),grant.recipientLifetime(),grant.handoffEvent(),prepared.observation());
    }
}
