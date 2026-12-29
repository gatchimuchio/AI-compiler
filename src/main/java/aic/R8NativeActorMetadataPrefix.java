package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeArenaAllocator.IdentityRange;
import aic.R8NativeArenaAllocator.RetirementShadow;
import aic.R8NativeArenaAllocator.Runtime;
import aic.R8NativeRaceLowering.Region;
import aic.R8TypedCore.Type;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import static aic.R8NativeGuardLowering.*;

/** One protected physical allocation prefix for ordered reference metadata publishers at actual scope boundaries. */
final class R8NativeActorMetadataPrefix {
    private static final long ORDINARY=1,SHARED_VIEW=2,ORDINARY_CHILD=3,DYNAMIC_CHILD=4,COPIED_VIEW=5;
    private static final int KIND=0,SOURCE=1,TYPE=2,ALLOCATION=3,GENERATION=4,LEASE=5,SHARE=6,
            FIRST=7,END=8,TARGET=9,ACTOR=10,SCOPE=11,ADDRESS=12,CHARGE=13,ARENA=14,TOTAL=15,
            PATH_COUNT=16,PATH_BYTES=17,VIEWS=18,ACTORS=19,LOCATIONS=20,VIEW_ID=21;
    static final int STRIDE=22*8;
    record Material(Region freeScratch,Region rows){Material{Objects.requireNonNull(freeScratch);Objects.requireNonNull(rows);}}
    record Snapshot(Material material,List<Reg> geometry,Reg count,Reg slices,Reg logicalViews,RetirementShadow shadow){Snapshot{geometry=List.copyOf(geometry);}}
    static final class State {
        private final Material material;private final List<Reg> geometry;private final Reg cursor,slices,logicalViews;private final RetirementShadow shadow;private final Snapshot prior;
        private State(Material material,List<Reg> geometry,Reg cursor,Reg slices,Reg logicalViews,RetirementShadow shadow,Snapshot prior){this.material=material;this.geometry=List.copyOf(geometry);this.cursor=cursor;this.slices=slices;this.logicalViews=logicalViews;this.shadow=shadow;this.prior=prior;}
    }
    private R8NativeActorMetadataPrefix(){}

    static boolean allocates(Type type){if(type.kind()!=aic.R8TypedCore.TypeKind.REFERENCE||"OWNER".equals(type.field("ownership")))throw invalid("Actual terminal nonowner reference publisher required");return !"SHARED_SYNC".equals(type.field("ownership"));}
    private static boolean shared(Type type){return Set.of("ATOMIC","MUTEX_PROTECTED").contains(type.field("access_mode"));}
    private static Reg word(R8WordBuilder b,Reg row,int field){return b.loadWord(row,8L*field);}
    private static Reg row(R8WordBuilder b,Material material,Reg index,Label capacity,Label invalid){require(b,ult(b,index,material.rows().capacity()),capacity);return checkedAdd(b,material.rows().base(),checkedMultiply(b,index,STRIDE,invalid),invalid);}
    private static List<Reg> geometry(Material m){return List.of(m.freeScratch().base(),m.freeScratch().capacity(),m.freeScratch().extent(),m.freeScratch().chargeId(),m.rows().base(),m.rows().capacity(),m.rows().extent(),m.rows().chargeId());}
    private static void disjoint(R8WordBuilder b,Region a,Region c,Label unknown){
        Label empty=b.label("terminal-prefix-scratch-disjoint");b.branchZero(a.extent(),empty);b.branchZero(c.extent(),empty);
        constant(b,and(b,ult(b,a.base(),checkedAdd(b,c.base(),c.extent(),unknown)),ult(b,c.base(),checkedAdd(b,a.base(),a.extent(),unknown))),0,unknown);b.mark(empty);
    }
    static void excludeScratch(R8WordBuilder b,Material material,Region other,Label unknown){if(material==null||other==null)return;disjoint(b,material.freeScratch(),other,unknown);disjoint(b,material.rows(),other,unknown);}
    static void validateScratch(R8WordBuilder b,Runtime source,Reg directory,Material material,Label unknown){
        if(material==null)return;
        Region free=material.freeScratch(),rows=material.rows();
        R8NativePrivateCarrierTransfer.registryExtent(b,directory,free.base(),free.extent(),free.base(),8,free.chargeId(),unknown);
        R8NativeArenaAllocator.requireRetirementScratchDisjointFreeLocked(b,source,directory,free,unknown);
        equal(b,rows.extent(),checkedMultiply(b,rows.capacity(),STRIDE,unknown),unknown);
        Label empty=b.label("terminal-prefix-empty-rows");b.branchZero(rows.extent(),empty);R8NativePrivateCarrierTransfer.registryExtent(b,directory,rows.base(),rows.extent(),rows.base(),STRIDE,rows.chargeId(),unknown);
        R8NativeArenaAllocator.requireRetirementScratchDisjointFreeLocked(b,source,directory,rows,unknown);b.mark(empty);disjoint(b,free,rows,unknown);
    }
    static State begin(R8WordBuilder b,Runtime source,Reg directory,Material material,Snapshot prior,Label grow,Label unknown){
        if(material==null){if(prior!=null)throw invalid("Actual terminal metadata prefix reservation disappeared");return null;}
        List<Reg> geometry=new ArrayList<>();for(Reg word:geometry(material)){Reg retained=b.fresh();b.move(retained,word);geometry.add(retained);}
        if(prior!=null)for(int i=0;i<geometry.size();i++)equal(b,geometry.get(i),prior.geometry().get(i),unknown);
        validateScratch(b,source,directory,material,unknown);
        var shadow=R8NativeArenaAllocator.prepareRetirementShadow(b,directory,material.freeScratch(),grow,unknown);
        return new State(material,geometry,b.literal(0),b.literal(0),b.literal(0),shadow,prior);
    }
    static void precedingBacking(R8WordBuilder b,State state,Runtime physical,R8NativeArenaAllocator.MetadataBacking prior,Label grow,Label unknown){
        if(state!=null&&prior!=null)R8NativeArenaAllocator.previewPreparedMetadataLocked(b,physical,prior,state.shadow,grow,unknown);
    }
    record Stored(R8NativeOwnerForest.ExternalCell cell,Reg recipientLease,IdentityRange identities){}
    static R8NativeOwnerForest.ExternalCell currentCell(R8WordBuilder b,Reg directory,Reg cellId,Reg source,Reg type,Reg role,Label unknown){
        String c="TypedCellRecord";Reg row=lookup(b,table(b,directory,c,unknown),cellId,unknown);
        expectedField(b,row,c,"value_state",R8NativeSidecars.enumCode("ENUM_VALUE_STATE","VALID"),unknown);expectedField(b,row,c,"initialized",R8NativeSidecars.enumCode("ENUM_INIT_STATE","INITIALIZED"),unknown);
        equal(b,field(b,row,c,"descriptor_id"),source,unknown);equal(b,field(b,row,c,"type_index"),type,unknown);Reference actual=reference(b,directory,source,type,unknown,unknown);
        return new R8NativeOwnerForest.ExternalCell(cellId,source,type,actual.allocationId(),actual.generation(),actual.leaseId(),field(b,row,c,"allocation_id"),field(b,row,c,"generation"),field(b,row,c,"path_slice"),field(b,row,c,"lower"),field(b,row,c,"upper"),role,actual.offset(),actual.lower(),actual.upper(),actual.rights(),actual.life());
    }

    /** Original live reference determines the exact metadata extent; previous shared publishers are counted in actual order. */
    static void preview(R8WordBuilder b,State state,Runtime source,Reg directory,Type type,Reg sourceDescriptor,Reg typeIndex,
                        Reg recipientActor,Reg recipientScope,Reg recipientLease,IdentityRange identities,Label grow,Label unknown){
        if(!allocates(type))return;
        if(state==null){constant(b,b.literal(0),1,grow);return;}
        Reference actual=reference(b,directory,sourceDescriptor,typeIndex,unknown,unknown);
        Reg first=identities.cursor(),end=identities.end();nonzero(b,first,unknown);atMost(b,checkedAdd(b,first,b.literal(shared(type)?15:12),unknown),end,grow);
        Reg share=b.literal(0),views=b.literal(0),actors=b.literal(0),locations=b.literal(0);
        if(shared(type)){
            if(!"NONOWNING".equals(type.field("ownership")))throw invalid("Exact shared dependent metadata publisher required");
            Reg lease=lookup(b,table(b,directory,"LeaseRecord",unknown),actual.leaseId(),unknown);b.move(share,field(b,lease,"LeaseRecord","shared_scope"));nonzero(b,share,unknown);
            Reg scope=lookup(b,table(b,directory,"SharedScopeRecord",unknown),share,unknown);
            Table dependent=slice(b,directory,field(b,scope,"SharedScopeRecord","dependent_views"),"ID_WORD",unknown),participants=slice(b,directory,field(b,scope,"SharedScopeRecord","dependent_actors"),"ID_WORD",unknown),atomic=slice(b,directory,field(b,scope,"SharedScopeRecord","atomic_locations"),"ID_WORD",unknown);
            Reg prior=b.literal(0),index=b.literal(0);Label scan=b.label("terminal-prefix-shared-preceding"),done=b.label("terminal-prefix-shared-count");
            b.mark(scan);b.branchZero(ult(b,index,state.cursor),done);Reg previous=row(b,state.material,index,unknown,unknown);Reg same=and(b,eq(b,word(b,previous,KIND),b.literal(SHARED_VIEW)),eq(b,word(b,previous,SHARE),share));
            b.move(prior,checkedAdd(b,prior,same,unknown));b.move(index,add(b,index,b.literal(1)));b.jump(scan);b.mark(done);
            b.move(views,checkedAdd(b,checkedAdd(b,dependent.used(),prior,unknown),b.literal(1),unknown));
            b.move(actors,checkedAdd(b,participants.used(),not(b,sharedListContains(b,directory,field(b,scope,"SharedScopeRecord","dependent_actors"),recipientActor,unknown)),unknown));b.move(locations,atomic.used());
        }else if(!"ORDINARY".equals(type.field("access_mode")))throw invalid("Exact ordinary or synchronized reference metadata publisher required");
        Reg pathCount=referencePath(b,directory,actual,unknown).used(),pathBytes=checkedMultiply(b,pathCount,R8NativeSidecars.stride("PathStepRecord"),unknown);
        long payloadBytes=R8NativeSidecars.stride("ReferencePayload");Reg total=checkedAdd(b,b.literal(payloadBytes),pathBytes,unknown);
        if(shared(type))total=checkedAdd(b,total,checkedMultiply(b,checkedAdd(b,checkedAdd(b,views,actors,unknown),locations,unknown),8,unknown),unknown);
        Runtime metadata=new Runtime(source.context(),source.arenaDirectory(),recipientActor,shared(type)?b.literal(0):recipientScope);
        var backing=R8NativeArenaAllocator.prepareMetadataBackingShadow(b,metadata,total,checkedAdd(b,first,b.literal(10),unknown),state.shadow,grow,unknown);
        Reg target=checkedAdd(b,first,b.literal(1),unknown),view=field(b,actual.payload(),"ReferencePayload","logical_view_id");
        List<Reg> fields=List.of(b.literal(shared(type)?SHARED_VIEW:ORDINARY),sourceDescriptor,typeIndex,actual.allocationId(),actual.generation(),shared(type)?actual.leaseId():recipientLease,share,first,end,target,recipientActor,recipientScope,backing.address(),backing.charge(),backing.arenaId(),total,pathCount,pathBytes,views,actors,locations,view);
        append(b,state,fields,shared(type)?5:2,shared(type)?b.literal(0):not(b,eq(b,view,b.literal(0))),grow,unknown);
    }

    /** New ordinary or whole-array lease: the same backing allocation's current lease list grows once per prior publisher. */
    record ChildPreview(Reg descriptor,Reg lease,Reg address,Reg charge){}
    static ChildPreview previewChildLoan(R8WordBuilder b,State state,Runtime metadata,Reg directory,Reg source,Reg type,Reg allocationRow,
                                 Reg allocation,Reg generation,Reg parent,Reg pathCount,Reg sourceView,Reg length,Reg capacity,
                                 boolean dynamic,IdentityRange identities,Reg recipientActor,Reg recipientScope,boolean cloneLogicalView,Label grow,Label unknown){
        if(state==null){constant(b,b.literal(0),1,grow);return null;}
        Reg newView=cloneLogicalView?not(b,eq(b,sourceView,b.literal(0))):b.literal(0);
        Reg first=identities.block(b,checkedAdd(b,b.literal(11),newView,unknown),grow),end=identities.end();nonzero(b,first,unknown);
        Table list=slice(b,directory,field(b,allocationRow,"AllocationHeader","lease_table_ref"),"ID_WORD",unknown);
        Reg preceding=b.literal(0),i=b.literal(0);Label scan=b.label("loan-prefix-preceding-list-publishers"),ready=b.label("loan-prefix-list-count");
        b.mark(scan);b.branchZero(ult(b,i,state.cursor),ready);Reg previous=row(b,state.material,i,unknown,unknown),kind=word(b,previous,KIND);
        Reg child=binary(b,"OR",eq(b,kind,b.literal(ORDINARY_CHILD)),eq(b,kind,b.literal(DYNAMIC_CHILD)));
        Reg same=and(b,child,and(b,eq(b,word(b,previous,ALLOCATION),allocation),eq(b,word(b,previous,GENERATION),generation)));
        b.move(preceding,checkedAdd(b,preceding,same,unknown));b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(ready);
        Reg count=checkedAdd(b,checkedAdd(b,list.used(),preceding,unknown),b.literal(1),unknown),pathBytes=checkedMultiply(b,pathCount,R8NativeSidecars.stride("PathStepRecord"),unknown);
        long payloadBytes=R8NativeSidecars.stride(dynamic?"DynamicArrayPayload":"ReferencePayload");Reg total=checkedAdd(b,checkedAdd(b,b.literal(payloadBytes),pathBytes,unknown),checkedMultiply(b,count,8,unknown),unknown);
        var backing=R8NativeArenaAllocator.prepareMetadataBackingShadow(b,metadata,total,checkedAdd(b,first,b.literal(10),unknown),state.shadow,grow,unknown);
        Reg view=b.literal(0);if(!dynamic){b.move(view,sourceView);Label retained=b.label("loan-prefix-retained-logical-view");b.branchZero(newView,retained);b.move(view,checkedAdd(b,first,b.literal(11),unknown));b.mark(retained);}
        List<Reg> fields=List.of(b.literal(dynamic?DYNAMIC_CHILD:ORDINARY_CHILD),source,type,allocation,generation,checkedAdd(b,first,b.literal(7),unknown),parent,first,end,checkedAdd(b,first,b.literal(1),unknown),recipientActor,recipientScope,backing.address(),backing.charge(),backing.arenaId(),total,pathCount,pathBytes,count,dynamic?length:newView,dynamic?capacity:sourceView,view);
        append(b,state,fields,dynamic?2:3,newView,grow,unknown);
        return new ChildPreview(fields.get(TARGET),fields.get(LEASE),backing.address(),backing.charge());
    }

    /** A copied unleased or parent-rebound view uses 11 identities and retains its original logical-view identity. */
    static void previewCopiedView(R8WordBuilder b,State state,Runtime metadata,Reg directory,Reg source,Reg type,Reg recipientActor,Reg recipientScope,Reg recipientLease,
                                  IdentityRange identities,Label grow,Label unknown){
        if(state==null){constant(b,b.literal(0),1,grow);return;}
        Reference ref=reference(b,directory,source,type,unknown,unknown);Reg first=identities.block(b,b.literal(11),grow),end=identities.end();nonzero(b,first,unknown);
        Reg pathCount=referencePath(b,directory,ref,unknown).used(),pathBytes=checkedMultiply(b,pathCount,R8NativeSidecars.stride("PathStepRecord"),unknown),total=checkedAdd(b,b.literal(R8NativeSidecars.stride("ReferencePayload")),pathBytes,unknown);
        var backing=R8NativeArenaAllocator.prepareMetadataBackingShadow(b,metadata,total,checkedAdd(b,first,b.literal(10),unknown),state.shadow,grow,unknown);
        List<Reg> fields=List.of(b.literal(COPIED_VIEW),source,type,ref.allocationId(),ref.generation(),recipientLease,b.literal(0),first,end,checkedAdd(b,first,b.literal(1),unknown),recipientActor,recipientScope,backing.address(),backing.charge(),backing.arenaId(),total,pathCount,pathBytes,b.literal(0),b.literal(0),b.literal(0),field(b,ref.payload(),"ReferencePayload","logical_view_id"));
        append(b,state,fields,2,b.literal(0),grow,unknown);
    }

    private static void append(R8WordBuilder b,State state,List<Reg> fields,int slices,Reg views,Label grow,Label unknown){
        b.move(state.slices,checkedAdd(b,state.slices,b.literal(slices),unknown));b.move(state.logicalViews,checkedAdd(b,state.logicalViews,views,unknown));
        Reg record=row(b,state.material,state.cursor,grow,unknown);
        if(state.prior==null){for(int i=0;i<fields.size();i++)b.storeWord(record,i*8L,fields.get(i));}
        else{require(b,ult(b,state.cursor,state.prior.count()),unknown);for(int i=0;i<fields.size();i++)equal(b,word(b,record,i),fields.get(i),unknown);}
        b.move(state.cursor,checkedAdd(b,state.cursor,b.literal(1),unknown));
    }
    static Snapshot finish(R8WordBuilder b,State state,Label unknown){
        if(state==null)return null;if(state.prior!=null){equal(b,state.cursor,state.prior.count(),unknown);equal(b,state.slices,state.prior.slices(),unknown);equal(b,state.logicalViews,state.prior.logicalViews(),unknown);}
        return new Snapshot(state.material,state.geometry,state.cursor,state.slices,state.logicalViews,state.shadow);
    }

    private static void sliceEvidence(R8WordBuilder b,Reg directory,Reg id,String element,Reg count,Reg extent,Reg expectedBase,Reg charge,boolean historical,Label unknown){
        String name="SliceDescriptor";Reg record=lookup(b,table(b,directory,name,unknown),id,unknown);
        expectedField(b,record,name,"generation",1,unknown);expectedField(b,record,name,"element_kind",R8NativeSidecars.enumCode("ENUM_SLICE_KIND",element),unknown);expectedField(b,record,name,"element_stride",R8NativeSidecars.sliceStride(element),unknown);
        equal(b,field(b,record,name,"used_count"),count,unknown);equal(b,field(b,record,name,"capacity_count"),count,unknown);equal(b,field(b,record,name,"backing_extent"),extent,unknown);
        Reg actualState=field(b,record,name,"state");Reg allowed=eq(b,actualState,b.literal(R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","LIVE")));
        if(historical)for(String state:List.of("RELEASE_PENDING","RETIRED"))allowed=binary(b,"OR",allowed,eq(b,actualState,b.literal(R8NativeSidecars.enumCode("ENUM_ALLOC_STATE",state))));nonzero(b,allowed,unknown);
        Label empty=b.label("terminal-prefix-published-empty-slice"),done=b.label("terminal-prefix-published-slice");b.branchZero(count,empty);equal(b,field(b,record,name,"base"),expectedBase,unknown);equal(b,field(b,record,name,"charge_id"),charge,unknown);b.jump(done);
        b.mark(empty);constant(b,field(b,record,name,"base"),0,unknown);constant(b,field(b,record,name,"charge_id"),0,unknown);b.mark(done);
    }

    private static void descriptorEvidence(R8WordBuilder b,Reg descriptor,Reg record,Label unknown){
        equal(b,field(b,descriptor,"DescriptorHeader","owner_actor_id"),word(b,record,ACTOR),unknown);equal(b,field(b,descriptor,"DescriptorHeader","scope_id"),word(b,record,SCOPE),unknown);
        equal(b,field(b,descriptor,"DescriptorHeader","payload_ref"),checkedAdd(b,word(b,record,FIRST),b.literal(2),unknown),unknown);
    }
    private static void childLeaseEvidence(R8WordBuilder b,Reg directory,Snapshot prefix,Reg record,Reg index,Reg listBase,Label unknown){
        Reg first=word(b,record,FIRST),id=checkedAdd(b,first,b.literal(5),unknown),count=word(b,record,VIEWS),bytes=checkedMultiply(b,count,8,unknown),allocation=word(b,record,ALLOCATION),generation=word(b,record,GENERATION),lease=word(b,record,LEASE);
        sliceEvidence(b,directory,id,"ID_WORD",count,bytes,listBase,word(b,record,CHARGE),true,unknown);
        equal(b,checkedAdd(b,listBase,bytes,unknown),checkedAdd(b,word(b,record,ADDRESS),word(b,record,TOTAL),unknown),unknown);
        Reg actualLease=lookup(b,table(b,directory,"LeaseRecord",unknown),lease,unknown);equal(b,field(b,actualLease,"LeaseRecord","allocation_id"),allocation,unknown);equal(b,field(b,actualLease,"LeaseRecord","generation"),generation,unknown);
        equal(b,field(b,actualLease,"LeaseRecord","parent_lease"),word(b,record,SHARE),unknown);equal(b,field(b,actualLease,"LeaseRecord","holder_scope"),word(b,record,SCOPE),unknown);expectedField(b,actualLease,"LeaseRecord","state",R8NativeSidecars.enumCode("ENUM_LEASE_STATE","ACTIVE"),unknown);
        Reg later=add(b,index,b.literal(1)),last=b.literal(1);Label scan=b.label("loan-prefix-following-list-publishers"),ready=b.label("loan-prefix-last-list-publisher");
        b.mark(scan);b.branchZero(ult(b,later,prefix.count()),ready);Reg following=row(b,prefix.material(),later,unknown,unknown),kind=word(b,following,KIND);
        Reg child=binary(b,"OR",eq(b,kind,b.literal(ORDINARY_CHILD)),eq(b,kind,b.literal(DYNAMIC_CHILD)));
        Reg same=and(b,child,and(b,eq(b,word(b,following,ALLOCATION),allocation),eq(b,word(b,following,GENERATION),generation)));
        b.move(last,and(b,last,not(b,same)));b.move(later,add(b,later,b.literal(1)));b.jump(scan);b.mark(ready);
        Label historical=b.label("loan-prefix-historical-list");b.branchZero(last,historical);Reg backing=lookup(b,table(b,directory,"AllocationHeader",unknown),allocation,unknown);
        equal(b,field(b,backing,"AllocationHeader","generation"),generation,unknown);equal(b,field(b,backing,"AllocationHeader","lease_table_ref"),id,unknown);
        Reg live=lookup(b,table(b,directory,"SliceDescriptor",unknown),id,unknown);expectedField(b,live,"SliceDescriptor","state",R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","LIVE"),unknown);
        nonzero(b,sharedListContains(b,directory,id,lease,unknown),unknown);b.mark(historical);
    }

    /** While the same gate remains held, inspect every planned physical publisher and exact final free interval state. */
    static void verifyPublished(R8WordBuilder b,Reg directory,Snapshot prefix,Label unknown){
        if(prefix==null)return;Reg index=b.literal(0);Label scan=b.label("terminal-prefix-published-scan"),next=b.label("terminal-prefix-published-next"),done=b.label("terminal-prefix-published-all");b.mark(scan);b.branchZero(ult(b,index,prefix.count()),done);
        Reg record=row(b,prefix.material(),index,unknown,unknown),first=word(b,record,FIRST),target=word(b,record,TARGET),type=word(b,record,TYPE),address=word(b,record,ADDRESS),charge=word(b,record,CHARGE);
        Label referenceKind=b.label("prefix-published-reference-kind");b.branchZero(eq(b,word(b,record,KIND),b.literal(DYNAMIC_CHILD)),referenceKind);
        Reg descriptor=valueDescriptor(b,directory,target,"dynamic_array",type,unknown);descriptorEvidence(b,descriptor,record,unknown);Reg payload=fixedPayload(b,directory,descriptor,"DYNAMIC_ARRAY_PAYLOAD",unknown),payloadExtent=b.literal(R8NativeSidecars.stride("DynamicArrayPayload"));
        equal(b,field(b,payload,"DynamicArrayPayload","allocation_id"),word(b,record,ALLOCATION),unknown);equal(b,field(b,payload,"DynamicArrayPayload","generation"),word(b,record,GENERATION),unknown);equal(b,field(b,payload,"DynamicArrayPayload","owner_lease"),word(b,record,LEASE),unknown);
        equal(b,field(b,payload,"DynamicArrayPayload","length"),word(b,record,ACTORS),unknown);equal(b,field(b,payload,"DynamicArrayPayload","capacity"),word(b,record,LOCATIONS),unknown);
        sliceEvidence(b,directory,checkedAdd(b,first,b.literal(2),unknown),"DYNAMIC_ARRAY_PAYLOAD",b.literal(1),payloadExtent,address,charge,false,unknown);
        childLeaseEvidence(b,directory,prefix,record,index,checkedAdd(b,address,payloadExtent,unknown),unknown);b.jump(next);b.mark(referenceKind);
        Reference actual=reference(b,directory,target,type,unknown,unknown);
        equal(b,actual.allocationId(),word(b,record,ALLOCATION),unknown);equal(b,actual.generation(),word(b,record,GENERATION),unknown);equal(b,actual.leaseId(),word(b,record,LEASE),unknown);
        descriptorEvidence(b,actual.descriptor(),record,unknown);
        Reg payloadId=checkedAdd(b,first,b.literal(2),unknown),pathId=checkedAdd(b,first,b.literal(3),unknown);
        equal(b,field(b,actual.descriptor(),"DescriptorHeader","payload_ref"),payloadId,unknown);equal(b,field(b,actual.payload(),"ReferencePayload","reference_identity"),pathId,unknown);
        Reg payloadBytes=b.literal(R8NativeSidecars.stride("ReferencePayload")),pathBytes=word(b,record,PATH_BYTES),pathBase=checkedAdd(b,address,payloadBytes,unknown);
        sliceEvidence(b,directory,payloadId,"REFERENCE_PAYLOAD",b.literal(1),payloadBytes,address,charge,false,unknown);
        sliceEvidence(b,directory,pathId,"PATH_STEP",word(b,record,PATH_COUNT),pathBytes,pathBase,charge,false,unknown);
        Label ordinary=b.label("terminal-prefix-published-ordinary");b.branchZero(eq(b,word(b,record,KIND),b.literal(SHARED_VIEW)),ordinary);
        equal(b,field(b,actual.payload(),"ReferencePayload","logical_view_id"),word(b,record,VIEW_ID),unknown);
        Reg cursor=checkedAdd(b,pathBase,pathBytes,unknown),viewId=checkedAdd(b,first,b.literal(11),unknown),actorId=checkedAdd(b,first,b.literal(12),unknown),locationId=checkedAdd(b,first,b.literal(13),unknown);
        List<Reg> ids=List.of(viewId,actorId,locationId);int[] counts={VIEWS,ACTORS,LOCATIONS};
        for(int i=0;i<ids.size();i++){Reg count=word(b,record,counts[i]),size=checkedMultiply(b,count,8,unknown);sliceEvidence(b,directory,ids.get(i),"ID_WORD",count,size,cursor,charge,true,unknown);b.move(cursor,checkedAdd(b,cursor,size,unknown));}
        equal(b,cursor,checkedAdd(b,address,word(b,record,TOTAL),unknown),unknown);
        Reg later=add(b,index,b.literal(1)),selected=word(b,record,SHARE),last=b.literal(1);Label after=b.label("terminal-prefix-published-shared-later"),afterDone=b.label("terminal-prefix-published-shared-last");
        b.mark(after);b.branchZero(ult(b,later,prefix.count()),afterDone);Reg following=row(b,prefix.material(),later,unknown,unknown);Reg same=and(b,eq(b,word(b,following,KIND),b.literal(SHARED_VIEW)),eq(b,word(b,following,SHARE),selected));b.move(last,and(b,last,not(b,same)));b.move(later,add(b,later,b.literal(1)));b.jump(after);b.mark(afterDone);
        Label notLast=b.label("terminal-prefix-published-shared-not-last");b.branchZero(last,notLast);Reg scope=lookup(b,table(b,directory,"SharedScopeRecord",unknown),selected,unknown);
        equal(b,field(b,scope,"SharedScopeRecord","dependent_views"),viewId,unknown);equal(b,field(b,scope,"SharedScopeRecord","dependent_actors"),actorId,unknown);equal(b,field(b,scope,"SharedScopeRecord","atomic_locations"),locationId,unknown);b.mark(notLast);b.jump(next);
        b.mark(ordinary);Label copied=b.label("prefix-published-copied-view"),registered=b.label("prefix-published-registered-view");
        b.branchZero(eq(b,word(b,record,KIND),b.literal(ORDINARY_CHILD)),copied);equal(b,field(b,actual.payload(),"ReferencePayload","logical_view_id"),word(b,record,VIEW_ID),unknown);
        childLeaseEvidence(b,directory,prefix,record,index,checkedAdd(b,pathBase,pathBytes,unknown),unknown);b.jump(next);
        b.mark(copied);b.branchZero(eq(b,word(b,record,KIND),b.literal(COPIED_VIEW)),registered);equal(b,field(b,actual.payload(),"ReferencePayload","logical_view_id"),word(b,record,VIEW_ID),unknown);
        equal(b,checkedAdd(b,payloadBytes,pathBytes,unknown),word(b,record,TOTAL),unknown);b.jump(next);
        b.mark(registered);constant(b,word(b,record,KIND),ORDINARY,unknown);equal(b,checkedAdd(b,payloadBytes,pathBytes,unknown),word(b,record,TOTAL),unknown);
        Reg view=field(b,actual.payload(),"ReferencePayload","logical_view_id");Label noView=b.label("terminal-prefix-published-no-logical-view"),viewReady=b.label("terminal-prefix-published-logical-view-ready");
        b.branchZero(word(b,record,VIEW_ID),noView);equal(b,view,checkedAdd(b,first,b.literal(11),unknown),unknown);b.jump(viewReady);b.mark(noView);constant(b,view,0,unknown);b.mark(viewReady);
        b.mark(next);b.move(index,add(b,index,b.literal(1)));b.jump(scan);b.mark(done);
        Table free=table(b,directory,"FreeIntervalRecord",unknown);var shadow=prefix.shadow();Reg used=field(b,shadow.descriptor(),"TableDescriptor","used_count");equal(b,free.used(),used,unknown);Reg i=b.literal(0);Label intervals=b.label("terminal-prefix-free-intervals"),verified=b.label("terminal-prefix-free-identical");
        b.mark(intervals);b.branchZero(ult(b,i,used),verified);Reg actualRow=R8NativeGuardLowering.row(b,free,i,unknown),predicted=checkedAdd(b,shadow.base(),checkedMultiply(b,i,free.stride(),unknown),unknown);
        for(int off=0;off<free.stride();off+=8)equal(b,b.loadWord(actualRow,off),b.loadWord(predicted,off),unknown);
        b.move(i,add(b,i,b.literal(1)));b.jump(intervals);b.mark(verified);
    }
}
