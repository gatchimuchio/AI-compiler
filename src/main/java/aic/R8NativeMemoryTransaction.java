package aic;

import aic.R8MachineIR.Reg;
import aic.R8MachineIR.Label;
import aic.R8NativeGuardLowering.Access;
import aic.R8NativeGuardLowering.Reference;
import aic.R8NativeGuardLowering.Table;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import static aic.R8NativeGuardLowering.*;

/** Preflighted private native mutation mechanics shared by generated DP08/DP11 transitions. */
final class R8NativeMemoryTransaction {
    /** An actual table or fixed payload selected and checked before staging; expected values bind the original generation. */
    record RecordEdit(Reg address,String record,Map<String,Reg> expected,Map<String,Reg> replacement){
        RecordEdit{
            Objects.requireNonNull(address);Objects.requireNonNull(record);expected=Map.copyOf(expected);replacement=Map.copyOf(replacement);
            if(expected.isEmpty()||replacement.isEmpty()||!expected.keySet().containsAll(replacement.keySet()))
                throw invalid("Protected replacement requires original values for all changed fields");
            for(String field:expected.keySet())R8NativeSidecars.fieldOffset(record,field);
        }
    }
    /** A copy source and destination have already resolved actual region/lease/owner bounds. */
    record ByteEdit(Reg destination,Reg destinationExtent,Reg source,Reg sourceExtent,Reg count,boolean overlapAllowed){
        ByteEdit{Objects.requireNonNull(destination);Objects.requireNonNull(destinationExtent);Objects.requireNonNull(source);Objects.requireNonNull(sourceExtent);Objects.requireNonNull(count);}
    }
    record Staged(List<RecordEdit> records,List<ByteEdit> bytes,Reg reservation,Reg observation){
        Staged{records=List.copyOf(records);bytes=List.copyOf(bytes);Objects.requireNonNull(reservation);Objects.requireNonNull(observation);}
    }
    /** This is a compiler-side result of actual preflight emission, valid only for the current lock/pin scope. */
    record AccessPlan(Reference reference,Access access,Reg cell,Reg currentClock,boolean read,boolean write){}
    private record PreparedByte(ByteEdit edit,Reg reverse){}
    static final class Prepared {
        private final Staged staged;private final List<PreparedByte> bytes;private boolean used;
        private Prepared(Staged staged,List<PreparedByte> bytes){this.staged=staged;this.bytes=List.copyOf(bytes);}
    }
    private R8NativeMemoryTransaction(){}

    static AccessPlan preflight(R8WordBuilder b,Reg directory,Reg descriptorId,Reg referenceType,Reg pointeeType,Reg actor,Reg scope,
                                Reg size,long alignment,Reg currentClock,boolean read,boolean write,Label referenceFailure,Label race,Label invalid){
        nonzero(b,currentClock,invalid);
        Reference ref=reference(b,directory,descriptorId,referenceType,referenceFailure);
        require(b,not(b,eq(b,field(b,ref.allocation(),"AllocationHeader","kind"),b.literal(R8NativeSidecars.enumCode("ENUM_ALLOCATION_KIND","EXTERN_REGION")))),referenceFailure);
        Access access=access(b,directory,ref,actor,scope,size,alignment,write,false,referenceFailure);
        Reg cell=typedCell(b,directory,ref,pointeeType,size,read,referenceFailure);
        if(read)initialized(b,directory,access,referenceFailure);
        racePreflight(b,directory,ref,size,currentClock,write,race,invalid);
        return new AccessPlan(ref,access,cell,currentClock,read,write);
    }
    /** Ordinary guarded typed access; the caller owns the actual directory gate before entering. */
    static AccessPlan ordinaryPreflight(R8WordBuilder b,Reg directory,Reg descriptorId,Reg referenceType,Reg pointeeType,Reg actor,Reg scope,
                                        Reg size,long alignment,boolean read,boolean write,boolean rawScalarCopy,Label referenceFailure,Label ownership,Label uninitialized,Label invalid){
        Reference ref=reference(b,directory,descriptorId,referenceType,referenceFailure,invalid);
        require(b,not(b,eq(b,field(b,ref.allocation(),"AllocationHeader","kind"),b.literal(R8NativeSidecars.enumCode("ENUM_ALLOCATION_KIND","EXTERN_REGION")))),referenceFailure);
        ordinaryAuthority(b,directory,ref,actor,scope,size,write,ownership,invalid);
        Access access=access(b,directory,ref,actor,scope,size,alignment,write,false,referenceFailure);
        Reg viewId=field(b,ref.payload(),"ReferencePayload","logical_view_id");Label direct=b.label("ordinary-direct-typed-view");
        b.branchZero(viewId,direct);Reg view=lookup(b,table(b,directory,"LogicalViewRecord",invalid),viewId,invalid);
        equal(b,field(b,view,"LogicalViewRecord","allocation_id"),ref.allocationId(),invalid);
        equal(b,field(b,view,"LogicalViewRecord","generation"),ref.generation(),invalid);
        equal(b,field(b,view,"LogicalViewRecord","element_type"),pointeeType,invalid);
        require(b,ult(b,field(b,view,"LogicalViewRecord","index"),field(b,view,"LogicalViewRecord","count")),referenceFailure);b.mark(direct);
        Reg cell=read&&rawScalarCopy?b.literal(0):typedCell(b,directory,ref,pointeeType,size,read,read?uninitialized:referenceFailure);
        if(write)guardPlainOverwrite(b,directory,ref,size,ownership,invalid);
        if(read)initialized(b,directory,access,uninitialized,invalid);
        return new AccessPlan(ref,access,cell,b.literal(0),read,write);
    }
    static AccessPlan bytePreflight(R8WordBuilder b,Reg directory,Reg descriptorId,Reg referenceType,Reg actor,Reg scope,Reg size,boolean write,
                                    Label referenceFailure,Label ownership,Label invalid){
        Reference ref=reference(b,directory,descriptorId,referenceType,referenceFailure,invalid);
        require(b,not(b,eq(b,field(b,ref.allocation(),"AllocationHeader","kind"),b.literal(R8NativeSidecars.enumCode("ENUM_ALLOCATION_KIND","EXTERN_REGION")))),referenceFailure);
        ordinaryAuthority(b,directory,ref,actor,scope,size,write,ownership,invalid);
        Access access=access(b,directory,ref,actor,scope,size,1,write,false,referenceFailure);
        return new AccessPlan(ref,access,b.literal(0),b.literal(0),!write,write);
    }
    record RawCells(Reg base,Reg count){}
    /** Stage exact affected live typed cells; raw byte writes cannot transfer owner or recreate a typed proof. */
    static RawCells prepareRawCells(R8WordBuilder b,Reg directory,AccessPlan plan,R8NativeRaceLowering.Region scratch,Label unavailable,Label ownership,Label invalid){
        Reference ref=plan.reference();Reg end=checkedAdd(b,ref.offset(),plan.access().size(),invalid),i=b.fresh(),used=b.fresh();b.literal(i,0);b.literal(used,0);
        String cell="TypedCellRecord";Table cells=table(b,directory,cell,invalid),types=table(b,directory,"TypeLayoutRecord",invalid);
        Table ids=slice(b,directory,field(b,ref.allocation(),"AllocationHeader","cell_table_ref"),"ID_WORD",invalid);
        equal(b,checkedMultiply(b,scratch.capacity(),8,invalid),scratch.extent(),invalid);
        Label loop=b.label("raw-cell-preflight"),next=b.label("raw-cell-preflight-next"),done=b.label("raw-cell-preflight-done");
        b.mark(loop);b.branchZero(ult(b,i,ids.used()),done);Reg item=lookup(b,cells,loadWord(b,row(b,ids,i,invalid),0),invalid);
        equal(b,field(b,item,cell,"allocation_id"),ref.allocationId(),invalid);equal(b,field(b,item,cell,"generation"),ref.generation(),invalid);
        Reg lower=field(b,item,cell,"lower"),upper=field(b,item,cell,"upper"),state=field(b,item,cell,"value_state");
        atMost(b,lower,upper,invalid);atMost(b,upper,field(b,ref.allocation(),"AllocationHeader","size_bytes"),invalid);
        b.branchZero(and(b,and(b,ult(b,ref.offset(),upper),ult(b,lower,end)),ult(b,lower,upper)),next);
        require(b,not(b,eq(b,state,b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","UNKNOWN")))),invalid);
        b.branchZero(eq(b,state,b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","VALID"))),next);
        Reg type=lookup(b,types,field(b,item,cell,"type_index"),invalid);
        constant(b,and(b,field(b,type,"TypeLayoutRecord","lifecycle_flags"),b.literal(128)),0,ownership);
        constant(b,field(b,item,cell,"owner_scope"),0,ownership);
        require(b,ult(b,used,scratch.capacity()),unavailable);b.storeWord(add(b,scratch.base(),binary(b,"SHL",used,b.literal(3))),0,item);b.move(used,add(b,used,b.literal(1)));
        b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(loop);b.mark(done);return new RawCells(scratch.base(),used);
    }
    static void invalidateRawCells(R8WordBuilder b,RawCells plan){
        String cell="TypedCellRecord";Reg i=b.fresh();b.literal(i,0);Label loop=b.label("raw-cell-invalidate"),done=b.label("raw-cell-invalidated");
        b.mark(loop);b.branchZero(ult(b,i,plan.count()),done);Reg item=loadWord(b,add(b,plan.base(),binary(b,"SHL",i,b.literal(3))),0);
        setField(b,item,cell,"value_state",b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","INVALIDATED")));
        setField(b,item,cell,"initialized",b.literal(R8NativeSidecars.enumCode("ENUM_INIT_STATE","UNINITIALIZED")));
        for(String name:List.of("active_member","tag_present","tag_type","tag_lo","tag_hi","owner_scope","descriptor_id"))setField(b,item,cell,name,b.literal(0));
        b.move(i,add(b,i,b.literal(1)));b.jump(loop);b.mark(done);
    }
    /** Plain bytes cannot retire a live linear value through an overlapping differently typed reference. */
    private static void guardPlainOverwrite(R8WordBuilder b,Reg directory,Reference ref,Reg size,Label denied,Label invalid){
        String cell="TypedCellRecord";Table cells=table(b,directory,cell,invalid),types=table(b,directory,"TypeLayoutRecord",invalid);
        Table ids=slice(b,directory,field(b,ref.allocation(),"AllocationHeader","cell_table_ref"),"ID_WORD",invalid),targetPath=referencePath(b,directory,ref,invalid);
        Reg end=checkedAdd(b,ref.offset(),size,invalid),i=b.fresh();b.literal(i,0);
        Label loop=b.label("ordinary-store-owner-scan"),next=b.label("ordinary-store-owner-next"),done=b.label("ordinary-store-owner-ready");
        b.mark(loop);b.branchZero(ult(b,i,ids.used()),done);Reg item=lookup(b,cells,loadWord(b,row(b,ids,i,invalid),0),invalid);
        equal(b,field(b,item,cell,"allocation_id"),ref.allocationId(),invalid);equal(b,field(b,item,cell,"generation"),ref.generation(),invalid);
        Reg state=field(b,item,cell,"value_state"),type=lookup(b,types,field(b,item,cell,"type_index"),invalid);
        require(b,not(b,eq(b,state,b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","UNKNOWN")))),invalid);
        b.branchZero(eq(b,state,b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","VALID"))),next);
        b.branchZero(and(b,field(b,type,"TypeLayoutRecord","lifecycle_flags"),b.literal(128)),next);
        Reg lo=field(b,item,cell,"lower"),hi=field(b,item,cell,"upper");atMost(b,lo,hi,invalid);
        Table ownerPath=slice(b,directory,field(b,item,cell,"path_slice"),"PATH_STEP",invalid);
        Reg ancestor=pathPrefix(b,ownerPath,targetPath,invalid),descendant=pathPrefix(b,targetPath,ownerPath,invalid);
        Reg overlap=and(b,and(b,ult(b,ref.offset(),hi),ult(b,lo,end)),and(b,not(b,eq(b,size,b.literal(0))),ult(b,lo,hi)));
        Reg enclosed=and(b,not(b,ult(b,ref.offset(),lo)),not(b,ult(b,hi,end))),encloses=and(b,not(b,ult(b,lo,ref.offset())),not(b,ult(b,end,hi)));
        Reg affected=binary(b,"OR",overlap,and(b,binary(b,"OR",ancestor,descendant),binary(b,"OR",enclosed,encloses)));
        b.branchZero(affected,next);
        // A proper enclosing owner remains live when only its plain member changes. A whole owner or overlapping sibling may not be discarded.
        require(b,and(b,ancestor,and(b,enclosed,ult(b,ownerPath.used(),targetPath.used()))),denied);
        b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(loop);b.mark(done);
    }
    private static Reg pathPrefix(R8WordBuilder b,Table prefix,Table path,Label invalid){
        Reg result=b.fresh(),i=b.fresh();b.literal(result,0);b.literal(i,0);
        Label scan=b.label("ordinary-path-prefix"),same=b.label("ordinary-path-prefix-match"),done=b.label("ordinary-path-prefix-end");
        b.branchZero(not(b,ult(b,path.used(),prefix.used())),done);b.mark(scan);b.branchZero(ult(b,i,prefix.used()),same);
        Reg left=row(b,prefix,i,invalid),right=row(b,path,i,invalid);
        for(int offset=0;offset<R8NativeSidecars.stride("PathStepRecord");offset+=8)b.branchZero(eq(b,loadWord(b,left,offset),loadWord(b,right,offset)),done);
        b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(same);b.literal(result,1);b.mark(done);return result;
    }
    private static void ordinaryAuthority(R8WordBuilder b,Reg directory,Reference ref,Reg actor,Reg scope,Reg size,boolean write,Label denied,Label invalid){
        String allocation="AllocationHeader",descriptor="DescriptorHeader",lease="LeaseRecord";
        equal(b,field(b,ref.descriptor(),descriptor,"owner_actor_id"),actor,denied);
        equal(b,field(b,ref.descriptor(),descriptor,"scope_id"),scope,denied);
        equal(b,field(b,ref.payload(),"ReferencePayload","owner_actor_id"),actor,denied);
        Table owners=table(b,directory,"OwnerScopeRecord",invalid);
        Reg holder=lookup(b,owners,scope,invalid),original=lookup(b,owners,field(b,ref.allocation(),allocation,"scope_id"),invalid);
        equal(b,field(b,holder,"OwnerScopeRecord","actor_id"),actor,invalid);
        equal(b,field(b,original,"OwnerScopeRecord","actor_id"),field(b,ref.allocation(),allocation,"owner_actor_id"),invalid);
        equal(b,field(b,original,"OwnerScopeRecord","lifetime_id"),ref.life(),invalid);
        Reg end=checkedAdd(b,ref.offset(),size,invalid),mode=field(b,ref.allocation(),allocation,"shared_mode");
        require(b,not(b,eq(b,mode,b.literal(R8NativeSidecars.enumCode("ENUM_SHARED_MODE","ATOMIC_ONLY")))),denied);
        require(b,binary(b,"OR",eq(b,mode,b.literal(R8NativeSidecars.enumCode("ENUM_SHARED_MODE","EXCLUSIVE"))),eq(b,mode,b.literal(R8NativeSidecars.enumCode("ENUM_SHARED_MODE","MUTEX_PROTECTED")))),invalid);
        Reg rights=write?b.literal(3):b.literal(1);equal(b,and(b,ref.rights(),rights),rights,denied);
        Table leases=table(b,directory,lease,invalid);
        Table ids=slice(b,directory,field(b,ref.allocation(),allocation,"lease_table_ref"),"ID_WORD",invalid);
        Reg i=b.fresh(),prior=b.fresh(),currentSeen=b.fresh();b.literal(i,0);b.literal(prior,0);b.move(currentSeen,eq(b,ref.leaseId(),b.literal(0)));
        Label loop=b.label("ordinary-lease-check"),next=b.label("ordinary-lease-next"),done=b.label("ordinary-lease-ready");
        b.mark(loop);b.branchZero(ult(b,i,ids.used()),done);Reg id=loadWord(b,row(b,ids,i,invalid),0);
        require(b,ult(b,prior,id),invalid);b.move(prior,id);Reg entry=lookup(b,leases,id,invalid);
        equal(b,field(b,entry,lease,"allocation_id"),ref.allocationId(),invalid);equal(b,field(b,entry,lease,"generation"),ref.generation(),invalid);
        Reg lo=field(b,entry,lease,"lower"),hi=field(b,entry,lease,"upper"),state=field(b,entry,lease,"state");
        atMost(b,lo,hi,invalid);atMost(b,hi,field(b,ref.allocation(),allocation,"size_bytes"),invalid);
        Label otherLease=b.label("ordinary-other-lease");b.branchZero(eq(b,id,ref.leaseId()),otherLease);
        require(b,not(b,eq(b,state,b.literal(R8NativeSidecars.enumCode("ENUM_LEASE_STATE","UNKNOWN")))),invalid);
        constant(b,state,R8NativeSidecars.enumCode("ENUM_LEASE_STATE","ACTIVE"),denied);b.literal(currentSeen,1);b.mark(otherLease);
        b.branchZero(and(b,ult(b,ref.offset(),hi),and(b,ult(b,lo,end),not(b,eq(b,size,b.literal(0))))),next);
        require(b,not(b,eq(b,state,b.literal(R8NativeSidecars.enumCode("ENUM_LEASE_STATE","UNKNOWN")))),invalid);
        b.branchZero(eq(b,state,b.literal(R8NativeSidecars.enumCode("ENUM_LEASE_STATE","ACTIVE"))),next);
        if(!write){b.branchZero(not(b,eq(b,field(b,entry,lease,"access"),b.literal(R8NativeSidecars.enumCode("ENUM_LEASE_ACCESS","READ")))),next);}
        Reg child=b.fresh(),visited=b.fresh();b.move(child,ref.leaseId());b.literal(visited,0);
        Label ancestors=b.label("ordinary-lease-ancestors"),parent=b.label("ordinary-lease-parent");
        b.mark(ancestors);b.branchZero(child,denied);b.branchZero(not(b,eq(b,child,id)),next);
        require(b,ult(b,visited,leases.used()),invalid);Reg nested=lookup(b,leases,child,invalid);
        equal(b,field(b,nested,lease,"allocation_id"),ref.allocationId(),invalid);equal(b,field(b,nested,lease,"generation"),ref.generation(),invalid);
        b.move(child,field(b,nested,lease,"parent_lease"));b.move(visited,add(b,visited,b.literal(1)));b.jump(ancestors);
        b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(loop);b.mark(done);nonzero(b,currentSeen,invalid);
    }
    static RecordEdit fieldEdit(R8WordBuilder b,Reg record,String kind,Map<String,Reg> replacement){
        Map<String,Reg> before=new LinkedHashMap<>();for(String field:replacement.keySet())before.put(field,field(b,record,kind,field));
        return new RecordEdit(record,kind,before,replacement);
    }
    /** Validate every original record and every physical copy range before the first user-region or protected-state mutation. */
    static void commit(R8WordBuilder b,Staged staged,Label preflightFailure){
        apply(b,prepare(b,staged,preflightFailure));
    }
    static Prepared prepare(R8WordBuilder b,Staged staged,Label preflightFailure){
        nonzero(b,staged.reservation(),preflightFailure);nonzero(b,staged.observation(),preflightFailure);
        List<Reg> editedAddresses=new ArrayList<>();
        for(RecordEdit edit:staged.records()){
            pointer(b,edit.address(),8,preflightFailure);
            checkedAdd(b,edit.address(),b.literal(R8NativeSidecars.stride(edit.record())),preflightFailure);
            for(var expectation:edit.expected().entrySet())equal(b,field(b,edit.address(),edit.record(),expectation.getKey()),expectation.getValue(),preflightFailure);
            for(String field:edit.replacement().keySet()){
                Reg address=checkedAdd(b,edit.address(),b.literal(R8NativeSidecars.fieldOffset(edit.record(),field)),preflightFailure);
                for(Reg prior:editedAddresses)constant(b,eq(b,address,prior),0,preflightFailure);
                editedAddresses.add(address);
            }
        }
        List<PreparedByte> copies=new ArrayList<>();
        for(ByteEdit edit:staged.bytes()){
            atMost(b,edit.count(),edit.destinationExtent(),preflightFailure);atMost(b,edit.count(),edit.sourceExtent(),preflightFailure);
            Reg dstEnd=checkedAdd(b,edit.destination(),edit.count(),preflightFailure),srcEnd=checkedAdd(b,edit.source(),edit.count(),preflightFailure);
            Reg overlap=and(b,not(b,eq(b,edit.count(),b.literal(0))),and(b,ult(b,edit.destination(),srcEnd),ult(b,edit.source(),dstEnd)));
            if(!edit.overlapAllowed())constant(b,overlap,0,preflightFailure);
            copies.add(new PreparedByte(edit,and(b,overlap,ult(b,edit.source(),edit.destination()))));
        }
        return new Prepared(staged,copies);
    }
    static void apply(R8WordBuilder b,Prepared prepared){
        if(prepared.used)throw invalid("Actual staged memory mutation already emitted");prepared.used=true;
        // All checks and actual reservation are complete; no failing guard is permitted in the write sequence.
        for(PreparedByte item:prepared.bytes){
            ByteEdit edit=item.edit();Label forward=b.label("staged-copy-forward"),done=b.label("staged-copy-observed");
            b.branchZero(item.reverse(),forward);copyCommitted(b,edit.destination(),edit.source(),edit.count(),true);b.jump(done);
            b.mark(forward);copyCommitted(b,edit.destination(),edit.source(),edit.count(),false);b.mark(done);
        }
        for(RecordEdit edit:prepared.staged.records())for(var replacement:edit.replacement().entrySet())
            setField(b,edit.address(),edit.record(),replacement.getKey(),replacement.getValue());
    }
    private static void copyCommitted(R8WordBuilder b,Reg dst,Reg src,Reg size,boolean backward){
        Reg i=b.fresh();if(backward)b.move(i,size);else b.literal(i,0);
        Label loop=b.label("staged-copy"),done=b.label("staged-copy-done");
        b.mark(loop);
        if(backward){b.branchZero(i,done);b.move(i,sub(b,i,b.literal(1)));}
        else b.branchZero(ult(b,i,size),done);
        b.storeByte(add(b,dst,i),0,loadByte(b,add(b,src,i),0));
        if(!backward)b.move(i,add(b,i,b.literal(1)));b.jump(loop);b.mark(done);
    }
    /** Lookup exact declared bitmap backing before the staged typed-store commit; UNKNOWN bits are not inferred. */
    record BitmapPlan(Table initialized,Table known,Reg offset,Reg count){}
    static BitmapPlan bitmapPlan(R8WordBuilder b,Reg directory,Access access,Label fail){
        String map="InitMapRecord";
        Reg size=field(b,access.initMap(),map,"byte_size"),offset=access.offset(),count=access.size();
        atMost(b,count,checkedSubtract(b,size,offset,fail),fail);
        Reg bitBytes=add(b,binary(b,"LSHR",size,b.literal(3)),not(b,eq(b,and(b,size,b.literal(7)),b.literal(0))));
        Table initialized=slice(b,directory,field(b,access.initMap(),map,"initialized_bits"),"INIT_BITMAP",fail);
        equal(b,initialized.used(),bitBytes,fail);
        // The knownness map, where present, is an exact protected slice. For a known map no separate backing is needed.
        Reg knownId=field(b,access.initMap(),map,"known_bits");
        Label allKnown=b.label("bitmap-all-known"),ready=b.label("bitmap-known-ready");
        Reg base=b.fresh(),used=b.fresh(),extent=b.fresh(),capacity=b.fresh(),descriptor=b.fresh();
        b.branchZero(knownId,allKnown);
        Table known=slice(b,directory,knownId,"INIT_BITMAP",fail);equal(b,known.used(),bitBytes,fail);
        b.move(base,known.base());b.move(used,known.used());b.move(extent,known.extent());b.move(capacity,known.capacity());b.move(descriptor,known.descriptor());b.jump(ready);
        b.mark(allKnown);expectedField(b,access.initMap(),map,"evidence",R8NativeSidecars.enumCode("ENUM_INIT_EVIDENCE","KNOWN"),fail);
        for(Reg r:List.of(base,used,extent,capacity,descriptor))b.literal(r,0);
        b.mark(ready);return new BitmapPlan(initialized,new Table(descriptor,base,used,capacity,extent,"INIT_BITMAP",1),offset,count);
    }
    /** A staged store sets both initialized and knownness bytes after actual complete write. */
    static void markBytes(R8WordBuilder b,BitmapPlan plan,boolean initialized){
        Reg i=b.fresh();b.literal(i,0);
        Label loop=b.label("bitmap-commit"),skip=b.label("bitmap-known-absent"),done=b.label("bitmap-commit-done");
        b.mark(loop);b.branchZero(ult(b,i,plan.count()),done);
        Reg index=add(b,plan.offset(),i),byteOffset=binary(b,"LSHR",index,b.literal(3)),shift=and(b,index,b.literal(7));
        Reg mask=binary(b,"SHL",b.literal(1),shift),address=add(b,plan.initialized().base(),byteOffset),previous=loadByte(b,address,0);
        Reg value=initialized?binary(b,"OR",previous,mask):and(b,previous,binary(b,"XOR",mask,b.literal(0xff)));
        b.storeByte(address,0,value);
        b.branchZero(plan.known().base(),skip);Reg knownAddress=add(b,plan.known().base(),byteOffset);
        b.storeByte(knownAddress,0,binary(b,"OR",loadByte(b,knownAddress,0),mask));
        b.mark(skip);b.move(i,add(b,i,b.literal(1)));b.jump(loop);b.mark(done);
    }
    record RawCopy(Access source,Access destination,BitmapPlan sourceMap,BitmapPlan destinationMap,Reg reverse){}
    static RawCopy prepareRawCopy(R8WordBuilder b,Reg directory,AccessPlan source,AccessPlan destination,boolean overlapAllowed,Label overlapFailure,Label invalid){
        Access src=source.access(),dst=destination.access();equal(b,src.size(),dst.size(),invalid);
        Reg srcEnd=checkedAdd(b,src.address(),src.size(),invalid),dstEnd=checkedAdd(b,dst.address(),dst.size(),invalid);
        Reg overlaps=and(b,not(b,eq(b,src.size(),b.literal(0))),and(b,ult(b,src.address(),dstEnd),ult(b,dst.address(),srcEnd)));
        Reg sameAllocation=and(b,eq(b,source.reference().allocationId(),destination.reference().allocationId()),eq(b,source.reference().generation(),destination.reference().generation()));
        require(b,binary(b,"OR",not(b,overlaps),sameAllocation),invalid);
        if(!overlapAllowed)constant(b,overlaps,0,overlapFailure);
        BitmapPlan sourceMap=bitmapPlan(b,directory,src,invalid),destinationMap=bitmapPlan(b,directory,dst,invalid);
        // An unknown initialization bit cannot be converted to a normal result by a raw copy. Known uninitialized bytes remain uninitialized.
        Reg i=b.fresh();b.literal(i,0);Label scan=b.label("raw-copy-knownness"),done=b.label("raw-copy-knownness-ready");
        b.branchZero(sourceMap.known().base(),done);b.mark(scan);b.branchZero(ult(b,i,sourceMap.count()),done);
        nonzero(b,bitmapBit(b,sourceMap.known().base(),add(b,sourceMap.offset(),i)),invalid);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);
        return new RawCopy(src,dst,sourceMap,destinationMap,and(b,overlaps,ult(b,src.address(),dst.address())));
    }
    private static Reg bitmapBit(R8WordBuilder b,Reg base,Reg index){
        Reg offset=binary(b,"LSHR",index,b.literal(3)),mask=binary(b,"SHL",b.literal(1),and(b,index,b.literal(7)));
        return not(b,eq(b,and(b,loadByte(b,add(b,base,offset),0),mask),b.literal(0)));
    }
    private static void bitmapSet(R8WordBuilder b,Reg base,Reg index,Reg initialized){
        Reg offset=binary(b,"LSHR",index,b.literal(3)),mask=binary(b,"SHL",b.literal(1),and(b,index,b.literal(7))),address=add(b,base,offset),old=loadByte(b,address,0);
        Reg clear=and(b,old,binary(b,"XOR",mask,b.literal(0xff))),bit=binary(b,"MULLO",mask,initialized);
        b.storeByte(address,0,binary(b,"OR",clear,bit));
    }
    /** Each old source byte and the corresponding old initialization bit are consumed before writing that destination index. */
    static void applyRawCopy(R8WordBuilder b,RawCopy copy){
        Label forward=b.label("raw-copy-forward"),done=b.label("raw-copy-done");b.branchZero(copy.reverse(),forward);
        rawCopyDirection(b,copy,true);b.jump(done);b.mark(forward);rawCopyDirection(b,copy,false);b.mark(done);
    }
    private static void rawCopyDirection(R8WordBuilder b,RawCopy copy,boolean backward){
        Reg i=b.fresh();if(backward)b.move(i,copy.source().size());else b.literal(i,0);
        Label loop=b.label("raw-copy-bytes-and-init"),skipKnown=b.label("raw-copy-known-all"),done=b.label("raw-copy-bytes-done");b.mark(loop);
        if(backward){b.branchZero(i,done);b.move(i,sub(b,i,b.literal(1)));}else b.branchZero(ult(b,i,copy.source().size()),done);
        Reg sourceIndex=add(b,copy.sourceMap().offset(),i),destinationIndex=add(b,copy.destinationMap().offset(),i);
        Reg bit=bitmapBit(b,copy.sourceMap().initialized().base(),sourceIndex),value=loadByte(b,add(b,copy.source().address(),i),0);
        b.storeByte(add(b,copy.destination().address(),i),0,value);bitmapSet(b,copy.destinationMap().initialized().base(),destinationIndex,bit);
        b.branchZero(copy.destinationMap().known().base(),skipKnown);bitmapSet(b,copy.destinationMap().known().base(),destinationIndex,b.literal(1));b.mark(skipKnown);
        if(!backward)b.move(i,add(b,i,b.literal(1)));b.jump(loop);b.mark(done);
    }
    static void applyRawFill(R8WordBuilder b,Access destination,BitmapPlan bitmap,Reg pattern){
        Reg i=b.fresh();b.literal(i,0);Label loop=b.label("raw-fill"),done=b.label("raw-fill-done");b.mark(loop);
        b.branchZero(ult(b,i,destination.size()),done);b.storeByte(add(b,destination.address(),i),0,pattern);b.move(i,add(b,i,b.literal(1)));b.jump(loop);b.mark(done);
        markBytes(b,bitmap,true);
    }
    static void applyRawStore(R8WordBuilder b,Access destination,BitmapPlan bitmap,Reg source){
        copyCommitted(b,destination.address(),source,destination.size(),false);markBytes(b,bitmap,true);
    }
    /** Every newly inserted row is a complete typed protected record. Keys are the frozen per-table tuple. */
    record NewRecord(String kind,Map<String,Reg> fields){
        NewRecord{
            Objects.requireNonNull(kind);fields=Map.copyOf(fields);
            if(!fields.keySet().equals(R8NativeSidecars.geometry(kind).fields().stream().map(R8NativeSidecars.Field::name).collect(java.util.stream.Collectors.toSet())))
                throw invalid("Incomplete native staged metadata record "+kind);
        }
    }
    private record Insertion(NewRecord record,Reg index,Reg destination,Reg moveDestination,Reg moveBytes){}
    static final class PreparedInsertion {
        private final Table table;private final List<Insertion> insertions;private final Reg finalUsed;private boolean used;
        private PreparedInsertion(Table table,List<Insertion> insertions,Reg finalUsed){this.table=table;this.insertions=List.copyOf(insertions);this.finalUsed=finalUsed;}
    }
    private static Reg less(R8WordBuilder b,List<Reg> a,List<Reg> c){
        Reg less=b.literal(0),same=b.literal(1);
        for(int i=0;i<a.size();i++){less=binary(b,"OR",less,and(b,same,ult(b,a.get(i),c.get(i))));same=and(b,same,eq(b,a.get(i),c.get(i)));}
        return less;
    }
    private static Reg same(R8WordBuilder b,List<Reg> a,List<Reg> c){
        Reg equal=b.literal(1);for(int i=0;i<a.size();i++)equal=and(b,equal,eq(b,a.get(i),c.get(i)));return equal;
    }
    /** Capacity is the actual preallocated, charged table capacity; no metadata growth is inferred. */
    static PreparedInsertion prepareInsertion(R8WordBuilder b,Table table,List<String> keyFields,List<NewRecord> sorted,Label fail){
        if(sorted.isEmpty()||keyFields.isEmpty())throw invalid("Exact nonempty native table insertion required");
        Reg finalUsed=checkedAdd(b,table.used(),b.literal(sorted.size()),fail);atMost(b,finalUsed,table.capacity(),fail);
        List<List<Reg>> keys=new ArrayList<>();
        for(NewRecord value:sorted){
            if(!value.kind().equals(table.kind()))throw invalid("Native insertion record/table differs");
            List<Reg> key=keyFields.stream().map(value.fields()::get).toList();
            if(key.stream().anyMatch(Objects::isNull))throw invalid("Unknown protected insertion key");
            if(!keys.isEmpty())require(b,less(b,keys.get(keys.size()-1),key),fail);keys.add(key);
        }
        List<Insertion> result=new ArrayList<>();
        // Largest first; subsequent, smaller keys keep their original insertion indices.
        for(int k=sorted.size()-1;k>=0;k--){
            List<Reg> key=keys.get(k);Reg index=b.fresh();b.literal(index,0);
            Label scan=b.label("metadata-insert-scan"),advance=b.label("metadata-insert-next"),found=b.label("metadata-insert-found");
            b.mark(scan);b.branchZero(ult(b,index,table.used()),found);
            Reg existing=row(b,table,index,fail);List<Reg> existingKey=keyFields.stream().map(field->field(b,existing,table.kind(),field)).toList();
            constant(b,same(b,existingKey,key),0,fail);b.branchZero(less(b,existingKey,key),found);
            b.jump(advance);b.mark(advance);b.move(index,add(b,index,b.literal(1)));b.jump(scan);b.mark(found);
            Reg used=add(b,table.used(),b.literal(sorted.size()-1-k));
            Reg bytes=checkedMultiply(b,checkedSubtract(b,used,index,fail),table.stride(),fail);
            Reg offset=checkedMultiply(b,index,table.stride(),fail),destination=checkedAdd(b,table.base(),offset,fail);
            Reg move=checkedAdd(b,destination,b.literal(table.stride()),fail);
            atMost(b,bytes,checkedSubtract(b,table.extent(),checkedAdd(b,offset,b.literal(table.stride()),fail),fail),fail);
            result.add(new Insertion(sorted.get(k),index,destination,move,bytes));
        }
        return new PreparedInsertion(table,result,finalUsed);
    }
    static void applyInsertion(R8WordBuilder b,PreparedInsertion prepared){
        if(prepared.used)throw invalid("Actual metadata insertion already emitted");prepared.used=true;
        for(Insertion item:prepared.insertions){
            copyCommitted(b,item.moveDestination(),item.destination(),item.moveBytes(),true);
            for(R8NativeSidecars.Field field:R8NativeSidecars.geometry(item.record().kind()).fields())
                setField(b,item.destination(),item.record().kind(),field.name(),item.record().fields().get(field.name()));
        }
        setField(b,prepared.table.descriptor(),"TableDescriptor","used_count",prepared.finalUsed);
    }
}
