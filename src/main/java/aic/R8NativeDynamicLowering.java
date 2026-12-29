package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeManagedLowering.Environment;
import aic.R8NativeManagedLowering.Piece;
import aic.R8NativeManagedLowering.ValueShape;
import aic.R8TypedCore.*;
import java.util.HashSet;
import java.util.ArrayList;
import java.util.List;
import static aic.R8NativeGuardLowering.*;

/** Protected dynamic-array allocation and exact element access for representation-only copyable elements. */
final class R8NativeDynamicLowering {
    record View(Reg descriptor,Reg payload,Reg allocation,Reg allocationId,Reg generation,
                Reg base,Reg length,Reg capacity,Reg initMap,Reg ownerBinding,Reg borrowed,Reg loanAccess){}
    private R8NativeDynamicLowering(){}
    static boolean supports(Graph graph,Node node,List<Type> operands){
        Type array=switch(node.opId()){
            case "dynamic_array.new"->node.resultType();
            case "dynamic_array.get","dynamic_array.set","dynamic_array.pop","dynamic_array.push","dynamic_array.resize","dynamic_array.borrow_element"->operands.isEmpty()?null:operands.get(0);
            default->null;
        };
        if(array==null||array.kind()!=TypeKind.DYNAMIC_ARRAY)return false;
        Type element=graph.types().get(array.elementTypeId());
        if(R8NativeManagedLowering.supportsProtectedLeaf(element))
            return !node.opId().equals("dynamic_array.get")||element.copyable();
        if(R8NativeAggregateDynamic.supports(graph,element))
            return !node.opId().equals("dynamic_array.get")||element.copyable();
        return element.copyable()&&R8NativeManagedLowering.bitOnly(graph,element,new HashSet<>());
    }
    /** Actual descriptor, owner, generation, fixed private payload and exact element geometry. Directory gate held. */
    static View view(R8WordBuilder b,ValueShape value,Environment e,Reg directory,Label fail){
        String h="DescriptorHeader",p="DynamicArrayPayload",a="AllocationHeader";
        Reg id=value.word(0,64),desc=valueDescriptor(b,directory,id,"dynamic_array",e.index(b,value.type()),fail);
        equal(b,field(b,desc,h,"owner_actor_id"),e.actor(),fail);equal(b,field(b,desc,h,"scope_id"),e.scope(),fail);
        Reg payload=fixedPayload(b,directory,desc,"DYNAMIC_ARRAY_PAYLOAD",fail);
        Reg length=field(b,payload,p,"length"),capacity=field(b,payload,p,"capacity"),ownerBinding=field(b,payload,p,"owner_lease");
        equal(b,length,value.word(8,64),fail);equal(b,capacity,value.word(16,64),fail);atMost(b,length,capacity,fail);
        Reg allocationId=field(b,payload,p,"allocation_id"),generation=field(b,payload,p,"generation");
        Reg backing=lookup(b,table(b,directory,a,fail),allocationId,fail);
        expectedField(b,backing,a,"state",R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","LIVE"),fail);
        expectedField(b,backing,a,"kind",R8NativeSidecars.enumCode("ENUM_ALLOCATION_KIND","HEAP"),fail);
        equal(b,field(b,backing,a,"generation"),generation,fail);
        Reg borrowed=not(b,eq(b,field(b,backing,a,"scope_id"),e.scope())),loanAccess=b.fresh();
        String ownerKind="OwnerScopeRecord";Table scopes=table(b,directory,ownerKind,fail);Reg backingOwner=lookup(b,scopes,field(b,backing,a,"scope_id"),fail),holder=lookup(b,scopes,e.scope(),fail);
        equal(b,field(b,backingOwner,ownerKind,"actor_id"),field(b,backing,a,"owner_actor_id"),fail);equal(b,field(b,backingOwner,ownerKind,"lifetime_id"),field(b,backing,a,"lifetime_id"),fail);
        equal(b,field(b,holder,ownerKind,"actor_id"),e.actor(),fail);nonzero(b,field(b,holder,ownerKind,"lifetime_id"),fail);
        b.literal(loanAccess,R8NativeSidecars.enumCode("ENUM_LEASE_ACCESS","WRITE"));
        expectedField(b,backing,a,"rights_mask",3,fail);
        expectedField(b,backing,a,"shared_mode",R8NativeSidecars.enumCode("ENUM_SHARED_MODE","EXCLUSIVE"),fail);
        long stride=e.layouts().get(value.type().elementTypeId()).stride().longValueExact(),alignment=e.layouts().get(value.type().elementTypeId()).alignment().longValueExact();
        Reg bytes=checkedMultiply(b,capacity,stride,fail);equal(b,field(b,backing,a,"size_bytes"),bytes,fail);
        atMost(b,b.literal(alignment),field(b,backing,a,"alignment_bytes"),fail);
        Reg base=field(b,backing,a,"physical_base");pointer(b,base,alignment,fail);checkedAdd(b,base,bytes,fail);
        Reg init=lookup(b,table(b,directory,"InitMapRecord",fail),field(b,backing,a,"init_bitmap_ref"),fail);
        equal(b,field(b,init,"InitMapRecord","byte_size"),bytes,fail);
        Label lease=b.label("array-owner-lease-binding"),ready=b.label("array-owner-ready");
        b.branchZero(eq(b,ownerBinding,id),lease);constant(b,borrowed,0,fail);equal(b,field(b,backing,a,"owner_actor_id"),e.actor(),fail);b.jump(ready);
        // An actual whole backing lease may be a current owner lease or a scoped private-frame loan.
        b.mark(lease);Table leases=table(b,directory,"LeaseRecord",fail);Reg row=lookup(b,leases,ownerBinding,fail);
        equal(b,field(b,row,"LeaseRecord","allocation_id"),allocationId,fail);
        equal(b,field(b,row,"LeaseRecord","generation"),generation,fail);
        equal(b,field(b,row,"LeaseRecord","holder_scope"),e.scope(),fail);
        expectedField(b,row,"LeaseRecord","state",R8NativeSidecars.enumCode("ENUM_LEASE_STATE","ACTIVE"),fail);
        constant(b,field(b,row,"LeaseRecord","shared_scope"),0,fail);constant(b,field(b,row,"LeaseRecord","lower"),0,fail);
        equal(b,field(b,row,"LeaseRecord","upper"),bytes,fail);b.move(loanAccess,field(b,row,"LeaseRecord","access"));
        Label scopedLoan=b.label("array-scoped-lease"),chain=b.label("array-loan-parent-check"),chainDone=b.label("array-loan-parent-ready");
        b.branchZero(not(b,borrowed),scopedLoan);
        equal(b,field(b,backing,a,"owner_actor_id"),e.actor(),fail);constant(b,loanAccess,R8NativeSidecars.enumCode("ENUM_LEASE_ACCESS","WRITE"),fail);constant(b,field(b,row,"LeaseRecord","parent_lease"),0,fail);b.jump(ready);
        b.mark(scopedLoan);
        expectedField(b,holder,ownerKind,"scope_kind",R8NativeSidecars.enumCode("ENUM_SCOPE_KIND","FUNCTION_FRAME"),fail);
        require(b,binary(b,"OR",eq(b,loanAccess,b.literal(R8NativeSidecars.enumCode("ENUM_LEASE_ACCESS","READ"))),eq(b,loanAccess,b.literal(R8NativeSidecars.enumCode("ENUM_LEASE_ACCESS","WRITE")))),fail);
        Reg parent=b.fresh(),visited=b.fresh();b.move(parent,field(b,row,"LeaseRecord","parent_lease"));b.literal(visited,0);
        b.mark(chain);b.branchZero(parent,chainDone);require(b,ult(b,visited,leases.used()),fail);Reg ancestor=lookup(b,leases,parent,fail);
        equal(b,field(b,ancestor,"LeaseRecord","allocation_id"),allocationId,fail);equal(b,field(b,ancestor,"LeaseRecord","generation"),generation,fail);
        expectedField(b,ancestor,"LeaseRecord","state",R8NativeSidecars.enumCode("ENUM_LEASE_STATE","ACTIVE"),fail);
        constant(b,field(b,ancestor,"LeaseRecord","lower"),0,fail);equal(b,field(b,ancestor,"LeaseRecord","upper"),bytes,fail);
        b.move(parent,field(b,ancestor,"LeaseRecord","parent_lease"));b.move(visited,add(b,visited,b.literal(1)));b.jump(chain);
        b.mark(chainDone);b.mark(ready);
        return new View(desc,payload,backing,allocationId,generation,base,length,capacity,init,ownerBinding,borrowed,loanAccess);
    }
    static void requireOwner(R8WordBuilder b,View view,Label denied){constant(b,view.borrowed(),0,denied);}
    static Reg ancestor(R8WordBuilder b,View view,Reg directory,Table leases,Reg wanted,Label invalid){
        Reg result=b.fresh(),parent=b.fresh(),visited=b.fresh();b.literal(result,0);b.literal(parent,0);b.literal(visited,0);
        Label loop=b.label("array-lease-ancestor"),found=b.label("array-lease-ancestor-found"),done=b.label("array-lease-ancestor-done");
        b.branchZero(not(b,eq(b,view.ownerBinding(),field(b,view.descriptor(),"DescriptorHeader","descriptor_id"))),done);
        b.move(parent,view.ownerBinding());b.mark(loop);b.branchZero(parent,done);b.branchZero(not(b,eq(b,parent,wanted)),found);
        require(b,ult(b,visited,leases.used()),invalid);Reg lease=lookup(b,leases,parent,invalid);
        equal(b,field(b,lease,"LeaseRecord","allocation_id"),view.allocationId(),invalid);equal(b,field(b,lease,"LeaseRecord","generation"),view.generation(),invalid);
        expectedField(b,lease,"LeaseRecord","state",R8NativeSidecars.enumCode("ENUM_LEASE_STATE","ACTIVE"),invalid);
        b.move(parent,field(b,lease,"LeaseRecord","parent_lease"));b.move(visited,add(b,visited,b.literal(1)));b.jump(loop);
        b.mark(found);b.literal(result,1);b.mark(done);return result;
    }
    /** A live whole dynamic-array loan owns every currently valid logical index, including stride zero. */
    static Reg wholeLease(R8WordBuilder b,View view,Reg directory,Reg lease,Label invalid){
        Table descriptors=table(b,directory,"DescriptorHeader",invalid);Reg index=b.fresh(),found=b.fresh();b.literal(index,0);b.literal(found,0);
        Label loop=b.label("array-whole-loan-lookup"),next=b.label("array-whole-loan-next"),done=b.label("array-whole-loan-lookup-done");
        b.mark(loop);b.branchZero(ult(b,index,descriptors.used()),done);Reg actual=row(b,descriptors,index,invalid);
        b.branchZero(and(b,eq(b,field(b,actual,"DescriptorHeader","value_kind"),b.literal(R8NativeSidecars.enumCode("TYPE_KIND_CODE","dynamic_array"))),
                eq(b,field(b,actual,"DescriptorHeader","state"),b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","LIVE")))),next);
        Reg payload=fixedPayload(b,directory,actual,"DYNAMIC_ARRAY_PAYLOAD",invalid);
        b.branchZero(eq(b,field(b,payload,"DynamicArrayPayload","owner_lease"),lease),next);
        equal(b,field(b,payload,"DynamicArrayPayload","allocation_id"),view.allocationId(),invalid);
        equal(b,field(b,payload,"DynamicArrayPayload","generation"),view.generation(),invalid);
        equal(b,field(b,payload,"DynamicArrayPayload","length"),view.length(),invalid);equal(b,field(b,payload,"DynamicArrayPayload","capacity"),view.capacity(),invalid);
        constant(b,found,0,invalid);b.literal(found,1);
        b.mark(next);b.move(index,add(b,index,b.literal(1)));b.jump(loop);b.mark(done);return found;
    }
    /** Compare live leases before a direct read/write. Read only tolerates an overlapping READ lease. */
    static void leaseAccess(R8WordBuilder b,View view,Reg directory,Reg lo,Reg size,boolean write,Label conflict,Label invalid){
        if(write)constant(b,view.loanAccess(),R8NativeSidecars.enumCode("ENUM_LEASE_ACCESS","WRITE"),conflict);
        String k="LeaseRecord";Table ids=slice(b,directory,field(b,view.allocation(),"AllocationHeader","lease_table_ref"),"ID_WORD",invalid);
        Table leases=table(b,directory,k,invalid);Reg i=b.fresh();b.literal(i,0);Reg hi=checkedAdd(b,lo,size,invalid);
        Label loop=b.label("array-lease-scan"),next=b.label("array-lease-next"),done=b.label("array-lease-clear");
        b.mark(loop);b.branchZero(ult(b,i,ids.used()),done);Reg id=loadWord(b,row(b,ids,i,invalid),0);
        Reg record=lookup(b,leases,id,invalid);equal(b,field(b,record,k,"allocation_id"),view.allocationId(),invalid);
        equal(b,field(b,record,k,"generation"),view.generation(),invalid);
        b.branchZero(not(b,eq(b,id,view.ownerBinding())),next);
        Reg state=field(b,record,k,"state"),lower=field(b,record,k,"lower"),upper=field(b,record,k,"upper");
        atMost(b,lower,upper,invalid);atMost(b,upper,field(b,view.allocation(),"AllocationHeader","size_bytes"),invalid);
        Reg overlap=and(b,ult(b,lower,hi),and(b,ult(b,lo,upper),and(b,ult(b,lo,hi),ult(b,lower,upper))));
        b.branchZero(overlap,next);
        b.branchZero(not(b,eq(b,state,b.literal(R8NativeSidecars.enumCode("ENUM_LEASE_STATE","RELEASED")))),next);
        expectedField(b,record,k,"state",R8NativeSidecars.enumCode("ENUM_LEASE_STATE","ACTIVE"),invalid);
        b.branchZero(not(b,ancestor(b,view,directory,leases,id,invalid)),next);
        if(write)b.jump(conflict);else expectedField(b,record,k,"access",R8NativeSidecars.enumCode("ENUM_LEASE_ACCESS","READ"),conflict);
        b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(loop);b.mark(done);
    }
    /** A zero-stride element still has a distinct logical INDEX. Physical empty intervals cannot prove absence of a conflicting lease. */
    static void leaseAccess(R8WordBuilder b,View view,Reg directory,Reg lo,Reg size,Reg from,Reg to,long stride,boolean write,Label conflict,Label invalid){
        leaseAccess(b,view,directory,lo,size,write,conflict,invalid);if(stride!=0)return;
        String l="LeaseRecord",v="LogicalViewRecord";Table ids=slice(b,directory,field(b,view.allocation(),"AllocationHeader","lease_table_ref"),"ID_WORD",invalid),
                leases=table(b,directory,l,invalid),views=table(b,directory,v,invalid);
        Reg i=b.fresh();b.literal(i,0);Label scan=b.label("array-zero-stride-leases"),next=b.label("array-zero-stride-lease-next"),done=b.label("array-zero-stride-leases-clear");
        b.branchZero(ult(b,from,to),done);b.mark(scan);b.branchZero(ult(b,i,ids.used()),done);
        Reg id=loadWord(b,row(b,ids,i,invalid),0),lease=lookup(b,leases,id,invalid);
        equal(b,field(b,lease,l,"allocation_id"),view.allocationId(),invalid);equal(b,field(b,lease,l,"generation"),view.generation(),invalid);
        b.branchZero(not(b,eq(b,id,view.ownerBinding())),next);Reg state=field(b,lease,l,"state");
        b.branchZero(not(b,eq(b,state,b.literal(R8NativeSidecars.enumCode("ENUM_LEASE_STATE","RELEASED")))),next);
        expectedField(b,lease,l,"state",R8NativeSidecars.enumCode("ENUM_LEASE_STATE","ACTIVE"),invalid);
        b.branchZero(not(b,ancestor(b,view,directory,leases,id,invalid)),next);
        Label individual=b.label("array-zero-stride-element-lease");
        b.branchZero(wholeLease(b,view,directory,id,invalid),individual);
        if(write)b.jump(conflict);else expectedField(b,lease,l,"access",R8NativeSidecars.enumCode("ENUM_LEASE_ACCESS","READ"),conflict);
        b.jump(next);b.mark(individual);
        Reg j=b.fresh(),found=b.fresh(),index=b.fresh();b.literal(j,0);b.literal(found,0);b.literal(index,0);
        Label viewScan=b.label("array-zero-stride-logical-view"),viewNext=b.label("array-zero-stride-other-view"),viewDone=b.label("array-zero-stride-view-ready");
        b.mark(viewScan);b.branchZero(ult(b,j,views.used()),viewDone);Reg candidate=row(b,views,j,invalid);
        b.branchZero(and(b,eq(b,field(b,candidate,v,"owner_or_lease_id"),id),
                eq(b,field(b,candidate,v,"owner_kind"),b.literal(R8NativeSidecars.enumCode("ENUM_OWNER_KIND","LEASE")))),viewNext);
        equal(b,field(b,candidate,v,"allocation_id"),view.allocationId(),invalid);equal(b,field(b,candidate,v,"generation"),view.generation(),invalid);
        constant(b,field(b,candidate,v,"stride_bytes"),0,invalid);constant(b,found,0,invalid);b.literal(found,1);
        b.move(index,field(b,candidate,v,"index"));require(b,ult(b,index,field(b,candidate,v,"count")),invalid);
        b.mark(viewNext);b.move(j,add(b,j,b.literal(1)));b.jump(viewScan);b.mark(viewDone);nonzero(b,found,conflict);
        b.branchZero(and(b,not(b,ult(b,index,from)),ult(b,index,to)),next);
        if(write)b.jump(conflict);else expectedField(b,lease,l,"access",R8NativeSidecars.enumCode("ENUM_LEASE_ACCESS","READ"),conflict);
        b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);
    }
    static void writeElement(R8WordBuilder b,Reg address,ValueShape value){
        for(Piece piece:value.pieces()){
            if((piece.bitWidth()%8)!=0||(piece.bitOffset()%8)!=0)throw invalid("Exact byte-addressed dynamic element piece required");
            for(int i=0;i<piece.bitWidth()/8;i++){
                Reg part=i==0?piece.register():binary(b,"LSHR",piece.register(),b.literal(i*8));
                b.storeByte(address,piece.bitOffset()/8+i,part);
            }
        }
    }
    private static Type leaf(Graph graph,Type type,List<R8LegalIR.PathStep> path){
        for(R8LegalIR.PathStep step:path){
            if(type.kind()==TypeKind.ARRAY||type.kind()==TypeKind.VECTOR)type=graph.types().get(type.elementTypeId());
            else if(type.kind()==TypeKind.RECORD||type.kind()==TypeKind.TUPLE){
                String id=step.id();Component component=type.components().stream().filter(c->c.id().equals(id)).findFirst()
                        .orElseThrow(()->invalid("Exact dynamic element leaf path absent"));
                type=graph.types().get(component.typeId());
            }else throw invalid("Unexpected path inside plain dynamic element representation");
        }
        return type;
    }
    static void readElement(R8WordBuilder b,Reg address,ValueShape result,Graph graph,Label invalid){
        for(Piece piece:result.pieces()){
            if((piece.bitWidth()%8)!=0||(piece.bitOffset()%8)!=0)throw invalid("Exact byte-addressed dynamic element piece required");
            Reg word=b.literal(0);
            for(int i=0;i<piece.bitWidth()/8;i++){
                Reg value=loadByte(b,address,piece.bitOffset()/8+i);if(i!=0)value=binary(b,"SHL",value,b.literal(i*8));
                word=binary(b,"OR",word,value);
            }
            if(leaf(graph,result.type(),piece.path()).kind()==TypeKind.BOOL)atMost(b,word,b.literal(1),invalid);
            b.move(piece.register(),word);
        }
    }
    static ValueShape tupleComponent(Environment e,ValueShape whole,String position){
        Type component=e.graph().types().get(whole.type().components().stream().filter(c->c.id().equals(position))
                .findFirst().orElseThrow(()->invalid("Exact dynamic pop tuple position absent")).typeId());
        long bitOffset=e.layouts().get(whole.type().id()).slots().stream().filter(slot->slot.id().equals(position))
                .findFirst().orElseThrow(()->invalid("Exact dynamic pop tuple layout absent")).offset().longValueExact()*8;
        List<Piece> pieces=new ArrayList<>();
        for(Piece p:whole.pieces())if(!p.path().isEmpty()&&p.path().get(0).kind().equals("TUPLE_POSITION")&&p.path().get(0).id().equals(position))
            pieces.add(new Piece(p.register(),Math.subtractExact(p.bitOffset(),bitOffset),p.bitWidth(),p.path().subList(1,p.path().size())));
        return new ValueShape(component,pieces);
    }
    private static void zeroElement(R8WordBuilder b,Reg address,long stride){
        Reg i=b.fresh();b.literal(i,0);Label loop=b.label("array-canonical-padding"),done=b.label("array-canonical-padding-done");
        b.mark(loop);b.branchZero(ult(b,i,b.literal(stride)),done);b.storeByte(add(b,address,i),0,b.literal(0));
        b.move(i,add(b,i,b.literal(1)));b.jump(loop);b.mark(done);
    }
    static void fillElements(R8WordBuilder b,Reg base,Reg from,Reg to,long stride,ValueShape fill){
        if(stride==0)return; // Pure zero-sized element has no physical pieces.
        Reg i=b.fresh();b.move(i,from);Label loop=b.label("array-fill-elements"),done=b.label("array-fill-elements-done");
        b.mark(loop);b.branchZero(ult(b,i,to),done);
        Reg address=add(b,base,binary(b,"MULLO",i,b.literal(stride)));
        zeroElement(b,address,stride);writeElement(b,address,fill);b.move(i,add(b,i,b.literal(1)));b.jump(loop);b.mark(done);
    }
    /** Copy exact logical pieces between already validated disjoint physical extents. Padding remains canonical zero. */
    static void copyElements(R8WordBuilder b,Reg source,Reg destination,Reg count,long stride,ValueShape shape,Graph graph,Label invalid){
        if(stride==0)return;
        Reg i=b.fresh();b.literal(i,0);Label loop=b.label("array-copy-elements"),done=b.label("array-copy-elements-done");
        b.mark(loop);b.branchZero(ult(b,i,count),done);
        Reg offset=binary(b,"MULLO",i,b.literal(stride)),src=add(b,source,offset),dst=add(b,destination,offset);
        for(Piece piece:shape.pieces()){
            if((piece.bitWidth()%8)!=0||(piece.bitOffset()%8)!=0)throw invalid("Exact byte-addressed dynamic element piece required");
            boolean bool=leaf(graph,shape.type(),piece.path()).kind()==TypeKind.BOOL;
            for(int octet=0;octet<piece.bitWidth()/8;octet++){
                long at=piece.bitOffset()/8+octet;Reg value=loadByte(b,src,at);
                if(bool)atMost(b,value,b.literal(1),invalid);b.storeByte(dst,at,value);
            }
        }
        b.move(i,add(b,i,b.literal(1)));b.jump(loop);b.mark(done);
    }
    /** Exact cell updates are selected by logical index, including zero-sized values with no physical interval. */
    private static void cells(R8WordBuilder b,Reg directory,View view,Reg from,Reg to,Reg lo,Reg hi,
                              boolean publish,boolean initialized,Label invalid){
        String k="TypedCellRecord";Table ids=slice(b,directory,field(b,view.allocation(),"AllocationHeader","cell_table_ref"),"ID_WORD",invalid);
        Table cells=table(b,directory,k,invalid),types=table(b,directory,"TypeLayoutRecord",invalid);
        Reg cursor=b.fresh();b.literal(cursor,0);
        Label scan=b.label("array-cell-scan"),next=b.label("array-cell-next"),done=b.label("array-cells-ready");
        b.branchZero(ult(b,from,to),done);
        b.mark(scan);b.branchZero(ult(b,cursor,ids.used()),done);Reg cell=lookup(b,cells,loadWord(b,row(b,ids,cursor,invalid),0),invalid);
        equal(b,field(b,cell,k,"allocation_id"),view.allocationId(),invalid);equal(b,field(b,cell,k,"generation"),view.generation(),invalid);
        Reg lower=field(b,cell,k,"lower"),upper=field(b,cell,k,"upper");
        atMost(b,lower,upper,invalid);atMost(b,upper,field(b,view.allocation(),"AllocationHeader","size_bytes"),invalid);
        Table path=slice(b,directory,field(b,cell,k,"path_slice"),"PATH_STEP",invalid);
        nonzero(b,path.used(),invalid);Reg first=row(b,path,b.literal(0),invalid);
        expectedField(b,first,"PathStepRecord","step_kind",R8NativeSidecars.enumCode("ENUM_PATH_KIND","INDEX"),invalid);
        Reg index=field(b,first,"PathStepRecord","value_lo");
        b.branchZero(and(b,not(b,ult(b,index,from)),ult(b,index,to)),next);
        atMost(b,lo,lower,invalid);atMost(b,upper,hi,invalid);
        Reg type=lookup(b,types,field(b,cell,k,"type_index"),invalid);
        constant(b,and(b,field(b,type,"TypeLayoutRecord","lifecycle_flags"),b.literal(128)),0,invalid);
        constant(b,field(b,cell,k,"descriptor_id"),0,invalid);constant(b,field(b,cell,k,"owner_scope"),0,invalid);
        constant(b,field(b,cell,k,"active_member"),0,invalid);constant(b,field(b,cell,k,"tag_present"),0,invalid);
        constant(b,eq(b,field(b,cell,k,"value_state"),b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","UNKNOWN"))),0,invalid);
        if(publish){
            setField(b,cell,k,"value_state",b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE",initialized?"VALID":"UNINITIALIZED")));
            setField(b,cell,k,"initialized",b.literal(R8NativeSidecars.enumCode("ENUM_INIT_STATE",initialized?"INITIALIZED":"UNINITIALIZED")));
        }
        b.mark(next);b.move(cursor,add(b,cursor,b.literal(1)));b.jump(scan);b.mark(done);
    }
    record OwnerTransition(Reg original,Reg successor,Reg oldAllocation,Reg oldGeneration,Reg newAllocation,
                           Reg newGeneration,Reg oldLength,Reg newLength,Reg capacity){}
    /** Plain set/pop, atomically consuming the prior descriptor and publishing the same real buffer's new owner. */
    static OwnerTransition mutate(R8WordBuilder b,Node node,List<ValueShape> values,ValueShape result,
                                  Environment e,R8NativeArenaAllocator.Runtime runtime,Reg directory,Reg successor,
                                  R8NativeDynamicRace.Writer race,Label growth,Label range,Label conflict,Label invalid){
        ValueShape input=values.get(0);View view=view(b,input,e,directory,invalid);requireOwner(b,view,conflict);
        boolean pop=node.opId().equals("dynamic_array.pop");
        Reg index,newLength;
        if(pop){nonzero(b,view.length(),range);newLength=sub(b,view.length(),b.literal(1));index=newLength;}
        else{index=values.get(1).single();require(b,ult(b,index,view.length()),range);newLength=view.length();}
        long stride=e.layouts().get(input.type().elementTypeId()).stride().longValueExact();
        Reg lo=checkedMultiply(b,index,stride,invalid),length=b.literal(stride),hi=checkedAdd(b,lo,length,invalid);
        leaseAccess(b,view,directory,lo,length,index,checkedAdd(b,index,b.literal(1),invalid),stride,true,conflict,invalid);
        Reg address=checkedAdd(b,view.base(),lo,invalid);
        Access access=new Access(address,lo,length,view.allocation(),view.initMap());
        initialized(b,directory,access,invalid);
        var bitmap=R8NativeMemoryTransaction.bitmapPlan(b,directory,access,invalid);
        Reg after=checkedAdd(b,index,b.literal(1),invalid);
        cells(b,directory,view,index,after,lo,hi,false,!pop,invalid);
        var renewal=R8NativeArenaAllocator.prepareDynamicRenew(b,runtime,directory,view,newLength,successor,growth,conflict,invalid);
        ValueShape arrayResult=pop?tupleComponent(e,result,"array"):result;
        race.beforeInPlace(b,directory,successor,b.literal(0),growth,invalid);race.mutationStarted(b);
        if(pop)readElement(b,address,tupleComponent(e,result,"value"),e.graph(),invalid);
        else{zeroElement(b,address,stride);writeElement(b,address,values.get(2));}
        R8NativeMemoryTransaction.markBytes(b,bitmap,!pop);
        Label interrupted=b.label("array-publication-unknown"),complete=b.label("array-publication-complete");
        cells(b,directory,view,index,after,lo,hi,true,!pop,interrupted);
        R8NativeArenaAllocator.publishDynamicRenew(b,renewal);
        b.move(arrayResult.word(0,64),successor);b.move(arrayResult.word(8,64),newLength);b.move(arrayResult.word(16,64),view.capacity());
        b.jump(complete);
        b.mark(interrupted);
        setField(b,view.allocation(),"AllocationHeader","state",b.literal(R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","UNKNOWN")));
        setField(b,view.descriptor(),"DescriptorHeader","state",b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","UNKNOWN")));
        b.jump(invalid);b.mark(complete);
        return new OwnerTransition(renewal.original(),successor,view.allocationId(),view.generation(),view.allocationId(),view.generation(),view.length(),newLength,view.capacity());
    }
    record LengthPlan(View source,Reg newLength,ValueShape fill){}
    static LengthPlan lengthPlan(R8WordBuilder b,Node node,List<ValueShape> values,Environment e,Reg directory,
                                 Label overflow,Label badInput,Label invalid){
        View view=view(b,values.get(0),e,directory,invalid);
        if(node.opId().equals("dynamic_array.push"))
            return new LengthPlan(view,checkedAdd(b,view.length(),b.literal(1),overflow),values.get(1));
        Reg newLength=values.get(1).single();ValueShape fill=values.size()==3?values.get(2):null;
        constant(b,ult(b,view.length(),newLength),fill==null?0:1,badInput);
        return new LengthPlan(view,newLength,fill);
    }
    /** Push/resize within existing capacity, after all changes to logical extent, bitmap and cells are reserved. */
    static OwnerTransition renewLength(R8WordBuilder b,LengthPlan plan,ValueShape input,ValueShape output,Environment e,
                                       R8NativeArenaAllocator.Runtime runtime,Reg directory,Reg successor,
                                       R8NativeDynamicRace.Writer race,Label grow,Label conflict,Label invalid){
        View view=plan.source();Reg newLength=plan.newLength();boolean growing=plan.fill()!=null;
        Reg from=growing?view.length():newLength,to=growing?newLength:view.length();
        long stride=e.layouts().get(input.type().elementTypeId()).stride().longValueExact();
        Reg lo=checkedMultiply(b,from,stride,invalid),hi=checkedMultiply(b,to,stride,invalid),bytes=checkedSubtract(b,hi,lo,invalid);
        leaseAccess(b,view,directory,lo,bytes,from,to,stride,true,conflict,invalid);
        Reg address=checkedAdd(b,view.base(),lo,invalid);Access access=new Access(address,lo,bytes,view.allocation(),view.initMap());
        if(!growing)initialized(b,directory,access,invalid);
        var bitmap=R8NativeMemoryTransaction.bitmapPlan(b,directory,access,invalid);
        cells(b,directory,view,from,to,lo,hi,false,growing,invalid);
        var renewal=R8NativeArenaAllocator.prepareDynamicRenew(b,runtime,directory,view,newLength,successor,grow,conflict,invalid);
        race.beforeInPlace(b,directory,successor,b.literal(0),grow,invalid);race.mutationStarted(b);
        if(growing)fillElements(b,view.base(),from,to,stride,plan.fill());
        R8NativeMemoryTransaction.markBytes(b,bitmap,growing);
        Label unresolved=b.label("array-resize-publication-unknown"),complete=b.label("array-resize-publication-complete");
        cells(b,directory,view,from,to,lo,hi,true,growing,unresolved);
        R8NativeArenaAllocator.publishDynamicRenew(b,renewal);
        b.move(output.word(0,64),successor);b.move(output.word(8,64),newLength);b.move(output.word(16,64),view.capacity());b.jump(complete);
        b.mark(unresolved);setField(b,view.allocation(),"AllocationHeader","state",b.literal(R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","UNKNOWN")));
        setField(b,view.descriptor(),"DescriptorHeader","state",b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","UNKNOWN")));b.jump(invalid);b.mark(complete);
        return new OwnerTransition(renewal.original(),successor,view.allocationId(),view.generation(),view.allocationId(),view.generation(),view.length(),newLength,view.capacity());
    }
    static void get(R8WordBuilder b,ValueShape input,Reg index,ValueShape result,Environment e,Reg directory,Label range,Label conflict,Label invalid){
        View view=view(b,input,e,directory,invalid);require(b,ult(b,index,view.length()),range);
        long stride=e.layouts().get(result.type().id()).stride().longValueExact();
        Reg offset=checkedMultiply(b,index,stride,invalid),bytes=b.literal(stride);
        leaseAccess(b,view,directory,offset,bytes,index,checkedAdd(b,index,b.literal(1),invalid),stride,false,conflict,invalid);
        Reg address=checkedAdd(b,view.base(),offset,invalid);
        initialized(b,directory,new Access(address,offset,bytes,view.allocation(),view.initMap()),invalid);
        readElement(b,address,result,e.graph(),invalid);
    }
}
