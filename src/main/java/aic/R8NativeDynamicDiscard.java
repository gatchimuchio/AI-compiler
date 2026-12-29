package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeAggregateDynamic.Indexed;
import aic.R8NativeGuardLowering.Table;
import aic.R8NativeManagedLowering.Environment;
import aic.R8TypedCore.Type;
import aic.R8TypedCore.TypeKind;
import java.math.BigInteger;
import static aic.R8NativeGuardLowering.*;

/** Discard an actual dynamic element using its surviving owner-cell population, never a whole partial value load. */
final class R8NativeDynamicDiscard {
    private static final String C="TypedCellRecord",STEP="PathStepRecord",TYPE="TypeLayoutRecord";
    private record Check(R8WordBuilder b,Environment env,Reg directory,Indexed actual,Table types,Label conflict,Label invalid){}
    private R8NativeDynamicDiscard(){}
    private static Reg code(R8WordBuilder b,String kind,String member){return b.literal(R8NativeSidecars.enumCode(kind,member));}
    private static Reg layout(Check check,Type type){
        R8WordBuilder b=check.b();Reg row=lookup(b,check.types(),check.env().index(b,type),check.invalid());var geometry=check.env().layouts().get(type.id());
        expectedField(b,row,TYPE,"kind",R8NativeSidecars.enumCode("TYPE_KIND_CODE",type.kind().wire()),check.invalid());
        equal(b,field(b,row,TYPE,"size_bytes"),b.literal(geometry.size()),check.invalid());
        equal(b,field(b,row,TYPE,"stride_bytes"),b.literal(geometry.stride()),check.invalid());
        equal(b,field(b,row,TYPE,"alignment_bytes"),b.literal(geometry.alignment()),check.invalid());
        constant(b,and(b,field(b,row,TYPE,"lifecycle_flags"),b.literal(1)),1,check.invalid());
        constant(b,and(b,field(b,row,TYPE,"lifecycle_flags"),b.literal(128)),type.linear()?128:0,check.invalid());return row;
    }
    private static Reg prefix(Check check,Table ancestor,Table leaf,int depth){
        R8WordBuilder b=check.b();Reg match=b.fresh();b.literal(match,0);
        Label done=b.label("discard-owner-prefix"),yes=b.label("discard-owner-prefix-matched"),scan=b.label("discard-owner-prefix-scan");
        b.branchZero(eq(b,ancestor.used(),b.literal(depth)),done);b.branchZero(not(b,ult(b,leaf.used(),b.literal(depth))),done);
        Reg i=b.fresh();b.literal(i,0);b.mark(scan);b.branchZero(ult(b,i,b.literal(depth)),yes);
        Reg left=row(b,ancestor,i,check.invalid()),right=row(b,leaf,i,check.invalid());
        for(int offset=0;offset<R8NativeSidecars.stride(STEP);offset+=8)b.branchZero(eq(b,loadWord(b,left,offset),loadWord(b,right,offset)),done);
        b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(yes);b.literal(match,1);b.mark(done);return match;
    }
    /** Latest exact path row wins only if no other current valid row exists; never reuse historical inactive tag evidence. */
    private static Reg current(Check check,Type type,Table leaf,int depth,Reg lower){
        R8WordBuilder b=check.b();Reg upper=checkedAdd(b,lower,b.literal(check.env().layouts().get(type.id()).size()),check.invalid()),
                typeIndex=check.env().index(b,type),i=b.fresh(),latest=b.fresh(),latestId=b.fresh(),valid=b.fresh();
        for(Reg r:new Reg[]{i,latest,latestId,valid})b.literal(r,0);
        Label scan=b.label("discard-current-cell"),next=b.label("discard-current-cell-next"),newest=b.label("discard-newest-cell"),done=b.label("discard-current-cell-found");
        b.mark(scan);b.branchZero(ult(b,i,check.actual().ids().used()),done);
        Reg cell=lookup(b,check.actual().cells(),loadWord(b,row(b,check.actual().ids(),i,check.invalid()),0),check.invalid());
        equal(b,field(b,cell,C,"allocation_id"),check.actual().view().allocationId(),check.invalid());
        equal(b,field(b,cell,C,"generation"),check.actual().view().generation(),check.invalid());
        b.branchZero(and(b,eq(b,field(b,cell,C,"type_index"),typeIndex),and(b,eq(b,field(b,cell,C,"lower"),lower),eq(b,field(b,cell,C,"upper"),upper))),next);
        Table path=slice(b,check.directory(),field(b,cell,C,"path_slice"),"PATH_STEP",check.invalid());b.branchZero(prefix(check,path,leaf,depth),next);
        Reg state=field(b,cell,C,"value_state"),id=field(b,cell,C,"cell_id");constant(b,eq(b,state,code(b,"ENUM_VALUE_STATE","UNKNOWN")),0,check.invalid());
        b.branchZero(eq(b,state,code(b,"ENUM_VALUE_STATE","VALID")),newest);constant(b,valid,0,check.invalid());b.move(valid,cell);
        b.mark(newest);b.branchZero(ult(b,latestId,id),next);b.move(latest,cell);b.move(latestId,id);
        b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);nonzero(b,latest,check.invalid());
        Label absent=b.label("discard-no-complete-current-cell");b.branchZero(valid,absent);equal(b,latest,valid,check.invalid());b.mark(absent);return latest;
    }
    private static Reg wordAt(R8WordBuilder b,Reg address,int start,int bytes){
        Reg value=b.literal(0);for(int i=0;i<bytes;i++)value=binary(b,"OR",value,binary(b,"SHL",loadByte(b,address,start+i),b.literal(i*8)));return value;
    }
    private static void tag(Check check,Type parent,Reg ancestor,Reg offset,Reg expectedLow,Reg expectedHigh){
        R8WordBuilder b=check.b();var geometry=check.env().layouts().get(parent.id()).variant();Type tag=check.env().graph().type(geometry.tagType());
        layout(check,tag);long size=check.env().layouts().get(tag.id()).size().longValueExact();
        activeAncestor(check,ancestor);constant(b,field(b,ancestor,C,"active_member"),0,check.invalid());constant(b,field(b,ancestor,C,"tag_present"),1,check.invalid());
        equal(b,field(b,ancestor,C,"tag_type"),check.env().index(b,tag),check.invalid());equal(b,field(b,ancestor,C,"tag_lo"),expectedLow,check.invalid());
        equal(b,field(b,ancestor,C,"tag_hi"),expectedHigh,check.invalid());
        // Read only the actual initialized discriminant, never the inactive or moved-out payload.
        Reg lower=checkedAdd(b,offset,b.literal(geometry.tagOffset()),check.invalid()),address=checkedAdd(b,check.actual().view().base(),lower,check.invalid());
        initialized(b,check.directory(),new Access(address,lower,b.literal(size),check.actual().view().allocation(),check.actual().view().initMap()),check.invalid());
        equal(b,wordAt(b,address,0,Math.toIntExact(Math.min(8,size))),expectedLow,check.invalid());
        equal(b,size>8?wordAt(b,address,8,Math.toIntExact(size-8)):b.literal(0),expectedHigh,check.invalid());
    }
    private static void activeAncestor(Check check,Reg ancestor){
        R8WordBuilder b=check.b();Reg state=field(b,ancestor,C,"value_state");
        require(b,binary(b,"OR",eq(b,state,code(b,"ENUM_VALUE_STATE","VALID")),binary(b,"OR",eq(b,state,code(b,"ENUM_VALUE_STATE","MOVED")),
                eq(b,state,code(b,"ENUM_VALUE_STATE","INVALIDATED")))),check.invalid());
    }
    private static Reg member(Check check,Reg parent,Type type,R8LogicalLayout.Slot slot,Type child,Reg stepKind,Reg tagType,Reg low,Reg high){
        R8WordBuilder b=check.b();Reg id=R8NativeArenaAllocator.identity(b,check.directory(),field(b,parent,TYPE,"nominal_type_id"),field(b,parent,TYPE,"kind"),slot.id(),check.invalid());
        Table components=slice(b,check.directory(),field(b,parent,TYPE,"component_map"),"COMPONENT",check.invalid());Reg i=b.fresh(),found=b.fresh();b.literal(i,0);b.literal(found,0);
        Label scan=b.label("discard-owner-component"),next=b.label("discard-owner-other-component"),done=b.label("discard-owner-component-ready");
        b.mark(scan);b.branchZero(ult(b,i,components.used()),done);Reg row=row(b,components,i,check.invalid());
        b.branchZero(eq(b,field(b,row,"ComponentRecord","component_id"),id),next);constant(b,found,0,check.invalid());b.literal(found,1);
        equal(b,field(b,row,"ComponentRecord","component_kind"),stepKind,check.invalid());equal(b,field(b,row,"ComponentRecord","element_type_index"),check.env().index(b,child),check.invalid());
        equal(b,field(b,row,"ComponentRecord","byte_offset"),b.literal(slot.offset()),check.invalid());equal(b,field(b,row,"ComponentRecord","byte_extent"),b.literal(slot.size()),check.invalid());
        if(type.kind()==TypeKind.VARIANT){equal(b,field(b,row,"ComponentRecord","tag_type_index"),tagType,check.invalid());
            equal(b,field(b,row,"ComponentRecord","tag_lo"),low,check.invalid());equal(b,field(b,row,"ComponentRecord","tag_hi"),high,check.invalid());}
        b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);nonzero(b,found,check.invalid());return id;
    }
    /** An owner path is walked from the declared element type and every active tagged ancestor is checked against its current exact cell. */
    private static void walk(Check check,Type type,Table leaf,int depth,Reg lower,Reg cell){
        R8WordBuilder b=check.b();Reg registry=layout(check,type);var geometry=check.env().layouts().get(type.id());
        switch(type.kind()){
            case RECORD,TUPLE,UNION,VARIANT->{
                require(b,ult(b,b.literal(depth),leaf.used()),check.invalid());Reg step=row(b,leaf,b.literal(depth),check.invalid());
                String selected=switch(type.kind()){case RECORD->"FIELD";case TUPLE->"POSITION";case UNION->"MEMBER";case VARIANT->"VARIANT_TAG";default->throw invalid("Aggregate owner component kind differs");};
                Reg stepKind=code(b,"ENUM_PATH_KIND",selected);equal(b,field(b,step,STEP,"step_kind"),stepKind,check.invalid());
                Reg ancestor=current(check,type,leaf,depth,lower),tagType=b.literal(0),zero=b.literal(0);
                if(type.kind()==TypeKind.VARIANT){Type tag=check.env().graph().type(geometry.variant().tagType());tagType=check.env().index(b,tag);}
                else constant(b,field(b,step,STEP,"tag_type_index"),0,check.invalid());
                Label done=b.label("discard-owner-component-validated");
                for(var slot:geometry.slots())if(slot.typeId()!=null&&!slot.kind().equals("VARIANT_TAG")){
                    Type child=check.env().graph().type(slot.typeId());if(!child.linear())continue;Reg low=zero,high=zero;
                    if(type.kind()==TypeKind.VARIANT){
                        Type tag=check.env().graph().type(geometry.variant().tagType());BigInteger bits=slot.activeTag().mod(BigInteger.ONE.shiftLeft(tag.width()));
                        low=b.literal(bits.and(BigInteger.ONE.shiftLeft(64).subtract(BigInteger.ONE)));high=b.literal(bits.shiftRight(64));
                    }
                    Reg id=member(check,registry,type,slot,child,stepKind,tagType,low,high);
                    Label next=b.label("discard-owner-component-choice");
                    b.branchZero(and(b,eq(b,field(b,step,STEP,"value_lo"),type.kind()==TypeKind.VARIANT?low:id),eq(b,field(b,step,STEP,"value_hi"),high)),next);
                    if(type.kind()==TypeKind.VARIANT){equal(b,field(b,step,STEP,"tag_type_index"),tagType,check.invalid());tag(check,type,ancestor,lower,low,high);}
                    else if(type.kind()==TypeKind.UNION){activeAncestor(check,ancestor);equal(b,field(b,ancestor,C,"active_member"),id,check.invalid());constant(b,field(b,ancestor,C,"tag_present"),0,check.invalid());}
                    walk(check,child,leaf,depth+1,checkedAdd(b,lower,b.literal(slot.offset()),check.invalid()),cell);b.jump(done);b.mark(next);
                }
                b.jump(check.invalid());b.mark(done);
            }
            case ARRAY,VECTOR->{
                require(b,ult(b,b.literal(depth),leaf.used()),check.invalid());Reg step=row(b,leaf,b.literal(depth),check.invalid());
                expectedField(b,step,STEP,"step_kind",R8NativeSidecars.enumCode("ENUM_PATH_KIND","INDEX"),check.invalid());constant(b,field(b,step,STEP,"tag_type_index"),0,check.invalid());constant(b,field(b,step,STEP,"value_hi"),0,check.invalid());
                Reg index=field(b,step,STEP,"value_lo");var repeat=geometry.repeat();require(b,ult(b,index,b.literal(repeat.count())),check.invalid());
                current(check,type,leaf,depth,lower);walk(check,check.env().graph().type(repeat.elementType()),leaf,depth+1,checkedAdd(b,lower,checkedMultiply(b,index,repeat.stride().longValueExact(),check.invalid()),check.invalid()),cell);
            }
            default->{
                constant(b,leaf.used(),depth,check.invalid());
                equal(b,field(b,cell,C,"type_index"),check.env().index(b,type),check.invalid());equal(b,field(b,cell,C,"lower"),lower,check.invalid());
                equal(b,field(b,cell,C,"upper"),checkedAdd(b,lower,b.literal(geometry.size()),check.invalid()),check.invalid());
                equal(b,current(check,type,leaf,depth,lower),cell,check.invalid());
            }
        }
    }
    private static void verifyDescriptorlessLinear(Check check,Reg registry,Reg typeIndex,Reg cell,Reg owner){
        R8WordBuilder b=check.b();Reg kind=field(b,registry,TYPE,"kind"),aggregate=b.literal(0);
        for(String name:new String[]{"array","vector","record","tuple","union","variant"})aggregate=binary(b,"OR",aggregate,eq(b,kind,code(b,"TYPE_KIND_CODE",name)));
        Label leaf=b.label("discard-descriptorless-leaf"),done=b.label("discard-descriptorless-valid");
        b.branchZero(aggregate,leaf);require(b,binary(b,"OR",eq(b,owner,b.literal(0)),eq(b,owner,check.env().scope())),check.conflict());b.jump(done);
        b.mark(leaf);constant(b,owner,0,check.invalid());Reg nullable=b.fresh();b.literal(nullable,0);
        for(Type type:check.env().graph().types().values())if(type.kind()==TypeKind.REFERENCE&&type.linear()&&R8TypedCore.bool(type.definition(),"nullable")&&check.env().nativeTypeIndices().containsKey(type.id()))
            b.move(nullable,binary(b,"OR",nullable,eq(b,typeIndex,check.env().index(b,type))));
        nonzero(b,nullable,check.invalid());
        Reg lower=field(b,cell,C,"lower"),upper=field(b,cell,C,"upper");equal(b,upper,checkedAdd(b,lower,b.literal(8),check.invalid()),check.invalid());
        Reg address=checkedAdd(b,check.actual().view().base(),lower,check.invalid());
        initialized(b,check.directory(),new Access(address,lower,b.literal(8),check.actual().view().allocation(),check.actual().view().initMap()),check.invalid());
        constant(b,wordAt(b,address,0,8),0,check.invalid());b.mark(done);
    }
    /** The allocation-local index is a projection of the protected global cell table, not permission to overlook a live owner. */
    private static void verifyPopulation(Check check){
        R8WordBuilder b=check.b();Table cells=check.actual().cells(),ids=check.actual().ids();Reg i=b.fresh();b.literal(i,0);
        Label scan=b.label("discard-global-cell-scan"),next=b.label("discard-global-cell-next"),done=b.label("discard-global-population-complete");
        b.mark(scan);b.branchZero(ult(b,i,cells.used()),done);Reg cell=row(b,cells,i,check.invalid());
        b.branchZero(and(b,eq(b,field(b,cell,C,"allocation_id"),check.actual().view().allocationId()),eq(b,field(b,cell,C,"generation"),check.actual().view().generation())),next);
        Reg state=field(b,cell,C,"value_state"),descriptor=field(b,cell,C,"descriptor_id"),owner=field(b,cell,C,"owner_scope");
        Reg relevant=binary(b,"OR",eq(b,state,code(b,"ENUM_VALUE_STATE","VALID")),binary(b,"OR",eq(b,state,code(b,"ENUM_VALUE_STATE","UNKNOWN")),
                binary(b,"OR",not(b,eq(b,owner,b.literal(0))),not(b,eq(b,descriptor,b.literal(0))))));
        b.branchZero(relevant,next);Table path=slice(b,check.directory(),field(b,cell,C,"path_slice"),"PATH_STEP",check.invalid());nonzero(b,path.used(),check.invalid());
        Reg step=row(b,path,b.literal(0),check.invalid());expectedField(b,step,STEP,"step_kind",R8NativeSidecars.enumCode("ENUM_PATH_KIND","INDEX"),check.invalid());
        b.branchZero(eq(b,field(b,step,STEP,"value_lo"),check.actual().index()),next);
        Reg j=b.fresh(),found=b.fresh();b.literal(j,0);b.literal(found,0);Label indexScan=b.label("discard-global-cell-index"),indexNext=b.label("discard-global-cell-index-next"),indexed=b.label("discard-global-cell-indexed");
        b.mark(indexScan);b.branchZero(ult(b,j,ids.used()),indexed);b.branchZero(eq(b,loadWord(b,row(b,ids,j,check.invalid()),0),field(b,cell,C,"cell_id")),indexNext);
        constant(b,found,0,check.invalid());b.literal(found,1);b.mark(indexNext);b.move(j,add(b,j,b.literal(1)));b.jump(indexScan);
        b.mark(indexed);nonzero(b,found,check.invalid());b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);
    }
    /** Exact surviving descriptor inventory, including the proof that earlier removed cells own nothing. */
    static void prepare(R8WordBuilder b,Environment env,R8NativeArenaAllocator.Runtime runtime,Reg directory,Indexed actual,Type element,
                        R8NativeContainedRetirement.Work retirement,Label growth,Label conflict,Label cleanup,Label invalid){
        long stride=env.layouts().get(element.id()).stride().longValueExact();
        R8NativeDynamicLowering.leaseAccess(b,actual.view(),directory,actual.lower(),b.literal(actual.size()),actual.index(),checkedAdd(b,actual.index(),b.literal(1),invalid),stride,true,conflict,invalid);
        Check check=new Check(b,env,directory,actual,table(b,directory,TYPE,invalid),conflict,invalid);
        verifyPopulation(check);
        Reg i=b.fresh(),root=b.fresh();b.literal(i,0);b.literal(root,0);Reg elementIndex=env.index(b,element);
        Label scan=b.label("discard-element-cells"),next=b.label("discard-element-cell-next"),done=b.label("discard-element-cleanup-prepared");
        b.mark(scan);b.branchZero(ult(b,i,actual.ids().used()),done);Reg cell=lookup(b,actual.cells(),loadWord(b,row(b,actual.ids(),i,invalid),0),invalid);
        equal(b,field(b,cell,C,"allocation_id"),actual.view().allocationId(),invalid);equal(b,field(b,cell,C,"generation"),actual.view().generation(),invalid);
        Table path=slice(b,directory,field(b,cell,C,"path_slice"),"PATH_STEP",invalid);nonzero(b,path.used(),invalid);Reg first=row(b,path,b.literal(0),invalid);
        expectedField(b,first,STEP,"step_kind",R8NativeSidecars.enumCode("ENUM_PATH_KIND","INDEX"),invalid);
        b.branchZero(eq(b,field(b,first,STEP,"value_lo"),actual.index()),next);constant(b,field(b,first,STEP,"tag_type_index"),0,invalid);constant(b,field(b,first,STEP,"value_hi"),0,invalid);
        Reg lower=field(b,cell,C,"lower"),upper=field(b,cell,C,"upper"),typeIndex=field(b,cell,C,"type_index");
        atMost(b,actual.lower(),lower,invalid);atMost(b,lower,upper,invalid);atMost(b,upper,actual.upper(),invalid);
        Label noRoot=b.label("discard-element-not-root");b.branchZero(and(b,eq(b,path.used(),b.literal(1)),eq(b,typeIndex,elementIndex)),noRoot);
        equal(b,lower,actual.lower(),invalid);equal(b,upper,actual.upper(),invalid);b.literal(root,1);b.mark(noRoot);
        Reg state=field(b,cell,C,"value_state"),descriptor=field(b,cell,C,"descriptor_id"),owner=field(b,cell,C,"owner_scope");
        constant(b,eq(b,state,code(b,"ENUM_VALUE_STATE","UNKNOWN")),0,invalid);
        Label inactive=b.label("discard-element-inactive-cell"),nonOwner=b.label("discard-element-nonowner");
        b.branchZero(eq(b,state,code(b,"ENUM_VALUE_STATE","VALID")),inactive);
        expectedField(b,cell,C,"initialized",R8NativeSidecars.enumCode("ENUM_INIT_STATE","INITIALIZED"),invalid);
        R8NativeManagedLowering.guardCleanup(b,directory,descriptor,field(b,cell,C,"cell_id"),conflict,invalid);
        Reg registry=lookup(b,check.types(),typeIndex,invalid),linear=and(b,field(b,registry,TYPE,"lifecycle_flags"),b.literal(128));
        b.branchZero(linear,nonOwner);
        Label noDescriptor=b.label("discard-element-linear-aggregate-or-null");b.branchZero(descriptor,noDescriptor);
        equal(b,owner,runtime.scope(),conflict);walk(check,element,path,1,actual.lower(),cell);
        if(retirement==null)b.jump(cleanup);else R8NativeContainedRetirement.root(b,runtime,env,directory,retirement,cell,actual.view().allocation(),growth,conflict,cleanup,invalid);
        b.jump(next);b.mark(noDescriptor);verifyDescriptorlessLinear(check,registry,typeIndex,cell,owner);b.jump(next);
        b.mark(nonOwner);constant(b,owner,0,invalid);b.jump(next);
        b.mark(inactive);require(b,binary(b,"OR",eq(b,state,code(b,"ENUM_VALUE_STATE","MOVED")),
                binary(b,"OR",eq(b,state,code(b,"ENUM_VALUE_STATE","INVALIDATED")),eq(b,state,code(b,"ENUM_VALUE_STATE","UNINITIALIZED")))),invalid);
        expectedField(b,cell,C,"initialized",R8NativeSidecars.enumCode("ENUM_INIT_STATE","UNINITIALIZED"),invalid);
        constant(b,descriptor,0,invalid);constant(b,owner,0,invalid);
        R8NativeManagedLowering.guardCleanup(b,directory,b.literal(0),field(b,cell,C,"cell_id"),conflict,invalid);
        b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);nonzero(b,root,invalid);
    }
}
