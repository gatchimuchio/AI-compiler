package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeGuardLowering.Table;
import aic.R8NativeManagedLowering.Environment;
import aic.R8TypedCore.Component;
import aic.R8TypedCore.Type;
import aic.R8TypedCore.TypeKind;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;
import static aic.R8NativeGuardLowering.*;

/** Exact typed ZERO recipes and actual guarded cell/path population. Repeated arrays remain runtime loops. */
final class R8NativeCellLowering {
    private static final BigInteger ONE=BigInteger.ONE,ZERO=BigInteger.ZERO,U64=ONE.shiftLeft(64).subtract(ONE);
    record ZeroPlan(Type type,long size,long alignment,long stride,Type tagType,List<Child> children,
                    BigInteger cellCount,BigInteger pathSteps){
        ZeroPlan{children=List.copyOf(children);}
        boolean representable(){return cellCount.multiply(BigInteger.TWO).compareTo(U64)<0&&
                pathSteps.multiply(BigInteger.valueOf(R8NativeSidecars.stride("PathStepRecord"))).compareTo(U64)<=0;}
    }
    record Child(String pathKind,String member,long offset,BigInteger repeat,long stride,ZeroPlan target){}
    record Step(Reg kind,Reg low,Reg high,Reg tagType){}
    record Bound(ZeroPlan plan,Reg type,Reg tagType,List<BoundChild> children){Bound{children=List.copyOf(children);}}
    record BoundChild(Child child,Step step,Bound target){}
    private R8NativeCellLowering(){}

    static ZeroPlan zeroPlan(Environment e,Type type){
        var layout=e.layouts().get(type.id());List<Child> children=new ArrayList<>();Type tagType=null;
        switch(type.kind()){
            case BOOL,INT,FLOAT,RAW_PTR,BYTES,STRING -> { }
            case REFERENCE -> {if(!R8TypedCore.bool(type.definition(),"nullable"))return null;}
            case ARRAY,VECTOR -> {
                var repeat=layout.repeat();if(repeat.count().signum()!=0){
                    ZeroPlan element=zeroPlan(e,e.graph().types().get(type.elementTypeId()));if(element==null)return null;
                    children.add(new Child("INDEX",null,0,repeat.count(),repeat.stride().longValueExact(),element));
                }
            }
            case RECORD,TUPLE -> {
                for(var slot:layout.slots()){
                    ZeroPlan child=zeroPlan(e,e.graph().types().get(slot.typeId()));if(child==null)return null;
                    children.add(new Child(type.kind()==TypeKind.RECORD?"FIELD":"POSITION",slot.id(),slot.offset().longValueExact(),ONE,0,child));
                }
            }
            case VARIANT -> {
                Component alternative=type.components().stream().filter(c->ZERO.equals(c.tag())).findFirst().orElse(null);
                if(alternative==null)return null;tagType=e.graph().types().get(type.field("tag_type"));
                if(alternative.typeId()!=null){
                    ZeroPlan payload=zeroPlan(e,e.graph().types().get(alternative.typeId()));if(payload==null)return null;
                    children.add(new Child("VARIANT_TAG",alternative.id(),layout.variant().payloadOffset().longValueExact(),ONE,0,payload));
                }
            }
            default -> {return null;}
        }
        BigInteger count=ONE,paths=ZERO;
        for(Child child:children){
            count=count.add(child.repeat().multiply(child.target().cellCount()));
            paths=paths.add(child.repeat().multiply(child.target().pathSteps().add(child.target().cellCount())));
        }
        return new ZeroPlan(type,layout.size().longValueExact(),layout.alignment().longValueExact(),layout.stride().longValueExact(),tagType,children,count,paths);
    }

    /** Registry and nominal member resolution is complete before any writable storage is touched. */
    static Bound bind(R8WordBuilder b,Environment e,Reg directory,ZeroPlan plan,Label invalid){
        String k="TypeLayoutRecord";Table types=table(b,directory,k,invalid);Reg index=e.index(b,plan.type()),row=lookup(b,types,index,invalid);
        expectedField(b,row,k,"kind",R8NativeSidecars.enumCode("TYPE_KIND_CODE",plan.type().kind().wire()),invalid);
        constant(b,field(b,row,k,"size_bytes"),plan.size(),invalid);constant(b,field(b,row,k,"alignment_bytes"),plan.alignment(),invalid);
        constant(b,field(b,row,k,"stride_bytes"),plan.stride(),invalid);constant(b,and(b,field(b,row,k,"lifecycle_flags"),b.literal(1)),1,invalid);
        Reg tagType=b.literal(0);
        if(plan.tagType()!=null){
            tagType=e.index(b,plan.tagType());Reg tag=lookup(b,types,tagType,invalid);
            expectedField(b,tag,k,"kind",R8NativeSidecars.enumCode("TYPE_KIND_CODE","int"),invalid);
            constant(b,field(b,tag,k,"size_bytes"),e.layouts().get(plan.tagType().id()).size().longValueExact(),invalid);
        }
        List<BoundChild> children=new ArrayList<>();
        for(Child child:plan.children()){
            Bound target=bind(b,e,directory,child.target(),invalid);Reg code=b.literal(R8NativeSidecars.enumCode("ENUM_PATH_KIND",child.pathKind())),low=b.literal(0),high=b.literal(0),tag=b.literal(0);
            if(child.member()!=null){
                Reg name=R8NativeArenaAllocator.identity(b,directory,field(b,row,k,"nominal_type_id"),field(b,row,k,"kind"),child.member(),invalid);
                verifyComponent(b,directory,row,name,code,child,target.type(),tagType,invalid);
                if(child.pathKind().equals("VARIANT_TAG"))tag=tagType;else low=name;
            }
            children.add(new BoundChild(child,new Step(code,low,high,tag),target));
        }
        return new Bound(plan,index,tagType,children);
    }
    private static void verifyComponent(R8WordBuilder b,Reg directory,Reg typeRow,Reg name,Reg kind,Child child,Reg targetType,Reg tagType,Label invalid){
        Table components=slice(b,directory,field(b,typeRow,"TypeLayoutRecord","component_map"),"COMPONENT",invalid);
        String k="ComponentRecord";Reg i=b.fresh(),found=b.fresh();b.literal(i,0);b.literal(found,0);
        Label scan=b.label("typed-zero-component-scan"),next=b.label("typed-zero-component-next"),done=b.label("typed-zero-component-ready");
        b.mark(scan);b.branchZero(ult(b,i,components.used()),done);Reg row=row(b,components,i,invalid);
        b.branchZero(eq(b,field(b,row,k,"component_id"),name),next);constant(b,found,0,invalid);b.move(found,row);
        equal(b,field(b,row,k,"component_kind"),kind,invalid);equal(b,field(b,row,k,"element_type_index"),targetType,invalid);
        constant(b,field(b,row,k,"byte_offset"),child.offset(),invalid);constant(b,field(b,row,k,"byte_extent"),child.target().size(),invalid);
        if(child.pathKind().equals("VARIANT_TAG")){
            equal(b,field(b,row,k,"tag_type_index"),tagType,invalid);constant(b,field(b,row,k,"tag_lo"),0,invalid);constant(b,field(b,row,k,"tag_hi"),0,invalid);
        }
        b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);nonzero(b,found,invalid);
    }

    /** Prepared sorted ID block. Any rows concurrently inserted with higher IDs are moved after the complete new block. */
    record Block(Table table,Reg start,Reg suffixSource,Reg suffixTarget,Reg suffixBytes,Reg finalUsed){}
    static Block prepareBlock(R8WordBuilder b,Table table,Reg first,Reg count,int earlierInsertions,Label grow,Label invalid){
        nonzero(b,count,invalid);Reg last=checkedAdd(b,first,count,invalid),index=b.fresh();b.literal(index,0);
        Label scan=b.label("cell-id-block-search"),next=b.label("cell-id-block-next"),found=b.label("cell-id-block-found"),ready=b.label("cell-id-block-ready");
        b.mark(scan);b.branchZero(ult(b,index,table.used()),ready);Reg row=row(b,table,index,invalid),key=loadWord(b,row,0);
        b.branchZero(ult(b,key,first),found);b.mark(next);b.move(index,add(b,index,b.literal(1)));b.jump(scan);
        b.mark(found);atMost(b,last,key,invalid);b.mark(ready);
        Reg afterEarlier=checkedAdd(b,table.used(),b.literal(earlierInsertions),invalid),finalUsed=checkedAdd(b,afterEarlier,count,invalid);
        atMost(b,finalUsed,table.capacity(),grow);
        Reg firstPosition=checkedAdd(b,index,b.literal(earlierInsertions),invalid),suffixCount=checkedSubtract(b,table.used(),index,invalid);
        Reg start=checkedAdd(b,table.base(),checkedMultiply(b,firstPosition,table.stride(),invalid),invalid),
                target=checkedAdd(b,start,checkedMultiply(b,count,table.stride(),invalid),invalid),
                suffixBytes=checkedMultiply(b,suffixCount,table.stride(),invalid);
        checkedAdd(b,target,suffixBytes,invalid);
        return new Block(table,start,start,target,suffixBytes,finalUsed);
    }
    static void shiftBlock(R8WordBuilder b,Block block){
        Reg cursor=b.fresh();b.move(cursor,block.suffixBytes());Label loop=b.label("cell-id-block-shift"),done=b.label("cell-id-block-shift-done");
        b.mark(loop);b.branchZero(cursor,done);b.move(cursor,sub(b,cursor,b.literal(1)));
        b.storeByte(add(b,block.suffixTarget(),cursor),0,loadByte(b,add(b,block.suffixSource(),cursor),0));b.jump(loop);b.mark(done);
    }
    static void sealBlock(R8WordBuilder b,Block block){setField(b,block.table().descriptor(),"TableDescriptor","used_count",block.finalUsed());}
    record Materialization(Reg nextCell,Reg nextSlice,Reg pathCursor,Reg rowCursor,Reg allocation,Reg cellBase,Reg sliceBase,
                           Reg cellList,Reg pathBase,Reg arenaCharge,Reg cellTableCharge){}
    /** Populate the reserved block, using mathematical recipe counts and loops that consume only actual reserved capacity. */
    static void emitZero(R8WordBuilder b,Bound zero,Reg allocation,Reg cellId,Reg pathId,Reg cellList,Reg pathBase,
                         Reg arenaCharge,Block cellBlock,Block sliceBlock,boolean initialized){
        Reg cell=b.fresh(),slice=b.fresh(),pathCursor=b.fresh(),row=b.fresh();b.move(cell,cellId);b.move(slice,pathId);b.literal(pathCursor,0);b.literal(row,0);
        Materialization actual=new Materialization(cell,slice,pathCursor,row,allocation,cellBlock.start(),sliceBlock.start(),cellList,pathBase,arenaCharge,
                field(b,cellBlock.table().descriptor(),"TableDescriptor","charge_id"));
        emitNode(b,zero,actual,b.literal(0),List.of(),initialized);
    }
    private static void emitNode(R8WordBuilder b,Bound node,Materialization actual,Reg offset,List<Step> path,boolean initialized){
        String c="TypedCellRecord",s="SliceDescriptor";Reg one=b.literal(1),zero=b.literal(0);
        Reg cellRow=add(b,actual.cellBase(),binary(b,"MULLO",actual.rowCursor(),b.literal(R8NativeSidecars.stride(c)))),
                sliceRow=add(b,actual.sliceBase(),binary(b,"MULLO",actual.rowCursor(),b.literal(R8NativeSidecars.stride(s))));
        Reg pathCount=b.literal(path.size()),pathBytes=b.literal(Math.multiplyExact(path.size(),R8NativeSidecars.stride("PathStepRecord"))),
                pathAddress=path.isEmpty()?zero:add(b,actual.pathBase(),actual.pathCursor());
        setField(b,sliceRow,s,"slice_id",actual.nextSlice());setField(b,sliceRow,s,"generation",one);
        setField(b,sliceRow,s,"element_kind",b.literal(R8NativeSidecars.enumCode("ENUM_SLICE_KIND","PATH_STEP")));
        setField(b,sliceRow,s,"element_stride",b.literal(R8NativeSidecars.stride("PathStepRecord")));
        setField(b,sliceRow,s,"used_count",pathCount);setField(b,sliceRow,s,"capacity_count",pathCount);setField(b,sliceRow,s,"base",pathAddress);
        setField(b,sliceRow,s,"backing_extent",pathBytes);setField(b,sliceRow,s,"charge_id",path.isEmpty()?zero:actual.arenaCharge());
        setField(b,sliceRow,s,"state",b.literal(R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","LIVE")));
        for(int i=0;i<path.size();i++){
            Step step=path.get(i);Reg address=add(b,pathAddress,b.literal(Math.multiplyExact(i,R8NativeSidecars.stride("PathStepRecord"))));
            setField(b,address,"PathStepRecord","step_kind",step.kind());setField(b,address,"PathStepRecord","value_lo",step.low());
            setField(b,address,"PathStepRecord","value_hi",step.high());setField(b,address,"PathStepRecord","tag_type_index",step.tagType());
        }
        setField(b,cellRow,c,"cell_id",actual.nextCell());setField(b,cellRow,c,"allocation_id",actual.allocation());setField(b,cellRow,c,"generation",one);
        setField(b,cellRow,c,"type_index",node.type());setField(b,cellRow,c,"path_slice",actual.nextSlice());
        setField(b,cellRow,c,"lower",offset);setField(b,cellRow,c,"upper",add(b,offset,b.literal(node.plan().size())));
        setField(b,cellRow,c,"value_state",b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE",initialized?"VALID":"UNINITIALIZED")));
        setField(b,cellRow,c,"initialized",b.literal(R8NativeSidecars.enumCode("ENUM_INIT_STATE",initialized?"INITIALIZED":"UNINITIALIZED")));
        setField(b,cellRow,c,"tag_present",b.literal(initialized&&node.plan().tagType()!=null?1:0));setField(b,cellRow,c,"tag_type",initialized?node.tagType():zero);
        for(String field:List.of("active_member","tag_lo","tag_hi","owner_scope","descriptor_id"))setField(b,cellRow,c,field,zero);
        setField(b,cellRow,c,"charge_id",actual.cellTableCharge());
        b.storeWord(add(b,actual.cellList(),binary(b,"SHL",actual.rowCursor(),b.literal(3))),0,actual.nextCell());
        b.move(actual.nextCell(),add(b,actual.nextCell(),one));b.move(actual.nextSlice(),add(b,actual.nextSlice(),one));
        b.move(actual.rowCursor(),add(b,actual.rowCursor(),one));b.move(actual.pathCursor(),add(b,actual.pathCursor(),pathBytes));
        for(BoundChild child:node.children()){
            List<Step> childPath=new ArrayList<>(path);
            if(child.child().pathKind().equals("INDEX")){
                Reg i=b.fresh();b.literal(i,0);childPath.add(new Step(child.step().kind(),i,zero,zero));
                Label loop=b.label("typed-zero-array-elements"),done=b.label("typed-zero-array-ready");b.mark(loop);
                b.branchZero(ult(b,i,b.literal(child.child().repeat())),done);
                Reg childOffset=add(b,offset,binary(b,"MULLO",i,b.literal(child.child().stride())));
                emitNode(b,child.target(),actual,childOffset,childPath,initialized);b.move(i,add(b,i,one));b.jump(loop);b.mark(done);
            }else{
                childPath.add(child.step());emitNode(b,child.target(),actual,add(b,offset,b.literal(child.child().offset())),childPath,initialized);
            }
        }
    }
}
