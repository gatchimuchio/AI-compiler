package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeDynamicLowering.View;
import aic.R8NativeManagedLowering.Environment;
import aic.R8NativeManagedLowering.Piece;
import aic.R8NativeManagedLowering.ProtectedValue;
import aic.R8NativeManagedLowering.ValueShape;
import aic.R8TypedCore.Type;
import java.util.ArrayList;
import java.util.List;
import static aic.R8NativeGuardLowering.*;

/** Actual protected leaf elements in a uniquely-owned dynamic backing. Each capacity slot has an exact typed INDEX cell. */
final class R8NativeProtectedDynamicLowering {
    private static final String CELL="TypedCellRecord",ALLOCATION="AllocationHeader";
    private R8NativeProtectedDynamicLowering(){}
    static List<ProtectedValue> prepareInitial(R8WordBuilder b,Environment env,Reg directory,List<ValueShape> values,Label conflict,Label invalid){
        List<ProtectedValue> admitted=new ArrayList<>();
        for(ValueShape v:values){
            ProtectedValue actual=R8NativeManagedLowering.protectedValue(b,env,directory,v,conflict,invalid);
            if(v.type().linear()){
                R8NativeManagedLowering.guardStoredOwner(b,directory,actual.id(),b.literal(0),conflict,invalid);
                R8NativeManagedLowering.guardCleanup(b,directory,actual.id(),b.literal(0),conflict,invalid);
                for(ProtectedValue prior:admitted)constant(b,and(b,not(b,eq(b,actual.id(),b.literal(0))),eq(b,actual.id(),prior.id())),0,conflict);
            }
            admitted.add(actual);
        }
        return List.copyOf(admitted);
    }
    static void publishCell(R8WordBuilder b,Reg row,ProtectedValue value,boolean initialized){
        setField(b,row,CELL,"value_state",b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE",initialized?"VALID":"UNINITIALIZED")));
        setField(b,row,CELL,"initialized",b.literal(R8NativeSidecars.enumCode("ENUM_INIT_STATE",initialized?"INITIALIZED":"UNINITIALIZED")));
        setField(b,row,CELL,"descriptor_id",initialized?value.id():b.literal(0));setField(b,row,CELL,"owner_scope",initialized?value.ownerScope():b.literal(0));
        for(String field:List.of("active_member","tag_present","tag_type","tag_lo","tag_hi"))setField(b,row,CELL,field,b.literal(0));
    }
    private static Reg code(R8WordBuilder b,String kind,String state){return b.literal(R8NativeSidecars.enumCode(kind,state));}
    record Cells(View view,Table ids,Table table,Reg elementType,long stride,long size){}
    static Cells cells(R8WordBuilder b,Environment env,Reg directory,View view,Type element,Label invalid){
        var layout=env.layouts().get(element.id());
        Table ids=slice(b,directory,field(b,view.allocation(),ALLOCATION,"cell_table_ref"),"ID_WORD",invalid),table=table(b,directory,CELL,invalid);
        equal(b,ids.used(),view.capacity(),invalid);
        return new Cells(view,ids,table,env.index(b,element),layout.stride().longValueExact(),layout.size().longValueExact());
    }
    static Reg cell(R8WordBuilder b,Reg directory,Cells cells,Reg index,Label invalid){
        Reg id=loadWord(b,row(b,cells.ids(),index,invalid),0),c=lookup(b,cells.table(),id,invalid);
        equal(b,field(b,c,CELL,"allocation_id"),cells.view().allocationId(),invalid);equal(b,field(b,c,CELL,"generation"),cells.view().generation(),invalid);
        equal(b,field(b,c,CELL,"type_index"),cells.elementType(),invalid);Reg lower=checkedMultiply(b,index,cells.stride(),invalid);
        equal(b,field(b,c,CELL,"lower"),lower,invalid);equal(b,field(b,c,CELL,"upper"),checkedAdd(b,lower,b.literal(cells.size()),invalid),invalid);
        Table path=slice(b,directory,field(b,c,CELL,"path_slice"),"PATH_STEP",invalid);constant(b,path.used(),1,invalid);
        Reg step=row(b,path,b.literal(0),invalid);expectedField(b,step,"PathStepRecord","step_kind",R8NativeSidecars.enumCode("ENUM_PATH_KIND","INDEX"),invalid);
        equal(b,field(b,step,"PathStepRecord","value_lo"),index,invalid);constant(b,field(b,step,"PathStepRecord","value_hi"),0,invalid);
        constant(b,field(b,step,"PathStepRecord","tag_type_index"),0,invalid);
        for(String f:List.of("active_member","tag_present","tag_type","tag_lo","tag_hi"))constant(b,field(b,c,CELL,f),0,invalid);
        return c;
    }
    static Reg trustedCell(R8WordBuilder b,Cells cells,Reg index){
        Reg id=loadWord(b,add(b,cells.ids().base(),binary(b,"SHL",index,b.literal(3))),0);
        Reg lo=b.fresh(),hi=b.fresh(),mid=b.fresh();b.literal(lo,0);b.move(hi,cells.table().used());
        Label loop=b.label("protected-array-cell-refind"),found=b.label("protected-array-cell-refound"),lower=b.label("protected-array-cell-index-lower");
        b.mark(loop);b.move(mid,add(b,lo,binary(b,"LSHR",sub(b,hi,lo),b.literal(1))));
        Reg item=add(b,cells.table().base(),binary(b,"MULLO",mid,b.literal(cells.table().stride()))),key=loadWord(b,item,0);
        b.branchZero(not(b,eq(b,key,id)),found);b.branchZero(ult(b,key,id),lower);b.move(lo,add(b,mid,b.literal(1)));b.jump(loop);
        b.mark(lower);b.move(hi,mid);b.jump(loop);b.mark(found);return item;
    }
    private static Access access(R8WordBuilder b,Cells cells,Reg index,Label invalid){
        Reg lo=checkedMultiply(b,index,cells.stride(),invalid),address=checkedAdd(b,cells.view().base(),lo,invalid);
        return new Access(address,lo,b.literal(cells.size()),cells.view().allocation(),cells.view().initMap());
    }
    private static void outerOwner(R8WordBuilder b,Environment e,Reg directory,ValueShape value,Label conflict,Label invalid){
        R8NativeManagedLowering.guardStoredOwner(b,directory,value.word(0,64),b.literal(0),conflict,invalid);
    }
    private static ProtectedValue validated(R8WordBuilder b,Environment e,Reg directory,Cells cells,Reg c,Access access,ValueShape value,boolean transfer,Label conflict,Label invalid){
        expectedField(b,c,CELL,"value_state",R8NativeSidecars.enumCode("ENUM_VALUE_STATE","VALID"),invalid);
        expectedField(b,c,CELL,"initialized",R8NativeSidecars.enumCode("ENUM_INIT_STATE","INITIALIZED"),invalid);
        initialized(b,directory,access,invalid);R8NativeManagedLowering.restorePlain(b,value,access.address());
        ProtectedValue actual=R8NativeManagedLowering.protectedValue(b,e,directory,value,conflict,invalid);
        equal(b,actual.id(),field(b,c,CELL,"descriptor_id"),invalid);equal(b,actual.ownerScope(),field(b,c,CELL,"owner_scope"),invalid);
        if(value.type().linear())R8NativeManagedLowering.guardStoredOwner(b,directory,actual.id(),c,conflict,invalid);
        if(transfer)R8NativeManagedLowering.guardCleanup(b,directory,actual.id(),field(b,c,CELL,"cell_id"),conflict,invalid);
        return actual;
    }
    private static ValueShape scratchValue(R8WordBuilder b,ValueShape template){
        return new ValueShape(template.type(),template.pieces().stream().map(p->new Piece(b.fresh(),p.bitOffset(),p.bitWidth(),p.path())).toList());
    }
    private static void unused(R8WordBuilder b,Reg c,Label invalid){
        Reg state=field(b,c,CELL,"value_state");
        require(b,binary(b,"OR",eq(b,state,code(b,"ENUM_VALUE_STATE","UNINITIALIZED")),
                binary(b,"OR",eq(b,state,code(b,"ENUM_VALUE_STATE","MOVED")),eq(b,state,code(b,"ENUM_VALUE_STATE","INVALIDATED")))),invalid);
        expectedField(b,c,CELL,"initialized",R8NativeSidecars.enumCode("ENUM_INIT_STATE","UNINITIALIZED"),invalid);
        constant(b,field(b,c,CELL,"descriptor_id"),0,invalid);constant(b,field(b,c,CELL,"owner_scope"),0,invalid);
    }
    static void get(R8WordBuilder b,ValueShape input,Reg index,ValueShape result,Environment env,Reg directory,Label range,Label conflict,Label invalid){
        get(b,input,index,result,env,directory,null,range,conflict,invalid);
    }
    static void get(R8WordBuilder b,ValueShape input,Reg index,ValueShape result,Environment env,Reg directory,R8NativeDynamicOrdinaryRead.Reader ordinaryRead,Label range,Label conflict,Label invalid){
        View view=R8NativeDynamicLowering.view(b,input,env,directory,invalid);outerOwner(b,env,directory,input,conflict,invalid);
        require(b,ult(b,index,view.length()),range);Cells cells=cells(b,env,directory,view,result.type(),invalid);Reg c=cell(b,directory,cells,index,invalid);
        Access access=access(b,cells,index,invalid);R8NativeDynamicLowering.leaseAccess(b,view,directory,access.offset(),access.size(),false,conflict,invalid);
        if(ordinaryRead!=null&&R8NativeDynamicOrdinaryRead.ordinary(result.type())){
            expectedField(b,c,CELL,"value_state",R8NativeSidecars.enumCode("ENUM_VALUE_STATE","VALID"),invalid);expectedField(b,c,CELL,"initialized",R8NativeSidecars.enumCode("ENUM_INIT_STATE","INITIALIZED"),invalid);
            initialized(b,directory,access,invalid);R8NativeManagedLowering.restorePlain(b,result,access.address());var actual=ordinaryRead.observe(b,ordinaryRead.declare(b,result,c,b.literal(1)));
            equal(b,actual.id(),field(b,c,CELL,"descriptor_id"),invalid);equal(b,actual.ownerScope(),field(b,c,CELL,"owner_scope"),invalid);
        }else validated(b,env,directory,cells,c,access,result,false,conflict,invalid);
    }
    static R8NativeDynamicLowering.OwnerTransition mutate(R8WordBuilder b,aic.R8TypedCore.Node node,List<ValueShape> values,ValueShape result,
                                                        Environment env,R8NativeArenaAllocator.Runtime runtime,Reg directory,Reg successor,
                                                        R8NativeContainedRetirement.Work retirement,R8NativeDynamicRace.Writer race,Label growth,Label range,Label conflict,Label needsCleanup,Label invalid){
        ValueShape input=values.get(0);View view=R8NativeDynamicLowering.view(b,input,env,directory,invalid);R8NativeDynamicLowering.requireOwner(b,view,conflict);outerOwner(b,env,directory,input,conflict,invalid);
        boolean pop=node.opId().equals("dynamic_array.pop");
        ValueShape component=pop?R8NativeDynamicLowering.tupleComponent(env,result,"value"):values.get(2);
        Reg index,newLength;if(pop){nonzero(b,view.length(),range);newLength=sub(b,view.length(),b.literal(1));index=newLength;}
        else{index=values.get(1).single();newLength=view.length();require(b,ult(b,index,newLength),range);}
        Cells cells=cells(b,env,directory,view,component.type(),invalid);Reg c=cell(b,directory,cells,index,invalid);Access access=access(b,cells,index,invalid);
        R8NativeDynamicLowering.leaseAccess(b,view,directory,access.offset(),access.size(),true,conflict,invalid);
        ProtectedValue newValue=null;
        if(pop)validated(b,env,directory,cells,c,access,component,true,conflict,invalid);
        else{
            Label uninitialized=b.label("protected-array-set-moved-old"),ready=b.label("protected-array-old-replacement-admitted");
            b.branchZero(eq(b,field(b,c,CELL,"value_state"),code(b,"ENUM_VALUE_STATE","VALID")),uninitialized);
            ProtectedValue old=validated(b,env,directory,cells,c,access,scratchValue(b,component),true,conflict,invalid);
            if(component.type().linear()){
                if(retirement==null)constant(b,old.id(),0,needsCleanup);
                else R8NativeContainedRetirement.root(b,runtime,env,directory,retirement,c,view.allocation(),growth,conflict,needsCleanup,invalid);
            }
            b.jump(ready);b.mark(uninitialized);unused(b,c,invalid);b.mark(ready);
            newValue=prepareInitial(b,env,directory,List.of(component),conflict,invalid).get(0);
            constant(b,and(b,not(b,eq(b,newValue.id(),b.literal(0))),eq(b,newValue.id(),input.word(0,64))),0,conflict);
        }
        var bitmap=R8NativeMemoryTransaction.bitmapPlan(b,directory,access,invalid);
        var renewal=R8NativeArenaAllocator.prepareDynamicRenew(b,runtime,directory,view,newLength,successor,growth,conflict,invalid);
        var ready=retirement==null?null:R8NativeContainedRetirement.prepare(b,runtime,directory,retirement,growth,conflict,invalid);
        race.beforeInPlace(b,directory,successor,b.literal(0),growth,invalid);race.mutationStarted(b);
        if(retirement!=null)R8NativeContainedRetirement.commit(b,runtime,directory,retirement,ready,view.allocation(),view.descriptor(),invalid);
        if(pop){publishCell(b,c,new ProtectedValue(b.literal(0),b.literal(0)),false);R8NativeMemoryTransaction.markBytes(b,bitmap,false);}
        else{R8NativeDynamicLowering.writeElement(b,access.address(),component);publishCell(b,c,newValue,true);R8NativeMemoryTransaction.markBytes(b,bitmap,true);}
        R8NativeArenaAllocator.publishDynamicRenew(b,renewal);ValueShape array=pop?R8NativeDynamicLowering.tupleComponent(env,result,"array"):result;
        b.move(array.word(0,64),successor);b.move(array.word(8,64),newLength);b.move(array.word(16,64),view.capacity());
        return new R8NativeDynamicLowering.OwnerTransition(renewal.original(),successor,view.allocationId(),view.generation(),view.allocationId(),view.generation(),view.length(),newLength,view.capacity());
    }
    static R8NativeDynamicLowering.OwnerTransition renewLength(R8WordBuilder b,R8NativeDynamicLowering.LengthPlan plan,ValueShape input,ValueShape output,
                                                               Environment env,R8NativeArenaAllocator.Runtime runtime,Reg directory,Reg successor,
                                                               R8NativeContainedRetirement.Work retirement,R8NativeDynamicRace.Writer race,Label growth,Label conflict,Label needsCleanup,Label invalid){
        outerOwner(b,env,directory,input,conflict,invalid);View view=plan.source();Reg newLength=plan.newLength();boolean growing=plan.fill()!=null;
        Type element=env.graph().type(input.type().elementTypeId());Cells cells=cells(b,env,directory,view,element,invalid);
        Reg from=growing?view.length():newLength,to=growing?newLength:view.length();
        Reg lo=checkedMultiply(b,from,cells.stride(),invalid),hi=checkedMultiply(b,to,cells.stride(),invalid),bytes=checkedSubtract(b,hi,lo,invalid);
        R8NativeDynamicLowering.leaseAccess(b,view,directory,lo,bytes,true,conflict,invalid);
        var bitmap=R8NativeMemoryTransaction.bitmapPlan(b,directory,new Access(checkedAdd(b,view.base(),lo,invalid),lo,bytes,view.allocation(),view.initMap()),invalid);
        ProtectedValue fill=null;if(growing){
            if(element.linear())constant(b,checkedSubtract(b,to,from,invalid),1,conflict);
            fill=prepareInitial(b,env,directory,List.of(plan.fill()),conflict,invalid).get(0);
            constant(b,and(b,not(b,eq(b,fill.id(),b.literal(0))),eq(b,fill.id(),input.word(0,64))),0,conflict);
        }
        ValueShape template=growing?plan.fill():elementShape(b,env,element);
        Reg i=b.fresh();b.move(i,growing?from:to);Label scan=b.label("protected-array-resize-preflight"),ready=b.label("protected-array-resize-ready");
        b.mark(scan);b.branchZero(growing?ult(b,i,to):ult(b,from,i),ready);if(!growing)b.move(i,sub(b,i,b.literal(1)));Reg c=cell(b,directory,cells,i,invalid);
        if(growing)unused(b,c,invalid);else{
            Label moved=b.label("protected-array-shrink-prior-move"),pending=b.label("protected-array-shrink-cell-ready");
            b.branchZero(eq(b,field(b,c,CELL,"value_state"),code(b,"ENUM_VALUE_STATE","VALID")),moved);
            ProtectedValue old=validated(b,env,directory,cells,c,access(b,cells,i,invalid),scratchValue(b,template),true,conflict,invalid);
            if(element.linear()){
                if(retirement==null)constant(b,old.id(),0,needsCleanup);
                else R8NativeContainedRetirement.root(b,runtime,env,directory,retirement,c,view.allocation(),growth,conflict,needsCleanup,invalid);
            }
            b.jump(pending);b.mark(moved);unused(b,c,invalid);b.mark(pending);
        }
        if(growing)b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(ready);
        var renewal=R8NativeArenaAllocator.prepareDynamicRenew(b,runtime,directory,view,newLength,successor,growth,conflict,invalid);
        var prepared=retirement==null?null:R8NativeContainedRetirement.prepare(b,runtime,directory,retirement,growth,conflict,invalid);
        race.beforeInPlace(b,directory,successor,b.literal(0),growth,invalid);race.mutationStarted(b);
        if(retirement!=null)R8NativeContainedRetirement.commit(b,runtime,directory,retirement,prepared,view.allocation(),view.descriptor(),invalid);
        b.move(i,growing?from:to);Label apply=b.label("protected-array-resize-commit"),done=b.label("protected-array-resize-complete");
        b.mark(apply);b.branchZero(growing?ult(b,i,to):ult(b,from,i),done);if(!growing)b.move(i,sub(b,i,b.literal(1)));Reg row=trustedCell(b,cells,i);
        if(growing)R8NativeDynamicLowering.writeElement(b,add(b,view.base(),binary(b,"MULLO",i,b.literal(cells.stride()))),plan.fill());
        publishCell(b,row,growing?fill:new ProtectedValue(b.literal(0),b.literal(0)),growing);
        if(growing)b.move(i,add(b,i,b.literal(1)));b.jump(apply);b.mark(done);
        R8NativeMemoryTransaction.markBytes(b,bitmap,growing);R8NativeArenaAllocator.publishDynamicRenew(b,renewal);
        b.move(output.word(0,64),successor);b.move(output.word(8,64),newLength);b.move(output.word(16,64),view.capacity());
        return new R8NativeDynamicLowering.OwnerTransition(renewal.original(),successor,view.allocationId(),view.generation(),view.allocationId(),view.generation(),view.length(),newLength,view.capacity());
    }
    private static ValueShape elementShape(R8WordBuilder b,Environment env,Type element){
        int size=env.layouts().get(element.id()).size().intValueExact();List<Piece> pieces=new ArrayList<>();
        for(int i=0;i<size;i+=8)pieces.add(new Piece(b.fresh(),i*8L,Math.min(8,size-i)*8));
        return new ValueShape(element,pieces);
    }
    record Relocation(Cells source,ProtectedValue fill){}
    static Relocation prepareRelocation(R8WordBuilder b,Environment env,Reg directory,View view,Reg newLength,ValueShape fillValue,Label conflict,Label invalid){
        Type element=fillValue.type();Cells cells=cells(b,env,directory,view,element,invalid);
        Reg outer=field(b,view.descriptor(),"DescriptorHeader","descriptor_id");
        R8NativeManagedLowering.guardStoredOwner(b,directory,outer,b.literal(0),conflict,invalid);
        if(element.linear())constant(b,checkedSubtract(b,newLength,view.length(),invalid),1,conflict);
        ProtectedValue fill=prepareInitial(b,env,directory,List.of(fillValue),conflict,invalid).get(0);
        constant(b,and(b,not(b,eq(b,fill.id(),b.literal(0))),eq(b,fill.id(),outer)),0,conflict);
        ValueShape scratch=scratchValue(b,fillValue);Reg i=b.fresh();b.literal(i,0);
        Label scan=b.label("protected-relocation-source-preflight"),unused=b.label("protected-relocation-unused-cell"),next=b.label("protected-relocation-next"),done=b.label("protected-relocation-prepared");
        b.mark(scan);b.branchZero(ult(b,i,view.capacity()),done);Reg c=cell(b,directory,cells,i,invalid);
        b.branchZero(ult(b,i,view.length()),unused);validated(b,env,directory,cells,c,access(b,cells,i,invalid),scratch,true,conflict,invalid);b.jump(next);
        b.mark(unused);unused(b,c,invalid);b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);return new Relocation(cells,fill);
    }
}
