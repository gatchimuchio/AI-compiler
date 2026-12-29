package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeAggregateMemory.ArrayElement;
import aic.R8NativeAggregateMemory.Values;
import aic.R8NativeDynamicLowering.View;
import aic.R8NativeManagedLowering.Environment;
import aic.R8NativeManagedLowering.ValueShape;
import aic.R8TypedCore.Graph;
import aic.R8TypedCore.Type;
import aic.R8TypedCore.Node;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;
import static aic.R8NativeGuardLowering.*;

/** Dynamic aggregate elements use the same active logical subtree as ordinary typed memory. */
final class R8NativeAggregateDynamic {
    private static final String C="TypedCellRecord",A="AllocationHeader",S="SliceDescriptor";
    private R8NativeAggregateDynamic(){}
    static boolean supports(Graph graph,Type element){
        return R8NativeAggregateMemory.supportsArrayElement(graph,element)&&(R8NativeAggregateMemory.supports(graph,element)||R8NativeAggregateMemory.requiresDynamicCarrier(graph,element));
    }
    private static BigInteger maximum(Graph graph,Type type){
        return switch(type.kind()){
            case ARRAY,VECTOR->BigInteger.ONE.add(new BigInteger(type.field(type.kind()==aic.R8TypedCore.TypeKind.ARRAY?"length":"lane_count")).multiply(maximum(graph,graph.type(type.elementTypeId()))));
            case RECORD,TUPLE->BigInteger.ONE.add(type.components().stream().map(c->maximum(graph,graph.type(c.typeId()))).reduce(BigInteger.ZERO,BigInteger::add));
            case UNION,VARIANT->BigInteger.ONE.add(type.components().stream().filter(c->c.typeId()!=null).map(c->maximum(graph,graph.type(c.typeId()))).max(BigInteger::compareTo).orElse(BigInteger.ZERO));
            default->BigInteger.ONE;
        };
    }
    static Reg reservePopulation(R8WordBuilder b,Graph graph,Type type,Reg length,Label overflow){
        BigInteger words=maximum(graph,type).shiftLeft(1);
        if(words.bitLength()>63){constant(b,length,0,overflow);return b.literal(0);}
        return checkedMultiply(b,length,words.longValueExact(),overflow);
    }
    record Initial(List<ArrayElement> elements,Reg cells,Reg paths){Initial{elements=List.copyOf(elements);}}
    static Initial prepareInitial(R8WordBuilder b,Environment env,Reg directory,List<ValueShape> values,R8NativeAggregateMemory.DynamicBinding carriers,Label conflict,Label limit,Label invalid){
        List<ArrayElement> result=new ArrayList<>();Reg count=b.fresh(),paths=b.fresh();b.literal(count,0);b.literal(paths,0);
        for(int i=0;i<values.size();i++){
            ArrayElement next=R8NativeAggregateMemory.prepareArrayElement(b,env,directory,values.get(i),b.literal(i),carriers,conflict,invalid,limit,invalid);
            R8NativeAggregateMemory.forEachArrayOwner(b,next,descriptor->{for(ArrayElement prior:result)
                R8NativeAggregateMemory.forEachArrayOwner(b,prior,other->constant(b,eq(b,descriptor,other),0,conflict));});
            b.move(count,checkedAdd(b,count,next.cellCount(),limit));b.move(paths,checkedAdd(b,paths,next.pathBytes(),limit));result.add(next);
        }
        return new Initial(result,count,paths);
    }
    record Indexed(View view,Table ids,Table cells,Table slices,Reg index,Reg lower,Reg upper,long size,Reg root,Reg rootPath){}
    private static Reg code(R8WordBuilder b,String group,String name){return b.literal(R8NativeSidecars.enumCode(group,name));}
    private static Indexed indexed(R8WordBuilder b,Environment env,Reg directory,View view,Type element,Reg index,Label invalid){
        var layout=env.layouts().get(element.id());long size=layout.size().longValueExact(),stride=layout.stride().longValueExact();
        Reg lower=checkedMultiply(b,index,stride,invalid),upper=checkedAdd(b,lower,b.literal(size),invalid);
        atMost(b,upper,field(b,view.allocation(),A,"size_bytes"),invalid);
        Table ids=slice(b,directory,field(b,view.allocation(),A,"cell_table_ref"),"ID_WORD",invalid),cells=table(b,directory,C,invalid),slices=table(b,directory,S,invalid);
        Reg i=b.fresh(),root=b.fresh(),rootPath=b.fresh(),type=env.index(b,element);b.literal(i,0);b.literal(root,0);b.literal(rootPath,0);
        Label scan=b.label("aggregate-array-index-root"),next=b.label("aggregate-array-index-next"),done=b.label("aggregate-array-root-ready");
        b.mark(scan);b.branchZero(ult(b,i,ids.used()),done);Reg cell=lookup(b,cells,loadWord(b,row(b,ids,i,invalid),0),invalid);
        equal(b,field(b,cell,C,"allocation_id"),view.allocationId(),invalid);equal(b,field(b,cell,C,"generation"),view.generation(),invalid);
        b.branchZero(eq(b,field(b,cell,C,"type_index"),type),next);b.branchZero(and(b,eq(b,field(b,cell,C,"lower"),lower),eq(b,field(b,cell,C,"upper"),upper)),next);
        Reg pathId=field(b,cell,C,"path_slice");Table path=slice(b,directory,pathId,"PATH_STEP",invalid);
        b.branchZero(eq(b,path.used(),b.literal(1)),next);Reg step=row(b,path,b.literal(0),invalid);
        b.branchZero(eq(b,field(b,step,"PathStepRecord","step_kind"),code(b,"ENUM_PATH_KIND","INDEX")),next);
        b.branchZero(eq(b,field(b,step,"PathStepRecord","value_lo"),index),next);constant(b,field(b,step,"PathStepRecord","value_hi"),0,invalid);
        constant(b,field(b,step,"PathStepRecord","tag_type_index"),0,invalid);
        Reg state=field(b,cell,C,"value_state");constant(b,eq(b,state,code(b,"ENUM_VALUE_STATE","UNKNOWN")),0,invalid);
        b.branchZero(eq(b,state,code(b,"ENUM_VALUE_STATE","VALID")),next);constant(b,root,0,invalid);
        expectedField(b,cell,C,"initialized",R8NativeSidecars.enumCode("ENUM_INIT_STATE","INITIALIZED"),invalid);b.move(root,cell);b.move(rootPath,pathId);
        b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);
        return new Indexed(view,ids,cells,slices,index,lower,upper,size,root,rootPath);
    }
    private static R8NativeMemoryTransaction.AccessPlan access(R8WordBuilder b,Indexed actual,boolean read,boolean write,Label invalid){
        nonzero(b,actual.root(),invalid);View view=actual.view();Reg zero=b.literal(0),address=checkedAdd(b,view.base(),actual.lower(),invalid);
        var ref=new Reference(view.descriptor(),view.allocation(),null,view.allocationId(),view.generation(),actual.lower(),actual.lower(),actual.upper(),b.literal(3),zero,
                field(b,view.allocation(),A,"lifetime_id"),actual.rootPath());
        return new R8NativeMemoryTransaction.AccessPlan(ref,new Access(address,actual.lower(),b.literal(actual.size()),view.allocation(),view.initMap()),actual.root(),zero,read,write);
    }
    private static R8NativeAggregateMemory.DynamicBacking currentBacking(R8WordBuilder b,View view,Reg length,long stride){
        return new R8NativeAggregateMemory.DynamicBacking(view.allocationId(),view.generation(),field(b,view.descriptor(),"DescriptorHeader","descriptor_id"),field(b,view.allocation(),A,"owner_actor_id"),field(b,view.allocation(),A,"scope_id"),field(b,view.allocation(),A,"lifetime_id"),view.base(),field(b,view.allocation(),A,"size_bytes"),length,view.capacity(),field(b,view.allocation(),A,"charge_id"),stride,false);
    }
    private static void outer(R8WordBuilder b,Reg directory,ValueShape array,Label conflict,Label invalid){
        R8NativeManagedLowering.guardStoredOwner(b,directory,array.word(0,64),b.literal(0),conflict,invalid);
    }
    static Values preparedRead(R8WordBuilder b,Environment env,Reg directory,Indexed actual,ValueShape value,boolean move,R8NativeAggregateMemory.DynamicBinding carriers,Label conflict,Label limit,Label invalid){
        long stride=env.layouts().get(value.type().id()).stride().longValueExact();
        R8NativeDynamicLowering.leaseAccess(b,actual.view(),directory,actual.lower(),b.literal(actual.size()),actual.index(),checkedAdd(b,actual.index(),b.literal(1),invalid),stride,move,conflict,invalid);
        return R8NativeAggregateMemory.prepareDynamicValues(b,env,directory,access(b,actual,true,move,invalid),value,move,carriers,currentBacking(b,actual.view(),actual.view().length(),stride),actual.index(),conflict,limit,invalid);
    }
    static void get(R8WordBuilder b,ValueShape input,Reg index,ValueShape result,Environment env,Reg directory,R8NativeAggregateMemory.DynamicBinding carriers,Label range,Label conflict,Label invalid){
        View view=R8NativeDynamicLowering.view(b,input,env,directory,invalid);outer(b,directory,input,conflict,invalid);require(b,ult(b,index,view.length()),range);
        preparedRead(b,env,directory,indexed(b,env,directory,view,result.type(),index,invalid),result,false,carriers,conflict,invalid,invalid);
    }
    private static Reg trusted(R8WordBuilder b,Table table,Reg identity){
        Reg lo=b.fresh(),hi=b.fresh(),mid=b.fresh();b.literal(lo,0);b.move(hi,table.used());
        Label loop=b.label("aggregate-array-refind"),match=b.label("aggregate-array-refound"),left=b.label("aggregate-array-search-left");
        b.mark(loop);b.move(mid,add(b,lo,binary(b,"LSHR",sub(b,hi,lo),b.literal(1))));
        Reg row=add(b,table.base(),binary(b,"MULLO",mid,b.literal(table.stride()))),key=loadWord(b,row,0);
        b.branchZero(not(b,eq(b,key,identity)),match);b.branchZero(ult(b,key,identity),left);
        b.move(lo,add(b,mid,b.literal(1)));b.jump(loop);b.mark(left);b.move(hi,mid);b.jump(loop);b.mark(match);return row;
    }
    /** Every currently live cell of the selected index is cleared only after the active owned leaves have been individually admitted. */
    private static void checkCells(R8WordBuilder b,Environment env,Reg directory,Indexed actual,Values values,Label conflict,Label invalid){
        Table types=table(b,directory,"TypeLayoutRecord",invalid);Reg i=b.fresh();b.literal(i,0);
        Label scan=b.label("aggregate-array-cell-preflight"),next=b.label("aggregate-array-cell-next"),done=b.label("aggregate-array-cells-ready");
        b.mark(scan);b.branchZero(ult(b,i,actual.ids().used()),done);
        Reg cell=lookup(b,actual.cells(),loadWord(b,row(b,actual.ids(),i,invalid),0),invalid);
        Table path=slice(b,directory,field(b,cell,C,"path_slice"),"PATH_STEP",invalid);nonzero(b,path.used(),invalid);Reg first=row(b,path,b.literal(0),invalid);
        expectedField(b,first,"PathStepRecord","step_kind",R8NativeSidecars.enumCode("ENUM_PATH_KIND","INDEX"),invalid);
        b.branchZero(eq(b,field(b,first,"PathStepRecord","value_lo"),actual.index()),next);
        atMost(b,actual.lower(),field(b,cell,C,"lower"),invalid);atMost(b,field(b,cell,C,"upper"),actual.upper(),invalid);
        Reg state=field(b,cell,C,"value_state");constant(b,eq(b,state,code(b,"ENUM_VALUE_STATE","UNKNOWN")),0,invalid);
        Label inactive=b.label("aggregate-array-historical-cell");b.branchZero(eq(b,state,code(b,"ENUM_VALUE_STATE","VALID")),inactive);
        Reg descriptor=field(b,cell,C,"descriptor_id"),kind=lookup(b,types,field(b,cell,C,"type_index"),invalid);
        Reg linear=and(b,field(b,kind,"TypeLayoutRecord","lifecycle_flags"),b.literal(128));
        R8NativeManagedLowering.guardCleanup(b,directory,descriptor,field(b,cell,C,"cell_id"),conflict,invalid);
        Label notOwner=b.label("aggregate-array-nonowner");b.branchZero(descriptor,notOwner);b.branchZero(linear,notOwner);
        Reg matched=b.fresh();b.literal(matched,0);
        R8NativeAggregateMemory.forEachOwnedLeaf(b,values,(t,owned,id)->{Label different=b.label("aggregate-array-other-owner");b.branchZero(eq(b,owned,cell),different);equal(b,id,descriptor,invalid);b.literal(matched,1);b.mark(different);});
        nonzero(b,matched,conflict);b.mark(notOwner);b.jump(next);
        b.mark(inactive);require(b,binary(b,"OR",eq(b,state,code(b,"ENUM_VALUE_STATE","MOVED")),binary(b,"OR",eq(b,state,code(b,"ENUM_VALUE_STATE","INVALIDATED")),eq(b,state,code(b,"ENUM_VALUE_STATE","UNINITIALIZED")))),invalid);
        expectedField(b,cell,C,"initialized",R8NativeSidecars.enumCode("ENUM_INIT_STATE","UNINITIALIZED"),invalid);
        constant(b,field(b,cell,C,"descriptor_id"),0,invalid);constant(b,field(b,cell,C,"owner_scope"),0,invalid);
        b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);
    }
    private static void clearCells(R8WordBuilder b,Indexed actual,boolean move){
        Reg i=b.fresh();b.literal(i,0);Label scan=b.label("aggregate-array-clear"),next=b.label("aggregate-array-clear-next"),done=b.label("aggregate-array-cleared");
        b.mark(scan);b.branchZero(ult(b,i,actual.ids().used()),done);
        Reg cell=trusted(b,actual.cells(),loadWord(b,add(b,actual.ids().base(),binary(b,"SHL",i,b.literal(3))),0));
        Reg path=trusted(b,actual.slices(),field(b,cell,C,"path_slice")),first=field(b,path,S,"base");
        b.branchZero(eq(b,loadWord(b,first,R8NativeSidecars.fieldOffset("PathStepRecord","value_lo")),actual.index()),next);
        Label inactive=b.label("aggregate-array-clear-retained-tag");b.branchZero(eq(b,field(b,cell,C,"value_state"),code(b,"ENUM_VALUE_STATE","VALID")),inactive);
        setField(b,cell,C,"value_state",code(b,"ENUM_VALUE_STATE",move?"MOVED":"INVALIDATED"));
        setField(b,cell,C,"initialized",code(b,"ENUM_INIT_STATE","UNINITIALIZED"));b.mark(inactive);
        for(String f:List.of("active_member","tag_present","tag_type","tag_lo","tag_hi","owner_scope","descriptor_id"))setField(b,cell,C,f,b.literal(0));
        b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);
    }
    private static void uniqueInput(R8WordBuilder b,ArrayElement element,ValueShape outer,Label conflict){
        R8NativeAggregateMemory.forEachArrayOwner(b,element,descriptor->constant(b,eq(b,descriptor,outer.word(0,64)),0,conflict));
    }
    static R8NativeDynamicLowering.OwnerTransition mutate(R8WordBuilder b,Node node,List<ValueShape> values,ValueShape result,Environment env,
                                                        R8NativeArenaAllocator.Runtime rt,Reg directory,R8NativeArenaAllocator.IdentityRange ids,
                                                        R8NativeContainedRetirement.Work retirement,R8NativeAggregateMemory.DynamicBinding carriers,R8NativeDynamicRace.Writer race,Label growth,Label range,Label overflow,Label conflict,Label cleanup,Label invalid){
        ValueShape input=values.get(0);View view=R8NativeDynamicLowering.view(b,input,env,directory,invalid);R8NativeDynamicLowering.requireOwner(b,view,conflict);outer(b,directory,input,conflict,invalid);
        boolean pop=node.opId().equals("dynamic_array.pop");ValueShape selected=pop?R8NativeDynamicLowering.tupleComponent(env,result,"value"):values.get(2);
        Reg index,newLength;if(pop){nonzero(b,view.length(),range);newLength=sub(b,view.length(),b.literal(1));index=newLength;}
        else{index=values.get(1).single();newLength=view.length();require(b,ult(b,index,newLength),range);}
        Indexed actual=indexed(b,env,directory,view,selected.type(),index,invalid);
        if(pop){
            Values old=preparedRead(b,env,directory,actual,selected,true,carriers,conflict,overflow,invalid);
            checkCells(b,env,directory,actual,old,conflict,invalid);
        }else R8NativeDynamicDiscard.prepare(b,env,rt,directory,actual,selected.type(),retirement,growth,conflict,cleanup,invalid);
        Reg successor=ids.next(b,invalid);var renew=R8NativeArenaAllocator.prepareDynamicRenew(b,rt,directory,view,newLength,successor,growth,conflict,invalid);
        var bitmap=R8NativeMemoryTransaction.bitmapPlan(b,directory,new Access(checkedAdd(b,view.base(),actual.lower(),invalid),actual.lower(),b.literal(actual.size()),view.allocation(),view.initMap()),invalid);
        ArrayElement replacement=null;R8NativeArenaAllocator.AggregateAppend append=null;
        if(!pop){
            replacement=R8NativeAggregateMemory.prepareArrayElement(b,env,directory,selected,index,carriers,conflict,invalid,overflow,invalid);uniqueInput(b,replacement,input,conflict);
            append=R8NativeArenaAllocator.prepareAggregateAppend(b,rt,directory,view,replacement.cellCount(),replacement.pathBytes(),ids,retirement==null?null:retirement.shadow(),growth,overflow,invalid);
            R8NativeAggregateMemory.admitArrayDestination(b,directory,replacement,carriers,currentBacking(b,view,newLength,env.layouts().get(selected.type().id()).stride().longValueExact()),conflict,invalid);
        }
        var prepared=retirement==null?null:R8NativeContainedRetirement.prepare(b,rt,directory,retirement,growth,conflict,invalid);
        Reg addedSlices=pop?b.literal(0):checkedAdd(b,replacement.cellCount(),b.literal(1),invalid);
        race.beforeInPlace(b,directory,successor,addedSlices,growth,invalid);race.mutationStarted(b);
        if(retirement!=null)R8NativeContainedRetirement.commit(b,rt,directory,retirement,prepared,view.allocation(),view.descriptor(),invalid);
        clearCells(b,actual,pop);
        if(pop)R8NativeMemoryTransaction.markBytes(b,bitmap,false);
        else{
            R8NativeAggregateMemory.writeArrayElementBytes(b,replacement,add(b,view.base(),actual.lower()));
            var rows=R8NativeArenaAllocator.publishAggregateAppend(b,append);R8NativeAggregateMemory.emitArrayElementRows(b,replacement,view.allocationId(),view.generation(),actual.lower(),rows);
            R8NativeArenaAllocator.sealAggregateAppend(b,view,append);R8NativeMemoryTransaction.markBytes(b,bitmap,true);
        }
        R8NativeArenaAllocator.publishDynamicRenew(b,renew);ValueShape array=pop?R8NativeDynamicLowering.tupleComponent(env,result,"array"):result;
        b.move(array.word(0,64),successor);b.move(array.word(8,64),newLength);b.move(array.word(16,64),view.capacity());
        return new R8NativeDynamicLowering.OwnerTransition(renew.original(),successor,view.allocationId(),view.generation(),view.allocationId(),view.generation(),view.length(),newLength,view.capacity());
    }
    private record Population(Table ids,Table cells,Table slices){}
    private static Population population(R8WordBuilder b,Reg directory,View view,Label invalid){
        return new Population(slice(b,directory,field(b,view.allocation(),A,"cell_table_ref"),"ID_WORD",invalid),table(b,directory,C,invalid),table(b,directory,S,invalid));
    }
    /** All historical path rows remain protected until backing retirement. A growing index must have no live former owner. */
    private static void verifyUnused(R8WordBuilder b,Reg directory,View view,Population population,Reg from,Reg to,Label conflict,Label invalid){
        Reg i=b.fresh();b.literal(i,0);Label scan=b.label("aggregate-array-unused-scan"),next=b.label("aggregate-array-unused-next"),done=b.label("aggregate-array-unused-ready");
        b.mark(scan);b.branchZero(ult(b,i,population.ids().used()),done);Reg row=lookup(b,population.cells(),loadWord(b,row(b,population.ids(),i,invalid),0),invalid);
        equal(b,field(b,row,C,"allocation_id"),view.allocationId(),invalid);equal(b,field(b,row,C,"generation"),view.generation(),invalid);
        Table path=slice(b,directory,field(b,row,C,"path_slice"),"PATH_STEP",invalid);nonzero(b,path.used(),invalid);Reg step=row(b,path,b.literal(0),invalid);
        expectedField(b,step,"PathStepRecord","step_kind",R8NativeSidecars.enumCode("ENUM_PATH_KIND","INDEX"),invalid);Reg index=field(b,step,"PathStepRecord","value_lo");
        b.branchZero(and(b,not(b,ult(b,index,from)),ult(b,index,to)),next);
        Reg state=field(b,row,C,"value_state");constant(b,eq(b,state,code(b,"ENUM_VALUE_STATE","UNKNOWN")),0,invalid);constant(b,eq(b,state,code(b,"ENUM_VALUE_STATE","VALID")),0,conflict);
        constant(b,field(b,row,C,"owner_scope"),0,invalid);constant(b,field(b,row,C,"descriptor_id"),0,invalid);
        b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);
    }
    private static void clearRange(R8WordBuilder b,Population population,Reg from,Reg to){
        Reg i=b.fresh();b.literal(i,0);Label scan=b.label("aggregate-array-clear-range"),next=b.label("aggregate-array-clear-range-next"),done=b.label("aggregate-array-range-cleared");
        b.branchZero(ult(b,from,to),done);b.mark(scan);b.branchZero(ult(b,i,population.ids().used()),done);
        Reg cell=trusted(b,population.cells(),loadWord(b,add(b,population.ids().base(),binary(b,"SHL",i,b.literal(3))),0));
        Reg path=trusted(b,population.slices(),field(b,cell,C,"path_slice")),first=field(b,path,S,"base");
        Reg index=loadWord(b,first,R8NativeSidecars.fieldOffset("PathStepRecord","value_lo"));
        b.branchZero(and(b,not(b,ult(b,index,from)),ult(b,index,to)),next);
        Label inactive=b.label("aggregate-array-clear-range-retained-tag");b.branchZero(eq(b,field(b,cell,C,"value_state"),code(b,"ENUM_VALUE_STATE","VALID")),inactive);
        setField(b,cell,C,"value_state",code(b,"ENUM_VALUE_STATE","INVALIDATED"));setField(b,cell,C,"initialized",code(b,"ENUM_INIT_STATE","UNINITIALIZED"));b.mark(inactive);
        for(String field:List.of("active_member","tag_present","tag_type","tag_lo","tag_hi","owner_scope","descriptor_id"))setField(b,cell,C,field,b.literal(0));
        b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);
    }
    static R8NativeDynamicLowering.OwnerTransition renewLength(R8WordBuilder b,R8NativeDynamicLowering.LengthPlan plan,ValueShape input,ValueShape output,
                                                             Environment env,R8NativeArenaAllocator.Runtime runtime,Reg directory,R8NativeArenaAllocator.IdentityRange ids,
                                                             R8NativeContainedRetirement.Work retirement,R8NativeAggregateMemory.DynamicBinding carriers,R8NativeDynamicRace.Writer race,Label growth,Label overflow,Label conflict,Label cleanup,Label invalid){
        View view=plan.source();outer(b,directory,input,conflict,invalid);Reg length=plan.newLength();boolean growing=plan.fill()!=null;
        Type element=env.graph().type(input.type().elementTypeId());long stride=env.layouts().get(element.id()).stride().longValueExact();
        Reg from=growing?view.length():length,to=growing?length:view.length(),lo=checkedMultiply(b,from,stride,overflow),bytes=checkedMultiply(b,checkedSubtract(b,to,from,invalid),stride,overflow);
        R8NativeDynamicLowering.leaseAccess(b,view,directory,lo,bytes,from,to,stride,true,conflict,invalid);
        var bitmap=R8NativeMemoryTransaction.bitmapPlan(b,directory,new Access(checkedAdd(b,view.base(),lo,invalid),lo,bytes,view.allocation(),view.initMap()),invalid);
        var population=population(b,directory,view,invalid);Reg successor=ids.next(b,invalid);
        var renewal=R8NativeArenaAllocator.prepareDynamicRenew(b,runtime,directory,view,length,successor,growth,conflict,invalid);
        if(growing){
            Reg delta=checkedSubtract(b,to,from,invalid);nonzero(b,delta,invalid);if(element.linear())constant(b,delta,1,conflict);
            Reg index=b.fresh();b.move(index,from);
            ArrayElement fill=R8NativeAggregateMemory.prepareArrayElement(b,env,directory,plan.fill(),index,carriers,conflict,invalid,overflow,invalid);uniqueInput(b,fill,input,conflict);
            verifyUnused(b,directory,view,population,from,to,conflict,invalid);
            Reg count=multiply(b,delta,fill.cellCount(),overflow),paths=multiply(b,delta,fill.pathBytes(),overflow);
            var append=R8NativeArenaAllocator.prepareAggregateAppend(b,runtime,directory,view,count,paths,ids,null,growth,overflow,invalid);
            if(R8NativeAggregateMemory.requiresDynamicCarrier(env.graph(),element)){
                var backing=currentBacking(b,view,length,stride);Label admit=b.label("aggregate-array-destination-admit"),admitted=b.label("aggregate-array-destinations-ready");b.mark(admit);b.branchZero(ult(b,index,to),admitted);
                R8NativeAggregateMemory.admitArrayDestination(b,directory,fill,carriers,backing,conflict,invalid);b.move(index,add(b,index,b.literal(1)));b.jump(admit);b.mark(admitted);b.move(index,from);
            }
            race.beforeInPlace(b,directory,successor,checkedAdd(b,count,b.literal(1),invalid),growth,invalid);race.mutationStarted(b);
            var rows=R8NativeArenaAllocator.publishAggregateAppend(b,append);
            Label loop=b.label("aggregate-array-growing-rows"),done=b.label("aggregate-array-grown");
            b.mark(loop);b.branchZero(ult(b,index,to),done);Reg offset=binary(b,"MULLO",index,b.literal(stride));
            R8NativeAggregateMemory.writeArrayElementBytes(b,fill,add(b,view.base(),offset));
            R8NativeAggregateMemory.emitArrayElementRows(b,fill,view.allocationId(),view.generation(),offset,rows);
            b.move(index,add(b,index,b.literal(1)));b.jump(loop);b.mark(done);
            R8NativeArenaAllocator.sealAggregateAppend(b,view,append);R8NativeMemoryTransaction.markBytes(b,bitmap,true);
        }else{
            Reg index=b.fresh();b.move(index,to);
            Label scan=b.label("aggregate-array-shrink-preflight"),done=b.label("aggregate-array-shrink-ready");
            b.mark(scan);b.branchZero(ult(b,from,index),done);b.move(index,sub(b,index,b.literal(1)));
            Indexed actual=indexed(b,env,directory,view,element,index,invalid);
            R8NativeDynamicDiscard.prepare(b,env,runtime,directory,actual,element,retirement,growth,conflict,cleanup,invalid);
            b.jump(scan);b.mark(done);
            var prepared=retirement==null?null:R8NativeContainedRetirement.prepare(b,runtime,directory,retirement,growth,conflict,invalid);
            race.beforeInPlace(b,directory,successor,b.literal(0),growth,invalid);race.mutationStarted(b);
            if(retirement!=null)R8NativeContainedRetirement.commit(b,runtime,directory,retirement,prepared,view.allocation(),view.descriptor(),invalid);
            clearRange(b,population,from,to);R8NativeMemoryTransaction.markBytes(b,bitmap,false);
        }
        R8NativeArenaAllocator.publishDynamicRenew(b,renewal);
        b.move(output.word(0,64),successor);b.move(output.word(8,64),length);b.move(output.word(16,64),view.capacity());
        return new R8NativeDynamicLowering.OwnerTransition(renewal.original(),successor,view.allocationId(),view.generation(),view.allocationId(),view.generation(),view.length(),length,view.capacity());
    }
    private static Reg multiply(R8WordBuilder b,Reg first,Reg second,Label invalid){
        Reg mask=b.literal(0xffff_ffffL),a0=and(b,first,mask),a1=binary(b,"LSHR",first,b.literal(32)),b0=and(b,second,mask),b1=binary(b,"LSHR",second,b.literal(32));
        constant(b,binary(b,"MULLO",a1,b1),0,invalid);Reg low=binary(b,"MULLO",a0,b0),cross=checkedAdd(b,binary(b,"MULLO",a0,b1),binary(b,"MULLO",a1,b0),invalid);
        atMost(b,checkedAdd(b,cross,binary(b,"LSHR",low,b.literal(32)),invalid),mask,invalid);return binary(b,"MULLO",first,second);
    }
    record Relocation(View source,Population population,ArrayElement fill,Reg cells,Reg paths,Type element,R8NativeAggregateMemory.DynamicBinding carriers){}
    static Relocation prepareRelocation(R8WordBuilder b,Environment env,Reg directory,View view,Reg length,ValueShape fillValue,R8NativeAggregateMemory.DynamicBinding carriers,Label conflict,Label overflow,Label invalid){
        Type element=fillValue.type();Reg outer=field(b,view.descriptor(),"DescriptorHeader","descriptor_id");
        R8NativeManagedLowering.guardStoredOwner(b,directory,outer,b.literal(0),conflict,invalid);
        Reg delta=checkedSubtract(b,length,view.length(),invalid);nonzero(b,delta,invalid);if(element.linear())constant(b,delta,1,conflict);
        Reg index=b.fresh();b.move(index,view.length());ArrayElement fill=R8NativeAggregateMemory.prepareArrayElement(b,env,directory,fillValue,index,carriers,conflict,invalid,overflow,invalid);
        R8NativeAggregateMemory.forEachArrayOwner(b,fill,descriptor->constant(b,eq(b,descriptor,outer),0,conflict));
        ValueShape scratch=R8NativeAggregateMemory.scratchShape(b,env,element);Reg i=b.fresh();b.literal(i,0);
        Label scan=b.label("aggregate-array-relocation-values"),ready=b.label("aggregate-array-relocation-validated");
        b.mark(scan);b.branchZero(ult(b,i,view.length()),ready);Indexed actual=indexed(b,env,directory,view,element,i,invalid);
        Values old=preparedRead(b,env,directory,actual,scratch,true,carriers,conflict,overflow,invalid);checkCells(b,env,directory,actual,old,conflict,invalid);
        b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(ready);
        Population population=population(b,directory,view,invalid);verifyUnused(b,directory,view,population,view.length(),view.capacity(),conflict,invalid);
        Reg count=b.fresh(),paths=b.fresh();b.move(count,multiply(b,delta,fill.cellCount(),overflow));b.move(paths,multiply(b,delta,fill.pathBytes(),overflow));b.literal(i,0);
        Label cells=b.label("aggregate-array-relocation-cell-count"),next=b.label("aggregate-array-relocation-cell-next"),done=b.label("aggregate-array-relocation-geometry");
        b.mark(cells);b.branchZero(ult(b,i,population.ids().used()),done);Reg cell=lookup(b,population.cells(),loadWord(b,row(b,population.ids(),i,invalid),0),invalid);
        Reg state=field(b,cell,C,"value_state");constant(b,eq(b,state,code(b,"ENUM_VALUE_STATE","UNKNOWN")),0,invalid);
        b.branchZero(eq(b,state,code(b,"ENUM_VALUE_STATE","VALID")),next);
        Table path=slice(b,directory,field(b,cell,C,"path_slice"),"PATH_STEP",invalid);nonzero(b,path.used(),invalid);Reg step=row(b,path,b.literal(0),invalid);
        expectedField(b,step,"PathStepRecord","step_kind",R8NativeSidecars.enumCode("ENUM_PATH_KIND","INDEX"),invalid);require(b,ult(b,field(b,step,"PathStepRecord","value_lo"),view.length()),invalid);
        equal(b,path.extent(),checkedMultiply(b,path.used(),R8NativeSidecars.stride("PathStepRecord"),invalid),invalid);
        b.move(count,checkedAdd(b,count,b.literal(1),overflow));b.move(paths,checkedAdd(b,paths,path.extent(),overflow));
        b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(cells);b.mark(done);return new Relocation(view,population,fill,count,paths,element,carriers);
    }
    /** A private target is filled by reading the exact active logical source, not copying inactive bytes or padding. */
    static void writeRelocationBytes(R8WordBuilder b,Environment env,Reg directory,Relocation plan,R8NativeAggregateMemory.DynamicBacking backing,Reg length,long stride,Label conflict,Label overflow,Label invalid){
        Reg destination=backing.base();
        ValueShape scratch=R8NativeAggregateMemory.scratchShape(b,env,plan.element());Reg i=b.fresh();b.literal(i,0);
        Label scan=b.label("aggregate-array-relocation-private-copy"),ready=b.label("aggregate-array-relocation-copied");
        b.mark(scan);b.branchZero(ult(b,i,plan.source().length()),ready);Indexed actual=indexed(b,env,directory,plan.source(),plan.element(),i,invalid);
        Values read=preparedRead(b,env,directory,actual,scratch,true,plan.carriers(),conflict,overflow,invalid);
        ArrayElement moved=R8NativeAggregateMemory.relocateArrayElement(b,read,i,overflow);
        R8NativeAggregateMemory.admitArrayDestination(b,directory,moved,plan.carriers(),backing,conflict,invalid);
        R8NativeAggregateMemory.writeArrayElementBytes(b,moved,add(b,destination,binary(b,"MULLO",i,b.literal(stride))));
        b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(ready);b.move(plan.fill().index(),plan.source().length());
        Label fill=b.label("aggregate-array-relocation-private-fill"),done=b.label("aggregate-array-relocation-filled");b.mark(fill);
        b.branchZero(ult(b,plan.fill().index(),length),done);R8NativeAggregateMemory.admitArrayDestination(b,directory,plan.fill(),plan.carriers(),backing,conflict,invalid);R8NativeAggregateMemory.writeArrayElementBytes(b,plan.fill(),add(b,destination,binary(b,"MULLO",plan.fill().index(),b.literal(stride))));
        b.move(plan.fill().index(),add(b,plan.fill().index(),b.literal(1)));b.jump(fill);b.mark(done);
    }
    /** Existing active cells were checked with complete logical reads. Carry their exact path and ownership, under fresh cell/allocation identities. */
    static void emitRelocationRows(R8WordBuilder b,Relocation plan,Reg allocation,Reg generation,Reg length,long stride,R8NativeAggregateMemory.ArrayRows rows){
        Population source=plan.population();Reg i=b.fresh();b.literal(i,0);Label scan=b.label("aggregate-array-relocation-publish-cells"),next=b.label("aggregate-array-relocation-publish-next"),
                fill=b.label("aggregate-array-relocation-old-cells-published");
        b.mark(scan);b.branchZero(ult(b,i,source.ids().used()),fill);
        Reg old=trusted(b,source.cells(),loadWord(b,add(b,source.ids().base(),binary(b,"SHL",i,b.literal(3))),0));
        b.branchZero(eq(b,field(b,old,C,"value_state"),code(b,"ENUM_VALUE_STATE","VALID")),next);
        Reg oldPath=trusted(b,source.slices(),field(b,old,C,"path_slice")),extent=field(b,oldPath,S,"backing_extent"),used=field(b,oldPath,S,"used_count");
        Reg cell=add(b,rows.cellBase(),binary(b,"MULLO",rows.rowIndex(),b.literal(R8NativeSidecars.stride(C)))),path=add(b,rows.sliceBase(),binary(b,"MULLO",rows.rowIndex(),b.literal(R8NativeSidecars.stride(S))));
        for(String field:List.of("type_index","lower","upper","value_state","initialized","active_member","tag_present","tag_type","tag_lo","tag_hi","owner_scope","descriptor_id"))
            setField(b,cell,C,field,field(b,old,C,field));
        for(var item:java.util.Map.of("cell_id",rows.nextCell(),"allocation_id",allocation,"generation",generation,"path_slice",rows.nextSlice(),"charge_id",rows.cellCharge()).entrySet())
            setField(b,cell,C,item.getKey(),item.getValue());
        for(var item:java.util.Map.of("slice_id",rows.nextSlice(),"generation",b.literal(1),"element_kind",code(b,"ENUM_SLICE_KIND","PATH_STEP"),
                "element_stride",b.literal(R8NativeSidecars.stride("PathStepRecord")),"used_count",used,"capacity_count",used,"base",rows.pathCursor(),
                "backing_extent",extent,"charge_id",rows.pathCharge(),"state",code(b,"ENUM_ALLOC_STATE","LIVE")).entrySet())setField(b,path,S,item.getKey(),item.getValue());
        Reg k=b.fresh();b.literal(k,0);Label copy=b.label("aggregate-array-relocation-path-copy"),copied=b.label("aggregate-array-relocation-path-copied");
        b.mark(copy);b.branchZero(ult(b,k,extent),copied);b.storeByte(add(b,rows.pathCursor(),k),0,loadByte(b,add(b,field(b,oldPath,S,"base"),k),0));
        b.move(k,add(b,k,b.literal(1)));b.jump(copy);b.mark(copied);
        b.storeWord(add(b,rows.cellListBase(),binary(b,"SHL",rows.rowIndex(),b.literal(3))),0,rows.nextCell());
        b.move(rows.pathCursor(),add(b,rows.pathCursor(),extent));b.move(rows.nextCell(),add(b,rows.nextCell(),b.literal(1)));
        b.move(rows.nextSlice(),add(b,rows.nextSlice(),b.literal(1)));b.move(rows.rowIndex(),add(b,rows.rowIndex(),b.literal(1)));
        b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(fill);
        b.move(plan.fill().index(),plan.source().length());Label loop=b.label("aggregate-array-relocation-fill-cells"),done=b.label("aggregate-array-relocation-all-cells");
        b.mark(loop);b.branchZero(ult(b,plan.fill().index(),length),done);
        R8NativeAggregateMemory.emitArrayElementRows(b,plan.fill(),allocation,generation,binary(b,"MULLO",plan.fill().index(),b.literal(stride)),rows);
        b.move(plan.fill().index(),add(b,plan.fill().index(),b.literal(1)));b.jump(loop);b.mark(done);
    }
}
