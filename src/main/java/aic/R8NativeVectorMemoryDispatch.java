package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeGuardLowering.Reference;
import aic.R8NativeManagedLowering.Piece;
import aic.R8NativeManagedLowering.ValueShape;
import aic.R8NativeOrdinaryDispatch.Binding;
import aic.R8TypedCore.Graph;
import aic.R8TypedCore.Node;
import aic.R8TypedCore.Type;
import aic.R8TypedCore.TypeKind;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import static aic.R8NativeGuardLowering.*;

/** DP06 ordinary vector memory: all active guards first, one event, then ascending actual lane accesses. */
final class R8NativeVectorMemoryDispatch {
    private record Lane(R8NativeRaceLowering.LaneRange range,Reg cell,Reg initializedBase,Reg knownBase,List<Piece> pieces,long bitOffset){}
    private R8NativeVectorMemoryDispatch(){}
    static boolean supports(Graph graph,Node node,List<Type> types){
        String op=node.opId();if(!Set.of("vector.load","vector.store","vector.masked_load","vector.masked_store").contains(op)||
                !"MANAGED".equals(R8TypedCore.text(node.attributes(),"boundary_mode"))||R8TypedCore.bool(node.attributes(),"volatile")||types.isEmpty())return false;
        Type base=types.get(0);if(base.kind()!=TypeKind.REFERENCE||"SHARED_SYNC".equals(base.field("ownership"))||"ATOMIC".equals(base.field("access_mode")))return false;
        boolean write=op.endsWith("store"),masked=op.contains("masked");
        int count=write?(masked?3:2):masked?("merge".equals(R8TypedCore.text(node.attributes(),"inactive_policy"))?3:2):1;
        if(types.size()!=count)return false;Type vector=write?types.get(1):node.resultType();if(vector==null||vector.kind()!=TypeKind.VECTOR)return false;
        Type referent=graph.types().get(base.referentTypeId()),scalar=graph.types().get(vector.elementTypeId());
        if(referent==null||scalar==null||!Set.of(TypeKind.BOOL,TypeKind.INT,TypeKind.FLOAT).contains(scalar.kind())||!Set.of(vector.id(),scalar.id()).contains(referent.id()))return false;
        return true;
    }
    static Reg emit(R8WordBuilder b,Node node,List<ValueShape> values,ValueShape result,Binding binding,Label unknown){
        var env=binding.managed();if(!supports(env.graph(),node,values.stream().map(ValueShape::type).toList()))throw invalid("Exact ordinary vector memory operation required");
        boolean write=node.opId().endsWith("store"),masked=node.opId().contains("masked");ValueShape vector=write?values.get(1):result,base=values.get(0),mask=masked?values.get(write?2:1):null;
        ValueShape merge=!write&&masked&&"merge".equals(R8TypedCore.text(node.attributes(),"inactive_policy"))?values.get(2):null;
        Type element=env.graph().types().get(vector.type().elementTypeId());var layout=env.layouts().get(vector.type().id());var laneLayout=env.layouts().get(element.id());
        int count=layout.repeat().count().intValueExact();long stride=layout.repeat().stride().longValueExact(),size=laneLayout.size().longValueExact(),alignment=laneLayout.alignment().longValueExact();
        if(size<=0||stride<size)throw invalid("Exact disjoint scalar vector lane layout required");
        if(mask!=null&&(mask.type().kind()!=TypeKind.VECTOR||!"bool".equals(mask.type().elementTypeId())||env.layouts().get(mask.type().id()).repeat().count().intValueExact()!=count))throw invalid("Exact accepted bool mask geometry differs");
        if(merge!=null&&!merge.type().equals(vector.type()))throw invalid("Exact accepted merge vector geometry differs");
        List<Reg> active=new ArrayList<>();Reg any=b.fresh(),first=b.fresh(),all=b.fresh();b.literal(any,0);b.literal(first,0);b.literal(all,1);
        for(int j=0;j<count;j++){
            Reg enabled=masked?mask.word(j,8):b.literal(1);atMost(b,enabled,b.literal(1),unknown);active.add(enabled);
            Label already=b.label("vector-first-active");b.branchZero(and(b,enabled,not(b,any)),already);b.literal(first,j);b.mark(already);
            b.move(any,binary(b,"OR",any,enabled));b.move(all,and(b,all,enabled));
            if(!write){List<Piece> output=pieces(vector,j,stride),fallback=merge==null?List.of():pieces(merge,j,stride);
                if(merge!=null&&fallback.size()!=output.size())throw invalid("Exact merge piece population differs");
                for(int i=0;i<output.size();i++){if(merge==null)b.literal(output.get(i).register(),0);else b.move(output.get(i).register(),fallback.get(i).register());}}
        }
        Label attempt=b.label("vector-memory-attempt"),empty=b.label("vector-memory-no-active"),capacity=b.label("vector-memory-capacity"),done=b.label("vector-memory-result");Reg status=b.fresh();
        b.mark(attempt);b.branchZero(any,empty);
        activePath(b,node,binding,base,vector,element,active,first,all,count,stride,size,alignment,write,status,capacity,done,unknown);
        b.mark(empty);emptyPath(b,node,binding,status,capacity,done,unknown);
        b.mark(capacity);if(binding.growth()==null){b.literal(status,3);b.jump(done);}else{
            Reg reply=binding.growth().grow(b,binding.runtime(),node,unknown);b.branchZero(reply,attempt);
            Label limit=b.label("vector-memory-growth-limit"),blocked=b.label("vector-memory-growth-blocked");b.branchZero(not(b,eq(b,reply,b.literal(1))),limit);
            Reg known=binary(b,"OR",eq(b,reply,b.literal(2)),binary(b,"OR",eq(b,reply,b.literal(3)),eq(b,reply,b.literal(5))));b.branchZero(known,unknown);b.jump(blocked);
            b.mark(limit);b.trap("RESOURCE_LIMIT",null);b.mark(blocked);b.literal(status,3);b.jump(done);
        }
        b.mark(done);return status;
    }
    private static void emptyPath(R8WordBuilder b,Node node,Binding binding,Reg status,Label capacity,Label done,Label unknown){
        var runtime=binding.runtime();var env=binding.managed();Label bad=b.label("vector-empty-invalid"),lockedCapacity=b.label("vector-empty-capacity");
        Reg directory=directory(b,env.context(),unknown),gate=directoryLock(b,directory);acquire(b,gate);
        var actual=binding.authority().prepare(b,runtime,directory,node,false,lockedCapacity,bad);
        if(actual.clock()!=null)throw invalid("All-inactive vector must not advance actor clock");
        equal(b,actual.actorGeneration(),binding.actorGeneration(),bad);equal(b,actual.sourceSite(),binding.sourceSite(),bad);
        nonzero(b,actual.reservationId(),bad);nonzero(b,actual.observationId(),bad);constant(b,actual.eventId(),0,bad);
        release(b,gate);binding.authority().committed(b,runtime,node,actual,null,unknown);b.literal(status,0);b.jump(done);
        b.mark(bad);release(b,gate);b.jump(unknown);b.mark(lockedCapacity);release(b,gate);b.jump(capacity);
    }
    private static void activePath(R8WordBuilder b,Node node,Binding binding,ValueShape base,ValueShape vector,Type element,List<Reg> active,Reg first,Reg all,
                                   int count,long stride,long size,long alignment,boolean write,Reg status,Label capacity,Label done,Label unknown){
        var env=binding.managed();var runtime=binding.runtime();boolean vectorBase=base.type().referentTypeId().equals(vector.type().id()),boolLane=element.kind()==TypeKind.BOOL;
        Label guard=b.label("vector-active-lane-guard"),overflow=b.label("vector-active-lane-overflow"),bad=b.label("vector-memory-invalid"),lockedCapacity=b.label("vector-memory-locked-capacity"),
                postCapacity=b.label("vector-memory-staged-capacity"),postInvalid=b.label("vector-memory-staged-invalid"),raceFailure=b.label("vector-memory-race");
        Reg failingLane=b.fresh();b.move(failingLane,first);Label nonnull=b.label("vector-base-present");b.branchZero(eq(b,base.single(),b.literal(0)),nonnull);b.trap("ACTIVE_LANE_MEMORY_GUARD_FAILURE",failingLane);b.mark(nonnull);
        var stage=binding.authority().stage(b,runtime,node,capacity,unknown);var ids=R8NativeRaceLowering.reserveLanes(b,runtime,stage,count,unknown);
        Reg directory=directory(b,env.context(),unknown),gate=directoryLock(b,directory);acquire(b,gate);
        Reference ref=reference(b,directory,base.single(),env.index(b,base.type()),guard,bad);
        require(b,not(b,eq(b,field(b,ref.allocation(),"AllocationHeader","kind"),b.literal(R8NativeSidecars.enumCode("ENUM_ALLOCATION_KIND","EXTERN_REGION")))),guard);
        Reg baseAddress=checkedAdd(b,field(b,ref.allocation(),"AllocationHeader","physical_base"),ref.offset(),bad);
        BigInteger declared=new BigInteger(R8TypedCore.text(node.attributes(),"alignment"));
        if(declared.signum()<=0||!declared.and(declared.subtract(BigInteger.ONE)).equals(BigInteger.ZERO)||declared.bitLength()>64)throw invalid("Adopted vector base alignment differs");
        constant(b,and(b,baseAddress,b.literal(declared.subtract(BigInteger.ONE))),0,guard);
        Reg viewId=field(b,ref.payload(),"ReferencePayload","logical_view_id"),viewIndex=b.fresh(),viewCount=b.fresh();b.literal(viewIndex,0);b.literal(viewCount,0);Label direct=b.label("vector-direct-base");
        b.branchZero(viewId,direct);Reg view=lookup(b,table(b,directory,"LogicalViewRecord",bad),viewId,bad);
        equal(b,field(b,view,"LogicalViewRecord","allocation_id"),ref.allocationId(),bad);equal(b,field(b,view,"LogicalViewRecord","generation"),ref.generation(),bad);
        equal(b,field(b,view,"LogicalViewRecord","element_type"),env.index(b,vectorBase?vector.type():element),bad);
        b.move(viewIndex,field(b,view,"LogicalViewRecord","index"));b.move(viewCount,field(b,view,"LogicalViewRecord","count"));b.mark(direct);
        List<Lane> lanes=new ArrayList<>();
        for(int j=0;j<count;j++){
            Reg enabled=active.get(j),address=b.fresh(),offset=b.fresh(),length=b.fresh(),cell=b.fresh(),initBase=b.fresh(),knownBase=b.fresh();
            for(Reg r:List.of(address,offset,length,cell,initBase,knownBase))b.literal(r,0);
            Label inactive=b.label("vector-lane-guard-inactive"),noView=b.label("vector-lane-direct");b.branchZero(enabled,inactive);b.literal(failingLane,j);
            b.branchZero(viewId,noView);Reg logical=vectorBase?viewIndex:checkedAdd(b,viewIndex,b.literal(j),overflow);require(b,ult(b,logical,viewCount),guard);b.mark(noView);
            b.move(offset,checkedAdd(b,ref.offset(),b.literal(Math.multiplyExact(j,stride)),overflow));b.literal(length,size);
            var access=R8NativeMemoryTransaction.vectorLanePreflight(b,directory,ref,offset,env.index(b,element),env.index(b,vector.type()),env.actor(),env.scope(),length,alignment,j,vectorBase,boolLane,write,guard,bad);
            binding.authority().admitAccess(b,runtime,directory,node,access,guard,bad);b.move(address,access.access().address());b.move(cell,access.cell());
            List<Piece> actual=pieces(vector,j,stride);if(write){
                if(boolLane)atMost(b,actual.get(0).register(),b.literal(1),guard);
                var bitmap=R8NativeMemoryTransaction.bitmapPlan(b,directory,access.access(),bad);b.move(initBase,bitmap.initialized().base());b.move(knownBase,bitmap.known().base());
            }
            b.mark(inactive);
            Reference laneRef=new Reference(ref.descriptor(),ref.allocation(),ref.payload(),ref.allocationId(),ref.generation(),offset,ref.lower(),ref.upper(),ref.rights(),ref.leaseId(),ref.life());
            lanes.add(new Lane(new R8NativeRaceLowering.LaneRange(enabled,laneRef,address,length),cell,initBase,knownBase,actual,Math.multiplyExact(Math.multiplyExact(j,stride),8)));
        }
        Reg fullRoot=b.fresh();b.literal(fullRoot,0);
        if(write&&vectorBase){
            Label partial=b.label("vector-root-partial");b.branchZero(all,partial);
            b.move(fullRoot,R8NativeMemoryTransaction.vectorRootCell(b,directory,ref,env.index(b,vector.type()),b.literal(env.layouts().get(vector.type().id()).size().longValueExact()),guard,bad));b.mark(partial);
        }
        if(write&&boolLane)for(int j=0;j<count;j++){
            Lane lane=lanes.get(j);Label proven=b.label("vector-bool-destination-proven");b.branchZero(lane.range().active(),proven);b.literal(failingLane,j);
            b.branchZero(eq(b,lane.cell(),b.literal(0)),proven);
            if(vectorBase){
                Label existingRoot=b.label("vector-bool-root-proof");
                b.branchZero(and(b,all,not(b,eq(b,fullRoot,b.literal(0)))),existingRoot);b.jump(proven);b.mark(existingRoot);
                // Exact enclosing VALID root is needed only when no leaf record exists and the full vector is not replaced.
                typedCell(b,directory,ref,env.index(b,vector.type()),b.literal(env.layouts().get(vector.type().id()).size().longValueExact()),true,guard);
            }else b.jump(guard);
            b.mark(proven);
        }
        var actual=binding.authority().prepare(b,runtime,directory,node,true,lockedCapacity,bad);
        if(actual.clock()==null)throw invalid("Active vector ordinary occurrence clock absent");
        nonzero(b,actual.reservationId(),postInvalid);nonzero(b,actual.observationId(),postInvalid);nonzero(b,actual.eventId(),postInvalid);
        equal(b,actual.actorGeneration(),binding.actorGeneration(),postInvalid);equal(b,actual.sourceSite(),binding.sourceSite(),postInvalid);
        equal(b,actual.eventId(),actual.clock().eventId(),postInvalid);equal(b,actual.clock().actorId(),runtime.actor(),postInvalid);equal(b,actual.clock().actorGeneration(),binding.actorGeneration(),postInvalid);
        for(int j=0;j<count;j++){
            var lane=lanes.get(j).range();Label inactive=b.label("vector-race-inactive");b.branchZero(lane.active(),inactive);b.literal(failingLane,j);
            racePreflight(b,directory,lane.reference(),lane.length(),actual.clock().clockId(),write,raceFailure,postInvalid);b.mark(inactive);
        }
        var race=R8NativeRaceLowering.prepareLanes(b,runtime,directory,lanes.stream().map(Lane::range).toList(),actual.actorGeneration(),actual.clock().clockId(),actual.eventId(),actual.observationId(),write,stage,ids,postCapacity,postInvalid);
        for(Lane lane:lanes){
            Label inactive=b.label("vector-effect-inactive");b.branchZero(lane.range().active(),inactive);
            scalarBytes(b,lane,write);
            if(write)R8NativeMemoryTransaction.initializeLane(b,lane.initializedBase(),lane.knownBase(),lane.range().reference().offset(),lane.range().length(),lane.cell());
            b.mark(inactive);
        }
        if(write&&vectorBase){Label skipRoot=b.label("vector-root-no-update");b.branchZero(fullRoot,skipRoot);R8NativeMemoryTransaction.markPlainCell(b,fullRoot);b.mark(skipRoot);}
        R8NativeRaceLowering.commit(b,race);R8NativeClockLowering.commit(b,actual.clock());release(b,gate);
        binding.authority().committed(b,runtime,node,actual,race,unknown);b.literal(status,0);b.jump(done);
        b.mark(guard);release(b,gate);b.trap("ACTIVE_LANE_MEMORY_GUARD_FAILURE",failingLane);
        b.mark(overflow);release(b,gate);b.trap("OFFSET_OVERFLOW",failingLane);
        b.mark(bad);release(b,gate);b.jump(unknown);
        b.mark(raceFailure);release(b,gate);binding.authority().notStarted(b,runtime,node,actual,unknown);b.trap("RACE_GUARD_FAILURE",failingLane);
        b.mark(postInvalid);release(b,gate);binding.authority().notStarted(b,runtime,node,actual,unknown);b.jump(unknown);
        b.mark(postCapacity);release(b,gate);binding.authority().notStarted(b,runtime,node,actual,unknown);b.jump(capacity);
        b.mark(lockedCapacity);release(b,gate);b.jump(capacity);
    }
    private static List<Piece> pieces(ValueShape vector,int lane,long stride){
        long begin=Math.multiplyExact(Math.multiplyExact(lane,stride),8),end=Math.addExact(begin,Math.multiplyExact(stride,8));
        List<Piece> pieces=vector.pieces().stream().filter(p->p.bitOffset()>=begin&&Math.addExact(p.bitOffset(),p.bitWidth())<=end).toList();
        if(pieces.isEmpty()||pieces.stream().anyMatch(p->(p.bitOffset()&7)!=0||(p.bitWidth()&7)!=0))throw invalid("Actual scalar vector lane pieces differ");return pieces;
    }
    private static void scalarBytes(R8WordBuilder b,Lane lane,boolean write){
        for(Piece piece:lane.pieces()){
            long offset=(piece.bitOffset()-lane.bitOffset())/8;
            if(write){for(int i=0;i<piece.bitWidth()/8;i++){
                Reg value=i==0?piece.register():binary(b,"LSHR",piece.register(),b.literal(8L*i));b.storeByte(lane.range().address(),offset+i,value);
            }}else{
                Reg word=b.fresh();b.literal(word,0);for(int i=0;i<piece.bitWidth()/8;i++){
                    Reg value=loadByte(b,lane.range().address(),offset+i);if(i!=0)value=binary(b,"SHL",value,b.literal(8L*i));b.move(word,binary(b,"OR",word,value));
                }b.move(piece.register(),word);
            }
        }
    }
}
