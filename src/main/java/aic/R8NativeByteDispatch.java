package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeManagedLowering.ValueShape;
import aic.R8NativeMemoryTransaction.AccessPlan;
import aic.R8NativeOrdinaryDispatch.Binding;
import aic.R8NativeOrdinaryDispatch.Occurrence;
import aic.R8TypedCore.Node;
import aic.R8TypedCore.Type;
import aic.R8TypedCore.TypeKind;
import java.util.List;
import java.util.Set;
import static aic.R8NativeGuardLowering.*;

/** Checked managed byte write/copy routes; one ordinary event and one complete memory transaction. */
final class R8NativeByteDispatch {
    private R8NativeByteDispatch(){}
    private static boolean ordinary(Type t){return t.kind()==TypeKind.REFERENCE&&!"SHARED_SYNC".equals(t.field("ownership"))&&!"ATOMIC".equals(t.field("access_mode"));}
    static boolean supports(Node node,List<Type> operands){
        if(!Set.of("memcpy","memmove","memset","store.bytes","load.bytes").contains(node.opId()))return false;
        if(operands.size()!=(Set.of("store.bytes","load.bytes").contains(node.opId())?2:3)||!ordinary(operands.get(0)))return false;
        return switch(node.opId()){
            case "memcpy","memmove"->ordinary(operands.get(1));
            case "store.bytes"->operands.get(1).kind()==TypeKind.BYTES;
            default->true;
        };
    }
    static Reg emit(R8WordBuilder b,Node node,List<ValueShape> values,ValueShape result,Binding binding,Label unknown){
        if(node.opId().equals("load.bytes"))return load(b,node,values,result,binding,unknown);
        if(!supports(node,values.stream().map(ValueShape::type).toList())||result!=null&&result.type().kind()!=TypeKind.VOID)throw invalid("Actual validated managed byte operation required");
        boolean store=node.opId().equals("store.bytes"),copy=Set.of("memcpy","memmove").contains(node.opId());
        Reg length=store?values.get(1).word(8,64):values.get(2).single(),status=b.fresh();
        Label attempt=b.label("byte-memory-attempt"),capacity=b.label("byte-memory-capacity"),empty=b.label("byte-memory-empty"),done=b.label("byte-memory-result");
        b.mark(attempt);b.branchZero(length,empty);
        path(b,node,values,binding,length,store,copy,true,status,capacity,done,unknown);
        b.mark(empty);path(b,node,values,binding,length,store,copy,false,status,capacity,done,unknown);
        b.mark(capacity);
        if(binding.growth()==null){b.literal(status,3);b.jump(done);}
        else {
            Reg reply=binding.growth().grow(b,binding.runtime(),node,unknown);b.branchZero(reply,attempt);
            Label limit=b.label("byte-memory-growth-limit"),blocked=b.label("byte-memory-growth-blocked");
            b.branchZero(not(b,eq(b,reply,b.literal(1))),limit);
            Reg known=binary(b,"OR",eq(b,reply,b.literal(2)),binary(b,"OR",eq(b,reply,b.literal(3)),eq(b,reply,b.literal(5))));
            b.branchZero(known,unknown);b.jump(blocked);b.mark(limit);b.trap("RESOURCE_LIMIT",null);
            b.mark(blocked);b.literal(status,3);b.jump(done);
        }
        b.mark(done);return status;
    }
    private static Reg load(R8WordBuilder b,Node node,List<ValueShape> values,ValueShape result,Binding binding,Label unknown){
        if(!supports(node,values.stream().map(ValueShape::type).toList())||result==null||result.type().kind()!=TypeKind.BYTES)throw invalid("Exact load.bytes result/operands required");
        Reg length=values.get(1).single(),status=b.fresh();Label attempt=b.label("byte-read-attempt"),empty=b.label("byte-read-empty"),capacity=b.label("byte-read-capacity"),done=b.label("byte-read-result");
        b.mark(attempt);b.branchZero(length,empty);loadPath(b,node,values.get(0),result,binding,length,true,status,capacity,done,unknown);
        b.mark(empty);loadPath(b,node,values.get(0),result,binding,length,false,status,capacity,done,unknown);
        b.mark(capacity);if(binding.growth()==null){b.literal(status,3);b.jump(done);}else{
            Reg reply=binding.growth().grow(b,binding.runtime(),node,unknown);b.branchZero(reply,attempt);
            Label limit=b.label("byte-read-growth-limit"),blocked=b.label("byte-read-growth-blocked");
            b.branchZero(not(b,eq(b,reply,b.literal(1))),limit);
            Reg known=binary(b,"OR",eq(b,reply,b.literal(2)),binary(b,"OR",eq(b,reply,b.literal(3)),eq(b,reply,b.literal(5))));b.branchZero(known,unknown);b.jump(blocked);
            b.mark(limit);b.trap("RESOURCE_LIMIT",null);b.mark(blocked);b.literal(status,3);b.jump(done);
        }
        b.mark(done);return status;
    }
    private static void loadPath(R8WordBuilder b,Node node,ValueShape source,ValueShape result,Binding binding,Reg length,boolean nonempty,
                                 Reg status,Label capacity,Label done,Label unknown){
        var env=binding.managed();var runtime=binding.runtime();
        Label refDenied=b.label("byte-read-reference"),ownerDenied=b.label("byte-read-owner"),initDenied=b.label("byte-read-uninitialized"),bad=b.label("byte-read-invalid"),
                lockedCapacity=b.label("byte-read-locked-capacity"),postCapacity=b.label("byte-read-staged-capacity"),postInvalid=b.label("byte-read-staged-invalid"),
                overflow=b.label("byte-read-staged-overflow"),raceFailure=b.label("byte-read-race");
        checkNonNull(b,source.single());
        R8NativeRaceLowering.Staging stage=nonempty?binding.authority().stage(b,runtime,node,capacity,unknown):null;
        var ids=nonempty?R8NativeRaceLowering.reserve(b,runtime,stage,7,unknown):null;
        Reg directory=directory(b,env.context(),unknown),gate=directoryLock(b,directory);acquire(b,gate);
        AccessPlan src=R8NativeMemoryTransaction.bytePreflight(b,directory,source.single(),env.index(b,source.type()),env.actor(),env.scope(),length,false,refDenied,ownerDenied,bad);
        binding.authority().admitAccess(b,runtime,directory,node,src,ownerDenied,bad);
        if(nonempty)initialized(b,directory,src.access(),initDenied,bad);
        Occurrence actual=binding.authority().prepare(b,runtime,directory,node,nonempty,lockedCapacity,bad);
        if(nonempty!=(actual.clock()!=null))throw invalid("Actual load.bytes occurrence clock differs");
        equal(b,actual.actorGeneration(),binding.actorGeneration(),postInvalid);equal(b,actual.sourceSite(),binding.sourceSite(),postInvalid);
        nonzero(b,actual.reservationId(),postInvalid);nonzero(b,actual.observationId(),postInvalid);
        if(nonempty){
            nonzero(b,actual.eventId(),postInvalid);equal(b,actual.eventId(),actual.clock().eventId(),postInvalid);
            equal(b,actual.clock().actorId(),runtime.actor(),postInvalid);equal(b,actual.clock().actorGeneration(),binding.actorGeneration(),postInvalid);
            racePreflight(b,directory,src.reference(),length,actual.clock().clockId(),false,raceFailure,postInvalid);
            var combined=R8NativeRaceLowering.prepareImmutableRead(b,runtime,directory,src.reference(),length,src.access().address(),env.index(b,result.type()),
                    actual.actorGeneration(),actual.clock().clockId(),actual.eventId(),actual.observationId(),stage,ids,postCapacity,overflow,postInvalid);
            R8NativeArenaAllocator.writeImmutable(b,combined.result());R8NativeRaceLowering.commit(b,combined.race());
            R8NativeArenaAllocator.publishImmutable(b,combined.result());R8NativeClockLowering.commit(b,actual.clock());
            release(b,gate);binding.authority().committedAllocation(b,runtime,node,actual,combined.race(),combined.result().allocation(),unknown);
            b.move(result.word(0,64),combined.result().allocation().descriptorId());b.move(result.word(8,64),length);
        }else{
            constant(b,actual.eventId(),0,postInvalid);release(b,gate);binding.authority().committed(b,runtime,node,actual,null,unknown);
            b.literal(result.word(0,64),0);b.literal(result.word(8,64),0);
        }
        b.literal(status,0);b.jump(done);
        b.mark(refDenied);release(b,gate);b.trap("STALE_OR_OUT_OF_BOUNDS_REFERENCE",null);b.mark(ownerDenied);release(b,gate);b.trap("REFERENCE_OWNERSHIP_FAILURE",null);
        if(nonempty){b.mark(initDenied);release(b,gate);b.trap("UNINITIALIZED_MEMORY",null);}
        b.mark(bad);release(b,gate);b.jump(unknown);
        b.mark(postInvalid);release(b,gate);binding.authority().notStarted(b,runtime,node,actual,unknown);b.jump(unknown);
        if(nonempty){
            b.mark(raceFailure);release(b,gate);binding.authority().notStarted(b,runtime,node,actual,unknown);b.trap("RACE_GUARD_FAILURE",null);
            b.mark(overflow);release(b,gate);binding.authority().notStarted(b,runtime,node,actual,unknown);b.trap("SIZE_OVERFLOW",null);
            b.mark(postCapacity);release(b,gate);binding.authority().notStarted(b,runtime,node,actual,unknown);b.jump(capacity);
        }
        b.mark(lockedCapacity);release(b,gate);b.jump(capacity);
    }
    private static void path(R8WordBuilder b,Node node,List<ValueShape> values,Binding binding,Reg length,boolean store,boolean copy,boolean nonempty,
                             Reg status,Label capacity,Label done,Label unknown){
        var env=binding.managed();var runtime=binding.runtime();ValueShape destination=values.get(0),source=copy?values.get(1):null;
        Label refDenied=b.label("byte-memory-reference"),ownerDenied=b.label("byte-memory-owner"),bad=b.label("byte-memory-invalid"),overlap=b.label("byte-memory-overlap"),
                lockedCapacity=b.label("byte-memory-locked-capacity"),postCapacity=b.label("byte-memory-staged-capacity"),postInvalid=b.label("byte-memory-staged-invalid"),
                raceFailure=b.label("byte-memory-race"),postOwner=b.label("byte-memory-staged-owner");
        checkNonNull(b,destination.single());if(copy)checkNonNull(b,source.single());
        R8NativeRaceLowering.Staging stage=nonempty?binding.authority().stage(b,runtime,node,capacity,unknown):null;
        var ids=nonempty?R8NativeRaceLowering.reserve(b,runtime,stage,unknown):null;
        Reg directory=directory(b,env.context(),unknown),gate=directoryLock(b,directory);acquire(b,gate);
        AccessPlan dst=R8NativeMemoryTransaction.bytePreflight(b,directory,destination.single(),env.index(b,destination.type()),env.actor(),env.scope(),length,true,refDenied,ownerDenied,bad);
        binding.authority().admitAccess(b,runtime,directory,node,dst,ownerDenied,bad);
        AccessPlan src=null;R8NativeMemoryTransaction.RawCopy copyPlan=null;Reg immutableAddress=null,pattern=null;
        if(copy){
            src=R8NativeMemoryTransaction.bytePreflight(b,directory,source.single(),env.index(b,source.type()),env.actor(),env.scope(),length,false,refDenied,ownerDenied,bad);
            binding.authority().admitAccess(b,runtime,directory,node,src,ownerDenied,bad);
            if(nonempty)copyPlan=R8NativeMemoryTransaction.prepareRawCopy(b,directory,src,dst,node.opId().equals("memmove"),overlap,bad);
        }else if(store){
            var bytes=R8NativeManagedLowering.immutable(b,values.get(1),env,directory,bad);equal(b,bytes.length(),length,bad);immutableAddress=bytes.address();
            if(nonempty){
                Reg sourceEnd=checkedAdd(b,immutableAddress,length,bad),destinationEnd=checkedAdd(b,dst.access().address(),length,bad);
                constant(b,and(b,ult(b,immutableAddress,destinationEnd),ult(b,dst.access().address(),sourceEnd)),0,bad);
            }
        }else {pattern=values.get(1).single();equal(b,and(b,pattern,b.literal(255)),pattern,bad);}
        var destinationMap=nonempty&&!copy?R8NativeMemoryTransaction.bitmapPlan(b,directory,dst.access(),bad):null;
        Occurrence occurrence=binding.authority().prepare(b,runtime,directory,node,nonempty,lockedCapacity,bad);
        if(nonempty!=(occurrence.clock()!=null))throw invalid("Actual nonempty byte transaction clock differs");
        equal(b,occurrence.actorGeneration(),binding.actorGeneration(),postInvalid);equal(b,occurrence.sourceSite(),binding.sourceSite(),postInvalid);
        nonzero(b,occurrence.reservationId(),postInvalid);nonzero(b,occurrence.observationId(),postInvalid);
        R8NativeRaceLowering.Prepared race=null;
        if(nonempty){
            nonzero(b,occurrence.eventId(),postInvalid);nonzero(b,occurrence.actorGeneration(),postInvalid);
            equal(b,occurrence.eventId(),occurrence.clock().eventId(),postInvalid);
            equal(b,occurrence.clock().actorId(),runtime.actor(),postInvalid);equal(b,occurrence.clock().actorGeneration(),binding.actorGeneration(),postInvalid);
            if(copy)racePreflight(b,directory,src.reference(),length,occurrence.clock().clockId(),false,raceFailure,postInvalid);
            racePreflight(b,directory,dst.reference(),length,occurrence.clock().clockId(),true,raceFailure,postInvalid);
            if(copy)race=R8NativeRaceLowering.prepareCopy(b,runtime,directory,src.reference(),src.access().address(),dst.reference(),dst.access().address(),length,
                    occurrence.actorGeneration(),occurrence.clock().clockId(),occurrence.eventId(),occurrence.observationId(),stage,ids,postCapacity,postInvalid);
            else race=R8NativeRaceLowering.prepare(b,runtime,directory,dst.reference(),length,store?List.of(dst.access().address(),immutableAddress):List.of(dst.access().address()),occurrence.actorGeneration(),occurrence.clock().clockId(),
                    occurrence.eventId(),occurrence.observationId(),true,stage,ids,postCapacity,postInvalid);
            var rawCells=R8NativeMemoryTransaction.prepareRawCells(b,directory,dst,race.remainingSliceScratch(b,postInvalid),postCapacity,postOwner,postInvalid);
            if(copy)R8NativeMemoryTransaction.applyRawCopy(b,copyPlan);
            else if(store)R8NativeMemoryTransaction.applyRawStore(b,dst.access(),destinationMap,immutableAddress);
            else R8NativeMemoryTransaction.applyRawFill(b,dst.access(),destinationMap,pattern);
            R8NativeMemoryTransaction.invalidateRawCells(b,rawCells);R8NativeRaceLowering.commit(b,race);R8NativeClockLowering.commit(b,occurrence.clock());
        }else constant(b,occurrence.eventId(),0,postInvalid);
        release(b,gate);binding.authority().committed(b,runtime,node,occurrence,race,unknown);b.literal(status,0);b.jump(done);
        b.mark(refDenied);release(b,gate);b.trap("STALE_OR_OUT_OF_BOUNDS_REFERENCE",null);
        b.mark(ownerDenied);release(b,gate);b.trap("REFERENCE_OWNERSHIP_FAILURE",null);
        if(nonempty&&node.opId().equals("memcpy")){b.mark(overlap);release(b,gate);b.trap("MEMORY_OVERLAP_FAILURE",null);}
        b.mark(bad);release(b,gate);b.jump(unknown);
        b.mark(postInvalid);release(b,gate);binding.authority().notStarted(b,runtime,node,occurrence,unknown);b.jump(unknown);
        if(nonempty){
            b.mark(postOwner);release(b,gate);binding.authority().notStarted(b,runtime,node,occurrence,unknown);b.trap("REFERENCE_OWNERSHIP_FAILURE",null);
            b.mark(raceFailure);release(b,gate);binding.authority().notStarted(b,runtime,node,occurrence,unknown);b.trap("RACE_GUARD_FAILURE",null);
            b.mark(postCapacity);release(b,gate);binding.authority().notStarted(b,runtime,node,occurrence,unknown);b.jump(capacity);
        }
        b.mark(lockedCapacity);release(b,gate);b.jump(capacity);
    }
    private static void checkNonNull(R8WordBuilder b,Reg descriptor){Label valid=b.label("byte-memory-nonnull");b.branchZero(eq(b,descriptor,b.literal(0)),valid);b.trap("NULL_REFERENCE",null);b.mark(valid);}
}
