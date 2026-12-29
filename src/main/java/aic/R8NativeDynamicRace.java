package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeArenaAllocator.Runtime;
import aic.R8NativeManagedLowering.Environment;
import aic.R8NativeManagedLowering.ValueShape;
import aic.R8TypedCore.Node;
import java.util.List;
import java.util.Objects;
import static aic.R8NativeGuardLowering.*;

/** Actual D11 ordinary memory occurrence for a typed dynamic element read. */
final class R8NativeDynamicRace {
    private R8NativeDynamicRace(){}
    record Footprint(R8NativeDynamicLowering.View view,ValueShape source,Reg from,Reg to,Reg address,Reg lower,Reg upper,Reg bytes,long stride,boolean write,Reg requestedLength,Reg relocation){}
    record Written(Reg allocation,Reg generation,Reg descriptor,Reg address,Reg lower,Reg upper,Reg bytes){}
    interface Authority extends R8NativeDynamicOrdinaryRead.Authority,R8NativeDynamicSpecialRead.Authority {
        R8NativeRaceLowering.Staging stage(R8WordBuilder b,Runtime runtime,Node node,Label unavailable,Label unknown);
        R8NativeOrdinaryDispatch.Occurrence prepare(R8WordBuilder b,Runtime runtime,Node node,Reg directory,Footprint footprint,long sourceSite,Label unavailable,Label unknown);
        void committed(R8WordBuilder b,Runtime runtime,Node node,Footprint actual,R8NativeOrdinaryDispatch.Occurrence event,R8NativeRaceLowering.Prepared race,Label unknown);
        void committedWrite(R8WordBuilder b,Runtime runtime,Node node,Footprint original,Written actual,R8NativeOrdinaryDispatch.Occurrence event,R8NativeRaceLowering.Prepared race,Label unknown);
        void notStarted(R8WordBuilder b,Runtime runtime,Node node,R8NativeOrdinaryDispatch.Occurrence event,Label unknown);
        void unresolvedWrite(R8WordBuilder b,Runtime runtime,Node node,Footprint original,Written actual,R8NativeOrdinaryDispatch.Occurrence event,Label unknown);
    }
    static final class Writer {
        private final Runtime runtime;private final Environment env;private final Node node;private final Authority authority;private final long site,stride,elementSize;
        private final R8NativeRaceLowering.Staging stage;private final R8NativeArenaAllocator.IdentityRange preflightIds,publishIds;
        private final Reg eventReady,attempted;private final Written target;private Footprint original;private R8NativeOrdinaryDispatch.Occurrence event;
        Writer(R8WordBuilder b,R8NativeArenaDispatch.RuntimeBinding binding,Node node,long site,long stride,long elementSize,Label unavailable,Label unknown){
            this.runtime=binding.runtime();this.env=binding.managed();this.node=node;this.authority=binding.dynamicRace();this.site=site;this.stride=stride;this.elementSize=elementSize;
            eventReady=zero(b);attempted=zero(b);target=new Written(zero(b),zero(b),zero(b),zero(b),zero(b),zero(b),zero(b));
            if(stride!=0&&authority==null)throw invalid("Actual dynamic write race authority required");
            stage=stride!=0?Objects.requireNonNull(authority.stage(b,runtime,node,unavailable,unknown)):null;
            preflightIds=stride!=0?R8NativeRaceLowering.reserve(b,runtime,stage,unknown):null;publishIds=stride!=0?R8NativeRaceLowering.reserve(b,runtime,stage,unknown):null;
        }
        void prepare(R8WordBuilder b,Reg directory,List<ValueShape> values,Label unavailable,Label range,Label overflow,Label conflict,Label raceConflict,Label invalid){
            ValueShape source=values.get(0);var view=R8NativeDynamicLowering.view(b,source,env,directory,invalid);R8NativeDynamicLowering.requireOwner(b,view,conflict);
            Reg from,to,requested,relocation=zero(b),bytes,lower;
            if(node.opId().equals("dynamic_array.pop")||node.opId().equals("dynamic_array.set")){
                if(node.opId().equals("dynamic_array.pop")){nonzero(b,view.length(),range);from=sub(b,view.length(),b.literal(1));requested=from;}
                else{from=values.get(1).single();require(b,ult(b,from,view.length()),range);requested=view.length();}
                to=checkedAdd(b,from,b.literal(1),overflow);lower=checkedMultiply(b,from,stride,overflow);bytes=b.literal(elementSize);
            }else{
                requested=node.opId().equals("dynamic_array.push")?checkedAdd(b,view.length(),b.literal(1),overflow):values.get(1).single();
                from=b.fresh();to=b.fresh();Label decreasing=b.label("dynamic-write-length-decreasing"),ordered=b.label("dynamic-write-length-ordered"),inPlace=b.label("dynamic-write-in-place");
                b.branchZero(ult(b,view.length(),requested),decreasing);b.move(from,view.length());b.move(to,requested);b.jump(ordered);
                b.mark(decreasing);b.move(from,requested);b.move(to,view.length());b.mark(ordered);
                b.branchZero(ult(b,view.capacity(),requested),inPlace);b.literal(relocation,1);b.literal(from,0);b.move(to,view.capacity());b.mark(inPlace);
                lower=checkedMultiply(b,from,stride,overflow);bytes=checkedMultiply(b,checkedSubtract(b,to,from,overflow),stride,overflow);
            }
            Reg upper=checkedAdd(b,lower,bytes,overflow),address=checkedAdd(b,view.base(),lower,invalid);
            R8NativeDynamicLowering.leaseAccess(b,view,directory,lower,bytes,from,to,stride,true,conflict,invalid);
            original=new Footprint(view,source,from,to,address,lower,upper,bytes,stride,true,requested,relocation);
            if(stride==0)return;Label skip=b.label("dynamic-write-no-byte-event"),oldEmpty=b.label("dynamic-write-empty-old-span");
            b.branchZero(binary(b,"OR",relocation,not(b,eq(b,bytes,b.literal(0)))),skip);
            event=Objects.requireNonNull(authority.prepare(b,runtime,node,directory,original,site,unavailable,invalid));if(event.clock()==null)throw invalid("Actual nonempty dynamic write clock required");
            b.literal(eventReady,1);var current=R8NativeActorLowering.currentIdentity(b,env.context(),invalid);equal(b,current.actorId(),env.actor(),invalid);equal(b,current.actorScope(),env.scope(),invalid);
            equal(b,event.actorGeneration(),current.actorGeneration(),invalid);constant(b,event.sourceSite(),site,invalid);nonzero(b,event.reservationId(),invalid);nonzero(b,event.observationId(),invalid);nonzero(b,event.eventId(),invalid);
            equal(b,event.clock().actorId(),env.actor(),invalid);equal(b,event.clock().actorGeneration(),event.actorGeneration(),invalid);equal(b,event.clock().eventId(),event.eventId(),invalid);
            b.branchZero(bytes,oldEmpty);racePreflight(b,directory,reference(b,view.allocationId(),view.generation(),lower,upper),bytes,event.clock().entries(),true,raceConflict,invalid);b.mark(oldEmpty);b.mark(skip);
        }
        private Reference reference(R8WordBuilder b,Reg allocation,Reg generation,Reg lower,Reg upper){
            // Only protected interval key geometry is consumed by the D11 transform, never a user reference or an allocation authority.
            Reg zero=b.literal(0);return new Reference(zero,zero,zero,allocation,generation,lower,lower,upper,b.literal(3),zero,zero);
        }
        void beforeInPlace(R8WordBuilder b,Reg directory,Reg successor,Reg addedSlices,Label capacity,Label invalid){
            var view=original.view();constant(b,original.relocation(),0,invalid);beforeCommit(b,directory,view.allocationId(),view.generation(),successor,original.address(),original.lower(),original.upper(),original.bytes(),addedSlices,capacity,invalid);
        }
        void beforeRelocation(R8WordBuilder b,Reg directory,R8NativeArenaAllocator.Allocation next,Reg addedSlices,Label capacity,Label invalid){
            constant(b,original.relocation(),1,invalid);beforeCommit(b,directory,next.allocationId(),b.literal(1),next.descriptorId(),next.address(),b.literal(0),next.size(),next.size(),addedSlices,capacity,invalid);
        }
        private void beforeCommit(R8WordBuilder b,Reg directory,Reg allocation,Reg generation,Reg descriptor,Reg address,Reg lower,Reg upper,Reg bytes,Reg addedSlices,Label capacity,Label invalid){
            for(int i=0;i<7;i++)b.move(List.of(target.allocation(),target.generation(),target.descriptor(),target.address(),target.lower(),target.upper(),target.bytes()).get(i),List.of(allocation,generation,descriptor,address,lower,upper,bytes).get(i));
            if(stride==0)return;Label noEvent=b.label("dynamic-write-no-interval-preflight");b.branchZero(eventReady,noEvent);nonzero(b,bytes,invalid);
            // A WRITE creates an immutable empty reader set with zero arena backing. Reserve its extra table row together with the application's exact additions.
            Table slices=table(b,directory,"SliceDescriptor",invalid);atMost(b,checkedAdd(b,slices.used(),checkedAdd(b,addedSlices,b.literal(1),invalid),invalid),slices.capacity(),capacity);
            R8NativeRaceLowering.prepare(b,runtime,directory,reference(b,allocation,generation,lower,upper),bytes,address,event.actorGeneration(),event.clock().clockId(),event.eventId(),event.observationId(),true,stage,preflightIds,capacity,invalid);
            b.mark(noEvent);
        }
        void mutationStarted(R8WordBuilder b){b.literal(attempted,1);}
        R8NativeRaceLowering.Prepared complete(R8WordBuilder b,Reg directory,R8NativeDynamicLowering.OwnerTransition actual,Label unknown){
            constant(b,attempted,1,unknown);equal(b,target.allocation(),actual.newAllocation(),unknown);equal(b,target.generation(),actual.newGeneration(),unknown);equal(b,target.descriptor(),actual.successor(),unknown);
            if(stride==0)return null;Label noEvent=b.label("dynamic-write-no-interval-publish");b.branchZero(eventReady,noEvent);
            Reg allocation=lookup(b,table(b,directory,"AllocationHeader",unknown),target.allocation(),unknown);equal(b,field(b,allocation,"AllocationHeader","generation"),target.generation(),unknown);
            expectedField(b,allocation,"AllocationHeader","state",R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","LIVE"),unknown);atMost(b,target.upper(),field(b,allocation,"AllocationHeader","size_bytes"),unknown);
            equal(b,target.address(),checkedAdd(b,field(b,allocation,"AllocationHeader","physical_base"),target.lower(),unknown),unknown);
            // The application may insert slice rows or retire contained allocations. Reobserve the current protected tables before publication, using only pre-reserved resources.
            var race=R8NativeRaceLowering.prepare(b,runtime,directory,reference(b,target.allocation(),target.generation(),target.lower(),target.upper()),target.bytes(),target.address(),event.actorGeneration(),event.clock().clockId(),event.eventId(),event.observationId(),true,stage,publishIds,unknown,unknown);
            R8NativeRaceLowering.commit(b,race);R8NativeClockLowering.commit(b,event.clock());b.mark(noEvent);return race;
        }
        void observed(R8WordBuilder b,R8NativeRaceLowering.Prepared race,Label unknown){
            if(stride==0)return;Label done=b.label("dynamic-write-observation-done"),failed=b.label("dynamic-write-observation-unknown");
            b.branchZero(eventReady,done);authority.committedWrite(b,runtime,node,original,target,event,race,failed);b.jump(done);
            b.mark(failed);Reg directory=directory(b,env.context(),unknown),gate=directoryLock(b,directory);acquire(b,gate);hold(b,directory);release(b,gate);
            authority.unresolvedWrite(b,runtime,node,original,target,event,unknown);b.jump(unknown);b.mark(done);
        }
        void beforeRefusal(R8WordBuilder b,Label unknown){constant(b,attempted,0,unknown);}
        void refused(R8WordBuilder b,Label unknown){
            if(stride==0)return;Label noEvent=b.label("dynamic-write-no-refused-event");b.branchZero(eventReady,noEvent);authority.notStarted(b,runtime,node,event,unknown);b.mark(noEvent);
        }
        void hold(R8WordBuilder b,Reg directory){
            Label done=b.label("dynamic-write-no-hold"),oldDone=b.label("dynamic-write-old-hold-done"),targetDone=b.label("dynamic-write-target-hold-done"),descriptorDone=b.label("dynamic-write-descriptor-hold-done");b.branchZero(attempted,done);
            Reg old=lookup(b,table(b,directory,"AllocationHeader",oldDone),original.view().allocationId(),oldDone);
            Label retired=b.label("dynamic-write-old-already-retired");b.branchZero(not(b,eq(b,field(b,old,"AllocationHeader","state"),b.literal(R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","RETIRED")))),retired);
            setField(b,old,"AllocationHeader","state",b.literal(R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","UNKNOWN")));b.mark(retired);b.mark(oldDone);
            Reg actual=lookup(b,table(b,directory,"AllocationHeader",targetDone),target.allocation(),targetDone);equal(b,field(b,actual,"AllocationHeader","generation"),target.generation(),targetDone);setField(b,actual,"AllocationHeader","state",b.literal(R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","UNKNOWN")));b.mark(targetDone);
            Reg descriptor=lookup(b,table(b,directory,"DescriptorHeader",descriptorDone),target.descriptor(),descriptorDone);setField(b,descriptor,"DescriptorHeader","state",b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","UNKNOWN")));b.mark(descriptorDone);b.mark(done);
        }
        void unresolved(R8WordBuilder b,Label unknown){
            if(stride==0)return;Label noEvent=b.label("dynamic-write-no-unresolved-event"),notStarted=b.label("dynamic-write-unresolved-unstarted");b.branchZero(eventReady,noEvent);b.branchZero(attempted,notStarted);authority.unresolvedWrite(b,runtime,node,original,target,event,unknown);b.jump(noEvent);
            b.mark(notStarted);authority.notStarted(b,runtime,node,event,unknown);b.mark(noEvent);
        }
    }
    private static Reg zero(R8WordBuilder b){Reg result=b.fresh();b.literal(result,0);return result;}
    private static void releaseReadGate(R8WordBuilder b,Reg gate,Reg atomic){release(b,gate);if(atomic!=null)release(b,atomic);}
    static Reg get(R8WordBuilder b,Node node,List<ValueShape> operands,ValueShape result,R8NativeArenaDispatch.RuntimeBinding binding,long sourceSite,Label unknown){
        Environment env=binding.managed();Runtime runtime=binding.runtime();ValueShape source=operands.get(0);Reg index=operands.get(1).single();
        boolean aggregate=R8NativeAggregateDynamic.supports(env.graph(),result.type()),protectedLeaf=R8NativeManagedLowering.supportsProtectedLeaf(result.type());
        var layout=env.layouts().get(result.type().id());long stride=layout.stride().longValueExact(),size=aggregate||protectedLeaf?layout.size().longValueExact():stride;boolean nonempty=size!=0;
        boolean nested=R8NativeDynamicOrdinaryRead.needs(env.graph(),result.type()),special=R8NativeAggregateMemory.requiresDynamicCarrier(env.graph(),result.type());
        if((nested||special)&&!nonempty)throw invalid("Protected carrier cannot have a zero-byte element representation");
        Reg status=b.fresh();Label blocked=b.label("dynamic-read-blocked"),done=b.label("dynamic-read-done"),range=b.label("dynamic-read-index-range"),conflict=b.label("dynamic-read-lease-conflict"),invalid=b.label("dynamic-read-invalid"),
                capacity=b.label("dynamic-read-staged-capacity"),raceConflict=b.label("dynamic-read-race-conflict"),stagedConflict=b.label("dynamic-read-staged-lease-conflict"),stagedInvalid=b.label("dynamic-read-staged-invalid"),
                stagedRange=b.label("dynamic-read-staged-index-range"),carrierUnavailable=b.label("dynamic-read-carrier-unavailable"),lockedUnavailable=b.label("dynamic-read-locked-unavailable"),
                nestedUnavailable=b.label("dynamic-read-nested-authority-unavailable"),nestedUnknown=b.label("dynamic-read-nested-publication-unknown"),observationUnknown=b.label("dynamic-read-nested-observation-unknown");
        Authority authority=binding.dynamicRace();if(nonempty&&authority==null||special&&binding.dynamicCarriers()==null){b.literal(status,3);return status;}
        R8NativeRaceLowering.Staging stage=nonempty?Objects.requireNonNull(authority.stage(b,runtime,node,blocked,unknown)):null;
        var identities=nonempty?R8NativeRaceLowering.reserve(b,runtime,stage,unknown):null;
        var nestedReserved=nested?R8NativeDynamicOrdinaryRead.reserve(b,runtime,node,authority,source,index,result,sourceSite,blocked,unknown):null;
        var specialReserved=special?R8NativeDynamicSpecialRead.reserve(b,runtime,node,authority,source,index,result,env.graph(),sourceSite,blocked,unknown):null;
        Reg directory=directory(b,env.context(),unknown),gate=directoryLock(b,directory),atomic=specialReserved!=null&&specialReserved.shared()?specialReserved.actual().atomicGate():null;
        if(atomic!=null){pointer(b,atomic,4,unknown);constant(b,eq(b,atomic,gate),0,unknown);acquire(b,atomic);}acquire(b,gate);
        var view=R8NativeDynamicLowering.view(b,source,env,directory,invalid);require(b,ult(b,index,view.length()),range);
        Reg from=index,to=checkedAdd(b,index,b.literal(1),invalid),lower=checkedMultiply(b,from,stride,invalid),bytes=b.literal(size),upper=checkedAdd(b,lower,bytes,invalid),address=checkedAdd(b,view.base(),lower,invalid);
        R8NativeDynamicLowering.leaseAccess(b,view,directory,lower,bytes,from,to,stride,false,conflict,invalid);
        Footprint footprint=new Footprint(view,source,from,to,address,lower,upper,bytes,stride,false,view.length(),b.literal(0));
        R8NativeOrdinaryDispatch.Occurrence event=null;R8NativeRaceLowering.Prepared race=null;
        if(nonempty){
            event=Objects.requireNonNull(authority.prepare(b,runtime,node,directory,footprint,sourceSite,lockedUnavailable,invalid));
            if(event.clock()==null)throw invalid("Exact nonempty dynamic read occurrence clock required");
            var current=R8NativeActorLowering.currentIdentity(b,env.context(),stagedInvalid);equal(b,current.actorId(),env.actor(),stagedInvalid);equal(b,current.actorScope(),env.scope(),stagedInvalid);
            equal(b,event.actorGeneration(),current.actorGeneration(),stagedInvalid);constant(b,event.sourceSite(),sourceSite,stagedInvalid);nonzero(b,event.reservationId(),stagedInvalid);nonzero(b,event.observationId(),stagedInvalid);nonzero(b,event.eventId(),stagedInvalid);
            equal(b,event.clock().actorId(),env.actor(),stagedInvalid);equal(b,event.clock().actorGeneration(),event.actorGeneration(),stagedInvalid);equal(b,event.clock().eventId(),event.eventId(),stagedInvalid);
            // This allocation geometry is only an internal race interval key. The ordinary user reference carrier is never synthesized.
            Reference reference=new Reference(view.descriptor(),view.allocation(),view.payload(),view.allocationId(),view.generation(),lower,lower,upper,b.literal(1),view.ownerBinding(),field(b,view.allocation(),"AllocationHeader","lifetime_id"));
            racePreflight(b,directory,reference,bytes,event.clock().entries(),false,raceConflict,stagedInvalid);
            race=R8NativeRaceLowering.prepare(b,runtime,directory,reference,bytes,address,event.actorGeneration(),event.clock().clockId(),event.eventId(),event.observationId(),false,stage,identities,capacity,stagedInvalid);
        }
        Label bodyRange=nonempty?stagedRange:range,bodyConflict=nonempty?stagedConflict:conflict,bodyUnknown=nonempty?stagedInvalid:invalid;
        var ordinaryRead=nested?new R8NativeDynamicOrdinaryRead.Reader(b,runtime,env,node,authority,nestedReserved,footprint,event,directory,sourceSite,nestedUnavailable,stagedConflict,stagedInvalid):null;
        var specialRead=special?new R8NativeDynamicSpecialRead.Reader(b,runtime,env,node,authority,specialReserved,footprint,event,directory,ordinaryRead,sourceSite,nestedUnavailable,stagedConflict,stagedInvalid):null;
        var carriers=new R8NativeAggregateMemory.DynamicBinding(binding.dynamicCarriers(),node,carrierUnavailable,ordinaryRead,specialRead);
        if(aggregate)R8NativeAggregateDynamic.get(b,source,index,result,env,directory,carriers,bodyRange,bodyConflict,bodyUnknown);
        else if(protectedLeaf)R8NativeProtectedDynamicLowering.get(b,source,index,result,env,directory,ordinaryRead,bodyRange,bodyConflict,bodyUnknown);
        else R8NativeDynamicLowering.get(b,source,index,result,env,directory,bodyRange,bodyConflict,bodyUnknown);
        var ordinaryStage=ordinaryRead==null?null:ordinaryRead.preflight(b,race,stage,capacity);
        if(specialRead!=null)specialRead.preflight(b,race,stage,ordinaryStage,capacity);
        if(nonempty){R8NativeRaceLowering.commit(b,race);R8NativeClockLowering.commit(b,event.clock());}
        if(ordinaryRead!=null)ordinaryRead.observed(b);if(specialRead!=null)specialRead.observed(b);
        if(ordinaryRead!=null)ordinaryRead.publish(b,nestedUnknown);
        if(specialRead!=null)specialRead.publish(b,nestedUnknown);
        releaseReadGate(b,gate,atomic);if(nonempty)authority.committed(b,runtime,node,footprint,event,race,ordinaryRead==null&&specialRead==null?unknown:observationUnknown);b.literal(status,0);b.jump(done);
        b.mark(range);releaseReadGate(b,gate,atomic);b.trap("INDEX_RANGE_OR_EMPTY",null);b.mark(conflict);releaseReadGate(b,gate,atomic);b.trap("REFERENCE_RIGHTS_FAILURE",null);
        if(nonempty){
            b.mark(raceConflict);releaseReadGate(b,gate,atomic);authority.notStarted(b,runtime,node,event,unknown);b.trap("RACE_GUARD_FAILURE",null);
            b.mark(capacity);releaseReadGate(b,gate,atomic);authority.notStarted(b,runtime,node,event,unknown);b.jump(blocked);
            b.mark(stagedRange);releaseReadGate(b,gate,atomic);authority.notStarted(b,runtime,node,event,unknown);b.trap("INDEX_RANGE_OR_EMPTY",null);
            b.mark(stagedConflict);releaseReadGate(b,gate,atomic);authority.notStarted(b,runtime,node,event,unknown);b.trap("REFERENCE_RIGHTS_FAILURE",null);
            b.mark(stagedInvalid);releaseReadGate(b,gate,atomic);authority.notStarted(b,runtime,node,event,unknown);b.jump(unknown);
            b.mark(lockedUnavailable);releaseReadGate(b,gate,atomic);b.jump(blocked);
        }
        if(aggregate&&R8NativeAggregateMemory.requiresDynamicCarrier(env.graph(),result.type())){b.mark(carrierUnavailable);releaseReadGate(b,gate,atomic);if(nonempty)authority.notStarted(b,runtime,node,event,unknown);b.jump(blocked);}
        if(ordinaryRead!=null||specialRead!=null){
            b.mark(nestedUnavailable);releaseReadGate(b,gate,atomic);authority.notStarted(b,runtime,node,event,unknown);b.jump(blocked);
            b.mark(observationUnknown);if(atomic!=null)acquire(b,atomic);acquire(b,gate);b.jump(nestedUnknown);
            b.mark(nestedUnknown);if(ordinaryRead!=null)ordinaryRead.hold(b);if(specialRead!=null)specialRead.hold(b);releaseReadGate(b,gate,atomic);
            if(ordinaryRead!=null)ordinaryRead.unresolved(b,unknown);if(specialRead!=null)specialRead.unresolved(b,unknown);b.jump(unknown);
        }
        b.mark(invalid);releaseReadGate(b,gate,atomic);b.jump(unknown);b.mark(blocked);b.literal(status,3);b.mark(done);return status;
    }
}
