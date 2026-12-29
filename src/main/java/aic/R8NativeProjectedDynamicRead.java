package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeDynamicLoanEntry.EntryLoan;
import aic.R8NativeManagedLowering.Environment;
import aic.R8NativeManagedLowering.ValueShape;
import aic.R8NativeMemoryTransaction.AccessPlan;
import aic.R8TypedCore.Node;
import aic.R8TypedCore.Type;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.function.Supplier;
import static aic.R8NativeGuardLowering.*;

/** COPY load of an exact typed path below a captured dynamic-array element loan. */
final class R8NativeProjectedDynamicRead {
    private R8NativeProjectedDynamicRead(){}
    record Ports(R8NativeDynamicRace.Authority read,R8NativeAggregateMemory.DynamicAuthority carriers){}
    record Grant(Reg runtime,Reg run,Reg ledgerGeneration,Reg authority,Reg actor,Reg actorGeneration,Reg scope,Reg site,Reg occurrence,Reg admissionOrdinal,
                 Reg memoryReservation,Reg observation,Reg event,Reg reference,Reg lease,Reg allocation,Reg generation,Reg cell,Reg path,Reg pathGeneration,Reg lower,Reg upper,
                 Reg array,Reg arrayType,Reg wholeLoan,Reg elementLease,Reg index,Reg originalReceipt,Reg sourceLifetime,Reg authorization){}
    private static boolean dynamicSource(Environment env){var bound=env.dynamicFrameLoans();return bound!=null&&(bound.retainedEntry()!=null?R8NativeDynamicLoanEntry.needsCapture(bound.retainedEntry()):bound.actual()!=null&&!bound.actual().loans().isEmpty());}
    static boolean needs(R8NativeOrdinaryDispatch.Binding binding,Type ref,Type result){
        var env=binding.managed();if(!Set.of("NONOWNING","BORROW_READ","BORROW_WRITE").contains(ref.field("ownership"))||!"ORDINARY".equals(ref.field("access_mode")))return false;
        if(!dynamicSource(env)&&!R8NativeBorrowedOrdinaryStorage.maySelect(binding))return false;
        return R8NativeDynamicOrdinaryRead.needs(env.graph(),result)||R8NativeAggregateMemory.requiresDynamicCarrier(env.graph(),result);
    }
    private static AccessPlan access(R8WordBuilder b,Reg directory,ValueShape ref,Type type,Environment env,Label stale,Label denied,Label uninitialized,Label invalid){
        var layout=env.layouts().get(type.id());boolean aggregate=R8NativeAggregateMemory.supports(env.graph(),type);
        return R8NativeMemoryTransaction.ordinaryPreflight(b,directory,ref.single(),env.index(b,ref.type()),env.index(b,type),env.actor(),env.scope(),b.literal(layout.size()),layout.alignment().longValueExact(),true,false,aggregate,true,false,false,stale,denied,uninitialized,invalid);
    }
    static Reg emit(R8WordBuilder b,Node node,ValueShape ref,ValueShape result,R8NativeOrdinaryDispatch.Binding binding,long site,Supplier<Reg> ordinary,Label unknown){
        Environment env=binding.managed();Reg status=b.fresh();Label fallback=b.label("projected-read-normal-ordinary"),done=b.label("projected-read-route-complete"),unavailable=b.label("projected-read-capture-unavailable"),
                stale=b.label("projected-read-stale"),denied=b.label("projected-read-denied"),uninitialized=b.label("projected-read-uninitialized"),bad=b.label("projected-read-selection-invalid");
        Reg directory=directory(b,env.context(),unknown),gate=directoryLock(b,directory);acquire(b,gate);
        b.branchZero(ref.single(),fallback);Reference actual=reference(b,directory,ref.single(),env.index(b,ref.type()),stale,bad);String a="AllocationHeader";
        b.branchZero(actual.leaseId(),fallback);
        b.branchZero(not(b,and(b,eq(b,field(b,actual.allocation(),a,"owner_actor_id"),env.actor()),eq(b,field(b,actual.allocation(),a,"scope_id"),env.scope()))),fallback);
        var ordinaryRows=R8NativeBorrowedOrdinaryStorage.rows(b,binding,directory,unavailable,bad);
        if(ordinaryRows!=null)for(var source:ordinaryRows.loans())if(source.passMode().equals("BORROW")){
            Label next=b.label("projected-read-other-ordinary-borrow");b.branchZero(source.hasLease(),next);b.branchZero(R8NativeOrdinaryStorageView.ancestor(b,directory,actual,source.lease(),bad),next);
            AccessPlan selected=access(b,directory,ref,result.type(),env,stale,denied,uninitialized,bad);
            R8NativeBorrowedOrdinaryStorage.verifySourceLocked(b,env,directory,selected,ordinaryRows,source,false,denied,bad);
            release(b,gate);b.move(status,emitSelected(b,node,ref,result,binding,null,null,ordinaryRows,source,site,unknown));b.jump(done);b.mark(next);
        }
        if(dynamicSource(env)){
            b.branchZero(eq(b,field(b,actual.allocation(),a,"kind"),b.literal(R8NativeSidecars.enumCode("ENUM_ALLOCATION_KIND","HEAP"))),fallback);
            var capture=env.dynamicFrameLoans();var rows=capture.retainedEntry()==null?capture.actual():R8NativeDynamicLoanEntry.verifyRetained(b,env,capture.retainedEntry(),
                    binding.authority().retainedDynamicFrameLocked(b,binding.runtime(),capture.retainedEntry(),unavailable,bad),directory,bad);
            equal(b,rows.scope(),env.scope(),bad);nonzero(b,rows.frameReceipt(),bad);nonzero(b,rows.captureEvidence(),bad);
            for(EntryLoan source:rows.loans()){
                Label next=b.label("projected-read-other-captured-array");b.branchZero(source.active(),next);b.branchZero(R8NativeOrdinaryStorageView.ancestor(b,directory,actual,source.lease(),bad),next);
                AccessPlan selected=access(b,directory,ref,result.type(),env,stale,denied,uninitialized,bad);
                var view=R8NativeDynamicLowering.view(b,source.borrowed(),env,directory,bad);constant(b,view.borrowed(),1,denied);equal(b,view.ownerBinding(),source.lease(),denied);
                var element=R8NativeBorrowedElementStore.verifyElement(b,env,directory,selected,referencePath(b,directory,actual,bad),view,source.type(),false,denied,bad);
                release(b,gate);b.move(status,emitSelected(b,node,ref,result,binding,source,element,null,null,site,unknown));b.jump(done);b.mark(next);
            }
        }
        b.mark(fallback);release(b,gate);b.move(status,ordinary.get());b.jump(done);
        b.mark(unavailable);release(b,gate);b.literal(status,3);b.jump(done);
        b.mark(stale);release(b,gate);b.trap("STALE_OR_OUT_OF_BOUNDS_REFERENCE",null);b.mark(denied);release(b,gate);b.trap("REFERENCE_OWNERSHIP_FAILURE",null);
        b.mark(uninitialized);release(b,gate);b.trap("UNINITIALIZED_MEMORY",null);b.mark(bad);release(b,gate);b.jump(unknown);b.mark(done);return status;
    }
    private static void grant(R8WordBuilder b,R8NativeOrdinaryDispatch.Binding binding,Reg directory,AccessPlan access,R8NativeOrdinaryDispatch.Occurrence event,EntryLoan source,R8NativeBorrowedElementStore.Element element,Grant grant,Label unavailable,Label denied,Label invalid){
        var env=binding.managed();var current=R8NativeActorLowering.currentIdentity(b,env.context(),invalid);Reference ref=access.reference();Table path=referencePath(b,directory,ref,invalid);
        List<Reg> supplied=List.of(grant.runtime(),grant.run(),grant.ledgerGeneration(),grant.authority(),grant.actor(),grant.actorGeneration(),grant.scope(),grant.site(),grant.occurrence(),grant.admissionOrdinal(),grant.memoryReservation(),grant.observation(),grant.event(),grant.reference(),grant.lease(),grant.allocation(),grant.generation(),grant.cell(),grant.path(),grant.pathGeneration(),grant.lower(),grant.upper(),grant.array(),grant.arrayType(),grant.wholeLoan(),grant.elementLease(),grant.index(),grant.originalReceipt(),grant.sourceLifetime());
        List<Reg> actual=List.of(current.runtimeInstance(),current.runLedgerIdentity(),current.ledgerGeneration(),current.authority(),current.actorId(),current.actorGeneration(),current.actorScope(),event.sourceSite(),current.occurrenceSequence(),current.admissionOrdinal(),event.reservationId(),event.observationId(),event.eventId(),field(b,ref.descriptor(),"DescriptorHeader","descriptor_id"),ref.leaseId(),ref.allocationId(),ref.generation(),field(b,access.cell(),"TypedCellRecord","cell_id"),field(b,path.descriptor(),"SliceDescriptor","slice_id"),field(b,path.descriptor(),"SliceDescriptor","generation"),ref.offset(),checkedAdd(b,ref.offset(),access.access().size(),invalid),source.descriptor(),source.typeIndex(),source.lease(),element.rootLease(),element.index(),source.originalReceipt(),source.sourceLifetime());
        for(int i=0;i<actual.size();i++)equal(b,supplied.get(i),actual.get(i),invalid);nonzero(b,grant.authorization(),unavailable);equal(b,ref.life(),source.sourceLifetime(),denied);
        equal(b,ref.allocationId(),source.allocation(),denied);equal(b,ref.generation(),source.generation(),denied);
    }
    private static Reg emitSelected(R8WordBuilder b,Node node,ValueShape ref,ValueShape result,R8NativeOrdinaryDispatch.Binding binding,EntryLoan source,R8NativeBorrowedElementStore.Element original,R8NativeOrdinaryLoanEntry.EntryRows ordinaryRows,R8NativeOrdinaryLoanEntry.EntryLoan ordinaryLoan,long site,Label unknown){
        boolean ordinarySource=ordinaryLoan!=null;var env=binding.managed();var runtime=binding.runtime();var authority=binding.authority();boolean nested=R8NativeDynamicOrdinaryRead.needs(env.graph(),result.type()),special=R8NativeAggregateMemory.requiresDynamicCarrier(env.graph(),result.type());
        long stride=ordinarySource?0:env.layouts().get(source.type().elementTypeId()).stride().longValueExact(),size=env.layouts().get(result.type().id()).size().longValueExact();if(size==0)throw invalid("Projected protected COPY has no byte representation");
        Reg status=b.fresh();Label blocked=b.label("projected-read-blocked"),done=b.label("projected-read-done"),lockedBlocked=b.label("projected-read-locked-blocked"),stale=b.label("projected-read-reference"),denied=b.label("projected-read-ownership"),uninit=b.label("projected-read-init"),invalid=b.label("projected-read-invalid"),
                stagedBlocked=b.label("projected-read-staged-blocked"),stagedDenied=b.label("projected-read-staged-denied"),stagedInit=b.label("projected-read-staged-init"),stagedBad=b.label("projected-read-staged-invalid"),conflict=b.label("projected-read-race"),custodyUnknown=b.label("projected-read-custody-unknown"),observedUnknown=b.label("projected-read-observation-unknown");
        Ports ports=Objects.requireNonNull(authority.projectedDynamicRead(b,runtime,node,blocked,unknown));var read=Objects.requireNonNull(ports.read());if(special)Objects.requireNonNull(ports.carriers());
        var stage=Objects.requireNonNull(authority.stage(b,runtime,node,blocked,unknown));var ids=R8NativeRaceLowering.reserve(b,runtime,stage,unknown);var actualSource=ordinarySource?ref:source.borrowed();Reg sourceIndex=ordinarySource?b.literal(0):original.index();
        var ordinaryReserved=nested?R8NativeDynamicOrdinaryRead.reserve(b,runtime,node,read,actualSource,sourceIndex,result,site,blocked,unknown):null;
        var specialReserved=special?R8NativeDynamicSpecialRead.reserve(b,runtime,node,read,actualSource,sourceIndex,result,env.graph(),site,blocked,unknown):null;
        Reg directory=directory(b,env.context(),unknown),gate=directoryLock(b,directory),atomic=specialReserved!=null&&specialReserved.shared()?specialReserved.actual().atomicGate():null;
        if(atomic!=null){pointer(b,atomic,4,unknown);constant(b,eq(b,atomic,gate),0,unknown);acquire(b,atomic);}acquire(b,gate);
        AccessPlan access=access(b,directory,ref,result.type(),env,stale,denied,uninit,invalid);
        R8NativeDynamicLowering.View view=null;R8NativeBorrowedElementStore.Element element=null;
        if(ordinarySource)R8NativeBorrowedOrdinaryStorage.verifySourceLocked(b,env,directory,access,ordinaryRows,ordinaryLoan,false,denied,invalid);
        else{view=R8NativeDynamicLowering.view(b,actualSource,env,directory,invalid);
            constant(b,view.borrowed(),1,denied);equal(b,view.ownerBinding(),source.lease(),denied);equal(b,view.allocationId(),access.reference().allocationId(),denied);equal(b,view.generation(),access.reference().generation(),denied);
            element=R8NativeBorrowedElementStore.verifyElement(b,env,directory,access,referencePath(b,directory,access.reference(),invalid),view,source.type(),false,denied,invalid);
            equal(b,element.rootLease(),original.rootLease(),denied);equal(b,element.index(),original.index(),denied);
        }
        authority.admitAccess(b,runtime,directory,node,access,denied,invalid);
        var event=Objects.requireNonNull(authority.prepare(b,runtime,directory,node,true,lockedBlocked,invalid));if(event.clock()==null)throw invalid("Actual projected COPY occurrence clock missing");
        equal(b,event.actorGeneration(),binding.actorGeneration(),stagedBad);equal(b,event.sourceSite(),binding.sourceSite(),stagedBad);constant(b,event.sourceSite(),site,stagedBad);
        nonzero(b,event.reservationId(),stagedBad);nonzero(b,event.observationId(),stagedBad);nonzero(b,event.eventId(),stagedBad);
        equal(b,event.eventId(),event.clock().eventId(),stagedBad);equal(b,event.actorGeneration(),event.clock().actorGeneration(),stagedBad);equal(b,env.actor(),event.clock().actorId(),stagedBad);
        if(ordinarySource)R8NativeBorrowedOrdinaryStorage.verifyGrantLocked(b,binding,directory,access,result.type(),event,ordinaryRows,ordinaryLoan,Objects.requireNonNull(authority.ordinaryBorrowedStorageLocked(b,runtime,node,directory,access,event,result.type(),ordinaryRows,ordinaryLoan,stagedBlocked,stagedDenied,stagedBad)),stagedBlocked,stagedDenied,stagedBad);
        else grant(b,binding,directory,access,event,source,element,Objects.requireNonNull(authority.projectedReadLocked(b,runtime,node,directory,access,event,source,element,stagedBlocked,stagedDenied,stagedBad)),stagedBlocked,stagedDenied,stagedBad);
        Reference actual=access.reference();Reg bytes=access.access().size(),upper=checkedAdd(b,actual.offset(),bytes,stagedBad);
        racePreflight(b,directory,actual,bytes,event.clock().entries(),false,conflict,stagedBad);
        var race=R8NativeRaceLowering.prepare(b,runtime,directory,actual,bytes,access.access().address(),event.actorGeneration(),event.clock().clockId(),event.eventId(),event.observationId(),false,stage,ids,stagedBlocked,stagedBad);
        R8NativeDynamicRace.Footprint footprint=ordinarySource?null:new R8NativeDynamicRace.Footprint(view,actualSource,element.index(),checkedAdd(b,element.index(),b.literal(1),stagedBad),access.access().address(),actual.offset(),upper,bytes,stride,false,view.length(),b.literal(0));
        var readSource=ordinarySource?R8NativeDynamicOrdinaryRead.Source.ordinary(b,actualSource,access,ordinaryLoan.lease(),stagedBad):R8NativeDynamicOrdinaryRead.Source.dynamic(footprint);
        var capture=ordinarySource?new R8NativeDynamicOrdinaryRead.Capture(ordinaryRows.ticket(),ordinaryRows.frameReceipt(),ordinaryRows.captureEvidence(),b.literal(ordinaryLoan.ordinal()),b.literal(ordinaryLoan.piece()),ordinaryLoan.originalReceipt()):null;
        var ordinaryRead=!nested?null:ordinarySource?new R8NativeDynamicOrdinaryRead.Reader(b,runtime,env,node,read,ordinaryReserved,readSource,capture,event,directory,site,stagedBlocked,stagedDenied,stagedBad):new R8NativeDynamicOrdinaryRead.Reader(b,runtime,env,node,read,ordinaryReserved,footprint,event,directory,site,stagedBlocked,stagedDenied,stagedBad);
        var specialRead=!special?null:ordinarySource?new R8NativeDynamicSpecialRead.Reader(b,runtime,env,node,read,specialReserved,readSource,capture,event,directory,site,stagedBlocked,stagedDenied,stagedBad):new R8NativeDynamicSpecialRead.Reader(b,runtime,env,node,read,specialReserved,footprint,event,directory,ordinaryRead,site,stagedBlocked,stagedDenied,stagedBad);
        String a="AllocationHeader";var backing=new R8NativeAggregateMemory.DynamicBacking(readSource.allocationId(),readSource.generation(),actualSource.word(0,64),field(b,readSource.allocation(),a,"owner_actor_id"),field(b,readSource.allocation(),a,"scope_id"),actual.life(),readSource.base(),field(b,readSource.allocation(),a,"size_bytes"),readSource.length(),readSource.capacity(),field(b,readSource.allocation(),a,"charge_id"),stride,false,ordinarySource);
        var carriers=new R8NativeAggregateMemory.DynamicBinding(ports.carriers(),node,stagedBlocked,ordinaryRead,specialRead,access);
        R8NativeAggregateMemory.prepareProjectedDynamicValues(b,env,directory,access,result,carriers,backing,readSource.index(),stagedDenied,stagedInit,stagedBlocked,stagedBad);
        var ordinaryStage=ordinaryRead==null?null:ordinaryRead.preflight(b,race,stage,stagedBlocked);if(specialRead!=null)specialRead.preflight(b,race,stage,ordinaryStage,stagedBlocked);
        R8NativeRaceLowering.commit(b,race);R8NativeClockLowering.commit(b,event.clock());if(ordinaryRead!=null)ordinaryRead.observed(b);if(specialRead!=null)specialRead.observed(b);
        if(ordinaryRead!=null)ordinaryRead.publish(b,custodyUnknown);if(specialRead!=null)specialRead.publish(b,custodyUnknown);
        R8NativeStorageCustody.release(b,gate,atomic);authority.committed(b,runtime,node,event,race,observedUnknown);b.literal(status,0);b.jump(done);
        b.mark(observedUnknown);if(atomic!=null)acquire(b,atomic);acquire(b,gate);b.jump(custodyUnknown);
        b.mark(custodyUnknown);if(ordinaryRead!=null)ordinaryRead.hold(b);if(specialRead!=null)specialRead.hold(b);R8NativeStorageCustody.release(b,gate,atomic);
        if(ordinaryRead!=null)ordinaryRead.unresolved(b,unknown);if(specialRead!=null)specialRead.unresolved(b,unknown);b.jump(unknown);
        b.mark(stagedBlocked);R8NativeStorageCustody.release(b,gate,atomic);authority.notStarted(b,runtime,node,event,unknown);b.jump(blocked);
        b.mark(stagedDenied);R8NativeStorageCustody.release(b,gate,atomic);authority.notStarted(b,runtime,node,event,unknown);b.trap("REFERENCE_OWNERSHIP_FAILURE",null);
        b.mark(stagedInit);R8NativeStorageCustody.release(b,gate,atomic);authority.notStarted(b,runtime,node,event,unknown);b.trap("UNINITIALIZED_MEMORY",null);
        b.mark(conflict);R8NativeStorageCustody.release(b,gate,atomic);authority.notStarted(b,runtime,node,event,unknown);b.trap("RACE_GUARD_FAILURE",null);
        b.mark(stagedBad);R8NativeStorageCustody.release(b,gate,atomic);authority.notStarted(b,runtime,node,event,unknown);b.jump(unknown);
        b.mark(lockedBlocked);R8NativeStorageCustody.release(b,gate,atomic);b.jump(blocked);
        b.mark(stale);R8NativeStorageCustody.release(b,gate,atomic);b.trap("STALE_OR_OUT_OF_BOUNDS_REFERENCE",null);b.mark(denied);R8NativeStorageCustody.release(b,gate,atomic);b.trap("REFERENCE_OWNERSHIP_FAILURE",null);
        b.mark(uninit);R8NativeStorageCustody.release(b,gate,atomic);b.trap("UNINITIALIZED_MEMORY",null);b.mark(invalid);R8NativeStorageCustody.release(b,gate,atomic);b.jump(unknown);
        b.mark(blocked);b.literal(status,3);b.mark(done);return status;
    }
}
