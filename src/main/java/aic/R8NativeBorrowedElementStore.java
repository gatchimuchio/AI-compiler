package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeManagedLowering.Environment;
import aic.R8NativeMemoryTransaction.AccessPlan;
import aic.R8TypedCore.Type;
import java.util.List;
import java.util.Objects;
import static aic.R8NativeGuardLowering.*;

/** Exact actual dynamic-array element WRITE borrow used by copyable typed storage. */
final class R8NativeBorrowedElementStore {
    private R8NativeBorrowedElementStore(){}
    record Grant(R8NativeAddressLowering.Admission admission,Reg memoryReservation,Reg memoryObservation,Reg memoryEvent,Reg readWriteLease,
                 Reg allocation,Reg generation,Reg lower,Reg upper,Reg cell,Reg path,Reg pathGeneration,
                 Reg arrayDescriptor,Reg arrayType,Reg wholeLoan,Reg rootElementLease,Reg logicalIndex,
                 Reg entryTicket,Reg frameReceipt,Reg captureEvidence,Reg parameterOrdinal,Reg pieceOrdinal,Reg originalReceipt,
                 Reg storageActor,Reg storageActorGeneration,Reg storageScope,Reg storageLifetime,Reg authorization,Reg lifetimeEvidence,Reg leaseEvidence){}
    static void verifyLocked(R8WordBuilder b,R8NativeOrdinaryDispatch.Binding binding,Reg directory,AccessPlan access,Type referent,
                             R8NativeOrdinaryDispatch.Occurrence occurrence,Grant grant,Label unavailable,Label denied,Label invalid){
        if(access.read()||!access.write()||!referent.copyable())throw invalid("Only actual copyable typed WRITE through dynamic element loan is admitted");
        Environment env=binding.managed();Reference ref=access.reference();
        var current=R8NativeActorLowering.currentIdentity(b,env.context(),invalid);var actual=grant.admission();
        List<Reg> supplied=List.of(actual.runtimeInstance(),actual.runLedger(),actual.ledgerGeneration(),actual.authority(),actual.actor(),actual.actorGeneration(),actual.scope(),actual.sourceSite(),actual.occurrenceSequence(),actual.admissionOrdinal());
        List<Reg> expected=List.of(current.runtimeInstance(),current.runLedgerIdentity(),current.ledgerGeneration(),current.authority(),current.actorId(),current.actorGeneration(),current.actorScope(),binding.sourceSite(),current.occurrenceSequence(),current.admissionOrdinal());
        for(int i=0;i<expected.size();i++)equal(b,supplied.get(i),expected.get(i),invalid);nonzero(b,actual.authorizationEvidence(),unavailable);
        String a="AllocationHeader";Reg allocation=ref.allocation();Table path=referencePath(b,directory,ref,invalid);
        List<Reg> observed=List.of(grant.memoryReservation(),grant.memoryObservation(),grant.memoryEvent(),grant.readWriteLease(),grant.allocation(),grant.generation(),grant.lower(),grant.upper(),grant.cell(),grant.path(),grant.pathGeneration(),
                grant.storageActor(),grant.storageScope(),grant.storageLifetime());
        List<Reg> bound=List.of(occurrence.reservationId(),occurrence.observationId(),occurrence.eventId(),ref.leaseId(),ref.allocationId(),ref.generation(),ref.offset(),checkedAdd(b,ref.offset(),access.access().size(),invalid),
                field(b,access.cell(),"TypedCellRecord","cell_id"),field(b,path.descriptor(),"SliceDescriptor","slice_id"),field(b,path.descriptor(),"SliceDescriptor","generation"),field(b,allocation,a,"owner_actor_id"),field(b,allocation,a,"scope_id"),ref.life());
        for(int i=0;i<bound.size();i++)equal(b,observed.get(i),bound.get(i),invalid);
        for(Reg proof:List.of(grant.authorization(),grant.lifetimeEvidence(),grant.leaseEvidence(),grant.storageActorGeneration()))nonzero(b,proof,unavailable);
        expectedField(b,allocation,a,"kind",R8NativeSidecars.enumCode("ENUM_ALLOCATION_KIND","HEAP"),denied);expectedField(b,allocation,a,"shared_mode",R8NativeSidecars.enumCode("ENUM_SHARED_MODE","EXCLUSIVE"),denied);
        constant(b,field(b,allocation,a,"pin_count"),0,denied);constant(b,ref.rights(),3,denied);nonzero(b,ref.leaseId(),denied);
        var captured=env.dynamicFrameLoans();R8NativeDynamicLoanEntry.EntryRows rows=null;
        if(captured==null)b.jump(unavailable);
        else if(captured.retainedEntry()==null)rows=captured.actual();
        else if(R8NativeDynamicLoanEntry.needsCapture(captured.retainedEntry())){
            var retained=Objects.requireNonNull(binding.authority().retainedDynamicFrameLocked(b,binding.runtime(),captured.retainedEntry(),unavailable,invalid));
            rows=R8NativeDynamicLoanEntry.verifyRetained(b,env,captured.retainedEntry(),retained,directory,invalid);
        }
        Reg found=b.literal(0);
        if(rows!=null){
            equal(b,rows.scope(),env.scope(),invalid);nonzero(b,rows.frameReceipt(),invalid);nonzero(b,rows.captureEvidence(),invalid);
            for(var saved:rows.loans()){
                Label other=b.label("borrowed-element-store-other-captured-loan");b.branchZero(saved.active(),other);
                b.branchZero(R8NativeOrdinaryStorageView.ancestor(b,directory,ref,saved.lease(),invalid),other);constant(b,found,0,invalid);b.literal(found,1);
                List<Reg> suppliedSource=List.of(grant.arrayDescriptor(),grant.arrayType(),grant.wholeLoan(),grant.entryTicket(),grant.frameReceipt(),grant.captureEvidence(),grant.parameterOrdinal(),grant.pieceOrdinal(),grant.originalReceipt(),
                        grant.allocation(),grant.generation(),grant.storageScope(),grant.storageLifetime());
                List<Reg> capturedSource=List.of(saved.descriptor(),saved.typeIndex(),saved.lease(),rows.ticket(),rows.frameReceipt(),rows.captureEvidence(),b.literal(saved.ordinal()),b.literal(saved.piece()),saved.originalReceipt(),
                        saved.allocation(),saved.generation(),saved.ownerScope(),saved.sourceLifetime());
                for(int i=0;i<capturedSource.size();i++)equal(b,suppliedSource.get(i),capturedSource.get(i),denied);
                constant(b,saved.access(),R8NativeSidecars.enumCode("ENUM_LEASE_ACCESS","WRITE"),denied);
                var array=R8NativeDynamicLowering.view(b,saved.borrowed(),env,directory,invalid);constant(b,array.borrowed(),1,denied);equal(b,array.ownerBinding(),saved.lease(),denied);
                Element selected=verifyElement(b,env,directory,access,path,array,saved.type(),true,denied,invalid);
                equal(b,selected.index(),grant.logicalIndex(),denied);equal(b,selected.rootLease(),grant.rootElementLease(),denied);b.mark(other);
            }
        }
        nonzero(b,found,denied);
        Label interactor=b.label("borrowed-element-store-other-owner-actor");b.branchZero(eq(b,grant.storageActor(),current.actorId()),interactor);equal(b,grant.storageActorGeneration(),current.actorGeneration(),denied);b.mark(interactor);
    }
    record Element(Reg index,Reg rootLease){}
    static Element verifyElement(R8WordBuilder b,Environment env,Reg directory,AccessPlan access,Table path,R8NativeDynamicLowering.View array,Type arrayType,boolean write,Label denied,Label invalid){
        Reference ref=access.reference();String l="LeaseRecord",v="LogicalViewRecord",p="PathStepRecord";Table leases=table(b,directory,l,invalid);
        if(write)constant(b,array.loanAccess(),R8NativeSidecars.enumCode("ENUM_LEASE_ACCESS","WRITE"),denied);
        nonzero(b,path.used(),invalid);Reg first=row(b,path,b.literal(0),invalid);
        expectedField(b,first,p,"step_kind",R8NativeSidecars.enumCode("ENUM_PATH_KIND","INDEX"),denied);Reg index=field(b,first,p,"value_lo");
        constant(b,field(b,first,p,"value_hi"),0,invalid);constant(b,field(b,first,p,"tag_type_index"),0,invalid);
        require(b,ult(b,index,array.length()),denied);
        Reg upper=checkedAdd(b,ref.offset(),access.access().size(),invalid),cursor=b.fresh(),child=b.literal(0),visited=b.literal(0);b.move(cursor,ref.leaseId());
        Label traverse=b.label("borrowed-element-store-write-ancestry"),done=b.label("borrowed-element-store-root-proven");b.mark(traverse);
        b.branchZero(not(b,eq(b,cursor,array.ownerBinding())),done);nonzero(b,cursor,denied);require(b,ult(b,visited,leases.used()),invalid);
        Reg ancestor=lookup(b,leases,cursor,invalid);equal(b,field(b,ancestor,l,"allocation_id"),array.allocationId(),invalid);equal(b,field(b,ancestor,l,"generation"),array.generation(),invalid);
        equal(b,field(b,ancestor,l,"holder_scope"),env.scope(),denied);expectedField(b,ancestor,l,"state",R8NativeSidecars.enumCode("ENUM_LEASE_STATE","ACTIVE"),denied);
        Reg rights=field(b,ancestor,l,"access"),writing=eq(b,rights,b.literal(R8NativeSidecars.enumCode("ENUM_LEASE_ACCESS","WRITE")));
        if(write)nonzero(b,writing,denied);else require(b,binary(b,"OR",writing,eq(b,rights,b.literal(R8NativeSidecars.enumCode("ENUM_LEASE_ACCESS","READ")))),denied);
        constant(b,field(b,ancestor,l,"shared_scope"),0,denied);if(write)constant(b,field(b,ancestor,l,"pin_count"),0,denied);
        atMost(b,field(b,ancestor,l,"lower"),ref.offset(),denied);atMost(b,upper,field(b,ancestor,l,"upper"),denied);
        b.move(child,cursor);b.move(cursor,field(b,ancestor,l,"parent_lease"));b.move(visited,checkedAdd(b,visited,b.literal(1),invalid));b.jump(traverse);b.mark(done);
        nonzero(b,child,denied);
        Reg root=lookup(b,leases,child,invalid);Type element=env.graph().type(arrayType.elementTypeId());var layout=env.layouts().get(element.id());
        Reg lower=checkedMultiply(b,index,layout.stride().longValueExact(),invalid);
        equal(b,field(b,root,l,"lower"),lower,denied);equal(b,field(b,root,l,"upper"),checkedAdd(b,lower,b.literal(layout.size()),invalid),denied);
        Table views=table(b,directory,v,invalid);Reg i=b.literal(0),found=b.literal(0);
        Label scan=b.label("borrowed-element-store-logical-view"),next=b.label("borrowed-element-store-other-view"),ready=b.label("borrowed-element-store-logical-proven");
        b.mark(scan);b.branchZero(ult(b,i,views.used()),ready);Reg view=row(b,views,i,invalid);
        b.branchZero(and(b,eq(b,field(b,view,v,"owner_kind"),b.literal(R8NativeSidecars.enumCode("ENUM_OWNER_KIND","LEASE"))),eq(b,field(b,view,v,"owner_or_lease_id"),child)),next);
        b.branchZero(and(b,eq(b,field(b,view,v,"index"),index),eq(b,field(b,view,v,"element_type"),env.index(b,element))),next);
        equal(b,field(b,view,v,"allocation_id"),array.allocationId(),invalid);equal(b,field(b,view,v,"generation"),array.generation(),invalid);equal(b,field(b,view,v,"count"),array.length(),denied);
        constant(b,field(b,view,v,"stride_bytes"),layout.stride().longValueExact(),denied);constant(b,found,0,invalid);b.literal(found,1);
        b.mark(next);b.move(i,checkedAdd(b,i,b.literal(1),invalid));b.jump(scan);b.mark(ready);nonzero(b,found,denied);return new Element(index,child);
    }
}
