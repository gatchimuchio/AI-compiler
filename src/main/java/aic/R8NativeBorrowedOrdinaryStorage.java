package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeManagedLowering.Environment;
import aic.R8NativeMemoryTransaction.AccessPlan;
import aic.R8NativeOrdinaryLoanEntry.EntryLoan;
import aic.R8NativeOrdinaryLoanEntry.EntryRows;
import aic.R8TypedCore.Type;
import java.util.List;
import java.util.Objects;
import static aic.R8NativeGuardLowering.*;

/** Actual non-dynamic captured ordinary BORROW storage access, including derived subobject paths. */
final class R8NativeBorrowedOrdinaryStorage {
    private R8NativeBorrowedOrdinaryStorage(){}
    record Grant(R8NativeAddressLowering.Admission admission,Reg memoryReservation,Reg memoryObservation,Reg memoryEvent,
                 Reg reference,Reg lease,Reg allocation,Reg generation,Reg cell,Reg path,Reg pathGeneration,Reg lower,Reg upper,
                 Reg sourceDescriptor,Reg sourceType,Reg sourceLease,Reg entryTicket,Reg frameReceipt,Reg captureEvidence,Reg parameter,Reg piece,Reg originalReceipt,
                 Reg storageActor,Reg storageActorGeneration,Reg storageScope,Reg storageLifetime,Reg authorization,Reg lifetimeEvidence,Reg leaseEvidence){}
    static EntryRows rows(R8WordBuilder b,R8NativeOrdinaryDispatch.Binding binding,Reg directory,Label unavailable,Label invalid){
        var frame=binding.frameLoans();if(frame==null)return null;
        if(frame.retainedEntry()==null)return frame.actual();if(!R8NativeOrdinaryLoanEntry.needsCapture(frame.retainedEntry()))return null;
        return R8NativeOrdinaryLoanEntry.verifyRetained(b,binding.managed(),frame.retainedEntry(),Objects.requireNonNull(binding.authority().retainedOrdinaryFrameLocked(b,binding.runtime(),frame.retainedEntry(),unavailable,invalid)),directory,invalid);
    }
    static boolean maySelect(R8NativeOrdinaryDispatch.Binding binding){var frame=binding.frameLoans();return frame!=null&&(frame.retainedEntry()==null?frame.actual()!=null&&frame.actual().loans().stream().anyMatch(l->l.passMode().equals("BORROW")):R8NativeOrdinaryLoanEntry.needsCapture(frame.retainedEntry()));}
    static void verifySourceLocked(R8WordBuilder b,Environment env,Reg directory,AccessPlan access,EntryRows rows,EntryLoan source,boolean write,Label denied,Label invalid){
        if(!source.passMode().equals("BORROW"))throw invalid("Exact declared ordinary BORROW source required");
        Reference ref=access.reference();String l="LeaseRecord",d="DescriptorHeader",a="AllocationHeader";
        equal(b,rows.scope(),env.scope(),invalid);nonzero(b,rows.frameReceipt(),invalid);nonzero(b,rows.captureEvidence(),invalid);nonzero(b,source.originalReceipt(),invalid);
        nonzero(b,source.hasLease(),denied);equal(b,source.allocation(),ref.allocationId(),denied);equal(b,source.generation(),ref.generation(),denied);
        expectedField(b,ref.allocation(),a,"shared_mode",R8NativeSidecars.enumCode("ENUM_SHARED_MODE","EXCLUSIVE"),denied);if(write)constant(b,field(b,ref.allocation(),a,"pin_count"),0,denied);
        Reg descriptor=lookup(b,table(b,directory,d,invalid),source.descriptor(),invalid),state=field(b,descriptor,d,"state");
        require(b,binary(b,"OR",eq(b,state,b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","LIVE"))),eq(b,state,b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","MOVED")))),denied);
        equal(b,field(b,descriptor,d,"owner_actor_id"),env.actor(),invalid);equal(b,field(b,descriptor,d,"scope_id"),env.scope(),invalid);equal(b,field(b,descriptor,d,"type_registry_index"),source.typeIndex(),invalid);
        Reg cursor=b.fresh(),visited=b.literal(0),upper=checkedAdd(b,ref.offset(),access.access().size(),invalid);b.move(cursor,ref.leaseId());Table leases=table(b,directory,l,invalid);
        Label walk=b.label("ordinary-borrowed-storage-ancestry"),ready=b.label("ordinary-borrowed-storage-source-proven");b.mark(walk);nonzero(b,cursor,denied);require(b,ult(b,visited,leases.used()),invalid);
        Reg actual=lookup(b,leases,cursor,invalid);equal(b,field(b,actual,l,"allocation_id"),ref.allocationId(),invalid);equal(b,field(b,actual,l,"generation"),ref.generation(),invalid);equal(b,field(b,actual,l,"holder_scope"),env.scope(),denied);
        expectedField(b,actual,l,"state",R8NativeSidecars.enumCode("ENUM_LEASE_STATE","ACTIVE"),denied);constant(b,field(b,actual,l,"shared_scope"),0,denied);
        Reg mode=field(b,actual,l,"access"),writing=eq(b,mode,b.literal(R8NativeSidecars.enumCode("ENUM_LEASE_ACCESS","WRITE")));
        if(write){nonzero(b,writing,denied);constant(b,field(b,actual,l,"pin_count"),0,denied);}else require(b,binary(b,"OR",writing,eq(b,mode,b.literal(R8NativeSidecars.enumCode("ENUM_LEASE_ACCESS","READ")))),denied);
        atMost(b,field(b,actual,l,"lower"),ref.offset(),denied);atMost(b,upper,field(b,actual,l,"upper"),denied);
        b.branchZero(not(b,eq(b,cursor,source.lease())),ready);b.move(cursor,field(b,actual,l,"parent_lease"));b.move(visited,checkedAdd(b,visited,b.literal(1),invalid));b.jump(walk);b.mark(ready);
        equal(b,mode,source.access(),denied);if(write)constant(b,source.rights(),3,denied);
    }
    static void verifyGrantLocked(R8WordBuilder b,R8NativeOrdinaryDispatch.Binding binding,Reg directory,AccessPlan access,Type referent,R8NativeOrdinaryDispatch.Occurrence event,
                                  EntryRows rows,EntryLoan source,Grant grant,Label unavailable,Label denied,Label invalid){
        if(!referent.copyable())throw invalid("Linear value cannot use ordinary borrowed COPY storage");
        verifySourceLocked(b,binding.managed(),directory,access,rows,source,access.write(),denied,invalid);
        var current=R8NativeActorLowering.currentIdentity(b,binding.managed().context(),invalid);var admission=grant.admission();Reference ref=access.reference();Table path=referencePath(b,directory,ref,invalid);String a="AllocationHeader";
        List<Reg> supplied=List.of(admission.runtimeInstance(),admission.runLedger(),admission.ledgerGeneration(),admission.authority(),admission.actor(),admission.actorGeneration(),admission.scope(),admission.sourceSite(),admission.occurrenceSequence(),admission.admissionOrdinal(),
                grant.memoryReservation(),grant.memoryObservation(),grant.memoryEvent(),grant.reference(),grant.lease(),grant.allocation(),grant.generation(),grant.cell(),grant.path(),grant.pathGeneration(),grant.lower(),grant.upper(),grant.sourceDescriptor(),grant.sourceType(),grant.sourceLease(),grant.entryTicket(),grant.frameReceipt(),grant.captureEvidence(),grant.parameter(),grant.piece(),grant.originalReceipt(),grant.storageActor(),grant.storageScope(),grant.storageLifetime());
        List<Reg> actual=List.of(current.runtimeInstance(),current.runLedgerIdentity(),current.ledgerGeneration(),current.authority(),current.actorId(),current.actorGeneration(),current.actorScope(),event.sourceSite(),current.occurrenceSequence(),current.admissionOrdinal(),
                event.reservationId(),event.observationId(),event.eventId(),field(b,ref.descriptor(),"DescriptorHeader","descriptor_id"),ref.leaseId(),ref.allocationId(),ref.generation(),field(b,access.cell(),"TypedCellRecord","cell_id"),field(b,path.descriptor(),"SliceDescriptor","slice_id"),field(b,path.descriptor(),"SliceDescriptor","generation"),ref.offset(),checkedAdd(b,ref.offset(),access.access().size(),invalid),
                source.descriptor(),source.typeIndex(),source.lease(),rows.ticket(),rows.frameReceipt(),rows.captureEvidence(),b.literal(source.ordinal()),b.literal(source.piece()),source.originalReceipt(),field(b,ref.allocation(),a,"owner_actor_id"),field(b,ref.allocation(),a,"scope_id"),ref.life());
        for(int i=0;i<actual.size();i++)equal(b,supplied.get(i),actual.get(i),invalid);
        for(Reg proof:List.of(admission.authorizationEvidence(),grant.authorization(),grant.leaseEvidence(),grant.lifetimeEvidence(),grant.storageActorGeneration()))nonzero(b,proof,unavailable);
        Label other=b.label("ordinary-borrowed-storage-interactor");b.branchZero(eq(b,grant.storageActor(),current.actorId()),other);equal(b,grant.storageActorGeneration(),current.actorGeneration(),denied);b.mark(other);
    }
}
