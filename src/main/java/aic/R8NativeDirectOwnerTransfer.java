package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeArenaAllocator.OwnerGrant;
import aic.R8NativeArenaAllocator.OwnerHandoff;
import aic.R8NativeArenaAllocator.Runtime;
import aic.R8NativeArenaAllocator.SharedTransportGrant;
import java.util.List;
import java.util.Objects;
import static aic.R8NativeGuardLowering.*;

/** Reservation and actual start of an explicitly admitted owner-transfer occurrence. */
final class R8NativeDirectOwnerTransfer {
    record Binding(R8NativeAddressLowering.Admission admission,Reg frameSlot,Reg reservationId,Reg sourceDescriptor,
                   Reg sourceType,Reg recipientScope,Reg boundaryIdentity,Reg authorityEvidence){
        Binding{for(Object value:List.of(admission,frameSlot,reservationId,sourceDescriptor,sourceType,recipientScope,boundaryIdentity,authorityEvidence))Objects.requireNonNull(value);}
    }
    record Reservation(Binding binding,OwnerGrant grant,R8NativeIdentityLowering.RunText run,R8NativeIdentityLowering.Recipient recipient,
                       Reg atomicGate,R8NativeScopedForestShares.Material sharedCells){
        Reservation{Objects.requireNonNull(binding);Objects.requireNonNull(grant);Objects.requireNonNull(run);Objects.requireNonNull(recipient);}
    }
    record Started(Binding binding,Reg observation){Started{Objects.requireNonNull(binding);Objects.requireNonNull(observation);}}
    record Completed(Binding binding,Reg startObservation,Reg successorDescriptor,Reg allocationId,Reg allocationGeneration,Reg observation){}
    record NotStarted(Binding binding,Reg observation){}
    record Outcome(OwnerHandoff handoff,Started start){}
    interface Begin {Started start(Label notStarted,Label unknown);}
    private R8NativeDirectOwnerTransfer(){}

    static void verify(R8WordBuilder b,Runtime runtime,long site,Reg descriptor,Reg type,Reservation reservation,Label unavailable,Label unknown){
        Binding actual=reservation.binding();OwnerGrant grant=reservation.grant();
        var current=R8NativeActorLowering.currentIdentity(b,runtime.context(),unknown);
        var admission=actual.admission();
        List<Reg> received=List.of(admission.runtimeInstance(),admission.runLedger(),admission.ledgerGeneration(),admission.authority(),admission.actor(),admission.actorGeneration(),admission.scope(),admission.sourceSite(),admission.occurrenceSequence(),admission.admissionOrdinal(),actual.frameSlot(),actual.sourceDescriptor(),actual.sourceType(),actual.recipientScope(),actual.boundaryIdentity(),actual.authorityEvidence(),grant.sourceActorGeneration());
        List<Reg> expected=List.of(current.runtimeInstance(),current.runLedgerIdentity(),current.ledgerGeneration(),current.authority(),current.actorId(),current.actorGeneration(),current.actorScope(),b.literal(site),current.occurrenceSequence(),current.admissionOrdinal(),current.frameSlot(),descriptor,type,grant.recipientScope(),grant.boundaryIdentity(),grant.authorityEvidence(),current.actorGeneration());
        for(int i=0;i<received.size();i++)equal(b,received.get(i),expected.get(i),unknown);
        equal(b,runtime.actor(),current.actorId(),unknown);equal(b,runtime.scope(),current.actorScope(),unknown);
        nonzero(b,admission.authorizationEvidence(),unavailable);nonzero(b,actual.reservationId(),unavailable);nonzero(b,actual.authorityEvidence(),unavailable);
        var run=reservation.run();equal(b,run.runLedger(),current.runLedgerIdentity(),unknown);equal(b,run.generation(),current.ledgerGeneration(),unknown);equal(b,run.authority(),current.authority(),unknown);nonzero(b,run.evidence(),unavailable);
        var recipient=reservation.recipient();constant(b,recipient.status(),0,unknown);
        received=List.of(recipient.runLedger(),recipient.ledgerGeneration(),recipient.authority(),recipient.kind(),recipient.ownerScope(),recipient.scopeIdentity(),recipient.generation(),recipient.actor(),recipient.actorGeneration(),recipient.lifetime(),recipient.authorization());
        expected=List.of(current.runLedgerIdentity(),current.ledgerGeneration(),current.authority(),grant.scopeKindTag(),grant.recipientScope(),grant.recipientScopeIdentity(),grant.recipientGeneration(),grant.recipientActor(),grant.recipientActorGeneration(),grant.recipientLifetime(),admission.authorizationEvidence());
        for(int i=0;i<received.size();i++)equal(b,received.get(i),expected.get(i),unknown);
        nonzero(b,recipient.lifecycleEvidence(),unavailable);nonzero(b,recipient.lookupEvidence(),unavailable);
    }

    private static void verifyReceipt(R8WordBuilder b,Runtime runtime,long site,Reg descriptor,Reg type,Reservation reservation,Binding binding,Reg observation,Label unknown){
        verify(b,runtime,site,descriptor,type,new Reservation(binding,reservation.grant(),reservation.run(),reservation.recipient(),reservation.atomicGate(),reservation.sharedCells()),unknown,unknown);
        equal(b,binding.reservationId(),reservation.binding().reservationId(),unknown);
        equal(b,binding.admission().authorizationEvidence(),reservation.binding().admission().authorizationEvidence(),unknown);
        nonzero(b,observation,unknown);
    }
    static Started verifyStart(R8WordBuilder b,Runtime runtime,long site,Reg descriptor,Reg type,Reservation reservation,Started start,Label unknown){
        verifyReceipt(b,runtime,site,descriptor,type,reservation,start.binding(),start.observation(),unknown);return start;
    }
    static void verifyCompletion(R8WordBuilder b,Runtime runtime,long site,Reg descriptor,Reg type,Reservation reservation,Outcome actual,Completed completion,Label unknown){
        verifyReceipt(b,runtime,site,descriptor,type,reservation,completion.binding(),completion.observation(),unknown);
        equal(b,completion.startObservation(),actual.start().observation(),unknown);
        equal(b,completion.successorDescriptor(),actual.handoff().descriptor(),unknown);
        equal(b,completion.allocationId(),actual.handoff().allocationId(),unknown);equal(b,completion.allocationGeneration(),actual.handoff().allocationGeneration(),unknown);
    }
    static void verifyNotStarted(R8WordBuilder b,Runtime runtime,long site,Reg descriptor,Reg type,Reservation reservation,NotStarted refused,Label unknown){
        verifyReceipt(b,runtime,site,descriptor,type,reservation,refused.binding(),refused.observation(),unknown);
    }

    static void verifyNominal(R8WordBuilder b,R8NativeManagedLowering.Environment env,Reg directory,Reservation reservation,
                              R8NativeManagedLowering.ImmutableView claimedRun,R8NativeManagedLowering.ImmutableView claimedScope,Label denied,Label unknown){
        var text=reservation.run().text();var grant=reservation.grant();
        var runType=env.graph().type("string");var shape=new R8NativeManagedLowering.ValueShape(runType,List.of(new R8NativeManagedLowering.Piece(text.descriptor(),0,64),new R8NativeManagedLowering.Piece(text.length(),64,64)));
        var actualRun=R8NativeManagedLowering.immutable(b,shape,env,directory,unknown);R8NativeManagedLowering.validateUtf8(b,actualRun,unknown);
        matchBytes(b,claimedRun.address(),claimedRun.length(),actualRun.address(),actualRun.length(),denied,unknown);
        Reg identity=lookup(b,table(b,directory,"IdentityRecord",unknown),grant.recipientScopeIdentity(),unknown);
        var bytes=slice(b,directory,field(b,identity,"IdentityRecord","exact_ascii_bytes"),"BYTE",unknown);
        equal(b,bytes.used(),field(b,identity,"IdentityRecord","byte_count"),unknown);nonzero(b,bytes.used(),unknown);
        matchBytes(b,claimedScope.address(),claimedScope.length(),bytes.base(),bytes.used(),denied,unknown);
        expectedField(b,lookup(b,table(b,directory,"IdentityRecord",unknown),grant.boundaryIdentity(),unknown),"IdentityRecord","namespace_kind",R8NativeSidecars.enumCode("ENUM_ID_NAMESPACE","BOUNDARY_CONTRACT"),unknown);
        Label nonFrame=b.label("direct-owner-recipient-nonframe"),nonThread=b.label("direct-owner-recipient-nonthread"),done=b.label("direct-owner-nominal-recipient-ready");
        b.branchZero(eq(b,grant.scopeKindTag(),b.literal(0)),nonFrame);
        constant(b,grant.recipientScopeKind(),R8NativeSidecars.enumCode("ENUM_SCOPE_KIND","FUNCTION_FRAME"),denied);b.jump(done);
        b.mark(nonFrame);equal(b,grant.recipientGeneration(),grant.recipientActorGeneration(),denied);
        b.branchZero(eq(b,grant.scopeKindTag(),b.literal(1)),nonThread);constant(b,grant.recipientScopeKind(),R8NativeSidecars.enumCode("ENUM_SCOPE_KIND","THREAD"),denied);
        b.mark(nonThread);b.mark(done);
    }
    private static void matchBytes(R8WordBuilder b,Reg left,Reg leftLength,Reg right,Reg rightLength,Label denied,Label unknown){
        equal(b,leftLength,rightLength,denied);pointer(b,left,1,unknown);pointer(b,right,1,unknown);checkedAdd(b,left,leftLength,unknown);checkedAdd(b,right,rightLength,unknown);
        Reg index=b.fresh();b.literal(index,0);Label scan=b.label("direct-owner-nominal-byte-scan"),done=b.label("direct-owner-nominal-byte-match");
        b.mark(scan);b.branchZero(ult(b,index,leftLength),done);equal(b,loadByte(b,add(b,left,index),0),loadByte(b,add(b,right,index),0),denied);b.move(index,add(b,index,b.literal(1)));b.jump(scan);b.mark(done);
    }

    record ScopeAdmission(long site,Reg descriptor,Reg type,Reservation reservation) implements R8NativeSharedTransport.ScopeAdmission {
        @Override public void verify(R8WordBuilder b,Runtime source,Reg directory,SharedTransportGrant pending,Label denied,Label unknown){
            R8NativeDirectOwnerTransfer.verify(b,source,site,descriptor,type,reservation,unknown,unknown);
            OwnerGrant grant=reservation.grant();
            List<Reg> received=List.of(pending.sourceUse().actorGeneration(),pending.recipientActor(),pending.recipientActorGeneration(),pending.recipientScope(),pending.recipientScopeKind(),pending.recipientScopeIdentity(),pending.recipientLifetime(),pending.boundaryIdentity(),pending.authorityEvidence());
            List<Reg> expected=List.of(grant.sourceActorGeneration(),grant.recipientActor(),grant.recipientActorGeneration(),grant.recipientScope(),grant.recipientScopeKind(),grant.recipientScopeIdentity(),grant.recipientLifetime(),grant.boundaryIdentity(),grant.authorityEvidence());
            for(int i=0;i<received.size();i++)equal(b,received.get(i),expected.get(i),denied);
            if(reservation.atomicGate()==null){b.jump(unknown);return;}
            equal(b,pending.sourceUse().atomicGate(),reservation.atomicGate(),unknown);
            expectedField(b,lookup(b,table(b,directory,"IdentityRecord",unknown),grant.boundaryIdentity(),unknown),"IdentityRecord","namespace_kind",R8NativeSidecars.enumCode("ENUM_ID_NAMESPACE","BOUNDARY_CONTRACT"),unknown);
            // The explicit recipient has already been validated under the unchanged directory gate.
            Label interactor=b.label("direct-owner-shared-interactor"),done=b.label("direct-owner-shared-admitted");b.branchZero(eq(b,source.actor(),grant.recipientActor()),interactor);
            equal(b,grant.recipientActorGeneration(),grant.sourceActorGeneration(),denied);
            for(Reg absent:List.of(pending.sourceClock(),pending.recipientClock(),pending.handoffEvent()))constant(b,absent,0,unknown);b.jump(done);
            b.mark(interactor);equal(b,pending.sourceClock(),grant.sourceClock(),denied);equal(b,pending.recipientClock(),grant.recipientClock(),denied);
            equal(b,pending.handoffEvent(),grant.handoffEvent(),denied);nonzero(b,pending.handoffEvent(),denied);b.mark(done);
        }
    }
}
