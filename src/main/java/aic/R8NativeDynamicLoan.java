package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeArenaAllocator.DynamicBorrowCandidate;
import aic.R8NativeArenaAllocator.DynamicBorrowRetirement;
import aic.R8NativeArenaAllocator.IdentityRange;
import aic.R8NativeArenaAllocator.Runtime;
import aic.R8NativeManagedLowering.Environment;
import aic.R8NativeManagedLowering.Piece;
import aic.R8NativeManagedLowering.ValueShape;
import aic.R8NativeValueLowering.Slot;
import aic.R8TypedCore.ParamSpec;
import aic.R8TypedCore.TypeKind;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import static aic.R8NativeGuardLowering.*;

/** Private frame whole dynamic-array loan with distinct borrowed payload and ordinary child lease. */
final class R8NativeDynamicLoan {
    private R8NativeDynamicLoan(){}
    record Leaf(int ordinal,int descriptorIndex,int lengthIndex,int capacityIndex,ParamSpec parameter,ValueShape source,Reg active,boolean write){}
    record Plan(int ordinal,Slot snapshot,List<Leaf> leaves){Plan{leaves=List.copyOf(leaves);}}
    static boolean needsTransport(ParamSpec parameter,Slot source){
        return parameter.passMode().equals("BORROW")&&source.pieces().stream().anyMatch(p->p.type().kind()==TypeKind.DYNAMIC_ARRAY);
    }
    static Plan plan(R8WordBuilder b,Environment env,int ordinal,ParamSpec parameter,Slot source,Label invalid){
        if(ordinal<0||!needsTransport(parameter,source)||!parameter.type().equals(source.type()))throw invalid("Exact dynamic-array BORROW parameter required");
        var policy=parameter.borrowPolicy();String kind=R8TypedCore.text(policy,"kind"),lifetime=R8TypedCore.text(policy,"lifetime"),escape=R8TypedCore.text(policy,"escape");
        if(!List.of("READ","WRITE").contains(kind)||!List.of("CALL_ONLY","SOURCE_LIFETIME").contains(lifetime)||
                !List.of("FORBID","RETURN_ONLY","DECLARED_DESTINATION").contains(escape)||lifetime.equals("CALL_ONLY")&&!escape.equals("FORBID"))
            throw invalid("Actual dynamic loan lifetime/escape policy differs");
        if(escape.equals("DECLARED_DESTINATION")&&R8TypedCore.option(policy.field("destination_policy_ref"))==null)
            throw invalid("Exact declared dynamic loan destination policy required");
        Slot snapshot=new Slot(source.id(),source.type(),source.pieces(),R8NativeValueLowering.snapshotActive(b,env.graph(),source,invalid));
        List<Leaf> leaves=new ArrayList<>();
        for(int i=0;i<source.pieces().size();i++){
            var piece=source.pieces().get(i);var type=piece.type();if(type.kind()!=TypeKind.DYNAMIC_ARRAY)continue;
            List<Integer> indices=new ArrayList<>();for(int j=0;j<source.pieces().size();j++){
                var actual=source.pieces().get(j);if(actual.path().equals(piece.path())&&actual.type().equals(type))indices.add(j);
            }
            if(indices.get(0)!=i)continue;if(indices.size()!=3)throw invalid("Exact dynamic borrower three-word carrier required");
            for(int j=0;j<3;j++){var actual=source.pieces().get(indices.get(j));if(actual.bitWidth()!=64||actual.byteOffset()!=piece.byteOffset()+8L*j)throw invalid("Exact dynamic borrower carrier geometry differs");}
            int length=indices.get(1),capacity=indices.get(2);
            ValueShape actual=new ValueShape(type,List.of(new Piece(snapshot.registers().get(i),0,64),new Piece(snapshot.registers().get(length),64,64),new Piece(snapshot.registers().get(capacity),128,64)));
            leaves.add(new Leaf(ordinal,i,length,capacity,parameter,actual,R8NativeSharedBoundary.activePath(b,env.graph(),snapshot,piece.path(),type),kind.equals("WRITE")));
        }
        return new Plan(ordinal,snapshot,leaves);
    }
    record Reservation(Runtime runtime,Reg ticket,Reg atomicGate,Reg reservationEvidence,IdentityRange identities,Authority authority){}
    record Grant(Reg ticket,Reg ordinal,Reg piece,Reg source,Reg type,Reg allocation,Reg generation,Reg length,Reg capacity,Reg sourceScope,
                 Reg recipientScope,Reg recipientLifetime,Reg parentLease,Reg access,Reg boundary,Reg authority,Reg reservation){}
    record LoanReceipt(Leaf leaf,Reg descriptor,Reg lease,Reg allocation,Reg generation,Reg access,Reg active){}
    record Result(Reg status,Reg observation,List<Slot> arguments,List<LoanReceipt> loans){Result{arguments=List.copyOf(arguments);loans=List.copyOf(loans);}}
    interface Authority{
        Grant grantLocked(R8WordBuilder b,R8NativeCallBorrow.Frame frame,Reservation reserved,Leaf leaf,Label unavailable,Label denied,Label unknown);
        R8NativeCallBorrow.Start startLocked(R8WordBuilder b,R8NativeCallBorrow.Frame frame,Reservation reserved,Reg activeCount,Label unknown);
        R8NativeCallBorrow.PreparedReceipt prepareReceiptLocked(R8WordBuilder b,R8NativeCallBorrow.Frame frame,Reservation reserved,List<LoanReceipt> loans,Reg start,Label unknown);
        void commitReceiptLocked(R8WordBuilder b,R8NativeCallBorrow.PreparedReceipt receipt);
        Reg refused(R8WordBuilder b,R8NativeCallBorrow.Frame frame,Reservation reserved,Reg knownStartObservation);
        Reg unresolved(R8WordBuilder b,R8NativeCallBorrow.Frame frame,Reservation reserved,List<LoanReceipt> loans,Reg startObservation);
    }
    private record Staged(LoanReceipt receipt,DynamicBorrowCandidate candidate){}
    private static void verify(R8WordBuilder b,Environment env,R8NativeCallBorrow.Frame frame,Reservation reserved,Leaf leaf,Grant grant,DynamicBorrowCandidate c,Label denied){
        var view=c.view();List<Reg> supplied=List.of(grant.ticket(),grant.ordinal(),grant.piece(),grant.source(),grant.type(),grant.allocation(),grant.generation(),
                grant.length(),grant.capacity(),grant.sourceScope(),grant.recipientScope(),grant.recipientLifetime(),grant.parentLease(),grant.access(),
                grant.boundary(),grant.authority(),grant.reservation());
        List<Reg> required=List.of(frame.ticket(),b.literal(leaf.ordinal()),b.literal(leaf.descriptorIndex()),leaf.source().word(0,64),env.index(b,leaf.source().type()),
                view.allocationId(),view.generation(),view.length(),view.capacity(),env.scope(),frame.recipientScope(),frame.recipientLifetime(),c.parent(),c.access(),
                frame.boundaryIdentity(),frame.authorityEvidence(),reserved.reservationEvidence());
        for(int i=0;i<supplied.size();i++)equal(b,supplied.get(i),required.get(i),denied);
    }
    private static void hold(R8WordBuilder b,Reg directory,List<LoanReceipt> loans,Label unknown){
        for(LoanReceipt item:loans){Label skip=b.label("dynamic-loan-unpublished");b.branchZero(item.lease(),skip);
            Reg allocation=lookup(b,table(b,directory,"AllocationHeader",unknown),item.allocation(),unknown);
            setField(b,allocation,"AllocationHeader","state",b.literal(R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","UNKNOWN")));
            Reg lease=lookup(b,table(b,directory,"LeaseRecord",unknown),item.lease(),unknown),descriptor=lookup(b,table(b,directory,"DescriptorHeader",unknown),item.descriptor(),unknown);
            setField(b,lease,"LeaseRecord","state",b.literal(R8NativeSidecars.enumCode("ENUM_LEASE_STATE","UNKNOWN")));
            setField(b,descriptor,"DescriptorHeader","state",b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","UNKNOWN")));b.mark(skip);}
    }
    static Result emit(R8WordBuilder b,Environment env,R8NativeCallBorrow.Frame frame,Reservation reserved,List<Slot> preparedArguments,List<Plan> plans,Label invalid){
        Runtime rt=reserved.runtime();Authority authority=Objects.requireNonNull(reserved.authority());
        if(!rt.context().equals(env.context())||!rt.actor().equals(env.actor())||!rt.scope().equals(env.scope()))throw invalid("Exact current dynamic loan context required");
        List<Slot> arguments=new ArrayList<>(preparedArguments);List<LoanReceipt> loans=new ArrayList<>();List<Staged> staged=new ArrayList<>();
        Reg count=b.fresh(),status=b.fresh(),observation=b.fresh(),startEvidence=b.fresh();for(Reg r:List.of(count,status,observation,startEvidence))b.literal(r,0);
        for(Plan plan:plans){
            Slot actual=arguments.get(plan.ordinal());if(!actual.type().equals(plan.snapshot().type())||!actual.pieces().equals(plan.snapshot().pieces()))throw invalid("Actual dynamic loan recipient geometry differs");
            Slot snapshot=new Slot(actual.id(),actual.type(),actual.pieces(),R8NativeValueLowering.snapshotActive(b,env.graph(),actual,invalid));List<Reg> values=new ArrayList<>(actual.registers());
            for(Leaf leaf:plan.leaves()){
                equal(b,R8NativeSharedBoundary.activePath(b,env.graph(),snapshot,actual.pieces().get(leaf.descriptorIndex()).path(),leaf.source().type()),leaf.active(),invalid);
                equal(b,snapshot.registers().get(leaf.descriptorIndex()),leaf.source().word(0,64),invalid);equal(b,snapshot.registers().get(leaf.lengthIndex()),leaf.source().word(8,64),invalid);
                equal(b,snapshot.registers().get(leaf.capacityIndex()),leaf.source().word(16,64),invalid);
                Reg descriptor=b.fresh(),lease=b.fresh(),allocation=b.fresh(),generation=b.fresh();for(Reg r:List.of(descriptor,lease,allocation,generation))b.literal(r,0);
                values.set(leaf.descriptorIndex(),descriptor);loans.add(new LoanReceipt(leaf,descriptor,lease,allocation,generation,b.literal(R8NativeSidecars.enumCode("ENUM_LEASE_ACCESS",leaf.write()?"WRITE":"READ")),leaf.active()));
            }
            arguments.set(plan.ordinal(),new Slot(actual.id(),actual.type(),actual.pieces(),values));
        }
        Reg directory=directory(b,rt.context(),invalid),gate=directoryLock(b,directory),atomic=reserved.atomicGate();pointer(b,atomic,4,invalid);constant(b,eq(b,gate,atomic),0,invalid);
        Label denied=b.label("dynamic-loan-not-started"),unknown=b.label("dynamic-loan-preflight-unknown"),postStart=b.label("dynamic-loan-post-start-unknown"),
                unlock=b.label("dynamic-loan-unlock-unknown"),held=b.label("dynamic-loan-held"),done=b.label("dynamic-loan-result");
        acquire(b,atomic);acquire(b,gate);
        R8NativeCallBorrow.verifyFrame(b,env,frame,new R8NativeCallBorrow.Reservation(rt,reserved.ticket(),atomic,reserved.reservationEvidence(),reserved.identities(),null),directory,false,denied,unknown);
        for(LoanReceipt receipt:loans){
            Leaf leaf=receipt.leaf();Label skip=b.label("dynamic-loan-inactive");b.branchZero(leaf.active(),skip);nonzero(b,leaf.source().word(0,64),denied);
            Grant grant=Objects.requireNonNull(authority.grantLocked(b,frame,reserved,leaf,denied,denied,unknown));
            DynamicBorrowCandidate actual=R8NativeArenaAllocator.preflightDynamicBorrowLocked(b,rt,directory,env,leaf.source(),frame.recipientScope(),leaf.write(),denied,unknown);
            verify(b,env,frame,reserved,leaf,grant,actual,denied);b.move(count,checkedAdd(b,count,b.literal(1),unknown));b.mark(skip);staged.add(new Staged(receipt,actual));
        }
        for(int i=0;i<staged.size();i++)for(int j=0;j<i;j++){
            Staged a=staged.get(i),c=staged.get(j);Label skip=b.label("dynamic-loan-pair-inactive");b.branchZero(a.receipt().active(),skip);b.branchZero(c.receipt().active(),skip);
            constant(b,eq(b,a.candidate().sourceId(),c.candidate().sourceId()),0,denied);
            if(a.receipt().leaf().write()||c.receipt().leaf().write())constant(b,and(b,eq(b,a.candidate().view().allocationId(),c.candidate().view().allocationId()),eq(b,a.candidate().view().generation(),c.candidate().view().generation())),0,denied);
            b.mark(skip);
        }
        Table leases=table(b,directory,"LeaseRecord",unknown),descriptors=table(b,directory,"DescriptorHeader",unknown),slices=table(b,directory,"SliceDescriptor",unknown);
        atMost(b,checkedAdd(b,leases.used(),count,unknown),leases.capacity(),denied);atMost(b,checkedAdd(b,descriptors.used(),count,unknown),descriptors.capacity(),denied);
        atMost(b,checkedAdd(b,slices.used(),checkedMultiply(b,count,2,unknown),unknown),slices.capacity(),denied);
        var start=Objects.requireNonNull(authority.startLocked(b,frame,reserved,count,unknown));b.move(startEvidence,start.evidence());
        Label started=b.label("dynamic-loan-started");b.branchZero(start.status(),started);constant(b,start.status(),1,postStart);nonzero(b,start.evidence(),postStart);b.jump(denied);b.mark(started);nonzero(b,start.evidence(),postStart);
        for(LoanReceipt receipt:loans){
            Leaf leaf=receipt.leaf();Label skip=b.label("dynamic-loan-no-publication");b.branchZero(leaf.active(),skip);
            DynamicBorrowCandidate actual=R8NativeArenaAllocator.preflightDynamicBorrowLocked(b,rt,directory,env,leaf.source(),frame.recipientScope(),leaf.write(),postStart,postStart);
            var prepared=R8NativeArenaAllocator.prepareDynamicBorrowLocked(b,rt,directory,actual,reserved.identities(),postStart,postStart);
            var published=R8NativeArenaAllocator.commitDynamicBorrowLocked(b,prepared);b.move(receipt.descriptor(),published.descriptorId());b.move(receipt.lease(),published.leaseId());
            b.move(receipt.allocation(),published.allocationId());b.move(receipt.generation(),published.generation());b.mark(skip);
        }
        var receipt=Objects.requireNonNull(authority.prepareReceiptLocked(b,frame,reserved,loans,startEvidence,postStart));nonzero(b,receipt.identity(),postStart);
        pointer(b,receipt.row(),8,postStart);authority.commitReceiptLocked(b,receipt);release(b,gate);release(b,atomic);b.move(observation,receipt.identity());b.literal(status,0);b.jump(done);
        b.mark(denied);release(b,gate);release(b,atomic);b.move(observation,authority.refused(b,frame,reserved,startEvidence));nonzero(b,observation,held);b.literal(status,3);b.jump(done);
        b.mark(postStart);hold(b,directory,loans,unlock);b.jump(unlock);b.mark(unknown);b.mark(unlock);release(b,gate);release(b,atomic);b.jump(held);
        b.mark(held);b.move(observation,authority.unresolved(b,frame,reserved,loans,startEvidence));b.literal(status,2);b.jump(done);
        b.mark(done);return new Result(status,observation,arguments,loans);
    }

    /** Exact retained active dynamic loan at known frame exit; the provider authenticates original loan receipt and current carrier. */
    record CloseLoan(ValueShape borrowed,Reg descriptor,Reg lease,Reg allocation,Reg generation,Reg originalReceipt,Reg active){}
    record CloseReservation(Runtime runtime,R8NativeScopeRetirement.Closure closure,Reg ticket,Reg atomicGate,Reg reservationEvidence,CloseAuthority authority){}
    record CloseResult(Reg status,Reg observation){}
    interface CloseAuthority{
        R8NativeCallBorrow.Start startLocked(R8WordBuilder b,CloseReservation reserved,List<CloseLoan> loans,Reg active,Label unknown);
        R8NativeCallBorrow.PreparedReceipt prepareReceiptLocked(R8WordBuilder b,CloseReservation reserved,List<CloseLoan> loans,Reg start,Label unknown);
        void commitReceiptLocked(R8WordBuilder b,R8NativeCallBorrow.PreparedReceipt receipt);
        Reg refused(R8WordBuilder b,CloseReservation reserved,Reg knownStartObservation);
        Reg unresolved(R8WordBuilder b,CloseReservation reserved,List<CloseLoan> loans,Reg startObservation);
    }
    private record Closing(CloseLoan loan,DynamicBorrowRetirement prepared){}
    private static void verifyClose(R8WordBuilder b,Environment env,CloseReservation reserved,Reg directory,Label invalid){
        var grant=reserved.closure();Runtime rt=reserved.runtime();var actual=R8NativeActorLowering.closingIdentity(b,rt.context(),true,invalid);
        List<Reg> supplied=List.of(grant.runtimeInstance(),grant.runLedger(),grant.ledgerGeneration(),grant.authority(),grant.actor(),grant.actorGeneration(),
                grant.scope(),grant.worker(),grant.workerGeneration(),grant.frameDepth(),grant.frameSlot(),grant.occurrenceOrdinal());
        List<Reg> expected=List.of(actual.runtimeInstance(),actual.runLedger(),actual.ledgerGeneration(),actual.authority(),actual.actor(),actual.actorGeneration(),
                actual.actorScope(),actual.worker(),actual.workerGeneration(),actual.frameDepth(),actual.frameSlot(),actual.occurrenceOrdinal());
        for(int i=0;i<supplied.size();i++)equal(b,supplied.get(i),expected.get(i),invalid);
        equal(b,grant.actor(),env.actor(),invalid);equal(b,grant.scope(),env.scope(),invalid);
        Reg scope=lookup(b,table(b,directory,"OwnerScopeRecord",invalid),grant.scope(),invalid);
        expectedField(b,scope,"OwnerScopeRecord","scope_kind",R8NativeSidecars.enumCode("ENUM_SCOPE_KIND","FUNCTION_FRAME"),invalid);
        equal(b,field(b,scope,"OwnerScopeRecord","actor_id"),grant.actor(),invalid);equal(b,field(b,scope,"OwnerScopeRecord","scope_identity"),grant.scopeIdentity(),invalid);
        equal(b,field(b,scope,"OwnerScopeRecord","lifetime_id"),grant.lifetime(),invalid);
        for(Reg proof:List.of(reserved.ticket(),reserved.reservationEvidence(),grant.terminalEvidence(),grant.quiescenceEvidence(),grant.cleanupEvidence(),grant.ownershipEvidence(),grant.authorization()))nonzero(b,proof,invalid);
    }
    /** All actual remaining dynamic loans close before frame scope retirement; nested element leases must already be ended. */
    static CloseResult close(R8WordBuilder b,Environment env,CloseReservation reserved,List<CloseLoan> loans,Label invalid){
        Runtime rt=reserved.runtime();CloseAuthority authority=Objects.requireNonNull(reserved.authority());
        if(!rt.context().equals(env.context())||!rt.actor().equals(env.actor())||!rt.scope().equals(env.scope()))throw invalid("Exact current dynamic loan closing frame required");
        Reg status=b.fresh(),observation=b.fresh(),startEvidence=b.fresh(),count=b.fresh();for(Reg r:List.of(status,observation,startEvidence,count))b.literal(r,0);
        Reg directory=directory(b,rt.context(),invalid),gate=directoryLock(b,directory),atomic=reserved.atomicGate();pointer(b,atomic,4,invalid);constant(b,eq(b,gate,atomic),0,invalid);
        Label denied=b.label("dynamic-loan-close-refused"),unknown=b.label("dynamic-loan-close-unknown"),postStart=b.label("dynamic-loan-close-started-unknown"),
                unlock=b.label("dynamic-loan-close-unlock"),held=b.label("dynamic-loan-close-held"),done=b.label("dynamic-loan-close-done");
        List<Closing> prepared=new ArrayList<>();acquire(b,atomic);acquire(b,gate);verifyClose(b,env,reserved,directory,unknown);
        for(CloseLoan loan:loans){
            Label skip=b.label("dynamic-loan-close-inactive");b.branchZero(loan.active(),skip);nonzero(b,loan.originalReceipt(),unknown);
            equal(b,loan.borrowed().word(0,64),loan.descriptor(),denied);
            DynamicBorrowRetirement actual=R8NativeArenaAllocator.prepareDynamicBorrowReleaseLocked(b,rt,directory,env,loan.borrowed(),loan.lease(),denied,unknown);
            equal(b,actual.view().allocationId(),loan.allocation(),unknown);equal(b,actual.view().generation(),loan.generation(),unknown);
            b.move(count,checkedAdd(b,count,b.literal(1),unknown));b.mark(skip);prepared.add(new Closing(loan,actual));
        }
        for(int i=0;i<loans.size();i++)for(int j=0;j<i;j++){
            CloseLoan a=loans.get(i),c=loans.get(j);Label skip=b.label("dynamic-loan-close-other");b.branchZero(a.active(),skip);b.branchZero(c.active(),skip);
            constant(b,eq(b,a.lease(),c.lease()),0,denied);b.mark(skip);
        }
        var start=authority.startLocked(b,reserved,loans,count,unknown);b.move(startEvidence,start.evidence());Label started=b.label("dynamic-loan-close-started");b.branchZero(start.status(),started);
        constant(b,start.status(),1,postStart);nonzero(b,start.evidence(),postStart);b.jump(denied);b.mark(started);nonzero(b,start.evidence(),postStart);
        for(Closing item:prepared){Label skip=b.label("dynamic-loan-close-no-lease");b.branchZero(item.loan().active(),skip);R8NativeArenaAllocator.commitDynamicBorrowReleaseLocked(b,item.prepared());b.mark(skip);}
        var receipt=authority.prepareReceiptLocked(b,reserved,loans,startEvidence,postStart);nonzero(b,receipt.identity(),postStart);pointer(b,receipt.row(),8,postStart);
        authority.commitReceiptLocked(b,receipt);release(b,gate);release(b,atomic);b.move(observation,receipt.identity());b.literal(status,0);b.jump(done);
        b.mark(denied);release(b,gate);release(b,atomic);b.move(observation,authority.refused(b,reserved,startEvidence));nonzero(b,observation,held);b.literal(status,3);b.jump(done);
        b.mark(postStart);
        for(Closing item:prepared){Label skip=b.label("dynamic-loan-close-unused-hold");b.branchZero(item.loan().active(),skip);
            setField(b,item.prepared().lease(),"LeaseRecord","state",b.literal(R8NativeSidecars.enumCode("ENUM_LEASE_STATE","UNKNOWN")));
            setField(b,item.prepared().view().descriptor(),"DescriptorHeader","state",b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","UNKNOWN")));
            setField(b,item.prepared().view().allocation(),"AllocationHeader","state",b.literal(R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","UNKNOWN")));b.mark(skip);}
        b.jump(unlock);b.mark(unknown);b.mark(unlock);release(b,gate);release(b,atomic);b.jump(held);
        b.mark(held);b.move(observation,authority.unresolved(b,reserved,loans,startEvidence));b.literal(status,2);b.jump(done);
        b.mark(done);return new CloseResult(status,observation);
    }
}
