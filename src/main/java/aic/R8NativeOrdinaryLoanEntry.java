package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeHelperPlans.FunctionEntry;
import aic.R8NativeManagedLowering.Environment;
import aic.R8NativeValueFrame.EntryFrames;
import aic.R8NativeValueLowering.Slot;
import aic.R8TypedCore.Type;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import static aic.R8NativeGuardLowering.*;

/** Capture actual sealed ordinary scoped argument views and their retained child-lease receipts at callee entry. */
final class R8NativeOrdinaryLoanEntry {
    private R8NativeOrdinaryLoanEntry(){}

    /** Trusted protected frame admission and receipt lookup for the already-selected callee argument bank. */
    record FrameGrant(Reg runtimeInstance,Reg runLedger,Reg ledgerGeneration,Reg authority,
                      Reg ticket,Reg functionIndex,Reg arguments,Reg result,Reg actor,Reg actorGeneration,
                      Reg worker,Reg workerGeneration,Reg scope,Reg scopeIdentity,Reg lifetime,Reg entryEvidence,Reg frameReceipt){}
    /** One actual retained argument receipt, including explicit inactive and active-null row state. */
    record LeafGrant(Reg ticket,Reg frameReceipt,Reg ordinal,Reg piece,Reg type,Reg active,Reg present,Reg originalSource,
                     Reg descriptor,Reg allocation,Reg generation,Reg lease,Reg access,Reg rights,Reg scope,Reg lifetime,Reg originalReceipt){}
    interface Authority{
        /** Protected registry lookup only; actual entry admission establishes current scope before this call. */
        FrameGrant frameLocked(R8WordBuilder b,Environment env,FunctionEntry entry,EntryFrames frames,Label unknown);
        /** Lookup the exact admitted leaf receipt; no new lease, owner or external action. */
        LeafGrant leafLocked(R8WordBuilder b,FrameGrant frame,R8NativeCallBorrow.Leaf leaf,Label unknown);
    }
    /** These fresh registers are independent of later SSA register moves, descriptor state, and returned packet construction. */
    record EntryLoan(int ordinal,int piece,List<R8LegalIR.PathStep> path,Type type,String passMode,
                     Reg active,Reg present,Reg hasLease,Reg originalSource,Reg descriptor,Reg allocation,Reg generation,
                     Reg lease,Reg access,Reg rights,Reg originalReceipt){
        EntryLoan{path=List.copyOf(path);}
    }
    record EntryRows(Reg ticket,Reg scope,Reg lifetime,Reg frameReceipt,List<EntryLoan> loans){
        EntryRows{loans=List.copyOf(loans);}
    }
    static boolean needsCapture(FunctionEntry entry,List<Slot> entered){
        var fixed=entry.function().signature().parameters();if(entered.size()<fixed.size())throw invalid("Exact fixed private entry arguments required");
        for(int i=0;i<fixed.size();i++)if(R8NativeCallBorrow.needsTransport(fixed.get(i),entered.get(i)))return true;
        return false;
    }
    private static Reg freeze(R8WordBuilder b,Reg value){Reg result=b.fresh();b.move(result,value);return result;}
    private static void verifyFrame(R8WordBuilder b,Environment env,FunctionEntry entry,EntryFrames frames,FrameGrant grant,Reg directory,Label unknown){
        var current=R8NativeActorLowering.closingIdentity(b,env.context(),false,unknown);
        List<Reg> supplied=List.of(grant.runtimeInstance(),grant.runLedger(),grant.ledgerGeneration(),grant.authority(),grant.functionIndex(),
                grant.arguments(),grant.result(),grant.actor(),grant.actorGeneration(),grant.worker(),grant.workerGeneration(),grant.scope());
        List<Reg> expected=List.of(current.runtimeInstance(),current.runLedger(),current.ledgerGeneration(),current.authority(),b.literal(entry.functionIndex()),
                frames.arguments().base(),frames.result().base(),current.actor(),current.actorGeneration(),current.worker(),current.workerGeneration(),current.actorScope());
        for(int i=0;i<supplied.size();i++)equal(b,supplied.get(i),expected.get(i),unknown);
        equal(b,grant.runtimeInstance(),frames.instance(),unknown);equal(b,grant.actor(),env.actor(),unknown);equal(b,grant.scope(),env.scope(),unknown);
        Reg scope=lookup(b,table(b,directory,"OwnerScopeRecord",unknown),grant.scope(),unknown);
        expectedField(b,scope,"OwnerScopeRecord","scope_kind",R8NativeSidecars.enumCode("ENUM_SCOPE_KIND","FUNCTION_FRAME"),unknown);
        equal(b,field(b,scope,"OwnerScopeRecord","actor_id"),grant.actor(),unknown);equal(b,field(b,scope,"OwnerScopeRecord","scope_identity"),grant.scopeIdentity(),unknown);
        equal(b,field(b,scope,"OwnerScopeRecord","lifetime_id"),grant.lifetime(),unknown);
        for(Reg proof:List.of(grant.ticket(),grant.scopeIdentity(),grant.lifetime(),grant.entryEvidence(),grant.frameReceipt()))nonzero(b,proof,unknown);
    }
    private static void verifyLeaf(R8WordBuilder b,Environment env,FrameGrant frame,R8NativeCallBorrow.Leaf leaf,LeafGrant actual,Reg directory,Label unknown){
        Reg present=and(b,leaf.active(),not(b,eq(b,leaf.source(),b.literal(0))));
        List<Reg> supplied=List.of(actual.ticket(),actual.frameReceipt(),actual.ordinal(),actual.piece(),actual.type(),actual.active(),actual.present(),
                actual.descriptor(),actual.scope(),actual.lifetime());
        List<Reg> expected=List.of(frame.ticket(),frame.frameReceipt(),b.literal(leaf.argumentOrdinal()),b.literal(leaf.pieceOrdinal()),env.index(b,leaf.type()),
                leaf.active(),present,leaf.source(),frame.scope(),frame.lifetime());
        for(int i=0;i<supplied.size();i++)equal(b,supplied.get(i),expected.get(i),unknown);
        Label absent=b.label("ordinary-entry-loan-absent"),done=b.label("ordinary-entry-leaf-verified"),
                unleased=b.label("ordinary-entry-unleased"),loanReady=b.label("ordinary-entry-lease-confirmed");
        b.branchZero(present,absent);
        nonzero(b,actual.originalSource(),unknown);nonzero(b,actual.originalReceipt(),unknown);
        Reference reference=reference(b,directory,actual.descriptor(),env.index(b,leaf.type()),unknown,unknown);
        equal(b,field(b,reference.descriptor(),"DescriptorHeader","owner_actor_id"),frame.actor(),unknown);
        equal(b,field(b,reference.descriptor(),"DescriptorHeader","scope_id"),frame.scope(),unknown);
        equal(b,field(b,reference.payload(),"ReferencePayload","owner_actor_id"),frame.actor(),unknown);
        equal(b,reference.allocationId(),actual.allocation(),unknown);equal(b,reference.generation(),actual.generation(),unknown);
        equal(b,reference.leaseId(),actual.lease(),unknown);equal(b,reference.rights(),actual.rights(),unknown);
        int expectedRights=leaf.copying()?1:leaf.moving()||leaf.write()?3:1;
        constant(b,actual.rights(),expectedRights,unknown);
        b.branchZero(actual.lease(),unleased);String l="LeaseRecord";Reg lease=lookup(b,table(b,directory,l,unknown),actual.lease(),unknown);
        equal(b,field(b,lease,l,"allocation_id"),actual.allocation(),unknown);equal(b,field(b,lease,l,"generation"),actual.generation(),unknown);
        equal(b,field(b,lease,l,"holder_scope"),frame.scope(),unknown);expectedField(b,lease,l,"state",R8NativeSidecars.enumCode("ENUM_LEASE_STATE","ACTIVE"),unknown);
        constant(b,field(b,lease,l,"shared_scope"),0,unknown);constant(b,field(b,lease,l,"pin_count"),0,unknown);
        equal(b,field(b,lease,l,"access"),actual.access(),unknown);
        constant(b,actual.access(),R8NativeSidecars.enumCode("ENUM_LEASE_ACCESS",expectedRights==3?"WRITE":"READ"),unknown);
        atMost(b,field(b,lease,l,"lower"),reference.lower(),unknown);atMost(b,reference.upper(),field(b,lease,l,"upper"),unknown);
        Table list=slice(b,directory,field(b,reference.allocation(),"AllocationHeader","lease_table_ref"),"ID_WORD",unknown);
        R8NativeAddressLowering.contains(b,list,actual.lease(),unknown);b.jump(loanReady);
        b.mark(unleased);if(!leaf.copying()&&!leaf.moving())b.jump(unknown);constant(b,actual.access(),0,unknown);
        b.mark(loanReady);b.jump(done);
        b.mark(absent);
        for(Reg field:List.of(actual.originalSource(),actual.descriptor(),actual.allocation(),actual.generation(),actual.lease(),actual.access(),actual.rights()))constant(b,field,0,unknown);
        Label inactive=b.label("ordinary-entry-inactive-receipt");b.branchZero(leaf.active(),inactive);
        if(!R8TypedCore.bool(leaf.type().definition(),"nullable"))b.jump(unknown);
        nonzero(b,actual.originalReceipt(),unknown);b.mark(inactive);b.mark(done);
    }

    /** No user code has started: validate the actual entered frame and capture identities before later scoped descriptor moves. */
    static EntryRows capture(R8WordBuilder b,Environment env,FunctionEntry entry,EntryFrames frames,List<Slot> entered,Authority authority,Label unknown){
        if(entry.graph()!=env.graph()||entered.size()!=entry.args().slots().size())throw invalid("Actual private entry argument bank differs");
        var fixed=entry.function().signature().parameters();List<R8NativeCallBorrow.Plan> plans=new ArrayList<>();
        for(int i=0;i<fixed.size();i++){
            var parameter=fixed.get(i);Slot value=entered.get(i);if(!parameter.type().equals(value.type()))throw invalid("Actual entered fixed TypeId differs");
            if(R8NativeCallBorrow.needsTransport(parameter,value))plans.add(R8NativeCallBorrow.plan(b,env,i,parameter,value,unknown));
        }
        if(plans.isEmpty())return new EntryRows(b.literal(0),b.literal(0),b.literal(0),b.literal(0),List.of());
        Objects.requireNonNull(authority,"Actual retained ordinary loan entry receipt authority required");
        Reg directory=directory(b,env.context(),unknown),gate=directoryLock(b,directory);
        Label failed=b.label("ordinary-loan-entry-proof-unresolved"),done=b.label("ordinary-loan-entry-captured");acquire(b,gate);
        FrameGrant frame=Objects.requireNonNull(authority.frameLocked(b,env,entry,frames,failed));verifyFrame(b,env,entry,frames,frame,directory,failed);
        List<EntryLoan> loans=new ArrayList<>();
        for(var plan:plans)for(var leaf:plan.leaves()){
            LeafGrant receipt=Objects.requireNonNull(authority.leafLocked(b,frame,leaf,failed));verifyLeaf(b,env,frame,leaf,receipt,directory,failed);
            Reg hasLease=and(b,receipt.present(),not(b,eq(b,receipt.lease(),b.literal(0))));
            EntryLoan saved=new EntryLoan(leaf.argumentOrdinal(),leaf.pieceOrdinal(),leaf.path(),leaf.type(),leaf.parameter().passMode(),
                    freeze(b,receipt.active()),freeze(b,receipt.present()),freeze(b,hasLease),freeze(b,receipt.originalSource()),freeze(b,receipt.descriptor()),
                    freeze(b,receipt.allocation()),freeze(b,receipt.generation()),freeze(b,receipt.lease()),freeze(b,receipt.access()),freeze(b,receipt.rights()),freeze(b,receipt.originalReceipt()));
            for(EntryLoan previous:loans){Label distinct=b.label("ordinary-entry-no-duplicate-lease");b.branchZero(previous.hasLease(),distinct);b.branchZero(saved.hasLease(),distinct);
                constant(b,eq(b,previous.lease(),saved.lease()),0,failed);b.mark(distinct);}
            loans.add(saved);
        }
        EntryRows result=new EntryRows(freeze(b,frame.ticket()),freeze(b,frame.scope()),freeze(b,frame.lifetime()),freeze(b,frame.frameReceipt()),loans);
        release(b,gate);b.jump(done);b.mark(failed);release(b,gate);b.jump(unknown);b.mark(done);return result;
    }

    /** Known exit provider must account for every exact original row; merely reconstructing live current descriptors cannot replace the captured population. */
    static List<R8NativeCallBorrow.CloseLoan> validateClose(R8WordBuilder b,EntryRows entered,R8NativeCallBorrow.CloseReservation reserved,
                                                           List<R8NativeCallBorrow.CloseLoan> requested,Label invalid){
        requested=List.copyOf(requested);
        if(requested.size()!=entered.loans().size())throw invalid("Exact retained ordinary call loan population differs");
        if(entered.loans().isEmpty())return requested;
        equal(b,reserved.ticket(),entered.ticket(),invalid);equal(b,reserved.closure().scope(),entered.scope(),invalid);
        equal(b,reserved.closure().lifetime(),entered.lifetime(),invalid);nonzero(b,entered.frameReceipt(),invalid);
        for(int i=0;i<requested.size();i++){
            EntryLoan actual=entered.loans().get(i);var selected=requested.get(i);
            equal(b,selected.present(),actual.hasLease(),invalid);equal(b,selected.lease(),actual.lease(),invalid);
            equal(b,selected.allocation(),actual.allocation(),invalid);equal(b,selected.generation(),actual.generation(),invalid);
            equal(b,selected.access(),actual.access(),invalid);equal(b,selected.originalReceipt(),actual.originalReceipt(),invalid);
            Label absent=b.label("ordinary-entry-no-lease-close"),next=b.label("ordinary-entry-close-matched");
            b.branchZero(actual.hasLease(),absent);nonzero(b,selected.authorization(),invalid);atMost(b,selected.disposition(),b.literal(2),invalid);b.jump(next);
            b.mark(absent);constant(b,selected.disposition(),0,invalid);constant(b,selected.returnedDescriptor(),0,invalid);
            b.mark(next);
        }
        return requested;
    }
}
