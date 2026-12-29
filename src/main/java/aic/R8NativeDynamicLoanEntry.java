package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeHelperPlans.FunctionEntry;
import aic.R8NativeManagedLowering.Environment;
import aic.R8NativeManagedLowering.Piece;
import aic.R8NativeManagedLowering.ValueShape;
import aic.R8NativeValueFrame.EntryFrames;
import aic.R8NativeValueLowering.Slot;
import aic.R8TypedCore.ParamSpec;
import aic.R8TypedCore.Type;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import static aic.R8NativeGuardLowering.*;

/** Retain actual entered whole-array loan identities before the callee can change SSA or child lease state. */
final class R8NativeDynamicLoanEntry {
    private R8NativeDynamicLoanEntry(){}
    record FrameGrant(Reg runtimeInstance,Reg runLedger,Reg ledgerGeneration,Reg authority,Reg ticket,Reg functionIndex,
                      Reg arguments,Reg result,Reg actor,Reg actorGeneration,Reg worker,Reg workerGeneration,Reg scope,Reg scopeIdentity,
                      Reg lifetime,Reg callerScope,Reg callerLifetime,Reg entryEvidence,Reg frameReceipt){}
    record LeafGrant(Reg ticket,Reg frameReceipt,Reg ordinal,Reg piece,Reg type,Reg active,Reg originalSource,Reg descriptor,
                     Reg length,Reg capacity,Reg allocation,Reg generation,Reg lease,Reg access,Reg parentLease,
                     Reg sourceScope,Reg recipientScope,Reg recipientLifetime,Reg sourceOwnerScope,Reg sourceLifetime,Reg originalReceipt){}
    interface Authority {
        /** Protected lookup of the actual admitted frame and retained boundary receipt. */
        FrameGrant frameLocked(R8WordBuilder b,Environment env,FunctionEntry entry,EntryFrames frames,Label unknown);
        LeafGrant leafLocked(R8WordBuilder b,FrameGrant frame,R8NativeDynamicLoan.Leaf leaf,Label unknown);
    }
    record EntryLoan(int ordinal,int piece,List<R8LegalIR.PathStep> path,ParamSpec parameter,Type type,Reg typeIndex,Reg active,
                     Reg originalSource,Reg descriptor,Reg length,Reg capacity,Reg allocation,Reg generation,Reg lease,Reg access,
                     Reg parentLease,Reg ownerScope,Reg sourceLifetime,Reg originalReceipt){
        EntryLoan{path=List.copyOf(path);}
        ValueShape borrowed(){return shape(type,descriptor,length,capacity);}
    }
    record EntryRows(Reg ticket,Reg frameReceipt,Reg callerScope,Reg callerLifetime,Reg scope,Reg lifetime,List<EntryLoan> loans){
        EntryRows{loans=List.copyOf(loans);}
    }
    private static ValueShape shape(Type type,Reg descriptor,Reg length,Reg capacity){
        return new ValueShape(type,List.of(new Piece(descriptor,0,64),new Piece(length,64,64),new Piece(capacity,128,64)));
    }
    private static Reg freeze(R8WordBuilder b,Reg source){Reg result=b.fresh();b.move(result,source);return result;}
    static boolean needsCapture(FunctionEntry entry,List<Slot> entered){
        var fixed=entry.function().signature().parameters();if(entered.size()<fixed.size())throw invalid("Actual fixed dynamic loan arguments unavailable");
        for(int i=0;i<fixed.size();i++)if(R8NativeDynamicLoan.needsTransport(fixed.get(i),entered.get(i)))return true;
        return false;
    }
    private static void verifyFrame(R8WordBuilder b,Environment env,FunctionEntry entry,EntryFrames frames,FrameGrant grant,Reg directory,Label unknown){
        var current=R8NativeActorLowering.closingIdentity(b,env.context(),false,unknown);
        List<Reg> supplied=List.of(grant.runtimeInstance(),grant.runLedger(),grant.ledgerGeneration(),grant.authority(),grant.functionIndex(),
                grant.arguments(),grant.result(),grant.actor(),grant.actorGeneration(),grant.worker(),grant.workerGeneration(),grant.scope());
        List<Reg> expected=List.of(current.runtimeInstance(),current.runLedger(),current.ledgerGeneration(),current.authority(),b.literal(entry.functionIndex()),
                frames.arguments().base(),frames.result().base(),current.actor(),current.actorGeneration(),current.worker(),current.workerGeneration(),current.actorScope());
        for(int i=0;i<supplied.size();i++)equal(b,supplied.get(i),expected.get(i),unknown);
        equal(b,grant.runtimeInstance(),frames.instance(),unknown);equal(b,grant.actor(),env.actor(),unknown);equal(b,grant.scope(),env.scope(),unknown);
        constant(b,eq(b,grant.callerScope(),grant.scope()),0,unknown);String kind="OwnerScopeRecord";Table scopes=table(b,directory,kind,unknown);
        Reg callee=lookup(b,scopes,grant.scope(),unknown),caller=lookup(b,scopes,grant.callerScope(),unknown);
        for(Reg scope:List.of(callee,caller)){
            expectedField(b,scope,kind,"scope_kind",R8NativeSidecars.enumCode("ENUM_SCOPE_KIND","FUNCTION_FRAME"),unknown);
            equal(b,field(b,scope,kind,"actor_id"),grant.actor(),unknown);
        }
        equal(b,field(b,callee,kind,"scope_identity"),grant.scopeIdentity(),unknown);equal(b,field(b,callee,kind,"lifetime_id"),grant.lifetime(),unknown);
        equal(b,field(b,caller,kind,"lifetime_id"),grant.callerLifetime(),unknown);
        for(Reg proof:List.of(grant.ticket(),grant.scopeIdentity(),grant.lifetime(),grant.callerLifetime(),grant.entryEvidence(),grant.frameReceipt()))nonzero(b,proof,unknown);
    }
    private static EntryLoan captureLeaf(R8WordBuilder b,Environment env,FrameGrant frame,R8NativeDynamicLoan.Leaf leaf,
                                         List<R8LegalIR.PathStep> path,LeafGrant grant,Reg directory,Label unknown){
        ValueShape shape=leaf.source();Type type=shape.type();Reg descriptor=shape.word(0,64),length=shape.word(8,64),capacity=shape.word(16,64);
        Reg typeIndex=env.index(b,type),access=b.literal(R8NativeSidecars.enumCode("ENUM_LEASE_ACCESS",leaf.write()?"WRITE":"READ"));
        List<Reg> supplied=List.of(grant.ticket(),grant.frameReceipt(),grant.ordinal(),grant.piece(),grant.type(),grant.active(),grant.descriptor(),grant.length(),grant.capacity(),
                grant.access(),grant.sourceScope(),grant.recipientScope(),grant.recipientLifetime());
        List<Reg> expected=List.of(frame.ticket(),frame.frameReceipt(),b.literal(leaf.ordinal()),b.literal(leaf.descriptorIndex()),typeIndex,leaf.active(),descriptor,length,capacity,
                access,frame.callerScope(),frame.scope(),frame.lifetime());
        for(int i=0;i<supplied.size();i++)equal(b,supplied.get(i),expected.get(i),unknown);
        Label inactive=b.label("dynamic-entry-loan-inactive"),done=b.label("dynamic-entry-loan-verified");b.branchZero(leaf.active(),inactive);
        nonzero(b,grant.originalSource(),unknown);nonzero(b,descriptor,unknown);nonzero(b,grant.originalReceipt(),unknown);
        constant(b,eq(b,grant.originalSource(),descriptor),0,unknown);
        var received=R8NativeDynamicLowering.view(b,shape,env,directory,unknown);constant(b,received.borrowed(),1,unknown);
        equal(b,received.allocationId(),grant.allocation(),unknown);equal(b,received.generation(),grant.generation(),unknown);
        equal(b,received.ownerBinding(),grant.lease(),unknown);equal(b,received.loanAccess(),access,unknown);
        equal(b,field(b,received.allocation(),"AllocationHeader","scope_id"),grant.sourceOwnerScope(),unknown);
        equal(b,field(b,received.allocation(),"AllocationHeader","lifetime_id"),grant.sourceLifetime(),unknown);nonzero(b,grant.sourceLifetime(),unknown);
        constant(b,field(b,received.allocation(),"AllocationHeader","pin_count"),0,unknown);
        String l="LeaseRecord";Table leases=table(b,directory,l,unknown);Reg enteredLease=lookup(b,leases,grant.lease(),unknown);
        equal(b,field(b,enteredLease,l,"parent_lease"),grant.parentLease(),unknown);constant(b,field(b,enteredLease,l,"pin_count"),0,unknown);
        Table leaseIds=slice(b,directory,field(b,received.allocation(),"AllocationHeader","lease_table_ref"),"ID_WORD",unknown);
        R8NativeAddressLowering.contains(b,leaseIds,grant.lease(),unknown);
        // Independently verify the distinct live original caller descriptor and its actual parent/owner association.
        Environment caller=new Environment(env.graph(),env.layouts(),env.nativeTypeIndices(),env.context(),env.actor(),frame.callerScope());
        var original=R8NativeDynamicLowering.view(b,shape(type,grant.originalSource(),length,capacity),caller,directory,unknown);
        equal(b,original.allocationId(),received.allocationId(),unknown);equal(b,original.generation(),received.generation(),unknown);
        if(leaf.write())equal(b,original.loanAccess(),access,unknown);
        Label parentless=b.label("dynamic-entry-source-owner"),parentReady=b.label("dynamic-entry-source-parent-known");
        b.branchZero(grant.parentLease(),parentless);equal(b,original.ownerBinding(),grant.parentLease(),unknown);
        Reg parent=lookup(b,leases,grant.parentLease(),unknown);equal(b,field(b,parent,l,"holder_scope"),frame.callerScope(),unknown);
        constant(b,field(b,parent,l,"pin_count"),0,unknown);R8NativeAddressLowering.contains(b,leaseIds,grant.parentLease(),unknown);b.jump(parentReady);
        b.mark(parentless);equal(b,original.ownerBinding(),grant.originalSource(),unknown);equal(b,grant.sourceOwnerScope(),frame.callerScope(),unknown);b.mark(parentReady);
        b.jump(done);b.mark(inactive);
        for(Reg absent:List.of(grant.originalSource(),descriptor,length,capacity,grant.allocation(),grant.generation(),grant.lease(),grant.parentLease(),grant.sourceOwnerScope(),grant.sourceLifetime()))constant(b,absent,0,unknown);
        b.mark(done);
        return new EntryLoan(leaf.ordinal(),leaf.descriptorIndex(),path,leaf.parameter(),type,freeze(b,typeIndex),freeze(b,leaf.active()),freeze(b,grant.originalSource()),
                freeze(b,descriptor),freeze(b,length),freeze(b,capacity),freeze(b,grant.allocation()),freeze(b,grant.generation()),freeze(b,grant.lease()),
                freeze(b,access),freeze(b,grant.parentLease()),freeze(b,grant.sourceOwnerScope()),freeze(b,grant.sourceLifetime()),freeze(b,grant.originalReceipt()));
    }
    static EntryRows capture(R8WordBuilder b,Environment env,FunctionEntry entry,EntryFrames frames,List<Slot> entered,Authority authority,Label unknown){
        if(entry.graph()!=env.graph()||entered.size()!=entry.args().slots().size())throw invalid("Actual private dynamic entry bank differs");
        Objects.requireNonNull(authority,"Actual retained whole-array loan authority required");var fixed=entry.function().signature().parameters();List<R8NativeDynamicLoan.Plan> plans=new ArrayList<>();
        for(int i=0;i<fixed.size();i++){
            ParamSpec parameter=fixed.get(i);Slot source=entered.get(i);if(!source.type().equals(parameter.type()))throw invalid("Actual entered dynamic TypeId differs");
            if(R8NativeDynamicLoan.needsTransport(parameter,source))plans.add(R8NativeDynamicLoan.plan(b,env,i,parameter,source,unknown));
        }
        if(plans.isEmpty())throw invalid("Actual dynamic entry loan population absent");
        Reg directory=directory(b,env.context(),unknown),gate=directoryLock(b,directory);Label failed=b.label("dynamic-entry-loans-unresolved"),done=b.label("dynamic-entry-loans-captured");acquire(b,gate);
        FrameGrant frame=Objects.requireNonNull(authority.frameLocked(b,env,entry,frames,failed));verifyFrame(b,env,entry,frames,frame,directory,failed);
        List<EntryLoan> loans=new ArrayList<>();
        for(var plan:plans)for(var leaf:plan.leaves()){
            LeafGrant grant=Objects.requireNonNull(authority.leafLocked(b,frame,leaf,failed));
            EntryLoan saved=captureLeaf(b,env,frame,leaf,plan.snapshot().pieces().get(leaf.descriptorIndex()).path(),grant,directory,failed);
            for(EntryLoan previous:loans){Label distinct=b.label("dynamic-entry-distinct-leases");b.branchZero(previous.active(),distinct);b.branchZero(saved.active(),distinct);
                constant(b,eq(b,previous.descriptor(),saved.descriptor()),0,failed);constant(b,eq(b,previous.lease(),saved.lease()),0,failed);b.mark(distinct);}
            loans.add(saved);
        }
        EntryRows result=new EntryRows(freeze(b,frame.ticket()),freeze(b,frame.frameReceipt()),freeze(b,frame.callerScope()),freeze(b,frame.callerLifetime()),freeze(b,frame.scope()),freeze(b,frame.lifetime()),loans);
        release(b,gate);b.jump(done);b.mark(failed);release(b,gate);b.jump(unknown);b.mark(done);return result;
    }
    /** Exact original loan population and immutable shape at known frame exit. */
    static List<R8NativeDynamicLoan.CloseLoan> validateClose(R8WordBuilder b,EntryRows entered,R8NativeDynamicLoan.CloseReservation reserved,
                                                             List<R8NativeDynamicLoan.CloseLoan> requested,Label invalid){
        requested=List.copyOf(requested);if(requested.size()!=entered.loans().size())throw invalid("Exact retained dynamic call loan population differs");
        equal(b,reserved.ticket(),entered.ticket(),invalid);equal(b,reserved.closure().scope(),entered.scope(),invalid);equal(b,reserved.closure().lifetime(),entered.lifetime(),invalid);nonzero(b,entered.frameReceipt(),invalid);
        List<R8NativeDynamicLoan.CloseLoan> exact=new ArrayList<>();
        for(int i=0;i<requested.size();i++){
            EntryLoan saved=entered.loans().get(i);var close=requested.get(i);
            if(!close.borrowed().type().equals(saved.type()))throw invalid("Exact retained dynamic close TypeId differs");
            List<Reg> supplied=List.of(close.active(),close.descriptor(),close.lease(),close.allocation(),close.generation(),close.originalReceipt(),
                    close.borrowed().word(0,64),close.borrowed().word(8,64),close.borrowed().word(16,64));
            List<Reg> expected=List.of(saved.active(),saved.descriptor(),saved.lease(),saved.allocation(),saved.generation(),saved.originalReceipt(),saved.descriptor(),saved.length(),saved.capacity());
            for(int j=0;j<supplied.size();j++)equal(b,supplied.get(j),expected.get(j),invalid);
            exact.add(new R8NativeDynamicLoan.CloseLoan(saved.borrowed(),saved.descriptor(),saved.lease(),saved.allocation(),saved.generation(),saved.originalReceipt(),saved.active()));
        }
        return List.copyOf(exact);
    }
}
