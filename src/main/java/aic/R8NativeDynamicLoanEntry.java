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
                      Reg lifetime,Reg callerScope,Reg callerLifetime,Reg entryEvidence,Reg frameReceipt,ActorSource actorSource){}
    /** The retained spawn handoff, actual child entry clock and immutable original parent actor identity. */
    record ActorSource(Reg registry,Reg realm,Reg realmGeneration,Reg rowIndex,Reg sourceActor,Reg sourceGeneration,Reg sourceScope,Reg sourceLifetime,
                       Reg recipientActor,Reg recipientGeneration,Reg recipientScope,Reg recipientLifetime,Reg entryPlan,Reg argsEnvelope,Reg argsHandoff,
                       Reg startEvent,Reg startClock,Reg enterEvent,Reg enterClock,Reg frameReceipt,Reg entryEvidence,Reg sourceEvidence){}
    record LeafGrant(Reg ticket,Reg frameReceipt,Reg ordinal,Reg piece,Reg type,Reg active,Reg originalSource,Reg descriptor,
                     Reg length,Reg capacity,Reg allocation,Reg generation,Reg lease,Reg access,Reg parentLease,
                     Reg sourceScope,Reg recipientScope,Reg recipientLifetime,Reg sourceOwnerScope,Reg sourceLifetime,Reg originalReceipt){}
    interface Authority {
        /** Protected lookup of the actual admitted frame and retained boundary receipt. */
        FrameGrant frameLocked(R8WordBuilder b,Environment env,FunctionEntry entry,EntryFrames frames,Label unknown);
        LeafGrant leafLocked(R8WordBuilder b,FrameGrant frame,R8NativeDynamicLoan.Leaf leaf,Label unknown);
        Reg confirmCapturedLocked(R8WordBuilder b,FrameGrant frame,List<EntryLoan> captured,Label unknown);
    }
    record EntryLoan(int ordinal,int piece,List<R8LegalIR.PathStep> path,ParamSpec parameter,Type type,Reg typeIndex,Reg active,
                     Reg originalSource,Reg descriptor,Reg length,Reg capacity,Reg allocation,Reg generation,Reg lease,Reg access,
                     Reg parentLease,Reg ownerScope,Reg sourceLifetime,Reg originalReceipt){
        EntryLoan{path=List.copyOf(path);}
        ValueShape borrowed(){return shape(type,descriptor,length,capacity);}
        R8SymbolCodec.RecordValue allowedDestination(){
            var policy=parameter.borrowPolicy();if(policy==null||!R8TypedCore.text(policy,"lifetime").equals("SOURCE_LIFETIME")||!R8TypedCore.text(policy,"escape").equals("DECLARED_DESTINATION"))return null;
            var value=R8TypedCore.option(policy.field("destination_policy_ref"));return value==null?null:R8TypedCore.record(value);
        }
    }
    record EntryRows(Reg ticket,Reg frameReceipt,Reg callerScope,Reg callerLifetime,Reg scope,Reg lifetime,Reg captureEvidence,List<EntryLoan> loans){
        EntryRows{loans=List.copyOf(loans);}
    }
    record FrameLoans(EntryRows actual,FunctionEntry retainedEntry){
        FrameLoans{if(actual!=null&&retainedEntry!=null)throw invalid("Actual dynamic entry capture and retained lookup are distinct routes");}
    }
    record Retained(FrameGrant frame,R8NativeValueFrame.Regions regions,List<EntryLoan> loans,Reg captureEvidence){Retained{loans=List.copyOf(loans);}}
    private static ValueShape shape(Type type,Reg descriptor,Reg length,Reg capacity){
        return new ValueShape(type,List.of(new Piece(descriptor,0,64),new Piece(length,64,64),new Piece(capacity,128,64)));
    }
    private static Reg freeze(R8WordBuilder b,Reg source){Reg result=b.fresh();b.move(result,source);return result;}
    static boolean needsCapture(FunctionEntry entry,List<Slot> entered){
        var fixed=entry.function().signature().parameters();if(entered.size()<fixed.size())throw invalid("Actual fixed dynamic loan arguments unavailable");
        for(int i=0;i<fixed.size();i++)if(R8NativeDynamicLoan.needsTransport(fixed.get(i),entered.get(i)))return true;
        return false;
    }
    static boolean needsCapture(FunctionEntry entry){
        var fixed=entry.function().signature().parameters();for(int i=0;i<fixed.size();i++)if(fixed.get(i).passMode().equals("BORROW"))
            for(var piece:entry.args().slots().get(i).pieces())if(piece.piece().type().kind()==R8TypedCore.TypeKind.DYNAMIC_ARRAY)return true;
        return false;
    }
    private static void clockMember(R8WordBuilder b,Reg directory,Reg identity,Reg actor,Reg generation,Label unknown){
        Reg clock=lookup(b,table(b,directory,"ClockRecord",unknown),identity,unknown);Table entries=slice(b,directory,field(b,clock,"ClockRecord","clock_entries"),"CLOCK_ENTRY",unknown);
        equal(b,entries.used(),field(b,clock,"ClockRecord","entry_count"),unknown);Reg i=b.fresh(),found=b.fresh();b.literal(i,0);b.literal(found,0);
        Label scan=b.label("dynamic-entry-clock-actor"),next=b.label("dynamic-entry-clock-other-actor"),done=b.label("dynamic-entry-clock-member");
        b.mark(scan);b.branchZero(ult(b,i,entries.used()),done);Reg row=row(b,entries,i,unknown);
        b.branchZero(and(b,eq(b,field(b,row,"ClockEntryRecord","actor_id"),actor),eq(b,field(b,row,"ClockEntryRecord","actor_generation"),generation)),next);
        constant(b,found,0,unknown);nonzero(b,field(b,row,"ClockEntryRecord","tick"),unknown);b.literal(found,1);
        b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);nonzero(b,found,unknown);
    }
    private static void verifyActorSource(R8WordBuilder b,FrameGrant grant,R8NativeActorLowering.ClosingIdentity current,Reg directory,Label unknown){
        ActorSource source=grant.actorSource();if(source==null)return;String root=R8NativeSsaCarrier.ActorGeometry.ROOT,kind=R8NativeSsaCarrier.ActorGeometry.ROW;Reg registry=source.registry();
        pointer(b,registry,8,unknown);constant(b,R8NativeSsaCarrier.ActorGeometry.get(b,registry,root,"magic"),R8NativeSsaCarrier.ActorGeometry.magic(),unknown);
        constant(b,R8NativeSsaCarrier.ActorGeometry.get(b,registry,root,"version"),R8NativeSsaCarrier.ActorGeometry.version(),unknown);
        constant(b,R8NativeSsaCarrier.ActorGeometry.get(b,registry,root,"header_bytes"),R8NativeSsaCarrier.ActorGeometry.stride(root),unknown);
        List<String> registryFields=List.of("runtime_instance","domain_generation","run_ledger_identity","ledger_generation","authority_id","process_scope","realm_id","realm_generation");
        List<Reg> registryExpected=List.of(current.runtimeInstance(),field(b,directory,"MemoryDirectoryPrefix","domain_generation"),current.runLedger(),current.ledgerGeneration(),current.authority(),field(b,directory,"MemoryDirectoryPrefix","process_scope"),source.realm(),source.realmGeneration());
        for(int i=0;i<registryFields.size();i++)equal(b,R8NativeSsaCarrier.ActorGeometry.get(b,registry,root,registryFields.get(i)),registryExpected.get(i),unknown);
        Reg base=R8NativeSsaCarrier.ActorGeometry.get(b,registry,root,"base"),used=R8NativeSsaCarrier.ActorGeometry.get(b,registry,root,"used"),capacity=R8NativeSsaCarrier.ActorGeometry.get(b,registry,root,"capacity"),extent=R8NativeSsaCarrier.ActorGeometry.get(b,registry,root,"extent");
        pointer(b,base,8,unknown);nonzero(b,R8NativeSsaCarrier.ActorGeometry.get(b,registry,root,"charge_id"),unknown);equal(b,checkedMultiply(b,capacity,R8NativeSsaCarrier.ActorGeometry.stride(kind),unknown),extent,unknown);atMost(b,used,capacity,unknown);require(b,ult(b,source.rowIndex(),used),unknown);
        Reg row=checkedAdd(b,base,checkedMultiply(b,source.rowIndex(),R8NativeSsaCarrier.ActorGeometry.stride(kind),unknown),unknown);
        List<String> fields=List.of("actor_id","actor_generation","actor_scope","actor_lifetime","worker_id","worker_generation","entry_plan","args_envelope","args_handoff","start_event","start_clock");
        List<Reg> expected=List.of(grant.actor(),grant.actorGeneration(),grant.scope(),grant.lifetime(),grant.worker(),grant.workerGeneration(),source.entryPlan(),source.argsEnvelope(),source.argsHandoff(),source.startEvent(),source.startClock());
        for(int i=0;i<fields.size();i++)equal(b,R8NativeSsaCarrier.ActorGeometry.get(b,row,kind,fields.get(i)),expected.get(i),unknown);
        constant(b,R8NativeSsaCarrier.ActorGeometry.get(b,row,kind,"actor_state"),R8NativeSsaCarrier.ActorGeometry.code("ACTOR","RUNNING"),unknown);
        constant(b,R8NativeSsaCarrier.ActorGeometry.get(b,row,kind,"activation"),R8NativeSsaCarrier.ActorGeometry.code("ACTIVATION","OPEN"),unknown);
        for(String item:List.of("birth_observation","child_token_observation"))nonzero(b,R8NativeSsaCarrier.ActorGeometry.get(b,row,kind,item),unknown);
        for(Reg proof:List.of(source.startEvent(),source.startClock(),source.enterEvent(),source.enterClock(),source.sourceEvidence(),source.entryPlan(),source.argsEnvelope(),source.argsHandoff(),source.sourceActor(),source.sourceGeneration()))nonzero(b,proof,unknown);
        equal(b,source.sourceScope(),grant.callerScope(),unknown);equal(b,source.sourceLifetime(),grant.callerLifetime(),unknown);constant(b,eq(b,source.sourceActor(),grant.actor()),0,unknown);
        equal(b,source.recipientActor(),grant.actor(),unknown);equal(b,source.recipientGeneration(),grant.actorGeneration(),unknown);equal(b,source.recipientScope(),grant.scope(),unknown);equal(b,source.recipientLifetime(),grant.lifetime(),unknown);
        equal(b,source.frameReceipt(),grant.frameReceipt(),unknown);equal(b,source.entryEvidence(),grant.entryEvidence(),unknown);
        clockMember(b,directory,source.startClock(),source.sourceActor(),source.sourceGeneration(),unknown);clockMember(b,directory,source.enterClock(),grant.actor(),grant.actorGeneration(),unknown);
        clockBefore(b,directory,source.startClock(),source.enterClock(),unknown,unknown);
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
        for(Reg scope:List.of(callee,caller))expectedField(b,scope,kind,"scope_kind",R8NativeSidecars.enumCode("ENUM_SCOPE_KIND","FUNCTION_FRAME"),unknown);
        equal(b,field(b,callee,kind,"actor_id"),grant.actor(),unknown);equal(b,field(b,caller,kind,"actor_id"),grant.actorSource()==null?grant.actor():grant.actorSource().sourceActor(),unknown);
        equal(b,field(b,callee,kind,"scope_identity"),grant.scopeIdentity(),unknown);equal(b,field(b,callee,kind,"lifetime_id"),grant.lifetime(),unknown);
        equal(b,field(b,caller,kind,"lifetime_id"),grant.callerLifetime(),unknown);
        for(Reg proof:List.of(grant.ticket(),grant.scopeIdentity(),grant.lifetime(),grant.callerLifetime(),grant.entryEvidence(),grant.frameReceipt()))nonzero(b,proof,unknown);
        verifyActorSource(b,grant,current,directory,unknown);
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
        Environment caller=new Environment(env.graph(),env.layouts(),env.nativeTypeIndices(),env.context(),frame.actorSource()==null?env.actor():frame.actorSource().sourceActor(),frame.callerScope());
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
        Reg capture=Objects.requireNonNull(authority.confirmCapturedLocked(b,frame,loans,failed));nonzero(b,capture,failed);
        EntryRows result=new EntryRows(freeze(b,frame.ticket()),freeze(b,frame.frameReceipt()),freeze(b,frame.callerScope()),freeze(b,frame.callerLifetime()),freeze(b,frame.scope()),freeze(b,frame.lifetime()),freeze(b,capture),loans);
        release(b,gate);b.jump(done);b.mark(failed);release(b,gate);b.jump(unknown);b.mark(done);return result;
    }
    /** Reconstruct the immutable original entered bank in an independently emitted helper, retaining the actual historical loan rows. */
    static EntryRows verifyRetained(R8WordBuilder b,Environment env,FunctionEntry entry,Retained retained,Reg directory,Label unknown){
        if(entry.graph()!=env.graph()||!needsCapture(entry))throw invalid("Exact retained dynamic frame population required");
        FrameGrant frame=Objects.requireNonNull(retained.frame());var regions=Objects.requireNonNull(retained.regions());
        var in=R8NativeValueFrame.bindFrame(b,entry.args(),frame.arguments(),frame.runtimeInstance(),regions.args(),regions.argsBitmap(),unknown);
        var out=R8NativeValueFrame.bindFrame(b,entry.result(),frame.result(),frame.runtimeInstance(),regions.result(),regions.resultBitmap(),unknown);
        R8NativeValueFrame.disjoint(b,in,out,unknown);verifyFrame(b,env,entry,new EntryFrames(frame.runtimeInstance(),in,out),frame,directory,unknown);nonzero(b,retained.captureEvidence(),unknown);
        List<Slot> entered=R8NativeValueFrame.loadFrame(b,env.graph(),in,unknown);var fixed=entry.function().signature().parameters();List<R8NativeDynamicLoan.Plan> plans=new ArrayList<>();
        for(int i=0;i<fixed.size();i++)if(R8NativeDynamicLoan.needsTransport(fixed.get(i),entered.get(i)))plans.add(R8NativeDynamicLoan.plan(b,env,i,fixed.get(i),entered.get(i),unknown));
        int count=plans.stream().mapToInt(plan->plan.leaves().size()).sum();if(retained.loans().size()!=count)throw invalid("Exact retained helper dynamic loan population differs");
        List<EntryLoan> rows=new ArrayList<>();int cursor=0;
        for(var plan:plans)for(var leaf:plan.leaves()){
            EntryLoan saved=retained.loans().get(cursor++);ValueShape source=leaf.source();var path=plan.snapshot().pieces().get(leaf.descriptorIndex()).path();
            if(saved.ordinal()!=leaf.ordinal()||saved.piece()!=leaf.descriptorIndex()||!saved.path().equals(path)||!saved.type().equals(source.type()))throw invalid("Exact retained helper dynamic argument path differs");
            equal(b,saved.typeIndex(),env.index(b,source.type()),unknown);equal(b,saved.active(),leaf.active(),unknown);equal(b,saved.descriptor(),source.word(0,64),unknown);
            equal(b,saved.length(),source.word(8,64),unknown);equal(b,saved.capacity(),source.word(16,64),unknown);
            constant(b,saved.access(),R8NativeSidecars.enumCode("ENUM_LEASE_ACCESS",leaf.write()?"WRITE":"READ"),unknown);
            Label absent=b.label("retained-helper-dynamic-inactive"),released=b.label("retained-helper-dynamic-released"),ready=b.label("retained-helper-dynamic-proven");
            b.branchZero(saved.active(),absent);for(Reg id:List.of(saved.originalSource(),saved.descriptor(),saved.allocation(),saved.generation(),saved.lease(),saved.ownerScope(),saved.sourceLifetime(),saved.originalReceipt()))nonzero(b,id,unknown);
            constant(b,eq(b,saved.originalSource(),saved.descriptor()),0,unknown);atMost(b,saved.length(),saved.capacity(),unknown);
            String h="DescriptorHeader";Reg descriptor=lookup(b,table(b,directory,h,unknown),saved.descriptor(),unknown);
            expectedField(b,descriptor,h,"value_kind",R8NativeSidecars.enumCode("TYPE_KIND_CODE","dynamic_array"),unknown);equal(b,field(b,descriptor,h,"type_registry_index"),saved.typeIndex(),unknown);
            equal(b,field(b,descriptor,h,"owner_actor_id"),frame.actor(),unknown);equal(b,field(b,descriptor,h,"scope_id"),frame.scope(),unknown);
            constant(b,eq(b,field(b,descriptor,h,"state"),b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","UNKNOWN"))),0,unknown);
            String l="LeaseRecord";Reg lease=lookup(b,table(b,directory,l,unknown),saved.lease(),unknown);equal(b,field(b,lease,l,"allocation_id"),saved.allocation(),unknown);equal(b,field(b,lease,l,"generation"),saved.generation(),unknown);
            equal(b,field(b,lease,l,"parent_lease"),saved.parentLease(),unknown);equal(b,field(b,lease,l,"holder_scope"),frame.scope(),unknown);equal(b,field(b,lease,l,"access"),saved.access(),unknown);
            Reg state=field(b,lease,l,"state");b.branchZero(not(b,eq(b,state,b.literal(R8NativeSidecars.enumCode("ENUM_LEASE_STATE","RELEASED")))),released);
            constant(b,state,R8NativeSidecars.enumCode("ENUM_LEASE_STATE","ACTIVE"),unknown);var view=R8NativeDynamicLowering.view(b,saved.borrowed(),env,directory,unknown);
            constant(b,view.borrowed(),1,unknown);equal(b,view.ownerBinding(),saved.lease(),unknown);equal(b,view.allocationId(),saved.allocation(),unknown);equal(b,view.generation(),saved.generation(),unknown);
            equal(b,field(b,view.allocation(),"AllocationHeader","scope_id"),saved.ownerScope(),unknown);equal(b,field(b,view.allocation(),"AllocationHeader","lifetime_id"),saved.sourceLifetime(),unknown);
            R8NativeAddressLowering.contains(b,slice(b,directory,field(b,view.allocation(),"AllocationHeader","lease_table_ref"),"ID_WORD",unknown),saved.lease(),unknown);b.mark(released);b.jump(ready);
            b.mark(absent);for(Reg id:List.of(saved.originalSource(),saved.descriptor(),saved.length(),saved.capacity(),saved.allocation(),saved.generation(),saved.lease(),saved.parentLease(),saved.ownerScope(),saved.sourceLifetime()))constant(b,id,0,unknown);b.mark(ready);
            for(EntryLoan earlier:rows){Label different=b.label("retained-helper-dynamic-distinct");b.branchZero(earlier.active(),different);b.branchZero(saved.active(),different);constant(b,eq(b,earlier.lease(),saved.lease()),0,unknown);b.mark(different);}
            rows.add(new EntryLoan(saved.ordinal(),saved.piece(),path,leaf.parameter(),saved.type(),saved.typeIndex(),saved.active(),saved.originalSource(),saved.descriptor(),saved.length(),saved.capacity(),saved.allocation(),saved.generation(),saved.lease(),saved.access(),saved.parentLease(),saved.ownerScope(),saved.sourceLifetime(),saved.originalReceipt()));
        }
        return new EntryRows(frame.ticket(),frame.frameReceipt(),frame.callerScope(),frame.callerLifetime(),frame.scope(),frame.lifetime(),retained.captureEvidence(),rows);
    }
    /** Exact original loan population and immutable shape at known frame exit. */
    static List<R8NativeDynamicLoan.CloseLoan> validateClose(R8WordBuilder b,EntryRows entered,R8NativeDynamicLoan.CloseReservation reserved,
                                                             List<R8NativeDynamicLoan.CloseLoan> requested,Label invalid){
        requested=List.copyOf(requested);if(requested.size()!=entered.loans().size())throw invalid("Exact retained dynamic call loan population differs");
        equal(b,reserved.ticket(),entered.ticket(),invalid);equal(b,reserved.closure().scope(),entered.scope(),invalid);equal(b,reserved.closure().lifetime(),entered.lifetime(),invalid);nonzero(b,entered.frameReceipt(),invalid);nonzero(b,entered.captureEvidence(),invalid);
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
