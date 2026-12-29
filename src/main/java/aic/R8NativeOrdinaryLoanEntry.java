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
                     Reg descriptor,Reg allocation,Reg generation,Reg lease,Reg access,Reg rights,Reg scope,Reg lifetime,Reg originalReceipt,R8NativeFixedBorrowGroup.Receipt group){}
    interface Authority{
        /** Protected registry lookup only; actual entry admission establishes current scope before this call. */
        FrameGrant frameLocked(R8WordBuilder b,Environment env,FunctionEntry entry,EntryFrames frames,Label unknown);
        /** Lookup the exact admitted leaf receipt; no new lease, owner or external action. */
        LeafGrant leafLocked(R8WordBuilder b,FrameGrant frame,R8NativeCallBorrow.Leaf leaf,Label unknown);
        /** Retain the actual validated entry population in the protected frame registry for independently generated helpers. */
        Reg confirmCapturedLocked(R8WordBuilder b,FrameGrant frame,List<EntryLoan> captured,Label unknown);
    }
    /** These fresh registers are independent of later SSA register moves, descriptor state, and returned packet construction. */
    record EntryLoan(int ordinal,int piece,List<R8LegalIR.PathStep> path,Type type,String passMode,R8SymbolCodec.RecordValue borrowPolicy,Reg typeIndex,
                     Reg active,Reg present,Reg hasLease,Reg originalSource,Reg descriptor,Reg allocation,Reg generation,
                     Reg lease,Reg access,Reg rights,Reg originalReceipt,R8NativeFixedBorrowGroup.Receipt group){
        EntryLoan{path=List.copyOf(path);Objects.requireNonNull(group);}
        Reg controllingLease(R8WordBuilder b){
            return R8NativeFixedBorrowGroup.control(type)?hasLease:and(b,hasLease,not(b,R8NativeFixedBorrowGroup.selected(b,group)));
        }
        R8SymbolCodec.RecordValue allowedStorageDestination(){
            if(!passMode.equals("BORROW")||borrowPolicy==null||!R8TypedCore.text(borrowPolicy,"lifetime").equals("SOURCE_LIFETIME")||
                    !R8TypedCore.text(borrowPolicy,"escape").equals("DECLARED_DESTINATION"))return null;
            var value=R8TypedCore.option(borrowPolicy.field("destination_policy_ref"));return value==null?null:R8TypedCore.record(value);
        }
        boolean mayReturn(){return !passMode.equals("BORROW")||borrowPolicy!=null&&R8TypedCore.text(borrowPolicy,"lifetime").equals("SOURCE_LIFETIME")&&
                List.of("RETURN_ONLY","DECLARED_DESTINATION").contains(R8TypedCore.text(borrowPolicy,"escape"));}
    }
    record EntryRows(Reg ticket,Reg scope,Reg lifetime,Reg frameReceipt,Reg captureEvidence,List<EntryLoan> loans){
        EntryRows{loans=List.copyOf(loans);}
    }
    record Retained(FrameGrant frame,R8NativeValueFrame.Regions regions,List<EntryLoan> loans,Reg captureEvidence){
        Retained{loans=List.copyOf(loans);}
    }
    static boolean needsCapture(FunctionEntry entry){
        var fixed=entry.function().signature().parameters();for(int i=0;i<fixed.size();i++){
            var parameter=fixed.get(i);for(var piece:entry.args().slots().get(i).pieces())if(R8NativeCallBorrow.transportsParameterType(parameter,piece.piece().type()))return true;
        }return false;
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
    private static int expectedRights(R8NativeCallBorrow.Leaf leaf){
        return leaf.moving()?("RW".equals(leaf.type().field("rights"))?3:1):leaf.write()?3:1;
    }
    private static R8NativeFixedBorrowGroup.Receipt freezeGroup(R8WordBuilder b,R8NativeFixedBorrowGroup.Receipt group){
        Objects.requireNonNull(group);return new R8NativeFixedBorrowGroup.Receipt(freeze(b,group.group()),freeze(b,group.sourceControl()),freeze(b,group.recipientControl()),freeze(b,group.lease()),freeze(b,group.populationEvidence()),freeze(b,group.destinationEvidence()),freeze(b,group.controlType()),freeze(b,group.controlCell()));
    }
    /** The old descriptor is a historical MOVED occurrence; the group never creates or changes the controlling lease identity. */
    private static void verifyGroup(R8WordBuilder b,Environment env,R8NativeCallBorrow.Leaf leaf,R8NativeFixedBorrowGroup.Receipt group,Reg present,
                                    Reg original,Reg descriptor,Reg allocation,Reg generation,Reg lease,Reg directory,boolean historical,Label unknown){
        Objects.requireNonNull(group);Label absent=b.label("ordinary-entry-group-absent"),done=b.label("ordinary-entry-group-verified");
        b.branchZero(group.group(),absent);constant(b,present,1,unknown);
        if(!leaf.moving()||!R8NativeFixedBorrowGroup.control(leaf.type())&&!R8NativeFixedBorrowGroup.dependent(leaf.type()))b.jump(unknown);
        nonzero(b,lease,unknown);equal(b,group.lease(),lease,unknown);
        for(Reg evidence:List.of(group.sourceControl(),group.recipientControl(),group.populationEvidence(),group.destinationEvidence(),group.controlType()))nonzero(b,evidence,unknown);
        constant(b,eq(b,original,descriptor),0,unknown);
        Reg predecessor=lookup(b,table(b,directory,"DescriptorHeader",unknown),original,unknown);
        expectedField(b,predecessor,"DescriptorHeader","state",R8NativeSidecars.enumCode("ENUM_VALUE_STATE","MOVED"),unknown);
        equal(b,field(b,predecessor,"DescriptorHeader","type_registry_index"),env.index(b,leaf.type()),unknown);
        if(R8NativeFixedBorrowGroup.control(leaf.type())){
            equal(b,original,group.sourceControl(),unknown);equal(b,descriptor,group.recipientControl(),unknown);
            equal(b,group.controlType(),env.index(b,leaf.type()),unknown);constant(b,group.controlCell(),0,unknown);
        }else{
            constant(b,eq(b,original,group.sourceControl()),0,unknown);constant(b,eq(b,descriptor,group.recipientControl()),0,unknown);
            Label direct=b.label("ordinary-entry-direct-control"),typed=b.label("ordinary-entry-stored-control-type");b.branchZero(group.controlCell(),direct);
            for(Type candidate:env.graph().types().values())if(candidate.kind()==aic.R8TypedCore.TypeKind.REFERENCE&&R8NativeFixedBorrowGroup.control(candidate)&&env.nativeTypeIndices().containsKey(candidate.id()))b.branchZero(not(b,eq(b,group.controlType(),env.index(b,candidate))),typed);
            b.jump(unknown);b.mark(typed);
            Reg old=lookup(b,table(b,directory,"DescriptorHeader",unknown),group.sourceControl(),unknown),control=lookup(b,table(b,directory,"DescriptorHeader",unknown),group.recipientControl(),unknown);
            expectedField(b,old,"DescriptorHeader","state",R8NativeSidecars.enumCode("ENUM_VALUE_STATE","MOVED"),unknown);
            equal(b,field(b,old,"DescriptorHeader","type_registry_index"),group.controlType(),unknown);equal(b,field(b,control,"DescriptorHeader","type_registry_index"),group.controlType(),unknown);
            equal(b,field(b,control,"DescriptorHeader","owner_actor_id"),env.actor(),unknown);equal(b,field(b,control,"DescriptorHeader","scope_id"),env.scope(),unknown);
            if(historical)constant(b,eq(b,field(b,control,"DescriptorHeader","state"),b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","UNKNOWN"))),0,unknown);
            else{
                Reference actual=reference(b,directory,group.recipientControl(),group.controlType(),unknown,unknown);
                equal(b,actual.leaseId(),lease,unknown);equal(b,actual.allocationId(),allocation,unknown);equal(b,actual.generation(),generation,unknown);
                Reg cell=lookup(b,table(b,directory,"TypedCellRecord",unknown),group.controlCell(),unknown);String c="TypedCellRecord",a="AllocationHeader";
                expectedField(b,cell,c,"value_state",R8NativeSidecars.enumCode("ENUM_VALUE_STATE","VALID"),unknown);
                expectedField(b,cell,c,"initialized",R8NativeSidecars.enumCode("ENUM_INIT_STATE","INITIALIZED"),unknown);
                equal(b,field(b,cell,c,"descriptor_id"),group.recipientControl(),unknown);equal(b,field(b,cell,c,"type_index"),group.controlType(),unknown);equal(b,field(b,cell,c,"owner_scope"),env.scope(),unknown);
                Reg container=lookup(b,table(b,directory,a,unknown),field(b,cell,c,"allocation_id"),unknown);
                expectedField(b,container,a,"state",R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","LIVE"),unknown);equal(b,field(b,container,a,"generation"),field(b,cell,c,"generation"),unknown);equal(b,field(b,container,a,"scope_id"),env.scope(),unknown);equal(b,field(b,container,a,"owner_actor_id"),env.actor(),unknown);
                R8NativeAddressLowering.contains(b,slice(b,directory,field(b,container,a,"cell_table_ref"),"ID_WORD",unknown),group.controlCell(),unknown);
            }
            b.mark(direct);
        }
        b.jump(done);b.mark(absent);
        for(Reg field:group.words())constant(b,field,0,unknown);
        if(leaf.moving()&&R8NativeFixedBorrowGroup.control(leaf.type()))constant(b,present,0,unknown);
        b.mark(done);
    }
    private static void verifyAccess(R8WordBuilder b,R8NativeCallBorrow.Leaf leaf,R8NativeFixedBorrowGroup.Receipt group,Reg access,int rights,Label unknown){
        if(rights==1&&R8NativeFixedBorrowGroup.dependent(leaf.type())){
            Label separate=b.label("ordinary-entry-access-independent"),done=b.label("ordinary-entry-access-accepted");
            b.branchZero(group.group(),separate);require(b,binary(b,"OR",eq(b,access,b.literal(R8NativeSidecars.enumCode("ENUM_LEASE_ACCESS","READ"))),eq(b,access,b.literal(R8NativeSidecars.enumCode("ENUM_LEASE_ACCESS","WRITE")))),unknown);b.jump(done);
            b.mark(separate);constant(b,access,R8NativeSidecars.enumCode("ENUM_LEASE_ACCESS","READ"),unknown);b.mark(done);
        }else constant(b,access,R8NativeSidecars.enumCode("ENUM_LEASE_ACCESS",rights==3?"WRITE":"READ"),unknown);
    }
    /** Every same-lease receipt belongs to the same exact MOVE group and one admitted controlling path. */
    private static void verifyPopulation(R8WordBuilder b,List<EntryLoan> rows,Label unknown){
        for(EntryLoan row:rows){
            Label absent=b.label("ordinary-entry-group-population-independent");b.branchZero(row.group().group(),absent);
            Reg controls=b.fresh();b.literal(controls,0);
            for(EntryLoan other:rows)if(R8NativeFixedBorrowGroup.control(other.type())){
                Label unrelated=b.label("ordinary-entry-group-other-control");b.branchZero(R8NativeFixedBorrowGroup.same(b,row.group(),other.group()),unrelated);
                equal(b,row.lease(),other.lease(),unknown);equal(b,row.allocation(),other.allocation(),unknown);equal(b,row.generation(),other.generation(),unknown);equal(b,row.access(),other.access(),unknown);
                equal(b,other.descriptor(),row.group().recipientControl(),unknown);equal(b,other.originalSource(),row.group().sourceControl(),unknown);
                b.move(controls,checkedAdd(b,controls,b.literal(1),unknown));b.mark(unrelated);
            }
            equal(b,controls,eq(b,row.group().controlCell(),b.literal(0)),unknown);b.mark(absent);
        }
        for(int i=0;i<rows.size();i++)for(int j=0;j<i;j++){
            EntryLoan a=rows.get(i),c=rows.get(j);Label independent=b.label("ordinary-entry-loan-distinct");
            b.branchZero(and(b,a.hasLease(),c.hasLease()),independent);b.branchZero(eq(b,a.lease(),c.lease()),independent);
            nonzero(b,R8NativeFixedBorrowGroup.same(b,a.group(),c.group()),unknown);
            equal(b,a.allocation(),c.allocation(),unknown);equal(b,a.generation(),c.generation(),unknown);equal(b,a.access(),c.access(),unknown);
            if(a.type().linear()||c.type().linear())constant(b,eq(b,a.descriptor(),c.descriptor()),0,unknown);
            b.mark(independent);
        }
    }
    private static void verifyLeaf(R8WordBuilder b,Environment env,FrameGrant frame,R8NativeCallBorrow.Leaf leaf,LeafGrant actual,Reg directory,Label unknown){
        Reg present=and(b,leaf.active(),not(b,eq(b,leaf.source(),b.literal(0))));
        List<Reg> supplied=List.of(actual.ticket(),actual.frameReceipt(),actual.ordinal(),actual.piece(),actual.type(),actual.active(),actual.present(),
                actual.descriptor(),actual.scope(),actual.lifetime());
        List<Reg> expected=List.of(frame.ticket(),frame.frameReceipt(),b.literal(leaf.argumentOrdinal()),b.literal(leaf.pieceOrdinal()),env.index(b,leaf.type()),
                leaf.active(),present,leaf.source(),frame.scope(),frame.lifetime());
        for(int i=0;i<supplied.size();i++)equal(b,supplied.get(i),expected.get(i),unknown);
        verifyGroup(b,env,leaf,actual.group(),present,actual.originalSource(),actual.descriptor(),actual.allocation(),actual.generation(),actual.lease(),directory,false,unknown);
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
        int expectedRights=expectedRights(leaf);
        constant(b,actual.rights(),expectedRights,unknown);
        b.branchZero(actual.lease(),unleased);String l="LeaseRecord";Reg lease=lookup(b,table(b,directory,l,unknown),actual.lease(),unknown);
        equal(b,field(b,lease,l,"allocation_id"),actual.allocation(),unknown);equal(b,field(b,lease,l,"generation"),actual.generation(),unknown);
        equal(b,field(b,lease,l,"holder_scope"),frame.scope(),unknown);expectedField(b,lease,l,"state",R8NativeSidecars.enumCode("ENUM_LEASE_STATE","ACTIVE"),unknown);
        constant(b,field(b,lease,l,"shared_scope"),0,unknown);constant(b,field(b,lease,l,"pin_count"),0,unknown);
        equal(b,field(b,lease,l,"access"),actual.access(),unknown);
        verifyAccess(b,leaf,actual.group(),actual.access(),expectedRights,unknown);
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
        if(plans.isEmpty())return new EntryRows(b.literal(0),b.literal(0),b.literal(0),b.literal(0),b.literal(0),List.of());
        Objects.requireNonNull(authority,"Actual retained ordinary loan entry receipt authority required");
        Reg directory=directory(b,env.context(),unknown),gate=directoryLock(b,directory);
        Label failed=b.label("ordinary-loan-entry-proof-unresolved"),done=b.label("ordinary-loan-entry-captured");acquire(b,gate);
        FrameGrant frame=Objects.requireNonNull(authority.frameLocked(b,env,entry,frames,failed));verifyFrame(b,env,entry,frames,frame,directory,failed);
        List<EntryLoan> loans=new ArrayList<>();
        for(var plan:plans)for(var leaf:plan.leaves()){
            LeafGrant receipt=Objects.requireNonNull(authority.leafLocked(b,frame,leaf,failed));verifyLeaf(b,env,frame,leaf,receipt,directory,failed);
            Reg hasLease=and(b,receipt.present(),not(b,eq(b,receipt.lease(),b.literal(0))));
            EntryLoan saved=new EntryLoan(leaf.argumentOrdinal(),leaf.pieceOrdinal(),leaf.path(),leaf.type(),leaf.parameter().passMode(),leaf.parameter().borrowPolicy(),freeze(b,receipt.type()),
                    freeze(b,receipt.active()),freeze(b,receipt.present()),freeze(b,hasLease),freeze(b,receipt.originalSource()),freeze(b,receipt.descriptor()),
                    freeze(b,receipt.allocation()),freeze(b,receipt.generation()),freeze(b,receipt.lease()),freeze(b,receipt.access()),freeze(b,receipt.rights()),freeze(b,receipt.originalReceipt()),freezeGroup(b,receipt.group()));
            loans.add(saved);
        }
        verifyPopulation(b,loans,failed);
        Reg captured=Objects.requireNonNull(authority.confirmCapturedLocked(b,frame,loans,failed));nonzero(b,captured,failed);
        EntryRows result=new EntryRows(freeze(b,frame.ticket()),freeze(b,frame.scope()),freeze(b,frame.lifetime()),freeze(b,frame.frameReceipt()),freeze(b,captured),loans);
        release(b,gate);b.jump(done);b.mark(failed);release(b,gate);b.jump(unknown);b.mark(done);return result;
    }

    /** Rebind actual retained parent-frame packet and captured receipt rows in an independent helper builder. Directory gate held. */
    static EntryRows verifyRetained(R8WordBuilder b,Environment env,FunctionEntry entry,Retained retained,Reg directory,Label unknown){
        if(entry.graph()!=env.graph()||!needsCapture(entry))throw invalid("Exact retained ordinary frame population required");
        FrameGrant frame=Objects.requireNonNull(retained.frame());var regions=Objects.requireNonNull(retained.regions());
        var in=R8NativeValueFrame.bindFrame(b,entry.args(),frame.arguments(),frame.runtimeInstance(),regions.args(),regions.argsBitmap(),unknown);
        var out=R8NativeValueFrame.bindFrame(b,entry.result(),frame.result(),frame.runtimeInstance(),regions.result(),regions.resultBitmap(),unknown);
        R8NativeValueFrame.disjoint(b,in,out,unknown);verifyFrame(b,env,entry,new EntryFrames(frame.runtimeInstance(),in,out),frame,directory,unknown);
        nonzero(b,retained.captureEvidence(),unknown);List<Slot> entered=R8NativeValueFrame.loadFrame(b,env.graph(),in,unknown);
        List<R8NativeCallBorrow.Leaf> expected=new ArrayList<>();var fixed=entry.function().signature().parameters();
        for(int i=0;i<fixed.size();i++)if(R8NativeCallBorrow.needsTransport(fixed.get(i),entered.get(i)))
            expected.addAll(R8NativeCallBorrow.plan(b,env,i,fixed.get(i),entered.get(i),unknown).leaves());
        if(retained.loans().size()!=expected.size())throw invalid("Exact retained helper ordinary loan population differs");
        List<EntryLoan> rows=new ArrayList<>();
        for(int i=0;i<expected.size();i++){
            var leaf=expected.get(i);EntryLoan row=retained.loans().get(i);
            if(row.ordinal()!=leaf.argumentOrdinal()||row.piece()!=leaf.pieceOrdinal()||!row.path().equals(leaf.path())||!row.type().equals(leaf.type())||
                    !row.passMode().equals(leaf.parameter().passMode()))throw invalid("Exact retained helper ordinary argument path differs");
            equal(b,row.typeIndex(),env.index(b,leaf.type()),unknown);equal(b,row.active(),leaf.active(),unknown);equal(b,row.descriptor(),leaf.source(),unknown);
            Reg present=and(b,leaf.active(),not(b,eq(b,leaf.source(),b.literal(0))));equal(b,row.present(),present,unknown);
            equal(b,row.hasLease(),and(b,present,not(b,eq(b,row.lease(),b.literal(0)))),unknown);
            verifyGroup(b,env,leaf,row.group(),present,row.originalSource(),row.descriptor(),row.allocation(),row.generation(),row.lease(),directory,true,unknown);
            Label absent=b.label("retained-helper-entry-absent"),unleased=b.label("retained-helper-entry-unleased"),ready=b.label("retained-helper-entry-proven");
            b.branchZero(present,absent);for(Reg identity:List.of(row.originalSource(),row.originalReceipt(),row.allocation(),row.generation()))nonzero(b,identity,unknown);
            String h="DescriptorHeader";Reg descriptor=lookup(b,table(b,directory,h,unknown),row.descriptor(),unknown);
            expectedField(b,descriptor,h,"value_kind",R8NativeSidecars.enumCode("TYPE_KIND_CODE","reference"),unknown);equal(b,field(b,descriptor,h,"type_registry_index"),row.typeIndex(),unknown);
            equal(b,field(b,descriptor,h,"owner_actor_id"),frame.actor(),unknown);equal(b,field(b,descriptor,h,"scope_id"),frame.scope(),unknown);
            constant(b,eq(b,field(b,descriptor,h,"state"),b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","UNKNOWN"))),0,unknown);
            int rights=expectedRights(leaf);constant(b,row.rights(),rights,unknown);
            b.branchZero(row.hasLease(),unleased);String l="LeaseRecord";Reg lease=lookup(b,table(b,directory,l,unknown),row.lease(),unknown);
            equal(b,field(b,lease,l,"allocation_id"),row.allocation(),unknown);equal(b,field(b,lease,l,"generation"),row.generation(),unknown);
            constant(b,eq(b,field(b,lease,l,"state"),b.literal(R8NativeSidecars.enumCode("ENUM_LEASE_STATE","UNKNOWN"))),0,unknown);
            equal(b,field(b,lease,l,"access"),row.access(),unknown);verifyAccess(b,leaf,row.group(),row.access(),rights,unknown);b.jump(ready);
            b.mark(unleased);if(!leaf.copying()&&!leaf.moving())b.jump(unknown);constant(b,row.access(),0,unknown);b.jump(ready);
            b.mark(absent);for(Reg empty:List.of(row.originalSource(),row.allocation(),row.generation(),row.lease(),row.access(),row.rights()))constant(b,empty,0,unknown);
            Label inactive=b.label("retained-helper-entry-inactive");b.branchZero(leaf.active(),inactive);if(!R8TypedCore.bool(leaf.type().definition(),"nullable"))b.jump(unknown);nonzero(b,row.originalReceipt(),unknown);b.mark(inactive);b.mark(ready);
            rows.add(new EntryLoan(row.ordinal(),row.piece(),row.path(),row.type(),row.passMode(),leaf.parameter().borrowPolicy(),row.typeIndex(),row.active(),row.present(),row.hasLease(),row.originalSource(),row.descriptor(),row.allocation(),row.generation(),row.lease(),row.access(),row.rights(),row.originalReceipt(),row.group()));
        }
        verifyPopulation(b,rows,unknown);
        return new EntryRows(frame.ticket(),frame.scope(),frame.lifetime(),frame.frameReceipt(),retained.captureEvidence(),rows);
    }

    /** Known exit provider must account for every exact original row; merely reconstructing live current descriptors cannot replace the captured population. */
    static List<R8NativeCallBorrow.CloseLoan> validateClose(R8WordBuilder b,EntryRows entered,R8NativeCallBorrow.CloseReservation reserved,
                                                           List<R8NativeCallBorrow.CloseLoan> requested,Label invalid){
        requested=List.copyOf(requested);
        if(requested.size()!=entered.loans().size())throw invalid("Exact retained ordinary call loan population differs");
        if(entered.loans().isEmpty())return requested;
        equal(b,reserved.ticket(),entered.ticket(),invalid);equal(b,reserved.closure().scope(),entered.scope(),invalid);
        equal(b,reserved.closure().lifetime(),entered.lifetime(),invalid);nonzero(b,entered.frameReceipt(),invalid);nonzero(b,entered.captureEvidence(),invalid);
        verifyPopulation(b,entered.loans(),invalid);
        List<R8NativeCallBorrow.CloseLoan> exact=new ArrayList<>();
        for(int i=0;i<requested.size();i++){
            EntryLoan actual=entered.loans().get(i);var selected=requested.get(i);
            Reg controlling=actual.controllingLease(b);equal(b,selected.present(),controlling,invalid);equal(b,selected.lease(),actual.lease(),invalid);
            equal(b,selected.allocation(),actual.allocation(),invalid);equal(b,selected.generation(),actual.generation(),invalid);
            equal(b,selected.access(),actual.access(),invalid);equal(b,selected.originalReceipt(),actual.originalReceipt(),invalid);
            var destination=actual.allowedStorageDestination();boolean mayStore=destination!=null&&List.of("BORROW_READ","BORROW_WRITE").contains(actual.type().field("ownership"));
            boolean movedControl=actual.passMode().equals("MOVE")&&R8NativeFixedBorrowGroup.control(actual.type());
            Label absent=b.label("ordinary-entry-no-lease-close"),next=b.label("ordinary-entry-close-matched"),notStorage=b.label("ordinary-entry-not-stored-escape");
            b.branchZero(controlling,absent);nonzero(b,selected.authorization(),invalid);atMost(b,selected.disposition(),b.literal(movedControl?4:mayStore?3:actual.mayReturn()?2:1),invalid);
            if(movedControl){
                Label other=b.label("ordinary-entry-group-return-qualifier");b.branchZero(eq(b,selected.disposition(),b.literal(2)),other);equal(b,selected.returnedType(),actual.typeIndex(),invalid);b.mark(other);
                Label notMove=b.label("ordinary-entry-no-control-transfer");b.branchZero(eq(b,selected.disposition(),b.literal(4)),notMove);
                var proof=selected.controlEscape();if(proof==null)b.jump(invalid);else{
                    equal(b,proof.frameReceipt(),entered.frameReceipt(),invalid);equal(b,proof.captureEvidence(),entered.captureEvidence(),invalid);
                    equal(b,proof.ordinal(),b.literal(actual.ordinal()),invalid);equal(b,proof.piece(),b.literal(actual.piece()),invalid);
                    equal(b,proof.originalReceipt(),actual.originalReceipt(),invalid);equal(b,proof.capturedDescriptor(),actual.descriptor(),invalid);
                    equal(b,proof.controllingLease(),actual.lease(),invalid);equal(b,proof.controllingType(),actual.typeIndex(),invalid);
                    equal(b,proof.sourceScope(),entered.scope(),invalid);equal(b,proof.sourceLifetime(),entered.lifetime(),invalid);
                    equal(b,proof.recipientDescriptor(),selected.returnedDescriptor(),invalid);equal(b,proof.recipientScope(),selected.recipientScope(),invalid);
                    equal(b,selected.returnedType(),actual.typeIndex(),invalid);
                    if(proof.kind()==R8NativeCallBorrow.ControlDestination.REGISTERED_STORAGE){var stored=selected.storageEscape();if(stored==null)b.jump(invalid);else{
                        equal(b,stored.frameReceipt(),entered.frameReceipt(),invalid);equal(b,stored.captureEvidence(),entered.captureEvidence(),invalid);
                        equal(b,stored.parameterOrdinal(),b.literal(actual.ordinal()),invalid);equal(b,stored.pieceOrdinal(),b.literal(actual.piece()),invalid);
                    }}
                }b.mark(notMove);
                Label notForbiddenStorage=b.label("ordinary-entry-no-borrow-store");b.branchZero(eq(b,selected.disposition(),b.literal(3)),notForbiddenStorage);if(!mayStore)b.jump(invalid);b.mark(notForbiddenStorage);
            }
            if(mayStore){
                b.branchZero(eq(b,selected.disposition(),b.literal(3)),notStorage);var proof=selected.storageEscape();
                if(proof==null)b.jump(invalid);else{
                    equal(b,proof.frameReceipt(),entered.frameReceipt(),invalid);equal(b,proof.captureEvidence(),entered.captureEvidence(),invalid);equal(b,proof.parameterOrdinal(),b.literal(actual.ordinal()),invalid);
                    equal(b,proof.pieceOrdinal(),b.literal(actual.piece()),invalid);equal(b,proof.originalReceipt(),actual.originalReceipt(),invalid);
                    equal(b,proof.sourceLease(),actual.lease(),invalid);equal(b,selected.returnedType(),actual.typeIndex(),invalid);
                }
                b.mark(notStorage);
            }
            b.jump(next);
            b.mark(absent);constant(b,selected.disposition(),0,invalid);constant(b,selected.returnedDescriptor(),0,invalid);
            b.mark(next);exact.add(selected.withCapturedDestination(mayStore?destination:null));
        }
        return List.copyOf(exact);
    }
}
