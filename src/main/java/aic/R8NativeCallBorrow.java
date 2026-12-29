package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeArenaAllocator.CallBorrowCandidate;
import aic.R8NativeArenaAllocator.IdentityRange;
import aic.R8NativeArenaAllocator.Runtime;
import aic.R8NativeManagedLowering.Environment;
import aic.R8NativeValueLowering.Slot;
import aic.R8TypedCore.ParamSpec;
import aic.R8TypedCore.Type;
import aic.R8TypedCore.TypeKind;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import static aic.R8NativeGuardLowering.*;

/** Same-actor ordinary CALL_ONLY argument loans, with exact admitted child frame and scoped lease receipts. */
final class R8NativeCallBorrow {
    private R8NativeCallBorrow(){}
    record Leaf(int argumentOrdinal,int pieceOrdinal,List<R8LegalIR.PathStep> path,ParamSpec parameter,Type type,Reg source,Reg active,boolean write){
        Leaf{path=List.copyOf(path);} boolean copying(){return parameter.passMode().equals("COPY");} boolean moving(){return parameter.passMode().equals("MOVE");}
    }
    record Plan(int ordinal,ParamSpec parameter,Slot original,Slot snapshot,List<Leaf> leaves){
        Plan{leaves=List.copyOf(leaves);}
    }
    private static boolean ordinary(Type type){return type.kind()==TypeKind.REFERENCE&&"ORDINARY".equals(type.field("access_mode"));}
    private static boolean movingView(Type type){
        return ordinary(type)&&type.movable()&&(R8NativeFixedBorrowGroup.dependent(type)||R8NativeFixedBorrowGroup.control(type));
    }
    static boolean needsTransport(ParamSpec parameter,Slot source){
        return source.pieces().stream().anyMatch(p->transportsParameterType(parameter,p.type()));
    }
    static boolean transportsParameterType(ParamSpec parameter,Type type){return ordinary(type)&&(parameter.passMode().equals("BORROW")||
            parameter.passMode().equals("COPY")&&type.copyable()&&type.field("ownership").equals("NONOWNING")||parameter.passMode().equals("MOVE")&&movingView(type));}
    static Plan plan(R8WordBuilder b,Environment env,int ordinal,ParamSpec parameter,Slot source,Label invalid){
        if(ordinal<0||!needsTransport(parameter,source)||!parameter.type().equals(source.type()))throw invalid("Exact ordinary reference loan parameter required");
        boolean copying=parameter.passMode().equals("COPY"),moving=parameter.passMode().equals("MOVE");String kind="NONE";
        if(copying){if(!source.type().copyable())throw invalid("Private reference COPY requires exact recursively copyable parameter");}
        else if(moving){if(!source.type().movable())throw invalid("Private nonowner MOVE requires an exact movable parameter");}
        else{
            var policy=parameter.borrowPolicy();kind=R8TypedCore.text(policy,"kind");
            String lifetime=R8TypedCore.text(policy,"lifetime"),escape=R8TypedCore.text(policy,"escape");
            if(!List.of("READ","WRITE").contains(kind)||!List.of("CALL_ONLY","SOURCE_LIFETIME").contains(lifetime)||
                    !List.of("FORBID","RETURN_ONLY","DECLARED_DESTINATION").contains(escape)||lifetime.equals("CALL_ONLY")&&!escape.equals("FORBID"))
                throw invalid("Actual private borrow lifetime/escape policy differs");
            if(escape.equals("DECLARED_DESTINATION")&&R8TypedCore.option(policy.field("destination_policy_ref"))==null)
                throw invalid("Exact declared borrow destination policy required");
        }
        Slot snapshot=new Slot(source.id(),source.type(),source.pieces(),R8NativeValueLowering.snapshotActive(b,env.graph(),source,invalid));
        List<Leaf> leaves=new ArrayList<>();
        for(int i=0;i<source.pieces().size();i++){
            var piece=source.pieces().get(i);if(!ordinary(piece.type())||copying&&(!piece.type().copyable()||!piece.type().field("ownership").equals("NONOWNING"))||moving&&!movingView(piece.type()))continue;
            if(piece.bitWidth()!=64)throw invalid("Exact ordinary reference descriptor word required");
            Reg active=R8NativeSharedBoundary.activePath(b,env.graph(),snapshot,piece.path(),piece.type());
            leaves.add(new Leaf(ordinal,i,piece.path(),parameter,piece.type(),snapshot.registers().get(i),active,kind.equals("WRITE")));
        }
        return new Plan(ordinal,parameter,source,snapshot,leaves);
    }
    record Frame(R8NativeSelector.Admission occurrence,Reg ticket,Reg recipientScope,Reg recipientScopeIdentity,
                 Reg recipientLifetime,Reg boundaryIdentity,Reg authorityEvidence){}
    record Reservation(Runtime runtime,Reg ticket,Reg atomicGate,Reg reservationEvidence,IdentityRange identities,Authority authority,R8NativeActorMetadataPrefix.Material metadataPrefix){
        Reservation(Runtime runtime,Reg ticket,Reg atomicGate,Reg reservationEvidence,IdentityRange identities,Authority authority){
            this(runtime,ticket,atomicGate,reservationEvidence,identities,authority,null);
        }
    }
    /** Actual source occurrence and lifetime/lease authority retained with a mixed frame grant. */
    record GroupBinding(Reg sourceOccurrence,Reg sourceGeneration,Reg sourceLifetime,Reg recipientGeneration,Reg lifetimeEvidence,Reg leaseEvidence){}
    /** Actual immutable source and exact admitted private call destination, independent of argument data. */
    record Grant(Reg ticket,Reg argumentOrdinal,Reg pieceOrdinal,Reg source,Reg type,Reg allocation,Reg generation,
                 Reg lower,Reg upper,Reg parentLease,Reg sourceScope,Reg recipientScope,Reg recipientLifetime,
                 Reg access,Reg rights,Reg boundary,Reg authority,Reg reservation,R8NativeArenaAllocator.OrdinaryGroupClaim group,GroupBinding groupBinding){}
    record Start(Reg status,Reg evidence){}
    @FunctionalInterface interface ArgumentReceipt {
        /** Common directory gate remains held. Start is before the first custody mutation, commit after common actual receipt publication. */
        void observe(R8WordBuilder b,Reg directory,Reg gate,boolean start,Reg observation,Label unknown);
    }
    record PreparedReceipt(Reg identity,Reg row){}
    record LoanReceipt(Leaf leaf,Reg descriptor,Reg lease,Reg allocation,Reg generation,Reg originalSource,Reg access,Reg active,Reg present,R8NativeFixedBorrowGroup.Receipt group){}
    record Result(Reg status,Reg observation,List<Slot> arguments,List<LoanReceipt> loans,R8NativeFunctionTransport.OwnerFrameResult ownerReceipt,
                  R8NativeSharedBoundary.FrameResults sharedReceipt,R8NativeDynamicLoan.Result dynamicReceipt,R8NativeFunctionTransport.CarrierFrameResult carrierReceipt){
        Result{arguments=List.copyOf(arguments);loans=List.copyOf(loans);}
        Result(Reg status,Reg observation,List<Slot> arguments,List<LoanReceipt> loans,R8NativeFunctionTransport.OwnerFrameResult ownerReceipt){
            this(status,observation,arguments,loans,ownerReceipt,null,null,null);
        }
    }
    interface Authority {
        /** Actual per-leaf pre-admitted protected grant lookup; no external call or user effect under gate. */
        Grant grantLocked(R8WordBuilder b,Frame frame,Reservation reservation,Leaf leaf,Label unavailable,Label denied,Label unknown);
        /** Actual group admission/start, includes all pre-reserved metadata, and the child frame stays gated. */
        Start startLocked(R8WordBuilder b,Frame frame,Reservation reservation,Reg activeCount,Label unknown);
        Start startAllArgumentsLocked(R8WordBuilder b,Frame frame,Reservation reservation,List<LoanReceipt> loans,
                                      R8NativeScopedForestShares.Pending owners,R8NativePrivateArgumentBoundary.Held material,Reg activeCount,Label unknown);
        Reg refusedAll(R8WordBuilder b,Frame frame,Reservation reservation,R8NativePrivateArgumentBoundary.Material material,Reg startObservation);
        Reg unresolvedAll(R8WordBuilder b,Frame frame,Reservation reservation,List<LoanReceipt> loans,R8NativePrivateArgumentBoundary.Material material,Reg startObservation);
        /** Prepare exact known group receipt after the actual protected rows have been installed. */
        PreparedReceipt prepareReceiptLocked(R8WordBuilder b,Frame frame,Reservation reservation,List<LoanReceipt> loans,Reg start,Label unknown);
        PreparedReceipt prepareAllReceiptLocked(R8WordBuilder b,Frame frame,Reservation reservation,List<LoanReceipt> loans,R8NativePrivateMixedOwner.Published owners,
                                                R8NativePrivateArgumentBoundary.Published material,Reg start,Label unknown);
        void commitReceiptLocked(R8WordBuilder b,PreparedReceipt receipt);
        Reg refused(R8WordBuilder b,Frame frame,Reservation reservation,Reg knownStartObservation);
        /** Holds every actual started or partially published loan and the child gate. Never retries the boundary. */
        Reg unresolved(R8WordBuilder b,Frame frame,Reservation reservation,List<LoanReceipt> loans,Reg startObservation);
    }
    private record Candidate(Leaf leaf,Reg live,CallBorrowCandidate actual,LoanReceipt receipt,R8NativeFixedBorrowGroup.Path group,Grant grant,R8NativeOwnerForest.TopAliasResult top){}
    static void verifyFrame(R8WordBuilder b,Environment env,Frame frame,Reservation reserved,Reg directory,boolean returning,Label denied,Label invalid){
        verifyFrame(b,env,frame,reserved,directory,returning,false,denied,invalid);
    }
    private static void verifyFrame(R8WordBuilder b,Environment env,Frame frame,Reservation reserved,Reg directory,boolean returning,boolean exceptional,Label denied,Label invalid){
        List<String> allowed=exceptional?List.of("exception.raise","resume","call.direct","call.indirect","invoke"):
                returning?List.of("ret","error.return"):List.of("call.direct","call.indirect","invoke");
        if(!allowed.contains(frame.occurrence().operation().opcode()))throw invalid("Exact private call or observed normal/exceptional escape occurrence required");
        Runtime rt=reserved.runtime();var current=R8NativeActorLowering.currentIdentity(b,rt.context(),invalid);var admitted=frame.occurrence().slot();
        equal(b,current.actorId(),env.actor(),invalid);equal(b,current.actorScope(),env.scope(),invalid);equal(b,current.actorId(),admitted.actorId(),invalid);
        equal(b,current.actorGeneration(),admitted.actorGeneration(),invalid);equal(b,current.workerId(),admitted.workerId(),invalid);
        equal(b,current.workerGeneration(),admitted.workerGeneration(),invalid);equal(b,current.admissionOrdinal(),frame.occurrence().ordinal(),invalid);
        equal(b,current.occurrenceSequence(),admitted.eventSequence(),invalid);equal(b,current.frameSlot(),field(b,admitted.occurrenceRecord(),"StepOccurrenceRecord","slot_id"),invalid);
        equal(b,reserved.ticket(),frame.ticket(),denied);for(Reg proof:List.of(frame.ticket(),frame.authorityEvidence(),reserved.reservationEvidence()))nonzero(b,proof,invalid);
        Reg owner=lookup(b,table(b,directory,"OwnerScopeRecord",invalid),frame.recipientScope(),invalid);
        equal(b,field(b,owner,"OwnerScopeRecord","actor_id"),current.actorId(),denied);equal(b,field(b,owner,"OwnerScopeRecord","scope_identity"),frame.recipientScopeIdentity(),denied);
        equal(b,field(b,owner,"OwnerScopeRecord","lifetime_id"),frame.recipientLifetime(),denied);nonzero(b,frame.recipientLifetime(),invalid);
        expectedField(b,owner,"OwnerScopeRecord","scope_kind",R8NativeSidecars.enumCode("ENUM_SCOPE_KIND","FUNCTION_FRAME"),denied);
        require(b,not(b,eq(b,frame.recipientScope(),rt.scope())),denied);
        Reg boundary=lookup(b,table(b,directory,"IdentityRecord",invalid),frame.boundaryIdentity(),invalid);
        expectedField(b,boundary,"IdentityRecord","namespace_kind",R8NativeSidecars.enumCode("ENUM_ID_NAMESPACE","BOUNDARY_CONTRACT"),invalid);
    }
    private static void verifyGrant(R8WordBuilder b,Environment env,Frame frame,Reservation reserved,Leaf leaf,Grant grant,CallBorrowCandidate actual,Label denied,Label invalid){
        var ref=actual.source();
        List<Reg> supplied=List.of(grant.ticket(),grant.argumentOrdinal(),grant.pieceOrdinal(),grant.source(),grant.type(),grant.allocation(),grant.generation(),
                grant.lower(),grant.upper(),grant.parentLease(),grant.sourceScope(),grant.recipientScope(),grant.recipientLifetime(),grant.access(),grant.rights(),grant.boundary(),grant.authority(),grant.reservation());
        List<Reg> expected=List.of(frame.ticket(),b.literal(leaf.argumentOrdinal()),b.literal(leaf.pieceOrdinal()),leaf.source(),env.index(b,leaf.type()),ref.allocationId(),ref.generation(),
                ref.lower(),ref.upper(),ref.leaseId(),env.scope(),frame.recipientScope(),frame.recipientLifetime(),actual.access(),actual.rights(),frame.boundaryIdentity(),frame.authorityEvidence(),reserved.reservationEvidence());
        for(int i=0;i<supplied.size();i++)equal(b,supplied.get(i),expected.get(i),denied);
        nonzero(b,grant.authority(),invalid);
    }
    private static void preflightPair(R8WordBuilder b,Candidate first,Candidate second,Label conflict){
        Label skip=b.label("frame-borrow-inactive-pair");b.branchZero(first.live(),skip);b.branchZero(second.live(),skip);
        if(first.leaf().moving()&&first.leaf().type().linear()||second.leaf().moving()&&second.leaf().type().linear())constant(b,eq(b,first.actual().sourceId(),second.actual().sourceId()),0,conflict);
        b.branchZero(not(b,R8NativeFixedBorrowGroup.same(b,first.receipt().group(),second.receipt().group())),skip);
        b.branchZero(first.actual().access(),skip);b.branchZero(second.actual().access(),skip);
        Reg write=binary(b,"OR",eq(b,first.actual().access(),b.literal(R8NativeSidecars.enumCode("ENUM_LEASE_ACCESS","WRITE"))),
                eq(b,second.actual().access(),b.literal(R8NativeSidecars.enumCode("ENUM_LEASE_ACCESS","WRITE"))));b.branchZero(write,skip);
        var a=first.actual().source();var c=second.actual().source();
        Reg same=and(b,eq(b,a.allocationId(),c.allocationId()),eq(b,a.generation(),c.generation()));
        Reg overlap=and(b,ult(b,a.lower(),a.upper()),and(b,ult(b,c.lower(),c.upper()),and(b,ult(b,a.lower(),c.upper()),ult(b,c.lower(),a.upper()))));
        constant(b,and(b,same,overlap),0,conflict);
        b.mark(skip);
    }
    private static void holdPublished(R8WordBuilder b,Reg directory,List<LoanReceipt> loans,Label unknown){
        for(LoanReceipt receipt:loans){
            Label skip=b.label("frame-borrow-not-published"),noLease=b.label("frame-copy-view-no-child-lease");b.branchZero(receipt.descriptor(),skip);
            b.branchZero(receipt.lease(),noLease);Reg lease=lookup(b,table(b,directory,"LeaseRecord",unknown),receipt.lease(),unknown);
            setField(b,lease,"LeaseRecord","state",b.literal(R8NativeSidecars.enumCode("ENUM_LEASE_STATE","UNKNOWN")));b.mark(noLease);
            Reg descriptor=lookup(b,table(b,directory,"DescriptorHeader",unknown),receipt.descriptor(),unknown);
            Reg allocation=lookup(b,table(b,directory,"AllocationHeader",unknown),receipt.allocation(),unknown);
            setField(b,descriptor,"DescriptorHeader","state",b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","UNKNOWN")));
            setField(b,allocation,"AllocationHeader","state",b.literal(R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","UNKNOWN")));
            b.mark(skip);
        }
    }
    private static R8NativeNestedBorrowGroup.FixedSource fixedSource(R8WordBuilder b,R8NativeFixedBorrowGroup.Path path,int ordinal,int piece,GroupBinding binding,Reg authority,Reg reservation,Frame frame){
        Reg absent=b.literal(0);return new R8NativeNestedBorrowGroup.FixedSource(path,ordinal,piece,binding==null?absent:binding.sourceOccurrence(),binding==null?absent:binding.sourceGeneration(),
                binding==null?absent:binding.sourceLifetime(),binding==null?absent:binding.recipientGeneration(),frame.recipientLifetime(),authority,binding==null?absent:binding.lifetimeEvidence(),binding==null?absent:binding.leaseEvidence(),reservation);
    }
    private static R8NativeActorMetadataPrefix.State argumentPrefix(R8WordBuilder b,Environment env,Runtime rt,Reg directory,Frame frame,Reservation reserved,
                                                                    R8NativePrivateMixedOwner.Staged owner,R8NativeFixedBorrowGroup.Prepared group,R8NativeFixedBorrowGroup.Range range,
                                                                    List<Candidate> candidates,R8NativeActorMetadataPrefix.Snapshot prior,Label grow,Label unknown){
        var scoped=owner==null?null:owner.scoped();var material=reserved.metadataPrefix();
        for(Candidate candidate:candidates)if(candidate.grant().group()!=null){
            Label inactive=b.label("private-call-prefix-group-scratch-inactive");b.branchZero(candidate.receipt().group().group(),inactive);
            R8NativeActorMetadataPrefix.excludeScratch(b,material,candidate.grant().group().freeScratch(),unknown);b.mark(inactive);
        }
        var state=R8NativeScopedMetadataPrefix.begin(b,rt,directory,material,scoped,prior,grow,unknown);
        R8NativeScopedMetadataPrefix.groups(b,env,rt,directory,state,scoped,grow,unknown);
        if(group!=null)R8NativeScopedMetadataPrefix.fixedGroups(b,env,rt,directory,state,group.paths(),grow,unknown);
        Reg cursor=b.fresh();b.move(cursor,range.shadow().cursor());var identities=new IdentityRange(cursor,range.shadow().end());
        Runtime recipient=new Runtime(rt.context(),rt.arenaDirectory(),rt.actor(),frame.recipientScope());
        for(Candidate candidate:candidates){
            Label skip=b.label("private-call-prefix-independent-inactive");b.branchZero(candidate.live(),skip);b.branchZero(not(b,R8NativeFixedBorrowGroup.selected(b,candidate.receipt().group())),skip);
            var leaf=candidate.leaf();var actual=preflightLeaf(b,rt,env,directory,frame,leaf,grow,unknown);
            equal(b,actual.access(),candidate.receipt().access(),unknown);
            if(prior!=null){var observed=Objects.requireNonNull(reserved.authority().grantLocked(b,frame,reserved,leaf,unknown,unknown,unknown));verifyGrant(b,env,frame,reserved,leaf,observed,actual,unknown,unknown);}
            Reference source=actual.source();Reg view=field(b,source.payload(),"ReferencePayload","logical_view_id");
            Label copied=b.label("private-call-prefix-copy"),complete=b.label("private-call-prefix-individual-ready");b.branchZero(actual.access(),copied);
            R8NativeActorMetadataPrefix.previewChildLoan(b,state,R8NativeArenaAllocator.leaseMetadataRuntime(b,rt),directory,leaf.source(),actual.typeIndex(),source.allocation(),source.allocationId(),source.generation(),actual.parent(),
                    referencePath(b,directory,source,unknown).used(),view,b.literal(0),b.literal(0),false,identities,actual.recipientActor(),actual.recipientScope(),false,grow,unknown);b.jump(complete);
            b.mark(copied);R8NativeActorMetadataPrefix.previewCopiedView(b,state,recipient,directory,leaf.source(),actual.typeIndex(),actual.recipientActor(),actual.recipientScope(),b.literal(0),identities,grow,unknown);b.mark(complete);b.mark(skip);
        }
        return state;
    }
    static Result emit(R8WordBuilder b,Environment env,Frame frame,Reservation reserved,List<Slot> preparedArguments,List<Plan> plans,Label invalid){
        return emit(b,env,frame,reserved,preparedArguments,plans,null,invalid);
    }
    static Result emit(R8WordBuilder b,Environment env,Frame frame,Reservation reserved,List<Slot> preparedArguments,List<Plan> plans,R8NativePrivateMixedOwner.Material mixed,Label invalid){
        return emit(b,env,frame,reserved,preparedArguments,plans,mixed,null,invalid);
    }
    private static void releaseArguments(R8WordBuilder b,Reg gate,Reg atomic,Reg monitor){
        release(b,gate);release(b,atomic);
        if(monitor!=null){Label same=b.label("private-frame-monitor-release-alias");b.branchZero(not(b,eq(b,monitor,atomic)),same);release(b,monitor);b.mark(same);}
    }
    static Result emit(R8WordBuilder b,Environment env,Frame frame,Reservation reserved,List<Slot> preparedArguments,List<Plan> plans,R8NativePrivateMixedOwner.Material mixed,R8NativePrivateArgumentBoundary.Material all,Label invalid){
        return emit(b,env,frame,reserved,preparedArguments,plans,mixed,all,null,invalid);
    }
    static Result emit(R8WordBuilder b,Environment env,Frame frame,Reservation reserved,List<Slot> preparedArguments,List<Plan> plans,R8NativePrivateMixedOwner.Material mixed,R8NativePrivateArgumentBoundary.Material all,ArgumentReceipt callReceipt,Label invalid){
        Runtime rt=reserved.runtime();Authority authority=Objects.requireNonNull(reserved.authority());
        if(!rt.context().equals(env.context())||!rt.actor().equals(env.actor())||!rt.scope().equals(env.scope()))throw invalid("Exact current private call loan runtime required");
        List<Slot> arguments=new ArrayList<>(preparedArguments);List<LoanReceipt> loans=new ArrayList<>();List<Candidate> candidates=new ArrayList<>();
        Reg count=b.fresh(),loanCount=b.fresh(),status=b.fresh(),observation=b.fresh(),startEvidence=b.fresh();for(Reg r:List.of(count,loanCount,status,observation,startEvidence))b.literal(r,0);
        // Allocate result registers on all paths. Known refusal/unknown never expose a normal carrier.
        for(Plan plan:plans){
            if(plan.ordinal()<0||plan.ordinal()>=arguments.size())throw invalid("Actual prepared argument ordinal differs");
            Slot argument=arguments.get(plan.ordinal());if(!argument.type().equals(plan.original().type())||!argument.pieces().equals(plan.original().pieces()))throw invalid("Actual prepared argument shape differs");
            Slot preparedSnapshot=new Slot(argument.id(),argument.type(),argument.pieces(),R8NativeValueLowering.snapshotActive(b,env.graph(),argument,invalid));
            List<Reg> replacement=new ArrayList<>(argument.registers());
            for(Leaf leaf:plan.leaves()){
                Reg selected=R8NativeSharedBoundary.activePath(b,env.graph(),preparedSnapshot,leaf.path(),leaf.type());
                equal(b,selected,leaf.active(),invalid);equal(b,preparedSnapshot.registers().get(leaf.pieceOrdinal()),leaf.source(),invalid);
                Reg descriptor=b.fresh(),lease=b.fresh(),allocation=b.fresh(),generation=b.fresh(),access=b.fresh();
                for(Reg field:List.of(descriptor,lease,allocation,generation,access))b.literal(field,0);
                replacement.set(leaf.pieceOrdinal(),descriptor);
                loans.add(new LoanReceipt(leaf,descriptor,lease,allocation,generation,leaf.source(),access,leaf.active(),and(b,leaf.active(),not(b,eq(b,leaf.source(),b.literal(0)))),R8NativeFixedBorrowGroup.empty(b)));
            }
            arguments.set(plan.ordinal(),new Slot(argument.id(),argument.type(),argument.pieces(),replacement));
        }
        Reg directory=directory(b,rt.context(),invalid),gate=directoryLock(b,directory),atomic=reserved.atomicGate();pointer(b,atomic,4,invalid);constant(b,eq(b,gate,atomic),0,invalid);
        Label refused=b.label("frame-borrow-refused"),uncertain=b.label("frame-borrow-preflight-unknown"),postStart=b.label("frame-borrow-start-unresolved"),
                unlockUnknown=b.label("frame-borrow-release-unknown"),held=b.label("frame-borrow-held"),done=b.label("frame-borrow-done");
        Label earlyRefused=b.label("private-frame-reservation-refused");
        var extraReservation=R8NativePrivateArgumentBoundary.reserve(b,env,frame,all,preparedArguments,earlyRefused,held);
        Reg monitor=R8NativePrivateArgumentBoundary.monitor(extraReservation);
        if(monitor!=null){pointer(b,monitor,4,held);constant(b,eq(b,monitor,gate),0,held);Label same=b.label("private-frame-monitor-acquire-alias");b.branchZero(not(b,eq(b,monitor,atomic)),same);acquire(b,monitor);b.mark(same);}
        acquire(b,atomic);acquire(b,gate);verifyFrame(b,env,frame,reserved,directory,false,refused,uncertain);
        var groupRange=R8NativeFixedBorrowGroup.reserve(b,reserved.identities());List<R8NativePrivateMixedOwner.Top> tops=new ArrayList<>();
        if(mixed!=null)for(var receipt:loans){var leaf=receipt.leaf();if((leaf.copying()||leaf.moving())&&R8NativeFixedBorrowGroup.dependent(leaf.type()))tops.add(new R8NativePrivateMixedOwner.Top(leaf.argumentOrdinal(),leaf.pieceOrdinal(),leaf.path(),leaf.parameter().passMode(),leaf.type(),leaf.source(),receipt.present()));}
        var owner=mixed==null?null:R8NativePrivateMixedOwner.stage(b,env,rt,directory,atomic,frame,groupRange,mixed,tops,refused,uncertain);
        Reg totalPresent=b.fresh();b.literal(totalPresent,0);
        for(LoanReceipt receipt:loans){
            Leaf leaf=receipt.leaf();Reg live=b.fresh();b.literal(live,0);
            Label inactive=b.label("frame-borrow-inactive-leaf"),nullValue=b.label("frame-borrow-null-leaf");
            b.branchZero(leaf.active(),inactive);b.branchZero(leaf.source(),nullValue);
            Grant grant=Objects.requireNonNull(authority.grantLocked(b,frame,reserved,leaf,refused,refused,uncertain));
            Reg type=env.index(b,leaf.type());Reference source=reference(b,directory,leaf.source(),type,refused,uncertain);
            b.move(receipt.allocation(),source.allocationId());b.move(receipt.generation(),source.generation());b.move(totalPresent,checkedAdd(b,totalPresent,b.literal(1),uncertain));
            var top=R8NativePrivateMixedOwner.alias(owner,leaf.argumentOrdinal(),leaf.pieceOrdinal());if(top!=null){
                Label independent=b.label("private-call-owner-alias-independent");b.branchZero(top.moving(),independent);
                equal(b,source.leaseId(),b.literal(0),uncertain);equal(b,source.allocationId(),top.allocation(),uncertain);equal(b,source.generation(),top.generation(),uncertain);
                if(grant.group()!=null)constant(b,grant.group().group(),0,refused);
                verifyGrant(b,env,frame,reserved,leaf,grant,new CallBorrowCandidate(source,leaf.source(),type,env.actor(),frame.recipientScope(),source.rights(),b.literal(0),b.literal(0)),refused,uncertain);
                b.jump(inactive);b.mark(independent);
            }
            if(owner!=null)constant(b,R8NativeOwnerForest.containsMovingAllocation(b,owner.scoped().grant(),owner.scoped().owners(),source.allocationId(),uncertain),0,refused);
            b.literal(live,1);
            var path=R8NativeFixedBorrowGroup.choose(b,groupRange,env,directory,leaf.type(),leaf.source(),live,receipt.allocation(),receipt.generation(),
                    source.leaseId(),env.actor(),frame.recipientScope(),receipt.descriptor(),receipt.group(),leaf.moving(),true,grant.group(),refused,uncertain);
            Reg rights=b.fresh(),access=b.fresh(),parent=b.fresh();Label independent=b.label("frame-borrow-independent"),chosen=b.label("frame-borrow-chosen");
            b.branchZero(receipt.group().group(),independent);
            var grouped=R8NativeFixedBorrowGroup.candidate(b,env,directory,path,refused,uncertain);
            b.move(rights,grouped.rights());b.move(access,grouped.access());b.move(parent,grouped.parent());b.move(receipt.lease(),grouped.parent());b.jump(chosen);
            b.mark(independent);var separate=preflightLeaf(b,rt,env,directory,frame,leaf,refused,uncertain);
            b.move(rights,separate.rights());b.move(access,separate.access());b.move(parent,separate.parent());
            b.move(loanCount,checkedAdd(b,loanCount,not(b,eq(b,access,b.literal(0))),uncertain));b.mark(chosen);
            var actual=new CallBorrowCandidate(source,leaf.source(),type,env.actor(),frame.recipientScope(),rights,access,parent);
            verifyGrant(b,env,frame,reserved,leaf,grant,actual,refused,uncertain);b.literal(live,1);b.move(receipt.access(),actual.access());
            b.move(count,checkedAdd(b,count,b.literal(1),uncertain));b.jump(inactive);
            b.mark(nullValue);if(!R8TypedCore.bool(leaf.type().definition(),"nullable"))b.jump(refused);
            b.mark(inactive);candidates.add(new Candidate(leaf,live,actual,receipt,path,grant,top));
        }
        R8NativeFixedBorrowGroup.Prepared group=null;
        if(R8NativePrivateMixedOwner.combined(owner)){
            List<R8NativeNestedBorrowGroup.FixedSource> fixed=new ArrayList<>();
            for(var candidate:candidates)fixed.add(fixedSource(b,candidate.group(),candidate.leaf().argumentOrdinal(),candidate.leaf().pieceOrdinal(),candidate.grant().groupBinding(),candidate.grant().authority(),candidate.grant().reservation(),frame));
            R8NativePrivateMixedOwner.complete(b,owner,groupRange,fixed,refused,uncertain);
        }else group=R8NativeFixedBorrowGroup.stage(b,rt,env,directory,groupRange,candidates.stream().map(Candidate::group).toList(),refused,uncertain);
        for(int i=0;i<candidates.size();i++)for(int j=0;j<i;j++)preflightPair(b,candidates.get(j),candidates.get(i),refused);
        var additional=R8NativePrivateArgumentBoundary.stage(b,env,frame,rt,directory,atomic,extraReservation,refused,uncertain);
        var scoped=owner==null?null:owner.scoped();
        R8NativePrivateArgumentBoundary.exclude(b,additional,reserved.identities(),scoped,uncertain);
        if(additional!=null&&additional.dynamic()!=null)for(var dynamic:additional.dynamic().leaves()){
            Label skip=b.label("private-frame-dynamic-inactive");b.branchZero(dynamic.receipt().active(),skip);var view=dynamic.candidate().view();
            if(scoped!=null)constant(b,R8NativeOwnerForest.containsMovingAllocation(b,scoped.grant(),scoped.owners(),view.allocationId(),uncertain),0,refused);
            for(Candidate candidate:candidates){
                Label separate=b.label("private-frame-ordinary-dynamic-independent");b.branchZero(candidate.live(),separate);
                var ordinary=candidate.actual();Reg same=and(b,eq(b,view.allocationId(),ordinary.source().allocationId()),eq(b,view.generation(),ordinary.source().generation()));
                Reg write=binary(b,"OR",eq(b,dynamic.candidate().access(),b.literal(R8NativeSidecars.enumCode("ENUM_LEASE_ACCESS","WRITE"))),eq(b,ordinary.access(),b.literal(R8NativeSidecars.enumCode("ENUM_LEASE_ACCESS","WRITE"))));
                Reg competing=and(b,not(b,eq(b,ordinary.access(),b.literal(0))),write);
                constant(b,and(b,same,binary(b,"OR",competing,R8NativeFixedBorrowGroup.selected(b,candidate.receipt().group()))),0,refused);b.mark(separate);
            }b.mark(skip);
        }
        var prefixState=argumentPrefix(b,env,rt,directory,frame,reserved,owner,group,groupRange,candidates,null,refused,uncertain);
        R8NativePrivateArgumentBoundary.preview(b,env,frame,additional,rt,directory,atomic,prefixState,null,refused,uncertain);
        var prefix=R8NativeScopedMetadataPrefix.finishBeforeStart(b,prefixState,scoped,extraReservation==null?null:extraReservation.shared(),additional==null?null:additional.dynamic(),refused,uncertain);
        Reg extraDescriptors=R8NativePrivateArgumentBoundary.extraDescriptors(b,additional,uncertain),extraLeases=R8NativePrivateArgumentBoundary.extraLeases(b,additional);
        R8NativeScopedMetadataPrefix.capacity(b,directory,scoped,prefix,checkedAdd(b,count,extraDescriptors,uncertain),checkedAdd(b,loanCount,extraLeases,uncertain),refused,uncertain);
        Start start=all!=null?Objects.requireNonNull(authority.startAllArgumentsLocked(b,frame,reserved,loans,scoped,additional,checkedAdd(b,totalPresent,extraDescriptors,uncertain),uncertain)):
                owner==null?Objects.requireNonNull(authority.startLocked(b,frame,reserved,count,uncertain)):R8NativePrivateMixedOwner.startArguments(b,owner,frame,reserved,loans,totalPresent,uncertain);b.move(startEvidence,start.evidence());
        Label started=b.label("frame-borrow-started");b.branchZero(start.status(),started);
        constant(b,start.status(),1,postStart);nonzero(b,start.evidence(),postStart);b.jump(refused);b.mark(started);nonzero(b,start.evidence(),postStart);
        if(callReceipt!=null)callReceipt.observe(b,directory,gate,true,start.evidence(),postStart);
        var observedPrefix=argumentPrefix(b,env,rt,directory,frame,reserved,owner,group,groupRange,candidates,prefix,postStart,postStart);
        R8NativePrivateArgumentBoundary.preview(b,env,frame,additional,rt,directory,atomic,observedPrefix,startEvidence,postStart,postStart);
        var nested=owner==null?null:new R8NativeScopedMetadataPrefix.Nested(b,scoped,observedPrefix,extraReservation==null?null:extraReservation.shared(),additional==null?null:additional.dynamic(),postStart,postStart);
        var ownerGroups=R8NativePrivateMixedOwner.publishGroups(b,owner,startEvidence,nested,postStart);
        var actualPrefix=nested==null?R8NativeActorMetadataPrefix.finish(b,observedPrefix,postStart):nested.verified();
        R8NativeFixedBorrowGroup.commit(b,rt,env,directory,group,postStart);
        for(Candidate candidate:candidates){
            Label skip=b.label("frame-borrow-no-lease");b.branchZero(candidate.live(),skip);b.branchZero(not(b,R8NativeFixedBorrowGroup.selected(b,candidate.receipt().group())),skip);Leaf leaf=candidate.leaf();
            CallBorrowCandidate actual=preflightLeaf(b,rt,env,directory,frame,leaf,postStart,postStart);
            LoanReceipt receipt=candidate.receipt();equal(b,actual.access(),receipt.access(),postStart);
            Label alias=b.label("frame-copy-unleased"),ready=b.label("frame-loan-publication-ready");b.branchZero(actual.access(),alias);
            var prepared=R8NativeArenaAllocator.prepareCallBorrowLocked(b,rt,directory,actual,reserved.identities(),postStart,postStart);
            bindPublished(b,receipt,R8NativeArenaAllocator.commitCallBorrowLocked(b,prepared));b.jump(ready);
            b.mark(alias);if(!leaf.copying()&&!leaf.moving())b.jump(postStart);
            var view=R8NativeArenaAllocator.prepareCallCopyViewLocked(b,rt,directory,actual,reserved.identities(),postStart,postStart);
            bindPublished(b,receipt,R8NativeArenaAllocator.commitCallCopyViewLocked(b,view));b.mark(ready);
            if(leaf.moving()&&leaf.type().linear())R8NativeArenaAllocator.commitScopedAliasMoveLocked(b,rt,directory,leaf.source(),env.index(b,leaf.type()),postStart);
            b.mark(skip);
        }
        if(owner!=null)for(Candidate candidate:candidates)if(candidate.top()!=null){
            Label inactiveTop=b.label("private-call-owner-alias-no-result");b.branchZero(candidate.top().moving(),inactiveTop);
            b.move(candidate.receipt().descriptor(),candidate.top().replacement());b.mark(inactiveTop);
        }
        var additionalActual=R8NativePrivateArgumentBoundary.publishViews(b,env,additional,rt,directory,atomic,arguments,startEvidence,postStart);
        arguments=new ArrayList<>(additionalActual.arguments());
        var ownerActual=R8NativePrivateMixedOwner.publishOwners(b,owner,ownerGroups,arguments,startEvidence,postStart);
        if(ownerActual!=null){
            arguments=new ArrayList<>(ownerActual.arguments());
            for(Candidate candidate:candidates)if(candidate.top()!=null){
                Label inactiveTop=b.label("private-call-owner-alias-unmoved");b.branchZero(candidate.top().moving(),inactiveTop);
                equal(b,candidate.receipt().descriptor(),R8NativePrivateMixedOwner.topReplacement(b,ownerActual,candidate.top(),postStart),postStart);b.mark(inactiveTop);
            }
        }
        additionalActual=R8NativePrivateArgumentBoundary.publishCarrier(b,env,frame,additional,directory,
                new R8NativePrivateArgumentBoundary.Published(arguments,additionalActual.shared(),additionalActual.dynamic(),null),startEvidence,postStart);
        arguments=new ArrayList<>(additionalActual.arguments());
        R8NativeActorMetadataPrefix.verifyPublished(b,directory,actualPrefix,postStart);
        PreparedReceipt actual=Objects.requireNonNull(all==null?authority.prepareReceiptLocked(b,frame,reserved,loans,start.evidence(),postStart):
                authority.prepareAllReceiptLocked(b,frame,reserved,loans,ownerActual,additionalActual,start.evidence(),postStart));
        nonzero(b,actual.identity(),postStart);pointer(b,actual.row(),8,postStart);authority.commitReceiptLocked(b,actual);
        if(callReceipt!=null)callReceipt.observe(b,directory,gate,false,actual.identity(),postStart);
        releaseArguments(b,gate,atomic,monitor);var ownerReceipt=R8NativePrivateMixedOwner.finish(b,owner,ownerActual,startEvidence,held);b.move(observation,actual.identity());b.literal(status,0);b.jump(done);
        b.mark(refused);releaseArguments(b,gate,atomic,monitor);b.mark(earlyRefused);
        if(all==null){R8NativePrivateMixedOwner.refused(b,mixed,held);b.move(observation,authority.refused(b,frame,reserved,startEvidence));}
        else b.move(observation,authority.refusedAll(b,frame,reserved,all,startEvidence));
        nonzero(b,observation,held);b.literal(status,3);b.jump(done);
        b.mark(postStart);R8NativePrivateMixedOwner.hold(b,owner,directory,unlockUnknown);R8NativeFixedBorrowGroup.hold(b,directory,group,unlockUnknown);holdPublished(b,directory,loans,unlockUnknown);R8NativePrivateArgumentBoundary.hold(b,additional,directory,startEvidence,unlockUnknown);b.jump(unlockUnknown);
        b.mark(uncertain);b.mark(unlockUnknown);releaseArguments(b,gate,atomic,monitor);b.jump(held);
        b.mark(held);if(all==null){R8NativePrivateMixedOwner.unresolved(b,mixed);b.move(observation,authority.unresolved(b,frame,reserved,loans,startEvidence));}
        else b.move(observation,authority.unresolvedAll(b,frame,reserved,loans,all,startEvidence));b.literal(status,2);b.jump(done);
        b.mark(done);return new Result(status,observation,arguments,loans,ownerReceipt,additionalActual.shared(),additionalActual.dynamic(),additionalActual.carrier());
    }

    private static CallBorrowCandidate preflightLeaf(R8WordBuilder b,Runtime rt,Environment env,Reg directory,Frame frame,Leaf leaf,Label refused,Label invalid){
        CallBorrowCandidate actual=leaf.copying()||leaf.moving()?R8NativeArenaAllocator.preflightCallCopyLocked(b,rt,directory,leaf.source(),env.index(b,leaf.type()),frame.recipientScope(),refused,invalid):
                R8NativeArenaAllocator.preflightCallBorrowLocked(b,rt,directory,leaf.source(),env.index(b,leaf.type()),frame.recipientScope(),leaf.write(),leaf.type().linear(),refused,invalid);
        if(leaf.moving()&&leaf.type().linear())R8NativeArenaAllocator.stageOrdinaryViewMoveLocked(b,rt,directory,actual.source(),leaf.source(),b.literal(0),refused,invalid);
        return actual;
    }
    private static void bindPublished(R8WordBuilder b,LoanReceipt receipt,R8NativeArenaAllocator.LeaseTransition published){
        b.move(receipt.descriptor(),published.descriptorId());b.move(receipt.lease(),published.leaseId());b.move(receipt.allocation(),published.allocationId());b.move(receipt.generation(),published.generation());
    }

    record ParameterSource(int pieceOrdinal,List<R8LegalIR.PathStep> path,Type type,Reg descriptor,Reg length,Reg capacity,Reg active,Reg capturedReceipt,
                           R8NativeOrdinaryLoanEntry.EntryLoan capturedOrdinary,R8NativeDynamicLoanEntry.EntryLoan capturedDynamic,Reg callerScope,Reg callerLifetime){
        ParameterSource{path=List.copyOf(path);}
        boolean dynamic(){return type.kind()==TypeKind.DYNAMIC_ARRAY;}
    }
    record ReturnPlan(R8TypedCore.Function function,R8SymbolCodec.RecordValue policy,String sourceKind,String sourceId,
                      R8SymbolCodec.RecordValue lifetimePolicy,Slot original,Slot snapshot,ParamSpec parameter,List<ParameterSource> parameterSources,R8NativeOrdinaryLoanEntry.EntryRows ordinaryEntry,R8NativeDynamicLoanEntry.EntryRows dynamicEntry,R8NativeDynamicReadLoans.Binding readRegistry){
        ReturnPlan{parameterSources=List.copyOf(parameterSources);}
    }
    static ReturnPlan planReturn(R8WordBuilder b,Environment env,R8TypedCore.Function function,Slot original,Label invalid){
        return planReturn(b,env,function,original,List.of(),null,invalid);
    }
    static ReturnPlan planReturn(R8WordBuilder b,Environment env,R8TypedCore.Function function,Slot original,List<Slot> enteredArguments,Label invalid){
        return planReturn(b,env,function,original,enteredArguments,null,invalid);
    }
    static ReturnPlan planReturn(R8WordBuilder b,Environment env,R8TypedCore.Function function,Slot original,List<Slot> enteredArguments,
                                 R8NativeOrdinaryLoanEntry.EntryRows enteredLoans,Label invalid){
        return planReturn(b,env,function,original,enteredArguments,enteredLoans,null,invalid);
    }
    static ReturnPlan planReturn(R8WordBuilder b,Environment env,R8TypedCore.Function function,Slot original,List<Slot> enteredArguments,
                                 R8NativeOrdinaryLoanEntry.EntryRows enteredLoans,R8NativeDynamicLoanEntry.EntryRows enteredDynamic,Label invalid){
        return planReturn(b,env,function,original,enteredArguments,enteredLoans,enteredDynamic,null,invalid);
    }
    static ReturnPlan planReturn(R8WordBuilder b,Environment env,R8TypedCore.Function function,Slot original,List<Slot> enteredArguments,
                                 R8NativeOrdinaryLoanEntry.EntryRows enteredLoans,R8NativeDynamicLoanEntry.EntryRows enteredDynamic,R8NativeDynamicReadLoans.Binding readRegistry,Label invalid){
        if(env.graph().functions().get(function.id())!=function||!ordinary(original.type())||!original.type().equals(function.signature().resultType()))
            throw invalid("Exact ordinary reference return TypeId required");
        if(!List.of("NONOWNING","BORROW_READ","BORROW_WRITE").contains(original.type().field("ownership")))
            throw invalid("RETURN_BORROW requires a nonowner or ordinary borrow result TypeId");
        var policy=R8TypedCore.record(R8TypedCore.record(function.syntax().field("attributes")).field("result_policy"));
        if(!R8TypedCore.text(policy,"kind").equals("RETURN_BORROW"))throw invalid("Declared RETURN_BORROW policy required");
        String sourceKind=R8TypedCore.text(policy,"source_kind"),sourceId=R8TypedCore.text(policy,"source_id");ParamSpec parameter=null;List<ParameterSource> sources=List.of();
        switch(sourceKind){
            case "PARAMETER"->{
                parameter=function.signature().parameters().stream().filter(p->p.id().equals(sourceId)).findFirst().orElseThrow(()->invalid("Declared source parameter absent"));
                if(parameter.passMode().equals("BORROW")){
                    var borrow=parameter.borrowPolicy();
                    if(!R8TypedCore.text(borrow,"lifetime").equals("SOURCE_LIFETIME")||R8TypedCore.text(borrow,"escape").equals("FORBID"))
                        throw invalid("A call-only or escape-forbidden loan cannot be returned");
                }
                int ordinal=function.signature().parameters().indexOf(parameter);
                if(ordinal<0||ordinal>=enteredArguments.size())throw invalid("Actual entered source parameter bank unavailable");
                Slot actual=enteredArguments.get(ordinal);if(!actual.type().equals(parameter.type()))throw invalid("Actual entered source parameter TypeId differs");
                Slot snapshot=new Slot(actual.id(),actual.type(),actual.pieces(),R8NativeValueLowering.snapshotActive(b,env.graph(),actual,invalid));
                sources=parameterSources(b,env,parameter,ordinal,snapshot,enteredLoans,enteredDynamic,invalid);
                if(sources.isEmpty())throw invalid("Declared source parameter has no admitted ordinary reference or borrowed dynamic source path");
            }
            case "GLOBAL"->{if(!env.graph().globals().containsKey(sourceId))throw invalid("Declared return global absent");}
            case "REGISTERED_REGION"->{}
            default->throw invalid("Exact declared ordinary return source required");
        }
        String rights=R8TypedCore.text(policy,"rights");
        if(!List.of("RO","RW").contains(rights)||!rights.equals(original.type().field("rights")))throw invalid("Declared return rights and exact reference TypeId differ");
        return new ReturnPlan(function,policy,sourceKind,sourceId,R8TypedCore.record(policy.field("lifetime_policy_ref")),original,
                new Slot(original.id(),original.type(),original.pieces(),R8NativeValueLowering.snapshotActive(b,env.graph(),original,invalid)),parameter,sources,enteredLoans,enteredDynamic,readRegistry);
    }
    private static List<ParameterSource> parameterSources(R8WordBuilder b,Environment env,ParamSpec parameter,int ordinal,Slot source,R8NativeOrdinaryLoanEntry.EntryRows enteredLoans,
                                                           R8NativeDynamicLoanEntry.EntryRows enteredDynamic,Label invalid){
        List<ParameterSource> sources=new ArrayList<>();
        for(int i=0;i<source.pieces().size();i++){
            var piece=source.pieces().get(i);Type type=piece.type();boolean dynamic=type.kind()==TypeKind.DYNAMIC_ARRAY;
            if(!ordinary(type)&&!(dynamic&&parameter.passMode().equals("BORROW")))continue;
            if(piece.bitWidth()!=64)throw invalid("Exact declared parameter source word geometry required");
            Reg length=b.literal(0),capacity=b.literal(0);
            if(dynamic){
                List<Integer> words=new ArrayList<>();for(int j=0;j<source.pieces().size();j++)if(source.pieces().get(j).type().equals(type)&&source.pieces().get(j).path().equals(piece.path()))words.add(j);
                if(words.get(0)!=i)continue;if(words.size()!=3)throw invalid("Exact borrowed dynamic source path geometry differs");
                for(int j=0;j<3;j++)if(source.pieces().get(words.get(j)).bitWidth()!=64||source.pieces().get(words.get(j)).byteOffset()!=piece.byteOffset()+j*8L)
                    throw invalid("Exact entered dynamic source carrier word order differs");
                length=source.registers().get(words.get(1));capacity=source.registers().get(words.get(2));
            }
            Reg descriptor=source.registers().get(i),active=R8NativeSharedBoundary.activePath(b,env.graph(),source,piece.path(),type),capturedReceipt=null,
                    callerScope=null,callerLifetime=null;
            R8NativeDynamicLoanEntry.EntryLoan capturedDynamic=null;R8NativeOrdinaryLoanEntry.EntryLoan capturedOrdinary=null;
            boolean retained=ordinary(type)&&(parameter.passMode().equals("BORROW")||parameter.passMode().equals("COPY")&&type.copyable()&&type.field("ownership").equals("NONOWNING")||parameter.passMode().equals("MOVE")&&movingView(type));
            if(retained){
                if(enteredLoans==null)throw invalid("Actual retained ordinary parameter source receipt unavailable");
                R8NativeOrdinaryLoanEntry.EntryLoan row=null;
                for(var candidate:enteredLoans.loans())if(candidate.ordinal()==ordinal&&candidate.piece()==i){
                    if(row!=null)throw invalid("Duplicate retained ordinary parameter source");row=candidate;
                }
                if(row==null||!row.type().equals(type)||!row.path().equals(piece.path())||!row.passMode().equals(parameter.passMode()))
                    throw invalid("Exact retained ordinary parameter source receipt differs");
                equal(b,active,row.active(),invalid);equal(b,descriptor,row.descriptor(),invalid);
                capturedReceipt=row.originalReceipt();capturedOrdinary=row;
            }
            if(dynamic){
                if(enteredDynamic==null)throw invalid("Actual retained dynamic parameter source receipt unavailable");
                equal(b,enteredDynamic.scope(),env.scope(),invalid);nonzero(b,enteredDynamic.frameReceipt(),invalid);
                for(var candidate:enteredDynamic.loans())if(candidate.ordinal()==ordinal&&candidate.piece()==i){
                    if(capturedDynamic!=null)throw invalid("Duplicate retained dynamic parameter source");capturedDynamic=candidate;
                }
                if(capturedDynamic==null||!capturedDynamic.type().equals(type)||!capturedDynamic.path().equals(piece.path())||!capturedDynamic.parameter().equals(parameter))
                    throw invalid("Exact retained dynamic parameter source receipt differs");
                equal(b,active,capturedDynamic.active(),invalid);equal(b,descriptor,capturedDynamic.descriptor(),invalid);
                equal(b,length,capturedDynamic.length(),invalid);equal(b,capacity,capturedDynamic.capacity(),invalid);
                capturedReceipt=capturedDynamic.originalReceipt();callerScope=enteredDynamic.callerScope();callerLifetime=enteredDynamic.callerLifetime();
            }
            sources.add(new ParameterSource(i,piece.path(),type,descriptor,length,capacity,active,capturedReceipt,capturedOrdinary,capturedDynamic,callerScope,callerLifetime));
        }
        return List.copyOf(sources);
    }
    record ReturnReservation(Runtime runtime,Reg ticket,Reg atomicGate,Reg reservationEvidence,IdentityRange identities,ReturnAuthority authority,ArgumentReceipt callReceipt){
        ReturnReservation(Runtime runtime,Reg ticket,Reg atomicGate,Reg reservationEvidence,IdentityRange identities,ReturnAuthority authority){this(runtime,ticket,atomicGate,reservationEvidence,identities,authority,null);}
        ReturnReservation withCallReceipt(ArgumentReceipt receipt){return new ReturnReservation(runtime,ticket,atomicGate,reservationEvidence,identities,authority,Objects.requireNonNull(receipt));}
    }
    /** Actual retained whole-array source loan and its surviving caller ancestor; no reconstructed lease from serialized bits. */
    record NestedReadReturnSource(Reg readRootLease,Reg group,Reg readEvent,Reg readObservation,Reg originalDescriptor,Reg originalType,
                                  Reg referentAllocation,Reg generation,Reg originalParent,Reg lower,Reg upper,Reg lifetimeEvidence,Reg sourcePolicyEvidence,Reg leaseEvidence,
                                  Reg referentOwnerScope,Reg referentLifetime,Reg survivingScope,Reg survivingScopeIdentity,Reg survivingScopeLifetime,
                                  Reg destinationEvidence,Reg chainEvidence){}
    record DynamicReturnSource(Reg descriptor,Reg type,Reg length,Reg capacity,Reg wholeLoan,Reg originalReceipt,Reg survivingParent,
                               Reg sourceOwnerScope,Reg destinationProfile,Reg destinationEvidence,Reg chainEvidence,NestedReadReturnSource nestedRead){
        DynamicReturnSource(Reg descriptor,Reg type,Reg length,Reg capacity,Reg wholeLoan,Reg originalReceipt,Reg survivingParent,
                            Reg sourceOwnerScope,Reg destinationProfile,Reg destinationEvidence,Reg chainEvidence){
            this(descriptor,type,length,capacity,wholeLoan,originalReceipt,survivingParent,sourceOwnerScope,destinationProfile,destinationEvidence,chainEvidence,null);
        }
    }
    /** Exact retained original ordinary source and approved private receiving frame, including any ending parent-chain settlement. */
    record OrdinaryReturnSource(Reg callerSource,Reg sourceType,Reg enteredLease,Reg originalReceipt,Reg survivingParent,Reg sourceOwnerScope,
                                Reg destinationProfile,Reg destinationEvidence,Reg chainEvidence,NestedReadReturnSource nestedRead){
        OrdinaryReturnSource(Reg callerSource,Reg sourceType,Reg enteredLease,Reg originalReceipt,Reg survivingParent,Reg sourceOwnerScope,Reg destinationProfile,Reg destinationEvidence,Reg chainEvidence){this(callerSource,sourceType,enteredLease,originalReceipt,survivingParent,sourceOwnerScope,destinationProfile,destinationEvidence,chainEvidence,null);}
    }
    record ReturnGrant(Reg ticket,Reg sourceIdentity,Reg lifetimeProfile,Reg originalSource,Reg originalType,Reg sourceLifetime,
                       Reg returnedSource,Reg returnedType,Reg recipientScope,Reg recipientLifetime,Reg rights,Reg boundary,
                       Reg authority,Reg reservation,Reg lifetimeEvidence,Reg sourcePieceOrdinal,Reg sourceReceipt,DynamicReturnSource dynamicSource,OrdinaryReturnSource ordinarySource,
                       R8NativeAddressLowering.Global globalSource,R8NativeAddressLowering.External externalSource){}
    record ReturnResult(Reg status,Reg observation,Slot value,Reg descriptor,Reg lease,Reg nestedReadRoot,Reg nestedReadGroup){}
    interface ReturnAuthority {
        ReturnGrant grantLocked(R8WordBuilder b,Frame frame,ReturnReservation reserved,ReturnPlan plan,Label unavailable,Label denied,Label unknown);
        Start startLocked(R8WordBuilder b,Frame frame,ReturnReservation reserved,ReturnPlan plan,Reg descriptor,Reg lease,Reg nestedReadRoot,Reg nestedReadGroup,Label unknown);
        PreparedReceipt prepareReceiptLocked(R8WordBuilder b,Frame frame,ReturnReservation reserved,ReturnPlan plan,Reg descriptor,Reg lease,Reg nestedReadRoot,Reg nestedReadGroup,Reg start,Label unknown);
        void commitReceiptLocked(R8WordBuilder b,PreparedReceipt receipt);
        Reg refused(R8WordBuilder b,Frame frame,ReturnReservation reserved,Reg knownStartObservation);
        Reg unresolved(R8WordBuilder b,Frame frame,ReturnReservation reserved,ReturnPlan plan,Reg descriptor,Reg lease,Reg nestedReadRoot,Reg nestedReadGroup,Reg startObservation);
    }
    private static void verifyReturnGrant(R8WordBuilder b,Environment env,Frame frame,ReturnReservation reserved,ReturnPlan plan,ReturnGrant actual,Reg directory,Label denied,Label invalid){
        equal(b,actual.ticket(),frame.ticket(),denied);equal(b,actual.returnedSource(),plan.snapshot().registers().get(0),denied);
        equal(b,actual.returnedType(),env.index(b,plan.original().type()),denied);equal(b,actual.recipientScope(),frame.recipientScope(),denied);
        equal(b,actual.recipientLifetime(),frame.recipientLifetime(),denied);equal(b,actual.boundary(),frame.boundaryIdentity(),denied);
        equal(b,actual.authority(),frame.authorityEvidence(),denied);equal(b,actual.reservation(),reserved.reservationEvidence(),denied);
        constant(b,actual.rights(),R8TypedCore.text(plan.policy(),"rights").equals("RW")?3:1,denied);nonzero(b,actual.lifetimeEvidence(),invalid);
        R8NativeSharedTransport.exactProfile(b,directory,actual.lifetimeProfile(),plan.lifetimePolicy(),invalid);
        if(plan.parameter()!=null)nonzero(b,actual.sourceReceipt(),invalid);
        else constant(b,actual.sourcePieceOrdinal(),0,denied);
        Reg source=R8NativeSharedTransport.exactIdentity(b,directory,actual.sourceIdentity(),plan.sourceId(),invalid);
        Reg kind=field(b,source,"IdentityRecord","namespace_kind");
        switch(plan.sourceKind()){
            case "PARAMETER"->{
                constant(b,kind,R8NativeSidecars.enumCode("ENUM_ID_NAMESPACE","SIGNATURE_PARAMETER"),invalid);
                Reg signature=R8NativeSharedTransport.exactIdentity(b,directory,field(b,source,"IdentityRecord","nominal_parent_scope_index"),plan.function().signature().id(),invalid);
                expectedField(b,signature,"IdentityRecord","namespace_kind",R8NativeSidecars.enumCode("ENUM_ID_NAMESPACE","CALL_SIGNATURE"),invalid);
            }
            case "GLOBAL"->{
                constant(b,kind,R8NativeSidecars.enumCode("ENUM_ID_NAMESPACE","GLOBAL"),invalid);
                Reg module=R8NativeSharedTransport.exactIdentity(b,directory,field(b,source,"IdentityRecord","module_index"),env.graph().moduleId(),invalid);
                expectedField(b,module,"IdentityRecord","namespace_kind",R8NativeSidecars.enumCode("ENUM_ID_NAMESPACE","MODULE"),invalid);
            }
            case "REGISTERED_REGION"->require(b,binary(b,"OR",eq(b,kind,b.literal(R8NativeSidecars.enumCode("ENUM_ID_NAMESPACE","SCOPE"))),
                    eq(b,kind,b.literal(R8NativeSidecars.enumCode("ENUM_ID_NAMESPACE","BOUNDARY_CONTRACT")))),invalid);
            default->throw invalid("Unknown declared borrow source");
        }
    }
    private static void verifyReturnSource(R8WordBuilder b,Environment env,Reg directory,ReturnGrant actual,Reference original,Reference returned,Label denied,Label invalid){
        equal(b,original.allocationId(),returned.allocationId(),denied);equal(b,original.generation(),returned.generation(),denied);
        equal(b,original.life(),returned.life(),denied);equal(b,returned.life(),actual.sourceLifetime(),denied);
        atMost(b,original.lower(),returned.lower(),denied);atMost(b,returned.upper(),original.upper(),denied);
        equal(b,and(b,original.rights(),actual.rights()),actual.rights(),denied);equal(b,and(b,returned.rights(),actual.rights()),actual.rights(),denied);
        require(b,not(b,eq(b,field(b,returned.allocation(),"AllocationHeader","scope_id"),env.scope())),denied);
        // When the declared source is itself a lease, the returned lease must be the source or a proven descendant.
        Label noParent=b.label("return-borrow-original-owner"),found=b.label("return-borrow-source-chain-found");b.branchZero(original.leaseId(),noParent);
        Reg child=b.fresh(),visited=b.fresh();b.move(child,returned.leaseId());b.literal(visited,0);Table leases=table(b,directory,"LeaseRecord",invalid);
        Reg anchor=lookup(b,leases,original.leaseId(),invalid);expectedField(b,anchor,"LeaseRecord","state",R8NativeSidecars.enumCode("ENUM_LEASE_STATE","ACTIVE"),denied);
        equal(b,field(b,anchor,"LeaseRecord","allocation_id"),original.allocationId(),invalid);equal(b,field(b,anchor,"LeaseRecord","generation"),original.generation(),invalid);
        equal(b,field(b,anchor,"LeaseRecord","holder_scope"),field(b,original.descriptor(),"DescriptorHeader","scope_id"),denied);
        constant(b,field(b,anchor,"LeaseRecord","shared_scope"),0,denied);atMost(b,field(b,anchor,"LeaseRecord","lower"),original.lower(),denied);
        atMost(b,original.upper(),field(b,anchor,"LeaseRecord","upper"),denied);Reg access=field(b,anchor,"LeaseRecord","access");
        Label sourceRead=b.label("return-borrow-source-read-only"),sourceRights=b.label("return-borrow-source-access-proven");
        b.branchZero(eq(b,actual.rights(),b.literal(3)),sourceRead);constant(b,access,R8NativeSidecars.enumCode("ENUM_LEASE_ACCESS","WRITE"),denied);b.jump(sourceRights);
        b.mark(sourceRead);require(b,binary(b,"OR",eq(b,access,b.literal(R8NativeSidecars.enumCode("ENUM_LEASE_ACCESS","READ"))),eq(b,access,b.literal(R8NativeSidecars.enumCode("ENUM_LEASE_ACCESS","WRITE")))),denied);b.mark(sourceRights);
        R8NativeAddressLowering.contains(b,slice(b,directory,field(b,original.allocation(),"AllocationHeader","lease_table_ref"),"ID_WORD",invalid),original.leaseId(),invalid);
        Label loop=b.label("return-borrow-source-chain");b.mark(loop);nonzero(b,child,denied);b.branchZero(not(b,eq(b,child,original.leaseId())),found);
        require(b,ult(b,visited,leases.used()),invalid);Reg entry=lookup(b,leases,child,invalid);
        expectedField(b,entry,"LeaseRecord","state",R8NativeSidecars.enumCode("ENUM_LEASE_STATE","ACTIVE"),denied);
        equal(b,field(b,entry,"LeaseRecord","allocation_id"),returned.allocationId(),invalid);equal(b,field(b,entry,"LeaseRecord","generation"),returned.generation(),invalid);
        b.move(child,field(b,entry,"LeaseRecord","parent_lease"));b.move(visited,add(b,visited,b.literal(1)));b.jump(loop);
        b.mark(found);b.mark(noParent);
    }
    private static Reference registeredReturnSource(R8WordBuilder b,Environment env,Frame frame,ReturnPlan plan,ReturnGrant actual,Reg directory,Label denied,Label invalid){
        switch(plan.sourceKind()){
            case "GLOBAL"->{
                var source=Objects.requireNonNull(actual.globalSource(),"Actual registered GLOBAL return source required");
                if(actual.externalSource()!=null)constant(b,actual.externalSource().descriptorId(),0,denied);
                var current=R8NativeActorLowering.currentIdentity(b,env.context(),invalid);R8NativeAddressLowering.admitted(b,frame.occurrence().slot().semanticSite(),current,source.admission(),invalid);
                var declared=env.graph().globals().get(plan.sourceId());if(declared==null)throw invalid("Actual declared GLOBAL return source absent");
                var selected=R8NativeAddressLowering.validateGlobal(b,directory,declared,env,current,source,denied,invalid);
                equal(b,actual.sourceIdentity(),source.globalIdentity(),denied);equal(b,actual.sourceReceipt(),source.registrationEvidence(),denied);
                equal(b,actual.sourceLifetime(),source.lifetime(),denied);equal(b,actual.originalType(),source.exactType(),denied);
                // A declared registered global can have an internal root without a user descriptor.
                constant(b,actual.originalSource(),0,denied);equal(b,and(b,source.rights(),actual.rights()),actual.rights(),denied);
                return selected.reference();
            }
            case "REGISTERED_REGION"->{
                var source=Objects.requireNonNull(actual.externalSource(),"Actual registered region return source required");
                if(actual.globalSource()!=null)constant(b,actual.globalSource().globalIdentity(),0,denied);
                var current=R8NativeActorLowering.currentIdentity(b,env.context(),invalid);R8NativeAddressLowering.admitted(b,frame.occurrence().slot().semanticSite(),current,source.admission(),invalid);
                equal(b,actual.originalSource(),source.descriptorId(),denied);equal(b,actual.sourceReceipt(),source.registrationEvidence(),denied);
                for(Reg evidence:List.of(source.regionContract(),source.registrationEvidence(),source.pinEvidence()))nonzero(b,evidence,invalid);
                Reg ordinaryType=b.literal(0);for(Type type:env.graph().types().values())if(ordinary(type)&&env.nativeTypeIndices().containsKey(type.id()))
                    ordinaryType=binary(b,"OR",ordinaryType,eq(b,actual.originalType(),env.index(b,type)));nonzero(b,ordinaryType,denied);
                Reference original=reference(b,directory,source.descriptorId(),actual.originalType(),denied,invalid);String a="AllocationHeader";
                expectedField(b,original.allocation(),a,"kind",R8NativeSidecars.enumCode("ENUM_ALLOCATION_KIND","EXTERN_REGION"),denied);
                equal(b,source.allocationId(),original.allocationId(),denied);equal(b,source.generation(),original.generation(),denied);
                equal(b,source.regionContract(),field(b,original.allocation(),a,"region_contract_id"),invalid);
                equal(b,source.ownerScope(),field(b,original.allocation(),a,"scope_id"),invalid);equal(b,source.lifetime(),original.life(),denied);equal(b,source.lifetime(),actual.sourceLifetime(),denied);
                Reg owner=lookup(b,table(b,directory,"OwnerScopeRecord",invalid),source.ownerScope(),invalid);
                equal(b,field(b,owner,"OwnerScopeRecord","lifetime_id"),source.lifetime(),invalid);
                require(b,not(b,eq(b,source.ownerScope(),env.scope())),denied);
                Reg identity=lookup(b,table(b,directory,"IdentityRecord",invalid),actual.sourceIdentity(),invalid);
                Label scopeIdentity=b.label("return-region-scope-source"),identified=b.label("return-region-source-identity-proven");
                b.branchZero(eq(b,field(b,identity,"IdentityRecord","namespace_kind"),b.literal(R8NativeSidecars.enumCode("ENUM_ID_NAMESPACE","BOUNDARY_CONTRACT"))),scopeIdentity);
                equal(b,source.regionContract(),actual.sourceIdentity(),denied);b.jump(identified);b.mark(scopeIdentity);
                equal(b,field(b,owner,"OwnerScopeRecord","scope_identity"),actual.sourceIdentity(),denied);b.mark(identified);
                atMost(b,source.lower(),original.lower(),denied);atMost(b,original.upper(),source.upper(),denied);
                equal(b,and(b,source.rights(),original.rights()),original.rights(),denied);equal(b,and(b,original.rights(),actual.rights()),actual.rights(),denied);
                return original;
            }
            case "PARAMETER"->{
                if(actual.globalSource()!=null)constant(b,actual.globalSource().globalIdentity(),0,denied);
                if(actual.externalSource()!=null)constant(b,actual.externalSource().descriptorId(),0,denied);
                return null;
            }
            default->throw invalid("Exact declared return source required");
        }
    }
    private static void holdReturn(R8WordBuilder b,Reg directory,Reg allocationId,Reg leaseId,Reg descriptorId,Reg published,Label unknown){
        Label noAllocation=b.label("return-borrow-no-allocation"),noLease=b.label("return-borrow-no-lease"),noDescriptor=b.label("return-borrow-no-published-descriptor");
        b.branchZero(allocationId,noAllocation);Reg allocation=lookup(b,table(b,directory,"AllocationHeader",unknown),allocationId,unknown);
        setField(b,allocation,"AllocationHeader","state",b.literal(R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","UNKNOWN")));
        b.branchZero(leaseId,noLease);Reg lease=lookup(b,table(b,directory,"LeaseRecord",unknown),leaseId,unknown);
        setField(b,lease,"LeaseRecord","state",b.literal(R8NativeSidecars.enumCode("ENUM_LEASE_STATE","UNKNOWN")));b.mark(noLease);
        Label notPublished=b.label("return-borrow-reserved-descriptor-not-observed");b.branchZero(descriptorId,noDescriptor);
        Reg descriptor=lookup(b,table(b,directory,"DescriptorHeader",unknown),descriptorId,notPublished);
        setField(b,descriptor,"DescriptorHeader","state",b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","UNKNOWN")));b.jump(noDescriptor);
        b.mark(notPublished);constant(b,published,0,unknown);b.mark(noDescriptor);b.mark(noAllocation);
    }
    /** Same-actor declared RETURN_BORROW; actual lease scope is re-bound or actual surviving unleased NONOWNING view is projected. */
    static ReturnResult emitReturn(R8WordBuilder b,Environment env,Frame frame,ReturnReservation reserved,ReturnPlan plan,Slot preparedValue,Label invalid){
        Runtime rt=reserved.runtime();ReturnAuthority authority=Objects.requireNonNull(reserved.authority());
        if(!rt.context().equals(env.context())||!rt.actor().equals(env.actor())||!rt.scope().equals(env.scope())||
                !preparedValue.type().equals(plan.original().type())||!preparedValue.pieces().equals(plan.original().pieces())||preparedValue.registers().size()!=1)
            throw invalid("Exact actual return loan frame/value required");
        Reg descriptor=b.fresh(),lease=b.fresh(),allocation=b.fresh(),published=b.fresh(),status=b.fresh(),observation=b.fresh(),startEvidence=b.fresh();Reg nestedRoot=b.literal(0),nestedGroup=b.literal(0);
        for(Reg r:List.of(descriptor,lease,allocation,published,status,observation,startEvidence))b.literal(r,0);
        Reg original=plan.snapshot().registers().get(0);equal(b,original,preparedValue.registers().get(0),invalid);
        Slot result=new Slot(preparedValue.id(),preparedValue.type(),preparedValue.pieces(),List.of(descriptor));
        Reg directory=directory(b,rt.context(),invalid),gate=directoryLock(b,directory),atomic=reserved.atomicGate();pointer(b,atomic,4,invalid);constant(b,eq(b,gate,atomic),0,invalid);
        Label denied=b.label("return-borrow-not-started"),uncertain=b.label("return-borrow-preflight-unresolved"),postStart=b.label("return-borrow-post-start-unresolved"),
                unlockUnknown=b.label("return-borrow-unlock-unresolved"),held=b.label("return-borrow-held"),complete=b.label("return-borrow-publication-complete"),done=b.label("return-borrow-result");
        acquire(b,atomic);acquire(b,gate);
        verifyFrame(b,env,frame,new Reservation(rt,reserved.ticket(),atomic,reserved.reservationEvidence(),reserved.identities(),null),directory,true,denied,uncertain);
        ReturnGrant actual=Objects.requireNonNull(authority.grantLocked(b,frame,reserved,plan,denied,denied,uncertain));
        verifyReturnGrant(b,env,frame,reserved,plan,actual,directory,denied,uncertain);
        Label nullValue=b.label("return-borrow-null");
        if(plan.parameter()!=null){
            List<Label> selected=new ArrayList<>();for(ParameterSource candidate:plan.parameterSources()){
                Label target=b.label("return-borrow-parameter-path");selected.add(target);
                b.branchZero(not(b,eq(b,actual.sourcePieceOrdinal(),b.literal(candidate.pieceOrdinal()))),target);
            }
            b.jump(denied);
            for(int i=0;i<selected.size();i++){
                b.mark(selected.get(i));emitSelectedReturn(b,env,frame,reserved,plan,actual,plan.parameterSources().get(i),directory,original,
                        descriptor,lease,allocation,published,nestedRoot,nestedGroup,startEvidence,denied,uncertain,postStart,nullValue,complete);
            }
        }else emitSelectedReturn(b,env,frame,reserved,plan,actual,null,directory,original,descriptor,lease,allocation,published,nestedRoot,nestedGroup,startEvidence,denied,uncertain,postStart,nullValue,complete);
        b.mark(nullValue);if(!R8TypedCore.bool(plan.original().type().definition(),"nullable"))b.jump(denied);
        returnStart(b,frame,reserved,plan,b.literal(0),b.literal(0),nestedRoot,nestedGroup,startEvidence,denied,postStart);
        b.mark(complete);
        PreparedReceipt receipt=Objects.requireNonNull(authority.prepareReceiptLocked(b,frame,reserved,plan,descriptor,lease,nestedRoot,nestedGroup,startEvidence,postStart));
        nonzero(b,receipt.identity(),postStart);pointer(b,receipt.row(),8,postStart);authority.commitReceiptLocked(b,receipt);
        if(reserved.callReceipt()!=null)reserved.callReceipt().observe(b,directory,gate,false,receipt.identity(),postStart);
        release(b,gate);release(b,atomic);b.move(observation,receipt.identity());b.literal(status,0);b.jump(done);
        b.mark(denied);release(b,gate);release(b,atomic);b.move(observation,authority.refused(b,frame,reserved,startEvidence));nonzero(b,observation,held);
        b.literal(descriptor,0);b.literal(lease,0);b.literal(status,3);b.jump(done);
        b.mark(postStart);Label registryHold=b.label("return-borrow-registry-hold");holdReturn(b,directory,allocation,lease,descriptor,published,registryHold);b.mark(registryHold);
        if(plan.readRegistry()!=null){Label other=b.label("return-borrow-not-nested-attempt");b.branchZero(nestedRoot,other);
            R8NativeDynamicReadLoans.holdFrameUnknownLocked(b,env.withDynamicReadFrame(plan.readRegistry()),directory,plan.readRegistry(),unlockUnknown);b.mark(other);}
        b.jump(unlockUnknown);
        b.mark(uncertain);b.mark(unlockUnknown);release(b,gate);release(b,atomic);b.jump(held);
        b.mark(held);b.move(observation,authority.unresolved(b,frame,reserved,plan,descriptor,lease,nestedRoot,nestedGroup,startEvidence));b.literal(status,2);b.jump(done);
        b.mark(done);return new ReturnResult(status,observation,result,descriptor,lease,nestedRoot,nestedGroup);
    }
    private static void emitSelectedReturn(R8WordBuilder b,Environment env,Frame frame,ReturnReservation reserved,ReturnPlan plan,ReturnGrant actual,
                                           ParameterSource selected,Reg directory,Reg original,Reg descriptor,Reg lease,Reg allocation,Reg published,Reg nestedRoot,Reg nestedGroup,Reg startEvidence,
                                           Label denied,Label uncertain,Label postStart,Label nullValue,Label complete){
        boolean dynamic=selected!=null&&selected.dynamic();
        boolean ordinaryScoped=selected!=null&&!dynamic&&selected.capturedOrdinary()!=null;
        boolean ordinaryBorrow=ordinaryScoped&&plan.parameter().passMode().equals("BORROW");
        if(selected!=null){
            nonzero(b,selected.active(),denied);equal(b,actual.originalSource(),selected.descriptor(),denied);
            equal(b,actual.originalType(),env.index(b,selected.type()),denied);nonzero(b,actual.sourceReceipt(),uncertain);
            if(selected.capturedReceipt()!=null)equal(b,actual.sourceReceipt(),selected.capturedReceipt(),denied);
        }
        R8NativeManagedLowering.ValueShape sourceShape=null;DynamicReturnSource grant=actual.dynamicSource();
        OrdinaryReturnSource ordinaryGrant=actual.ordinarySource();
        if(ordinaryScoped){
            Objects.requireNonNull(ordinaryGrant,"Actual retained ordinary SOURCE_LIFETIME proof required");var saved=selected.capturedOrdinary();
            equal(b,ordinaryGrant.callerSource(),saved.originalSource(),denied);equal(b,ordinaryGrant.sourceType(),env.index(b,selected.type()),denied);
            equal(b,ordinaryGrant.enteredLease(),saved.lease(),denied);equal(b,ordinaryGrant.originalReceipt(),saved.originalReceipt(),denied);
            nonzero(b,ordinaryGrant.destinationEvidence(),uncertain);var borrow=plan.parameter().borrowPolicy();
            if(ordinaryBorrow&&R8TypedCore.text(borrow,"escape").equals("DECLARED_DESTINATION")){
                var profile=R8TypedCore.option(borrow.field("destination_policy_ref"));if(profile==null)throw invalid("Exact ordinary declared destination profile required");
                R8NativeSharedTransport.exactProfile(b,directory,ordinaryGrant.destinationProfile(),R8TypedCore.record(profile),uncertain);
            }else constant(b,ordinaryGrant.destinationProfile(),0,denied);
            if(ordinaryBorrow&&R8TypedCore.text(borrow,"kind").equals("READ")||plan.parameter().passMode().equals("COPY"))constant(b,actual.rights(),1,denied);
        }else if(ordinaryGrant!=null){
            constant(b,ordinaryGrant.callerSource(),0,denied);constant(b,ordinaryGrant.enteredLease(),0,denied);constant(b,ordinaryGrant.originalReceipt(),0,denied);
            if(ordinaryGrant.nestedRead()!=null){constant(b,ordinaryGrant.nestedRead().readRootLease(),0,denied);constant(b,ordinaryGrant.nestedRead().group(),0,denied);}
        }
        if(dynamic){
            Objects.requireNonNull(grant,"Actual retained dynamic source path required");
            equal(b,grant.descriptor(),selected.descriptor(),denied);equal(b,grant.type(),env.index(b,selected.type()),denied);
            equal(b,grant.length(),selected.length(),denied);equal(b,grant.capacity(),selected.capacity(),denied);
            equal(b,grant.originalReceipt(),actual.sourceReceipt(),denied);
            var saved=Objects.requireNonNull(selected.capturedDynamic());
            equal(b,grant.wholeLoan(),saved.lease(),denied);equal(b,grant.survivingParent(),saved.parentLease(),denied);
            equal(b,grant.sourceOwnerScope(),saved.ownerScope(),denied);
            equal(b,frame.recipientScope(),selected.callerScope(),denied);equal(b,frame.recipientLifetime(),selected.callerLifetime(),denied);
            for(Reg proof:List.of(grant.wholeLoan(),grant.originalReceipt(),grant.sourceOwnerScope(),grant.destinationEvidence()))nonzero(b,proof,uncertain);
            var borrow=plan.parameter().borrowPolicy();
            if(R8TypedCore.text(borrow,"escape").equals("DECLARED_DESTINATION")){
                var profile=R8TypedCore.option(borrow.field("destination_policy_ref"));if(profile==null)throw invalid("Exact declared escape destination profile required");
                R8NativeSharedTransport.exactProfile(b,directory,grant.destinationProfile(),R8TypedCore.record(profile),uncertain);
            }else constant(b,grant.destinationProfile(),0,denied);
            if(R8TypedCore.text(borrow,"kind").equals("READ"))constant(b,actual.rights(),1,denied);
            sourceShape=new R8NativeManagedLowering.ValueShape(selected.type(),List.of(
                    new R8NativeManagedLowering.Piece(selected.descriptor(),0,64),new R8NativeManagedLowering.Piece(selected.length(),64,64),
                    new R8NativeManagedLowering.Piece(selected.capacity(),128,64)));
        }else if(grant!=null){
            // Mixed aggregate source plans carry one actual selected proof: inactive dynamic material cannot authorize an ordinary leaf.
            constant(b,grant.descriptor(),0,denied);constant(b,grant.wholeLoan(),0,denied);constant(b,grant.originalReceipt(),0,denied);if(grant.nestedRead()!=null){constant(b,grant.nestedRead().readRootLease(),0,denied);constant(b,grant.nestedRead().group(),0,denied);}
        }
        Reference registered=registeredReturnSource(b,env,frame,plan,actual,directory,denied,uncertain);
        if(dynamic){
            Label present=b.label("return-borrow-dynamic-nonnull");b.branchZero(eq(b,original,b.literal(0)),present);
            equal(b,actual.sourceLifetime(),selected.capturedDynamic().sourceLifetime(),denied);
            if(grant.nestedRead()!=null){constant(b,grant.nestedRead().readRootLease(),0,denied);constant(b,grant.nestedRead().group(),0,denied);}b.jump(nullValue);b.mark(present);
        }else if(ordinaryGrant!=null&&ordinaryGrant.nestedRead()!=null){Label present=b.label("ordinary-return-nested-nonnull");b.branchZero(eq(b,original,b.literal(0)),present);constant(b,ordinaryGrant.nestedRead().readRootLease(),0,denied);constant(b,ordinaryGrant.nestedRead().group(),0,denied);b.jump(nullValue);b.mark(present);}
        else b.branchZero(original,nullValue);
        Reference returned=reference(b,directory,original,env.index(b,plan.original().type()),denied,uncertain);
        Runtime rt=reserved.runtime();
        if(dynamic){
            nonzero(b,returned.leaseId(),denied);equal(b,returned.life(),actual.sourceLifetime(),denied);
            if(plan.readRegistry()!=null){
                var frameEnv=env.withDynamicReadFrame(plan.readRegistry());
                var origin=R8NativeDynamicReadLoans.originLocked(b,frameEnv,directory,plan.readRegistry(),returned,uncertain);
                Label direct=b.label("return-borrow-direct-array-element");b.branchZero(origin.present(),direct);
                if(grant.nestedRead()==null)b.jump(denied);
                else{
                    verifyNestedReadReturn(b,env,plan,selected,origin,grant.nestedRead(),actual,returned,denied,uncertain);
                    var array=R8NativeDynamicLowering.view(b,sourceShape,env,directory,uncertain);constant(b,array.borrowed(),1,denied);equal(b,array.ownerBinding(),grant.wholeLoan(),denied);
                    equal(b,array.allocationId(),selected.capturedDynamic().allocation(),denied);equal(b,array.generation(),selected.capturedDynamic().generation(),denied);
                    Reg ownerActor=field(b,array.allocation(),"AllocationHeader","owner_actor_id");
                    equal(b,field(b,array.allocation(),"AllocationHeader","scope_id"),grant.sourceOwnerScope(),denied);
                    equal(b,field(b,array.allocation(),"AllocationHeader","lifetime_id"),selected.capturedDynamic().sourceLifetime(),denied);
                    var nested=R8NativeArenaAllocator.prepareNestedReadReturnLocked(b,rt,directory,original,env.index(b,plan.original().type()),frame.recipientScope(),actual.rights(),origin,grant.nestedRead(),
                            ownerActor,grant.sourceOwnerScope(),reserved.identities(),denied,denied,uncertain);
                    b.move(nestedRoot,origin.rootLease());b.move(nestedGroup,origin.group());
                    publishReturnBorrow(b,frame,reserved,plan,returned,nested,descriptor,lease,allocation,published,nestedRoot,nestedGroup,startEvidence,denied,postStart,complete);
                }
                b.mark(direct);
            }
            if(grant.nestedRead()!=null){constant(b,grant.nestedRead().readRootLease(),0,denied);constant(b,grant.nestedRead().group(),0,denied);}
            equal(b,actual.sourceLifetime(),selected.capturedDynamic().sourceLifetime(),denied);
            equal(b,returned.allocationId(),selected.capturedDynamic().allocation(),denied);equal(b,returned.generation(),selected.capturedDynamic().generation(),denied);
            var leased=R8NativeArenaAllocator.prepareDynamicElementReturnLocked(b,rt,directory,env,sourceShape,grant.originalReceipt(),
                    original,env.index(b,plan.original().type()),frame.recipientScope(),actual.rights(),grant.wholeLoan(),grant.survivingParent(),
                    grant.sourceOwnerScope(),grant.chainEvidence(),reserved.identities(),denied,denied,uncertain);
            publishReturnBorrow(b,frame,reserved,plan,returned,leased,descriptor,lease,allocation,published,nestedRoot,nestedGroup,startEvidence,denied,postStart,complete);
        }else{
            Reference declared=registered==null?reference(b,directory,actual.originalSource(),actual.originalType(),denied,uncertain):registered;
            if(plan.readRegistry()!=null){
                var frameEnv=env.withDynamicReadFrame(plan.readRegistry());var origin=R8NativeDynamicReadLoans.originLocked(b,frameEnv,directory,plan.readRegistry(),returned,uncertain);
                Label direct=b.label("ordinary-return-direct-source");b.branchZero(origin.present(),direct);
                if(!ordinaryBorrow||ordinaryGrant==null||ordinaryGrant.nestedRead()==null)b.jump(denied);
                else{
                    var saved=selected.capturedOrdinary();verifyNestedReadReturn(b,env,plan,selected,origin,ordinaryGrant.nestedRead(),actual,returned,denied,uncertain);
                    equal(b,declared.allocationId(),saved.allocation(),denied);equal(b,declared.generation(),saved.generation(),denied);
                    R8NativeArenaAllocator.verifyOrdinaryReturnSourceLocked(b,rt,directory,selected.descriptor(),ordinaryGrant.sourceType(),ordinaryGrant.callerSource(),saved.lease(),ordinaryGrant.survivingParent(),ordinaryGrant.sourceOwnerScope(),frame.recipientScope(),declared.life(),actual.rights(),false,denied,uncertain);
                    Reg ownerActor=field(b,declared.allocation(),"AllocationHeader","owner_actor_id");
                    var nested=R8NativeArenaAllocator.prepareNestedReadReturnLocked(b,rt,directory,original,env.index(b,plan.original().type()),frame.recipientScope(),actual.rights(),origin,ordinaryGrant.nestedRead(),ownerActor,ordinaryGrant.sourceOwnerScope(),reserved.identities(),denied,denied,uncertain);
                    b.move(nestedRoot,origin.rootLease());b.move(nestedGroup,origin.group());publishReturnBorrow(b,frame,reserved,plan,returned,nested,descriptor,lease,allocation,published,nestedRoot,nestedGroup,startEvidence,denied,postStart,complete);
                }
                b.mark(direct);
            }
            if(ordinaryGrant!=null&&ordinaryGrant.nestedRead()!=null){constant(b,ordinaryGrant.nestedRead().readRootLease(),0,denied);constant(b,ordinaryGrant.nestedRead().group(),0,denied);}
            verifyReturnSource(b,env,directory,actual,declared,returned,denied,uncertain);
            if(ordinaryScoped){
                var saved=selected.capturedOrdinary();nonzero(b,saved.present(),denied);if(ordinaryBorrow)nonzero(b,saved.lease(),denied);
                equal(b,returned.allocationId(),saved.allocation(),denied);equal(b,returned.generation(),saved.generation(),denied);
                R8NativeArenaAllocator.verifyOrdinaryReturnSourceLocked(b,rt,directory,selected.descriptor(),ordinaryGrant.sourceType(),ordinaryGrant.callerSource(),saved.lease(),
                        ordinaryGrant.survivingParent(),ordinaryGrant.sourceOwnerScope(),frame.recipientScope(),actual.sourceLifetime(),actual.rights(),plan.parameter().passMode().equals("MOVE"),denied,uncertain);
                Label direct=b.label("ordinary-return-original-source-loan"),unleasedSource=b.label("ordinary-return-unleased-source");b.branchZero(saved.lease(),unleasedSource);
                b.branchZero(not(b,eq(b,returned.leaseId(),saved.lease())),direct);
                nonzero(b,ordinaryGrant.chainEvidence(),uncertain);
                var nested=R8NativeArenaAllocator.prepareOrdinaryDescendantReturnLocked(b,rt,directory,original,env.index(b,plan.original().type()),selected.descriptor(),
                        ordinaryGrant.sourceType(),saved.lease(),ordinaryGrant.survivingParent(),frame.recipientScope(),actual.rights(),reserved.identities(),denied,denied,uncertain);
                publishReturnBorrow(b,frame,reserved,plan,returned,nested,descriptor,lease,allocation,published,nestedRoot,nestedGroup,startEvidence,denied,postStart,complete);
                b.mark(unleasedSource);constant(b,returned.leaseId(),0,denied);
                b.mark(direct);
            }
            Label unleased=b.label("return-borrow-unleased");b.branchZero(returned.leaseId(),unleased);
            var leased=R8NativeArenaAllocator.prepareReturnBorrowLocked(b,rt,directory,original,env.index(b,plan.original().type()),frame.recipientScope(),actual.rights(),true,reserved.identities(),denied,denied,uncertain);
            publishReturnBorrow(b,frame,reserved,plan,returned,leased,descriptor,lease,allocation,published,nestedRoot,nestedGroup,startEvidence,denied,postStart,complete);
            b.mark(unleased);if(!plan.original().type().field("ownership").equals("NONOWNING"))b.jump(denied);
            var view=R8NativeArenaAllocator.prepareReturnBorrowLocked(b,rt,directory,original,env.index(b,plan.original().type()),frame.recipientScope(),actual.rights(),false,reserved.identities(),denied,denied,uncertain);
            publishReturnBorrow(b,frame,reserved,plan,returned,view,descriptor,lease,allocation,published,nestedRoot,nestedGroup,startEvidence,denied,postStart,complete);
        }
    }
    private static void verifyNestedReadReturn(R8WordBuilder b,Environment env,ReturnPlan plan,ParameterSource selected,R8NativeDynamicReadLoans.Origin origin,
                                               NestedReadReturnSource proof,ReturnGrant actual,Reference returned,Label denied,Label invalid){
        int ordinal=plan.function().signature().parameters().indexOf(plan.parameter());
        List<Reg> identity=List.of(origin.arrayLease(),origin.ticket(),origin.frameReceipt(),origin.captureEvidence(),origin.parameter(),origin.piece(),origin.originalReceipt());
        List<Reg> expected;
        if(selected.dynamic()){
            var dynamic=Objects.requireNonNull(plan.dynamicEntry(),"Actual captured dynamic entry required");var saved=selected.capturedDynamic();constant(b,origin.sourceKind(),0,denied);
            expected=List.of(saved.lease(),dynamic.ticket(),dynamic.frameReceipt(),dynamic.captureEvidence(),b.literal(ordinal),b.literal(selected.pieceOrdinal()),saved.originalReceipt());
        }else{
            var ordinary=Objects.requireNonNull(plan.ordinaryEntry(),"Actual captured ordinary entry required");var saved=Objects.requireNonNull(selected.capturedOrdinary());constant(b,origin.sourceKind(),1,denied);
            expected=List.of(saved.lease(),ordinary.ticket(),ordinary.frameReceipt(),ordinary.captureEvidence(),b.literal(ordinal),b.literal(selected.pieceOrdinal()),saved.originalReceipt());
        }
        for(int i=0;i<identity.size();i++)equal(b,identity.get(i),expected.get(i),denied);
        List<Reg> supplied=List.of(proof.readRootLease(),proof.group(),proof.readEvent(),proof.readObservation(),proof.originalDescriptor(),proof.originalType(),proof.referentAllocation(),proof.generation(),
                proof.originalParent(),proof.lower(),proof.upper(),proof.lifetimeEvidence(),proof.sourcePolicyEvidence(),proof.leaseEvidence());
        List<Reg> retained=List.of(origin.rootLease(),origin.group(),origin.readEvent(),origin.readObservation(),origin.originalDescriptor(),origin.originalType(),origin.referentAllocation(),origin.referentGeneration(),
                origin.originalParent(),origin.lower(),origin.upper(),origin.lifetimeEvidence(),origin.sourcePolicyEvidence(),origin.leaseEvidence());
        for(int i=0;i<supplied.size();i++)equal(b,supplied.get(i),retained.get(i),denied);
        equal(b,returned.allocationId(),origin.referentAllocation(),denied);equal(b,returned.generation(),origin.referentGeneration(),denied);
        atMost(b,origin.lower(),returned.lower(),denied);atMost(b,returned.upper(),origin.upper(),denied);constant(b,actual.rights(),1,denied);
        equal(b,proof.referentLifetime(),returned.life(),denied);equal(b,actual.sourceLifetime(),proof.referentLifetime(),denied);
        nonzero(b,proof.destinationEvidence(),invalid);nonzero(b,proof.chainEvidence(),invalid);
        Reg matching=b.literal(0);
        for(var type:env.graph().types().values())if(R8NativeDynamicOrdinaryRead.ordinary(type)&&env.nativeTypeIndices().containsKey(type.id()))
            b.move(matching,binary(b,"OR",matching,eq(b,proof.originalType(),env.index(b,type))));
        nonzero(b,matching,denied);
    }
    private static void publishReturnBorrow(R8WordBuilder b,Frame frame,ReturnReservation reserved,ReturnPlan plan,Reference returned,
                                            R8NativeArenaAllocator.ReturnBorrowPrepared prepared,Reg descriptor,Reg lease,Reg allocation,Reg published,Reg nestedRoot,Reg nestedGroup,Reg startEvidence,
                                            Label denied,Label postStart,Label complete){
        b.move(descriptor,prepared.descriptorId());b.move(lease,returned.leaseId());b.move(allocation,returned.allocationId());
        returnStart(b,frame,reserved,plan,descriptor,lease,nestedRoot,nestedGroup,startEvidence,denied,postStart);
        R8NativeArenaAllocator.commitReturnBorrowLocked(b,prepared,postStart);b.literal(published,1);b.jump(complete);
    }
    private static void returnStart(R8WordBuilder b,Frame frame,ReturnReservation reserved,ReturnPlan plan,Reg descriptor,Reg lease,Reg nestedRoot,Reg nestedGroup,Reg evidence,Label denied,Label unknown){
        Start actual=Objects.requireNonNull(reserved.authority().startLocked(b,frame,reserved,plan,descriptor,lease,nestedRoot,nestedGroup,unknown));b.move(evidence,actual.evidence());
        Label started=b.label("return-borrow-started");b.branchZero(actual.status(),started);constant(b,actual.status(),1,unknown);nonzero(b,evidence,unknown);b.jump(denied);b.mark(started);nonzero(b,evidence,unknown);
        if(reserved.callReceipt()!=null){Reg directory=directory(b,reserved.runtime().context(),unknown);reserved.callReceipt().observe(b,directory,directoryLock(b,directory),true,evidence,unknown);}
    }

    record CopyReturnLeaf(int pieceOrdinal,List<R8LegalIR.PathStep> path,Type type,Reg source,Reg active){
        CopyReturnLeaf{path=List.copyOf(path);}
    }
    record CopyReturnPlan(R8TypedCore.Function function,Slot original,Slot snapshot,List<CopyReturnLeaf> leaves,boolean moving,boolean escapingException,Reg origin){
        CopyReturnPlan{leaves=List.copyOf(leaves);}
    }
    static boolean needsCopyReturn(Slot source){
        return source.type().copyable()&&source.pieces().stream().anyMatch(p->ordinary(p.type())&&p.type().copyable()&&p.type().field("ownership").equals("NONOWNING"));
    }
    static boolean needsMoveReturn(Slot source){return source.type().movable()&&source.pieces().stream().anyMatch(p->movingView(p.type()));}
    static CopyReturnPlan planCopyReturn(R8WordBuilder b,Environment env,R8TypedCore.Function function,Slot original,Label invalid){return planScopedReturn(b,env,function,original,false,false,b.literal(0),invalid);}
    static CopyReturnPlan planMoveReturn(R8WordBuilder b,Environment env,R8TypedCore.Function function,Slot original,Label invalid){return planScopedReturn(b,env,function,original,true,false,b.literal(0),invalid);}
    static CopyReturnPlan planMoveException(R8WordBuilder b,Environment env,R8TypedCore.Function function,Slot original,Reg origin,Label invalid){
        nonzero(b,origin,invalid);Reg saved=b.fresh();b.move(saved,origin);return planScopedReturn(b,env,function,original,true,true,saved,invalid);
    }
    static CopyReturnPlan planSyncResult(R8WordBuilder b,Environment env,R8TypedCore.Function function,Slot original,Label unknown){
        if(env.graph().functions().get(function.id())!=function||!original.type().equals(function.signature().resultType())||
                ordinary(original.type())||original.type().kind()!=TypeKind.REFERENCE)throw invalid("Exact synchronized single-reference result required");
        var policy=R8TypedCore.record(R8TypedCore.record(function.syntax().field("attributes")).field("result_policy"));
        if(!R8TypedCore.text(policy,"kind").equals("RETURN_SYNC_REFERENCE"))throw invalid("Actual synchronized return policy differs");
        var frozen=new Slot(original.id(),original.type(),original.pieces(),R8NativeValueLowering.snapshotActive(b,env.graph(),original,unknown));
        return new CopyReturnPlan(function,original,frozen,List.of(),false,false,b.literal(0));
    }
    private static CopyReturnPlan planScopedReturn(R8WordBuilder b,Environment env,R8TypedCore.Function function,Slot original,boolean moving,boolean exceptional,Reg origin,Label invalid){
        if(env.graph().functions().get(function.id())!=function||!(moving?original.type().movable():original.type().copyable()))throw invalid("Exact scoped transferable result payload required");
        if(exceptional){
            var unwind=R8TypedCore.record(function.signature().syntax().field("unwind_policy"));
            if(!moving||!R8TypedCore.set(unwind,"escaping_exception_types").contains(original.type().id())||env.graph().type(original.type().id())!=original.type())
                throw invalid("Exact declared escaping typed exception payload required");
        }else{
            if(!original.type().equals(function.signature().resultType()))throw invalid("Exact scoped return result TypeId required");
            var policy=R8TypedCore.record(R8TypedCore.record(function.syntax().field("attributes")).field("result_policy"));
            if(!R8TypedCore.text(policy,"kind").equals(moving?"MOVE":"COPY"))throw invalid("Exact declared scoped result transfer required");
        }
        Slot snapshot=new Slot(original.id(),original.type(),original.pieces(),R8NativeValueLowering.snapshotActive(b,env.graph(),original,invalid));
        List<CopyReturnLeaf> leaves=new ArrayList<>();
        for(int i=0;i<original.pieces().size();i++){
            var piece=original.pieces().get(i);if(moving?!movingView(piece.type()):!ordinary(piece.type())||!piece.type().copyable()||!piece.type().field("ownership").equals("NONOWNING"))continue;
            if(piece.bitWidth()!=64)throw invalid("Exact ordinary nonowner descriptor word required");
            leaves.add(new CopyReturnLeaf(i,piece.path(),piece.type(),snapshot.registers().get(i),
                    R8NativeSharedBoundary.activePath(b,env.graph(),snapshot,piece.path(),piece.type())));
        }
        return new CopyReturnPlan(function,original,snapshot,leaves,moving,exceptional,origin);
    }
    record CopyReturnReservation(Runtime runtime,Reg ticket,Reg atomicGate,Reg reservationEvidence,IdentityRange identities,CopyReturnAuthority authority,R8NativeActorMetadataPrefix.Material metadataPrefix){
        CopyReturnReservation(Runtime runtime,Reg ticket,Reg atomicGate,Reg reservationEvidence,IdentityRange identities,CopyReturnAuthority authority){
            this(runtime,ticket,atomicGate,reservationEvidence,identities,authority,null);
        }
    }
    /** Actual surviving original lifetime and actual recipient view/ancestor authority for one active COPY result path. */
    record CopyReturnGrant(Reg ticket,Reg pieceOrdinal,Reg source,Reg type,Reg allocation,Reg generation,Reg lower,Reg upper,Reg rights,
                           Reg sourceScope,Reg sourceLease,Reg sourceLifetime,Reg recipientScope,Reg recipientLifetime,Reg recipientLease,
                           Reg boundary,Reg authority,Reg reservation,Reg lifetimeEvidence,Reg payloadType,Reg exceptionOrigin,R8NativeArenaAllocator.OrdinaryGroupClaim group,GroupBinding groupBinding){}
    record CopyReturnReceipt(CopyReturnLeaf leaf,Reg descriptor,Reg recipientLease,Reg allocation,Reg generation,Reg rights,Reg active,Reg present,R8NativeFixedBorrowGroup.Receipt group){}
    record CopyReturnResult(Reg status,Reg observation,Slot value,List<CopyReturnReceipt> copies,R8NativeFunctionTransport.OwnerFrameResult ownerReceipt,
                            R8NativeSharedBoundary.FrameResults sharedReceipt,R8NativeFunctionTransport.CarrierFrameResult carrierReceipt){
        CopyReturnResult{copies=List.copyOf(copies);}
        CopyReturnResult(Reg status,Reg observation,Slot value,List<CopyReturnReceipt> copies,R8NativeFunctionTransport.OwnerFrameResult ownerReceipt){
            this(status,observation,value,copies,ownerReceipt,null,null);
        }
    }
    interface CopyReturnAuthority {
        CopyReturnGrant grantLocked(R8WordBuilder b,Frame frame,CopyReturnReservation reserved,CopyReturnPlan plan,CopyReturnLeaf leaf,
                                    Label unavailable,Label denied,Label unknown);
        Start startLocked(R8WordBuilder b,Frame frame,CopyReturnReservation reserved,CopyReturnPlan plan,Reg activeCount,Label unknown);
        Start startAllReturnLocked(R8WordBuilder b,Frame frame,CopyReturnReservation reserved,CopyReturnPlan plan,List<CopyReturnReceipt> copies,
                                   R8NativeScopedForestShares.Pending owners,R8NativePrivateArgumentBoundary.Held material,Reg activeCount,Label unknown);
        Reg refusedAll(R8WordBuilder b,Frame frame,CopyReturnReservation reserved,R8NativePrivateArgumentBoundary.Material material,Reg startObservation);
        Reg unresolvedAll(R8WordBuilder b,Frame frame,CopyReturnReservation reserved,CopyReturnPlan plan,List<CopyReturnReceipt> copies,R8NativePrivateArgumentBoundary.Material material,Reg startObservation);
        PreparedReceipt prepareReceiptLocked(R8WordBuilder b,Frame frame,CopyReturnReservation reserved,CopyReturnPlan plan,
                                             List<CopyReturnReceipt> copies,Reg start,Label unknown);
        PreparedReceipt prepareAllReceiptLocked(R8WordBuilder b,Frame frame,CopyReturnReservation reserved,CopyReturnPlan plan,List<CopyReturnReceipt> copies,
                                                R8NativePrivateMixedOwner.Published owners,R8NativePrivateArgumentBoundary.Published material,Reg start,Label unknown);
        void commitReceiptLocked(R8WordBuilder b,PreparedReceipt receipt);
        Reg refused(R8WordBuilder b,Frame frame,CopyReturnReservation reserved,Reg knownStartObservation);
        Reg unresolved(R8WordBuilder b,Frame frame,CopyReturnReservation reserved,CopyReturnPlan plan,List<CopyReturnReceipt> copies,Reg startObservation);
    }
    private record CopyReturnStaged(CopyReturnReceipt receipt,Reg live,Reg recipientLease,R8NativeFixedBorrowGroup.Path group,CopyReturnGrant grant,R8NativeOwnerForest.TopAliasResult top){}
    private static void verifyCopyReturnGrant(R8WordBuilder b,Environment env,Frame frame,CopyReturnReservation reserved,
                                               CopyReturnPlan plan,CopyReturnLeaf leaf,CopyReturnGrant grant,R8NativeArenaAllocator.CopyReturnCandidate actual,Label denied,Label invalid){
        var ref=actual.source();
        List<Reg> supplied=List.of(grant.ticket(),grant.pieceOrdinal(),grant.source(),grant.type(),grant.allocation(),grant.generation(),
                grant.lower(),grant.upper(),grant.rights(),grant.sourceScope(),grant.sourceLease(),grant.sourceLifetime(),grant.recipientScope(),
                grant.recipientLifetime(),grant.recipientLease(),grant.boundary(),grant.authority(),grant.reservation(),grant.payloadType(),grant.exceptionOrigin());
        List<Reg> expected=List.of(frame.ticket(),b.literal(leaf.pieceOrdinal()),leaf.source(),env.index(b,leaf.type()),ref.allocationId(),ref.generation(),
                ref.lower(),ref.upper(),ref.rights(),env.scope(),ref.leaseId(),ref.life(),frame.recipientScope(),frame.recipientLifetime(),
                actual.recipientLease(),frame.boundaryIdentity(),frame.authorityEvidence(),reserved.reservationEvidence(),env.index(b,plan.original().type()),plan.origin());
        for(int i=0;i<supplied.size();i++)equal(b,supplied.get(i),expected.get(i),denied);nonzero(b,grant.lifetimeEvidence(),invalid);
    }
    private static void holdCopiedViews(R8WordBuilder b,Reg directory,List<CopyReturnReceipt> copies,Label unknown){
        for(CopyReturnReceipt receipt:copies){
            Label skip=b.label("copy-return-not-published");b.branchZero(receipt.descriptor(),skip);
            Reg allocation=lookup(b,table(b,directory,"AllocationHeader",unknown),receipt.allocation(),unknown);
            Reg descriptor=lookup(b,table(b,directory,"DescriptorHeader",unknown),receipt.descriptor(),unknown);
            setField(b,descriptor,"DescriptorHeader","state",b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","UNKNOWN")));
            setField(b,allocation,"AllocationHeader","state",b.literal(R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","UNKNOWN")));
            b.mark(skip);
        }
    }
    /** Preserve all active nonowner source carriers; only actual recipient views replace the copied result's private words. */
    static CopyReturnResult emitCopyReturn(R8WordBuilder b,Environment env,Frame frame,CopyReturnReservation reserved,CopyReturnPlan plan,
                                            Slot preparedValue,Label invalid){
        if(plan.moving())throw invalid("Actual COPY return plan required");return emitScopedReturn(b,env,frame,reserved,plan,preparedValue,null,null,invalid);
    }
    static CopyReturnResult emitMoveReturn(R8WordBuilder b,Environment env,Frame frame,CopyReturnReservation reserved,CopyReturnPlan plan,
                                            Slot preparedValue,Label invalid){
        return emitMoveReturn(b,env,frame,reserved,plan,preparedValue,null,invalid);
    }
    static CopyReturnResult emitMoveReturn(R8WordBuilder b,Environment env,Frame frame,CopyReturnReservation reserved,CopyReturnPlan plan,Slot preparedValue,R8NativePrivateMixedOwner.Material mixed,Label invalid){
        if(!plan.moving())throw invalid("Actual nonowner MOVE return plan required");return emitScopedReturn(b,env,frame,reserved,plan,preparedValue,mixed,null,invalid);
    }
    private static R8NativeActorMetadataPrefix.State returnPrefix(R8WordBuilder b,Environment env,Runtime rt,Reg directory,Frame frame,CopyReturnReservation reserved,
                                                                  CopyReturnPlan plan,R8NativePrivateMixedOwner.Staged owner,R8NativeFixedBorrowGroup.Prepared group,
                                                                  R8NativeFixedBorrowGroup.Range range,List<CopyReturnStaged> staged,R8NativeActorMetadataPrefix.Snapshot prior,Label grow,Label unknown){
        var scoped=owner==null?null:owner.scoped();var material=reserved.metadataPrefix();
        for(var item:staged)if(item.grant().group()!=null){
            Label inactive=b.label("private-return-prefix-group-scratch-inactive");b.branchZero(item.receipt().group().group(),inactive);
            R8NativeActorMetadataPrefix.excludeScratch(b,material,item.grant().group().freeScratch(),unknown);b.mark(inactive);
        }
        var state=R8NativeScopedMetadataPrefix.begin(b,rt,directory,material,scoped,prior,grow,unknown);
        R8NativeScopedMetadataPrefix.groups(b,env,rt,directory,state,scoped,grow,unknown);
        if(group!=null)R8NativeScopedMetadataPrefix.fixedGroups(b,env,rt,directory,state,group.paths(),grow,unknown);
        Reg cursor=b.fresh();b.move(cursor,range.shadow().cursor());var identities=new IdentityRange(cursor,range.shadow().end());
        Runtime recipient=new Runtime(rt.context(),rt.arenaDirectory(),rt.actor(),frame.recipientScope());
        for(var item:staged){
            Label skip=b.label("private-return-prefix-independent-inactive");b.branchZero(item.live(),skip);b.branchZero(not(b,R8NativeFixedBorrowGroup.selected(b,item.receipt().group())),skip);
            var leaf=item.receipt().leaf();Reg type=env.index(b,leaf.type());
            var actual=R8NativeArenaAllocator.preflightCopyReturnLocked(b,rt,directory,leaf.source(),type,frame.recipientScope(),item.recipientLease(),grow,unknown);
            equal(b,actual.source().rights(),item.receipt().rights(),unknown);
            if(prior!=null){var observed=Objects.requireNonNull(reserved.authority().grantLocked(b,frame,reserved,plan,leaf,unknown,unknown,unknown));verifyCopyReturnGrant(b,env,frame,reserved,plan,leaf,observed,actual,unknown,unknown);}
            R8NativeActorMetadataPrefix.previewCopiedView(b,state,recipient,directory,leaf.source(),type,rt.actor(),frame.recipientScope(),actual.recipientLease(),identities,grow,unknown);b.mark(skip);
        }
        return state;
    }
    static CopyReturnResult emitScopedReturn(R8WordBuilder b,Environment env,Frame frame,CopyReturnReservation reserved,CopyReturnPlan plan,
                                            Slot preparedValue,R8NativePrivateMixedOwner.Material mixed,R8NativePrivateArgumentBoundary.Material all,Label invalid){
        return emitScopedReturn(b,env,frame,reserved,plan,preparedValue,mixed,all,null,invalid);
    }
    static CopyReturnResult emitScopedReturn(R8WordBuilder b,Environment env,Frame frame,CopyReturnReservation reserved,CopyReturnPlan plan,
                                            Slot preparedValue,R8NativePrivateMixedOwner.Material mixed,R8NativePrivateArgumentBoundary.Material all,ArgumentReceipt callReceipt,Label invalid){
        Runtime rt=reserved.runtime();CopyReturnAuthority authority=Objects.requireNonNull(reserved.authority());
        if(!rt.context().equals(env.context())||!rt.actor().equals(env.actor())||!rt.scope().equals(env.scope())||
                !preparedValue.type().equals(plan.original().type())||!preparedValue.pieces().equals(plan.original().pieces()))throw invalid("Actual ordinary COPY return context/shape differs");
        Slot snapshot=new Slot(preparedValue.id(),preparedValue.type(),preparedValue.pieces(),R8NativeValueLowering.snapshotActive(b,env.graph(),preparedValue,invalid));
        List<Reg> values=new ArrayList<>(preparedValue.registers());List<CopyReturnReceipt> copies=new ArrayList<>();List<CopyReturnStaged> staged=new ArrayList<>();
        Reg count=b.fresh(),status=b.fresh(),observation=b.fresh(),startEvidence=b.fresh();for(Reg r:List.of(count,status,observation,startEvidence))b.literal(r,0);
        for(CopyReturnLeaf leaf:plan.leaves()){
            equal(b,R8NativeSharedBoundary.activePath(b,env.graph(),snapshot,leaf.path(),leaf.type()),leaf.active(),invalid);
            equal(b,snapshot.registers().get(leaf.pieceOrdinal()),leaf.source(),invalid);
            Reg descriptor=b.fresh(),lease=b.fresh(),allocation=b.fresh(),generation=b.fresh(),rights=b.fresh();
            for(Reg r:List.of(descriptor,lease,allocation,generation,rights))b.literal(r,0);
            values.set(leaf.pieceOrdinal(),descriptor);
            copies.add(new CopyReturnReceipt(leaf,descriptor,lease,allocation,generation,rights,leaf.active(),and(b,leaf.active(),not(b,eq(b,leaf.source(),b.literal(0)))),R8NativeFixedBorrowGroup.empty(b)));
        }
        Slot result=new Slot(preparedValue.id(),preparedValue.type(),preparedValue.pieces(),values);
        Reg directory=directory(b,rt.context(),invalid),gate=directoryLock(b,directory),atomic=reserved.atomicGate();pointer(b,atomic,4,invalid);constant(b,eq(b,gate,atomic),0,invalid);
        Label denied=b.label("copy-return-not-started"),uncertain=b.label("copy-return-preflight-unresolved"),postStart=b.label("copy-return-started-unresolved"),
                unlockUnknown=b.label("copy-return-unlock-unresolved"),held=b.label("copy-return-held"),done=b.label("copy-return-result");
        Label earlyRefused=b.label("private-return-reservation-refused");
        var extraReservation=R8NativePrivateArgumentBoundary.reserve(b,env,frame,all,List.of(preparedValue),earlyRefused,held);
        Reg monitor=R8NativePrivateArgumentBoundary.monitor(extraReservation);
        if(monitor!=null){pointer(b,monitor,4,held);constant(b,eq(b,monitor,gate),0,held);Label same=b.label("private-return-monitor-acquire-alias");b.branchZero(not(b,eq(b,monitor,atomic)),same);acquire(b,monitor);b.mark(same);}
        acquire(b,atomic);acquire(b,gate);
        verifyFrame(b,env,frame,new Reservation(rt,reserved.ticket(),atomic,reserved.reservationEvidence(),reserved.identities(),null),directory,true,plan.escapingException(),denied,uncertain);
        if(plan.escapingException())nonzero(b,plan.origin(),uncertain);else constant(b,plan.origin(),0,uncertain);
        var groupRange=R8NativeFixedBorrowGroup.reserve(b,reserved.identities());List<R8NativePrivateMixedOwner.Top> tops=new ArrayList<>();
        if(mixed!=null)for(var receipt:copies){var leaf=receipt.leaf();if(R8NativeFixedBorrowGroup.dependent(leaf.type()))tops.add(new R8NativePrivateMixedOwner.Top(0,leaf.pieceOrdinal(),leaf.path(),plan.moving()?"MOVE":"COPY",leaf.type(),leaf.source(),receipt.present()));}
        var owner=mixed==null?null:R8NativePrivateMixedOwner.stage(b,env,rt,directory,atomic,frame,groupRange,mixed,tops,denied,uncertain);
        Reg totalPresent=b.fresh();b.literal(totalPresent,0);
        for(CopyReturnReceipt receipt:copies){
            CopyReturnLeaf leaf=receipt.leaf();Reg live=b.fresh(),parent=b.fresh();b.literal(live,0);b.literal(parent,0);
            Label skip=b.label("copy-return-inactive"),nullValue=b.label("copy-return-null");
            b.branchZero(leaf.active(),skip);b.branchZero(leaf.source(),nullValue);
            CopyReturnGrant grant=Objects.requireNonNull(authority.grantLocked(b,frame,reserved,plan,leaf,denied,denied,uncertain));
            Reg type=env.index(b,leaf.type());Reference source=reference(b,directory,leaf.source(),type,denied,uncertain);
            if(plan.moving()){
                if(env.frameLoans()!=null&&env.frameLoans().actual()!=null)for(var captured:env.frameLoans().actual().loans())if(captured.passMode().equals("BORROW")){
                    Label other=b.label("private-return-move-not-captured-borrow");b.branchZero(captured.hasLease(),other);
                    constant(b,R8NativeOrdinaryStorageView.ancestor(b,directory,source,captured.lease(),uncertain),0,denied);b.mark(other);
                }
                if(env.dynamicFrameLoans()!=null&&env.dynamicFrameLoans().actual()!=null)for(var captured:env.dynamicFrameLoans().actual().loans()){
                    Label other=b.label("private-return-move-not-captured-dynamic");b.branchZero(captured.lease(),other);
                    constant(b,R8NativeOrdinaryStorageView.ancestor(b,directory,source,captured.lease(),uncertain),0,denied);b.mark(other);
                }
                if(env.dynamicReadFrame()!=null&&env.dynamicReadFrame().actual()!=null){
                    var origin=R8NativeDynamicReadLoans.originLocked(b,env,directory,env.dynamicReadFrame().actual(),source,uncertain);
                    constant(b,origin.present(),0,denied);
                }
            }
            b.move(receipt.allocation(),source.allocationId());b.move(receipt.generation(),source.generation());b.move(totalPresent,checkedAdd(b,totalPresent,b.literal(1),uncertain));
            var top=R8NativePrivateMixedOwner.alias(owner,0,leaf.pieceOrdinal());if(top!=null){
                Label independent=b.label("private-return-owner-alias-independent");b.branchZero(top.moving(),independent);
                equal(b,source.leaseId(),b.literal(0),uncertain);equal(b,source.allocationId(),top.allocation(),uncertain);equal(b,source.generation(),top.generation(),uncertain);
                if(grant.group()!=null)constant(b,grant.group().group(),0,denied);
                verifyCopyReturnGrant(b,env,frame,reserved,plan,leaf,grant,new R8NativeArenaAllocator.CopyReturnCandidate(source,leaf.source(),type,env.actor(),frame.recipientScope(),b.literal(0)),denied,uncertain);
                b.move(receipt.rights(),source.rights());b.jump(skip);b.mark(independent);
            }
            if(owner!=null)constant(b,R8NativeOwnerForest.containsMovingAllocation(b,owner.scoped().grant(),owner.scoped().owners(),source.allocationId(),uncertain),0,denied);
            b.literal(live,1);
            var path=R8NativeFixedBorrowGroup.choose(b,groupRange,env,directory,leaf.type(),leaf.source(),live,receipt.allocation(),receipt.generation(),
                    source.leaseId(),env.actor(),frame.recipientScope(),receipt.descriptor(),receipt.group(),plan.moving(),false,grant.group(),denied,uncertain);
            Label independent=b.label("copy-return-independent"),selected=b.label("copy-return-selected");
            b.branchZero(receipt.group().group(),independent);
            var grouped=R8NativeFixedBorrowGroup.candidate(b,env,directory,path,denied,uncertain);
            equal(b,grant.recipientLease(),grouped.parent(),denied);b.move(parent,grouped.parent());b.move(receipt.recipientLease(),grouped.parent());b.jump(selected);
            b.mark(independent);
            var separate=R8NativeArenaAllocator.preflightCopyReturnLocked(b,rt,directory,leaf.source(),type,frame.recipientScope(),grant.recipientLease(),denied,uncertain);
            if(plan.moving()&&leaf.type().linear())R8NativeArenaAllocator.stageOrdinaryViewMoveLocked(b,rt,directory,separate.source(),leaf.source(),b.literal(0),denied,uncertain);
            b.move(parent,separate.recipientLease());b.mark(selected);
            var actual=new R8NativeArenaAllocator.CopyReturnCandidate(source,leaf.source(),type,env.actor(),frame.recipientScope(),parent);
            verifyCopyReturnGrant(b,env,frame,reserved,plan,leaf,grant,actual,denied,uncertain);
            b.move(receipt.rights(),actual.source().rights());b.literal(live,1);b.move(count,checkedAdd(b,count,b.literal(1),uncertain));b.jump(skip);
            b.mark(nullValue);if(!R8TypedCore.bool(leaf.type().definition(),"nullable"))b.jump(denied);b.mark(skip);
            staged.add(new CopyReturnStaged(receipt,live,parent,path,grant,top));
        }
        R8NativeFixedBorrowGroup.Prepared group=null;
        if(R8NativePrivateMixedOwner.combined(owner)){
            List<R8NativeNestedBorrowGroup.FixedSource> fixed=new ArrayList<>();
            for(var item:staged)fixed.add(fixedSource(b,item.group(),0,item.receipt().leaf().pieceOrdinal(),item.grant().groupBinding(),item.grant().authority(),item.grant().reservation(),frame));
            R8NativePrivateMixedOwner.complete(b,owner,groupRange,fixed,denied,uncertain);
        }else group=R8NativeFixedBorrowGroup.stage(b,rt,env,directory,groupRange,staged.stream().map(CopyReturnStaged::group).toList(),denied,uncertain);
        if(plan.moving())for(int i=0;i<copies.size();i++)for(int j=0;j<i;j++){
            var a=copies.get(i);var c=copies.get(j);Label skip=b.label("move-return-inactive-pair");b.branchZero(a.present(),skip);b.branchZero(c.present(),skip);
            if(a.leaf().type().linear()||c.leaf().type().linear())constant(b,eq(b,a.leaf().source(),c.leaf().source()),0,denied);b.mark(skip);
        }
        var additional=R8NativePrivateArgumentBoundary.stage(b,env,frame,rt,directory,atomic,extraReservation,denied,uncertain);
        var scoped=owner==null?null:owner.scoped();
        R8NativePrivateArgumentBoundary.exclude(b,additional,reserved.identities(),scoped,uncertain);
        var prefixState=returnPrefix(b,env,rt,directory,frame,reserved,plan,owner,group,groupRange,staged,null,denied,uncertain);
        R8NativePrivateArgumentBoundary.preview(b,env,frame,additional,rt,directory,atomic,prefixState,null,denied,uncertain);
        var prefix=R8NativeScopedMetadataPrefix.finishBeforeStart(b,prefixState,scoped,extraReservation==null?null:extraReservation.shared(),denied,uncertain);
        Reg extraDescriptors=R8NativePrivateArgumentBoundary.extraDescriptors(b,additional,uncertain);
        R8NativeScopedMetadataPrefix.capacity(b,directory,scoped,prefix,checkedAdd(b,count,extraDescriptors,uncertain),b.literal(0),denied,uncertain);
        Start start=all!=null?Objects.requireNonNull(authority.startAllReturnLocked(b,frame,reserved,plan,copies,scoped,additional,checkedAdd(b,totalPresent,extraDescriptors,uncertain),uncertain)):
                owner==null?Objects.requireNonNull(authority.startLocked(b,frame,reserved,plan,count,uncertain)):R8NativePrivateMixedOwner.startReturn(b,owner,frame,reserved,plan,copies,totalPresent,uncertain);b.move(startEvidence,start.evidence());
        Label started=b.label("copy-return-started");b.branchZero(start.status(),started);constant(b,start.status(),1,postStart);nonzero(b,start.evidence(),postStart);b.jump(denied);b.mark(started);nonzero(b,start.evidence(),postStart);
        if(callReceipt!=null)callReceipt.observe(b,directory,gate,true,start.evidence(),postStart);
        var observedPrefix=returnPrefix(b,env,rt,directory,frame,reserved,plan,owner,group,groupRange,staged,prefix,postStart,postStart);
        R8NativePrivateArgumentBoundary.preview(b,env,frame,additional,rt,directory,atomic,observedPrefix,startEvidence,postStart,postStart);
        var nested=owner==null?null:new R8NativeScopedMetadataPrefix.Nested(b,scoped,observedPrefix,extraReservation==null?null:extraReservation.shared(),postStart,postStart);
        var ownerGroups=R8NativePrivateMixedOwner.publishGroups(b,owner,startEvidence,nested,postStart);
        var actualPrefix=nested==null?R8NativeActorMetadataPrefix.finish(b,observedPrefix,postStart):nested.verified();
        R8NativeFixedBorrowGroup.commit(b,rt,env,directory,group,postStart);
        for(CopyReturnStaged item:staged){
            Label skip=b.label("copy-return-no-view");b.branchZero(item.live(),skip);b.branchZero(not(b,R8NativeFixedBorrowGroup.selected(b,item.receipt().group())),skip);var receipt=item.receipt();var leaf=receipt.leaf();
            var actual=R8NativeArenaAllocator.preflightCopyReturnLocked(b,rt,directory,leaf.source(),env.index(b,leaf.type()),frame.recipientScope(),item.recipientLease(),postStart,postStart);
            equal(b,actual.source().rights(),receipt.rights(),postStart);
            if(plan.moving()&&leaf.type().linear())R8NativeArenaAllocator.stageOrdinaryViewMoveLocked(b,rt,directory,actual.source(),leaf.source(),b.literal(0),postStart,postStart);
            var prepared=R8NativeArenaAllocator.prepareCopyReturnLocked(b,rt,directory,actual,reserved.identities(),postStart,postStart);
            var published=R8NativeArenaAllocator.commitCopyReturnLocked(b,prepared);
            b.move(receipt.descriptor(),published.descriptorId());b.move(receipt.recipientLease(),published.leaseId());
            b.move(receipt.allocation(),published.allocationId());b.move(receipt.generation(),published.generation());
            if(plan.moving()&&leaf.type().linear())R8NativeArenaAllocator.commitScopedAliasMoveLocked(b,rt,directory,leaf.source(),env.index(b,leaf.type()),postStart);
            b.mark(skip);
        }
        if(owner!=null)for(var item:staged)if(item.top()!=null){
            Label inactiveTop=b.label("private-return-owner-alias-no-result");b.branchZero(item.top().moving(),inactiveTop);
            b.move(item.receipt().descriptor(),item.top().replacement());b.mark(inactiveTop);
        }
        var additionalActual=R8NativePrivateArgumentBoundary.publishViews(b,env,additional,rt,directory,atomic,List.of(result),startEvidence,postStart);
        result=additionalActual.arguments().get(0);
        var ownerActual=R8NativePrivateMixedOwner.publishOwners(b,owner,ownerGroups,List.of(result),startEvidence,postStart);
        if(ownerActual!=null){
            result=ownerActual.arguments().get(0);
            for(var item:staged)if(item.top()!=null){
                Label inactiveTop=b.label("private-return-owner-alias-unmoved");b.branchZero(item.top().moving(),inactiveTop);
                equal(b,item.receipt().descriptor(),R8NativePrivateMixedOwner.topReplacement(b,ownerActual,item.top(),postStart),postStart);b.mark(inactiveTop);
            }
        }
        additionalActual=R8NativePrivateArgumentBoundary.publishCarrier(b,env,frame,additional,directory,
                new R8NativePrivateArgumentBoundary.Published(List.of(result),additionalActual.shared(),null,null),startEvidence,postStart);
        result=additionalActual.arguments().get(0);R8NativeActorMetadataPrefix.verifyPublished(b,directory,actualPrefix,postStart);
        PreparedReceipt receipt=Objects.requireNonNull(all==null?authority.prepareReceiptLocked(b,frame,reserved,plan,copies,start.evidence(),postStart):
                authority.prepareAllReceiptLocked(b,frame,reserved,plan,copies,ownerActual,additionalActual,start.evidence(),postStart));
        nonzero(b,receipt.identity(),postStart);pointer(b,receipt.row(),8,postStart);authority.commitReceiptLocked(b,receipt);
        if(callReceipt!=null)callReceipt.observe(b,directory,gate,false,receipt.identity(),postStart);
        releaseArguments(b,gate,atomic,monitor);var ownerReceipt=R8NativePrivateMixedOwner.finish(b,owner,ownerActual,startEvidence,held);b.move(observation,receipt.identity());b.literal(status,0);b.jump(done);
        b.mark(denied);releaseArguments(b,gate,atomic,monitor);b.mark(earlyRefused);
        if(all==null){R8NativePrivateMixedOwner.refused(b,mixed,held);b.move(observation,authority.refused(b,frame,reserved,startEvidence));}
        else b.move(observation,authority.refusedAll(b,frame,reserved,all,startEvidence));nonzero(b,observation,held);b.literal(status,3);b.jump(done);
        b.mark(postStart);R8NativePrivateMixedOwner.hold(b,owner,directory,unlockUnknown);R8NativeFixedBorrowGroup.hold(b,directory,group,unlockUnknown);holdCopiedViews(b,directory,copies,unlockUnknown);R8NativePrivateArgumentBoundary.hold(b,additional,directory,startEvidence,unlockUnknown);b.jump(unlockUnknown);
        b.mark(uncertain);b.mark(unlockUnknown);releaseArguments(b,gate,atomic,monitor);b.jump(held);
        b.mark(held);if(all==null){R8NativePrivateMixedOwner.unresolved(b,mixed);b.move(observation,authority.unresolved(b,frame,reserved,plan,copies,startEvidence));}
        else b.move(observation,authority.unresolvedAll(b,frame,reserved,plan,copies,all,startEvidence));b.literal(status,2);b.jump(done);
        b.mark(done);return new CopyReturnResult(status,observation,result,copies,ownerReceipt,additionalActual.shared(),additionalActual.carrier());
    }

    /** Actual retained call lease, independent of whether its original view remains LIVE. */
    record StoredEscape(Reg frameReceipt,Reg captureEvidence,Reg parameterOrdinal,Reg pieceOrdinal,Reg originalReceipt,Reg sourceLease,Reg sourceScope,Reg sourceScopeLifetime,
                        Reg referenceLifetime,Reg destinationProfile,Reg scopeEvidence,Reg lifetimeEvidence,Reg leaseEvidence,Reg memoryReservation,
                        Reg memoryObservation,Reg boundaryObservation,Reg completedStore,Reg recipientActor,Reg recipientGeneration,Reg recipientScope,Reg recipientScopeIdentity,
                        Reg recipientLifetime,Reg cell,Reg path,Reg pathGeneration,R8NativeAddressLowering.Global storage){}
    enum ControlDestination { PRIVATE_FRAME,ACTOR,REGISTERED_STORAGE,ACTOR_ESCROW }
    /** Historical observed custody settlement of one captured MOVE control; never implicit lease release. */
    record ControlEscape(ControlDestination kind,Reg frameReceipt,Reg captureEvidence,Reg ordinal,Reg piece,Reg originalReceipt,Reg capturedDescriptor,Reg transferSource,Reg controllingType,
                         Reg controllingLease,Reg sourceScope,Reg sourceLifetime,Reg recipientDescriptor,Reg recipientActor,Reg recipientGeneration,Reg recipientScope,
                         Reg recipientScopeIdentity,Reg recipientLifetime,Reg boundaryIdentity,Reg observedTransfer,Reg transferReceipt,R8NativeFixedBorrowGroup.Receipt group){
        ControlEscape{Objects.requireNonNull(kind);}
    }
    record CloseLoan(Reg present,Reg lease,Reg allocation,Reg generation,Reg access,Reg originalReceipt,Reg authorization,
                     Reg disposition,Reg settlementEvidence,Reg returnedDescriptor,Reg returnedType,Reg recipientScope,StoredEscape storageEscape,R8SymbolCodec.RecordValue capturedDestination,ControlEscape controlEscape){
        CloseLoan(Reg present,Reg lease,Reg allocation,Reg generation,Reg access,Reg originalReceipt,Reg authorization,
                  Reg disposition,Reg settlementEvidence,Reg returnedDescriptor,Reg returnedType,Reg recipientScope){
            this(present,lease,allocation,generation,access,originalReceipt,authorization,disposition,settlementEvidence,returnedDescriptor,returnedType,recipientScope,null,null,null);
        }
        CloseLoan(Reg present,Reg lease,Reg allocation,Reg generation,Reg access,Reg originalReceipt,Reg authorization,Reg disposition,Reg settlementEvidence,Reg returnedDescriptor,Reg returnedType,Reg recipientScope,StoredEscape storageEscape,R8SymbolCodec.RecordValue capturedDestination){
            this(present,lease,allocation,generation,access,originalReceipt,authorization,disposition,settlementEvidence,returnedDescriptor,returnedType,recipientScope,storageEscape,capturedDestination,null);
        }
        CloseLoan withCapturedDestination(R8SymbolCodec.RecordValue policy){
            return new CloseLoan(present,lease,allocation,generation,access,originalReceipt,authorization,disposition,settlementEvidence,returnedDescriptor,returnedType,recipientScope,storageEscape,policy,controlEscape);
        }
    }
    record CloseReservation(Runtime runtime,R8NativeScopeRetirement.Closure closure,Reg ticket,Reg atomicGate,Reg reservationEvidence,CloseAuthority authority){}
    record CloseResult(Reg status,Reg observation){}
    interface CloseAuthority{
        /** Protected lookup of the original committed MOVE receipt and actual admitted observation. */
        Reg verifyControlEscapeLocked(R8WordBuilder b,CloseReservation reserved,CloseLoan loan,ControlEscape actual,Label denied,Label unknown);
        Start startLocked(R8WordBuilder b,CloseReservation reserved,List<CloseLoan> loans,Reg retireCount,Label unknown);
        PreparedReceipt prepareReceiptLocked(R8WordBuilder b,CloseReservation reserved,List<CloseLoan> loans,Reg start,Label unknown);
        void commitReceiptLocked(R8WordBuilder b,PreparedReceipt receipt);
        Reg refused(R8WordBuilder b,CloseReservation reserved,Reg knownStartObservation);
        Reg unresolved(R8WordBuilder b,CloseReservation reserved,List<CloseLoan> loans,Reg startObservation);
    }
    private record ClosingLoan(CloseLoan loan,Reg retire,R8NativeArenaAllocator.LeaseOnlyRetirement prepared){}
    /** A previously completed typed store escaped an admitted call loan into exact registered module/worker storage. */
    private static void verifyStoredEscape(R8WordBuilder b,Environment env,Runtime rt,Reg directory,CloseReservation reserved,CloseLoan loan,
                                           Reference replacement,Reg access,Reg recipient,boolean movedControl,Label denied,Label invalid){
        StoredEscape proof=loan.storageEscape();if(proof==null||!movedControl&&loan.capturedDestination()==null){b.jump(denied);return;}
        equal(b,proof.originalReceipt(),loan.originalReceipt(),denied);equal(b,proof.sourceLease(),loan.lease(),denied);
        equal(b,proof.sourceScope(),reserved.closure().scope(),denied);equal(b,proof.sourceScopeLifetime(),reserved.closure().lifetime(),denied);
        equal(b,proof.referenceLifetime(),replacement.life(),denied);equal(b,proof.recipientScope(),loan.recipientScope(),denied);
        equal(b,proof.completedStore(),loan.settlementEvidence(),denied);equal(b,access,loan.access(),denied);
        for(Reg evidence:List.of(proof.frameReceipt(),proof.captureEvidence(),proof.scopeEvidence(),proof.lifetimeEvidence(),proof.leaseEvidence(),proof.memoryReservation(),proof.memoryObservation(),proof.boundaryObservation(),proof.completedStore()))nonzero(b,evidence,invalid);
        if(movedControl)constant(b,proof.destinationProfile(),0,denied);else R8NativeSharedTransport.exactProfile(b,directory,proof.destinationProfile(),loan.capturedDestination(),invalid);
        String o="OwnerScopeRecord",h="DescriptorHeader";Reg kind=field(b,recipient,o,"scope_kind");
        require(b,binary(b,"OR",eq(b,kind,b.literal(R8NativeSidecars.enumCode("ENUM_SCOPE_KIND","MODULE"))),eq(b,kind,b.literal(R8NativeSidecars.enumCode("ENUM_SCOPE_KIND","THREAD")))),denied);
        equal(b,field(b,recipient,o,"scope_identity"),proof.recipientScopeIdentity(),denied);equal(b,field(b,recipient,o,"lifetime_id"),proof.recipientLifetime(),denied);
        equal(b,field(b,recipient,o,"actor_id"),proof.recipientActor(),denied);equal(b,field(b,replacement.descriptor(),h,"owner_actor_id"),proof.recipientActor(),denied);
        equal(b,field(b,replacement.payload(),"ReferencePayload","owner_actor_id"),proof.recipientActor(),denied);nonzero(b,proof.recipientGeneration(),invalid);
        R8NativeAddressLowering.Global storage=Objects.requireNonNull(proof.storage());
        var admitted=storage.admission();List<Reg> supplied=List.of(admitted.runtimeInstance(),admitted.runLedger(),admitted.ledgerGeneration(),admitted.authority(),admitted.actor(),admitted.actorGeneration(),admitted.scope());
        var closure=reserved.closure();List<Reg> expected=List.of(closure.runtimeInstance(),closure.runLedger(),closure.ledgerGeneration(),closure.authority(),closure.actor(),closure.actorGeneration(),closure.scope());
        for(int i=0;i<supplied.size();i++)equal(b,supplied.get(i),expected.get(i),invalid);
        for(Reg evidence:List.of(admitted.sourceSite(),admitted.occurrenceSequence(),admitted.admissionOrdinal(),admitted.authorizationEvidence()))nonzero(b,evidence,invalid);
        atMost(b,admitted.admissionOrdinal(),closure.occurrenceOrdinal(),invalid);
        var current=R8NativeActorLowering.closingIdentity(b,rt.context(),true,invalid);
        R8NativeAddressLowering.verifyStoredGlobalAtClose(b,directory,env,current,storage,denied,invalid);
        equal(b,storage.ownerScope(),proof.recipientScope(),denied);equal(b,storage.scopeIdentity(),proof.recipientScopeIdentity(),denied);equal(b,storage.lifetime(),proof.recipientLifetime(),denied);
        Label module=b.label("stored-escape-module-owner"),ownerReady=b.label("stored-escape-recipient-owner-proven"),sameActor=b.label("stored-escape-same-actor-generation");
        b.branchZero(eq(b,kind,b.literal(R8NativeSidecars.enumCode("ENUM_SCOPE_KIND","THREAD"))),module);
        equal(b,proof.recipientGeneration(),current.workerGeneration(),denied);b.jump(ownerReady);
        b.mark(module);b.branchZero(eq(b,proof.recipientActor(),closure.actor()),sameActor);equal(b,proof.recipientGeneration(),closure.actorGeneration(),denied);b.mark(sameActor);b.mark(ownerReady);
        // The exact typed cell must still consume the escaped descriptor identity and remain owned by the actual destination scope.
        String c="TypedCellRecord",a="AllocationHeader";Reg allocation=lookup(b,table(b,directory,a,invalid),storage.allocationId(),invalid),cell=lookup(b,table(b,directory,c,invalid),proof.cell(),invalid);
        equal(b,field(b,allocation,a,"owner_actor_id"),proof.recipientActor(),denied);equal(b,field(b,cell,c,"allocation_id"),storage.allocationId(),invalid);
        equal(b,field(b,cell,c,"generation"),storage.generation(),invalid);equal(b,field(b,cell,c,"type_index"),loan.returnedType(),denied);
        equal(b,field(b,cell,c,"owner_scope"),loan.recipientScope(),denied);equal(b,field(b,cell,c,"descriptor_id"),loan.returnedDescriptor(),denied);
        expectedField(b,cell,c,"value_state",R8NativeSidecars.enumCode("ENUM_VALUE_STATE","VALID"),denied);expectedField(b,cell,c,"initialized",R8NativeSidecars.enumCode("ENUM_INIT_STATE","INITIALIZED"),denied);
        equal(b,field(b,cell,c,"path_slice"),proof.path(),invalid);Table path=slice(b,directory,proof.path(),"PATH_STEP",invalid);equal(b,field(b,path.descriptor(),"SliceDescriptor","generation"),proof.pathGeneration(),invalid);
        R8NativeAddressLowering.contains(b,slice(b,directory,field(b,allocation,a,"cell_table_ref"),"ID_WORD",invalid),proof.cell(),invalid);
        Reg lower=field(b,cell,c,"lower"),upper=field(b,cell,c,"upper");equal(b,checkedAdd(b,lower,b.literal(8),invalid),upper,denied);atMost(b,upper,storage.extent(),denied);
        Reg address=checkedAdd(b,storage.physicalAddress(),lower,invalid);
        for(int i=0;i<8;i++){Reg octet=i==0?loan.returnedDescriptor():binary(b,"LSHR",loan.returnedDescriptor(),b.literal(i*8));equal(b,loadByte(b,address,i),and(b,octet,b.literal(255)),denied);}
    }
    private static void verifyControlEscape(R8WordBuilder b,Environment env,Runtime rt,Reg directory,CloseReservation reserved,CloseLoan loan,
                                            Reference replacement,Reg lease,Reg access,Reg recipient,Label denied,Label invalid){
        ControlEscape proof=loan.controlEscape();if(proof==null){b.jump(denied);return;}
        var closure=reserved.closure();String h="DescriptorHeader",p="ReferencePayload",l="LeaseRecord",o="OwnerScopeRecord";
        equal(b,proof.originalReceipt(),loan.originalReceipt(),denied);equal(b,proof.controllingLease(),loan.lease(),denied);
        equal(b,proof.controllingType(),loan.returnedType(),denied);equal(b,proof.sourceScope(),closure.scope(),denied);equal(b,proof.sourceLifetime(),closure.lifetime(),denied);
        equal(b,proof.recipientDescriptor(),loan.returnedDescriptor(),denied);equal(b,proof.recipientScope(),loan.recipientScope(),denied);
        equal(b,proof.transferReceipt(),loan.settlementEvidence(),denied);equal(b,access,loan.access(),denied);
        for(Reg evidence:List.of(proof.frameReceipt(),proof.captureEvidence(),proof.capturedDescriptor(),proof.transferSource(),proof.recipientActor(),proof.recipientGeneration(),proof.recipientScopeIdentity(),proof.recipientLifetime(),proof.boundaryIdentity(),proof.observedTransfer(),proof.transferReceipt()))nonzero(b,evidence,invalid);
        equal(b,field(b,replacement.descriptor(),h,"owner_actor_id"),proof.recipientActor(),denied);
        equal(b,field(b,replacement.payload(),p,"owner_actor_id"),proof.recipientActor(),denied);
        equal(b,field(b,recipient,o,"actor_id"),proof.recipientActor(),denied);equal(b,field(b,recipient,o,"scope_identity"),proof.recipientScopeIdentity(),denied);
        equal(b,field(b,recipient,o,"lifetime_id"),proof.recipientLifetime(),denied);
        if(proof.kind()==ControlDestination.PRIVATE_FRAME)expectedField(b,recipient,o,"scope_kind",R8NativeSidecars.enumCode("ENUM_SCOPE_KIND","FUNCTION_FRAME"),denied);
        if(proof.group()!=null){
            var group=proof.group();for(Reg evidence:List.of(group.group(),group.populationEvidence(),group.destinationEvidence()))nonzero(b,evidence,invalid);
            equal(b,group.sourceControl(),proof.transferSource(),denied);equal(b,group.recipientControl(),proof.recipientDescriptor(),denied);
            equal(b,group.lease(),loan.lease(),denied);equal(b,group.controlType(),proof.controllingType(),denied);
        }else b.jump(denied);
        Reg observed=Objects.requireNonNull(reserved.authority().verifyControlEscapeLocked(b,reserved,loan,proof,denied,invalid));
        equal(b,observed,proof.transferReceipt(),denied);
        if(proof.kind()==ControlDestination.REGISTERED_STORAGE){verifyStoredEscape(b,env,rt,directory,reserved,loan,replacement,access,recipient,true,denied,invalid);}
    }

    /** Disposition 0 live retire; 1 observed RELEASED; 2 return rebind; 3 registered borrow escape; 4 observed MOVE control transfer. */
    static CloseResult close(R8WordBuilder b,Environment env,CloseReservation reserved,List<CloseLoan> loans,Label invalid){
        Runtime rt=reserved.runtime();CloseAuthority authority=Objects.requireNonNull(reserved.authority());
        if(!rt.context().equals(env.context())||!rt.actor().equals(env.actor())||!rt.scope().equals(env.scope()))throw invalid("Actual private frame loan closure context required");
        Reg count=b.fresh(),status=b.fresh(),observation=b.fresh(),startEvidence=b.fresh();for(Reg r:List.of(count,status,observation,startEvidence))b.literal(r,0);
        List<ClosingLoan> prepared=new ArrayList<>();Reg directory=directory(b,rt.context(),invalid),gate=directoryLock(b,directory),atomic=reserved.atomicGate();
        pointer(b,atomic,4,invalid);constant(b,eq(b,gate,atomic),0,invalid);
        Label denied=b.label("frame-lease-close-refused"),uncertain=b.label("frame-lease-close-preflight-unknown"),postStart=b.label("frame-lease-close-started-unknown"),
                unlock=b.label("frame-lease-close-unlock"),held=b.label("frame-lease-close-held"),done=b.label("frame-lease-close-result");
        acquire(b,atomic);acquire(b,gate);R8NativeScopeRetirement.verifyFrameClosureLocked(b,rt,directory,reserved.closure(),denied,uncertain);
        nonzero(b,reserved.ticket(),uncertain);nonzero(b,reserved.reservationEvidence(),uncertain);
        for(CloseLoan loan:loans){
            Reg retire=b.fresh();b.literal(retire,0);Label skip=b.label("frame-lease-close-absent"),settled=b.label("frame-lease-close-already-settled"),
                    returned=b.label("frame-lease-close-returned"),stored=b.label("frame-lease-close-stored-escape"),moved=b.label("frame-lease-close-moved-control");
            b.branchZero(loan.present(),skip);nonzero(b,loan.originalReceipt(),uncertain);nonzero(b,loan.authorization(),uncertain);
            b.branchZero(eq(b,loan.disposition(),b.literal(0)),settled);
            var actual=R8NativeScopeRetirement.prepareFrameLeaseLocked(b,rt,directory,reserved.closure(),loan.allocation(),loan.generation(),loan.lease(),loan.access(),loan.authorization(),denied,uncertain);
            b.literal(retire,1);b.move(count,checkedAdd(b,count,b.literal(1),uncertain));b.jump(skip);
            b.mark(settled);nonzero(b,loan.settlementEvidence(),uncertain);
            Reg lease=lookup(b,table(b,directory,"LeaseRecord",uncertain),loan.lease(),uncertain);
            equal(b,field(b,lease,"LeaseRecord","allocation_id"),loan.allocation(),uncertain);equal(b,field(b,lease,"LeaseRecord","generation"),loan.generation(),uncertain);
            Reg access=field(b,lease,"LeaseRecord","access");
            b.branchZero(eq(b,loan.disposition(),b.literal(1)),returned);
            expectedField(b,lease,"LeaseRecord","state",R8NativeSidecars.enumCode("ENUM_LEASE_STATE","RELEASED"),denied);
            equal(b,field(b,lease,"LeaseRecord","holder_scope"),rt.scope(),denied);equal(b,access,loan.access(),denied);b.jump(skip);
            b.mark(returned);atMost(b,loan.disposition(),b.literal(4),denied);expectedField(b,lease,"LeaseRecord","state",R8NativeSidecars.enumCode("ENUM_LEASE_STATE","ACTIVE"),denied);
            equal(b,field(b,lease,"LeaseRecord","holder_scope"),loan.recipientScope(),denied);require(b,not(b,eq(b,loan.recipientScope(),rt.scope())),denied);
            require(b,binary(b,"OR",eq(b,access,loan.access()),and(b,eq(b,loan.access(),b.literal(R8NativeSidecars.enumCode("ENUM_LEASE_ACCESS","WRITE"))),
                    eq(b,access,b.literal(R8NativeSidecars.enumCode("ENUM_LEASE_ACCESS","READ"))))),denied);
            Reference replacement=reference(b,directory,loan.returnedDescriptor(),loan.returnedType(),denied,uncertain);
            equal(b,replacement.leaseId(),loan.lease(),denied);equal(b,replacement.allocationId(),loan.allocation(),denied);equal(b,replacement.generation(),loan.generation(),denied);
            equal(b,field(b,replacement.descriptor(),"DescriptorHeader","scope_id"),loan.recipientScope(),denied);
            Reg recipient=lookup(b,table(b,directory,"OwnerScopeRecord",uncertain),loan.recipientScope(),uncertain);
            b.branchZero(eq(b,loan.disposition(),b.literal(2)),stored);
            equal(b,field(b,replacement.descriptor(),"DescriptorHeader","owner_actor_id"),rt.actor(),denied);equal(b,field(b,replacement.payload(),"ReferencePayload","owner_actor_id"),rt.actor(),denied);
            expectedField(b,recipient,"OwnerScopeRecord","scope_kind",R8NativeSidecars.enumCode("ENUM_SCOPE_KIND","FUNCTION_FRAME"),denied);
            equal(b,field(b,recipient,"OwnerScopeRecord","actor_id"),rt.actor(),denied);b.jump(skip);
            b.mark(stored);b.branchZero(eq(b,loan.disposition(),b.literal(3)),moved);
            verifyStoredEscape(b,env,rt,directory,reserved,loan,replacement,access,recipient,false,denied,uncertain);b.jump(skip);
            b.mark(moved);constant(b,loan.disposition(),4,denied);verifyControlEscape(b,env,rt,directory,reserved,loan,replacement,lease,access,recipient,denied,uncertain);
            b.mark(skip);prepared.add(new ClosingLoan(loan,retire,actual));
        }
        for(int i=0;i<loans.size();i++)for(int j=0;j<i;j++){
            CloseLoan a=loans.get(i),c=loans.get(j);Label skip=b.label("frame-lease-close-duplicate-check");b.branchZero(a.present(),skip);b.branchZero(c.present(),skip);
            constant(b,eq(b,a.lease(),c.lease()),0,denied);b.mark(skip);
        }
        Start start=Objects.requireNonNull(authority.startLocked(b,reserved,loans,count,uncertain));b.move(startEvidence,start.evidence());
        Label started=b.label("frame-lease-close-started");b.branchZero(start.status(),started);constant(b,start.status(),1,postStart);nonzero(b,start.evidence(),postStart);b.jump(denied);b.mark(started);nonzero(b,start.evidence(),postStart);
        for(ClosingLoan item:prepared){Label skip=b.label("frame-lease-close-no-retirement");b.branchZero(item.retire(),skip);R8NativeScopeRetirement.commitFrameLeaseLocked(b,rt,directory,item.prepared(),postStart);b.mark(skip);}
        PreparedReceipt receipt=Objects.requireNonNull(authority.prepareReceiptLocked(b,reserved,loans,startEvidence,postStart));
        nonzero(b,receipt.identity(),postStart);pointer(b,receipt.row(),8,postStart);authority.commitReceiptLocked(b,receipt);
        release(b,gate);release(b,atomic);b.move(observation,receipt.identity());b.literal(status,0);b.jump(done);
        b.mark(denied);release(b,gate);release(b,atomic);b.move(observation,authority.refused(b,reserved,startEvidence));nonzero(b,observation,held);b.literal(status,3);b.jump(done);
        b.mark(postStart);
        for(ClosingLoan item:prepared){Label skip=b.label("frame-lease-close-hold-unused");b.branchZero(item.retire(),skip);var actual=item.prepared();
            setField(b,actual.lease(),"LeaseRecord","state",b.literal(R8NativeSidecars.enumCode("ENUM_LEASE_STATE","UNKNOWN")));
            setField(b,actual.allocation(),"AllocationHeader","state",b.literal(R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","UNKNOWN")));b.mark(skip);}
        b.jump(unlock);b.mark(uncertain);b.mark(unlock);release(b,gate);release(b,atomic);b.jump(held);
        b.mark(held);b.move(observation,authority.unresolved(b,reserved,loans,startEvidence));b.literal(status,2);b.jump(done);
        b.mark(done);return new CloseResult(status,observation);
    }
}
