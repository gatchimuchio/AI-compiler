package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeArenaAllocator.IdentityRange;
import aic.R8NativeArenaAllocator.Runtime;
import aic.R8NativeArenaAllocator.OwnerGrant;
import aic.R8NativeManagedLowering.Environment;
import aic.R8NativeManagedLowering.ValueShape;
import aic.R8NativeValueLowering.Slot;
import aic.R8TypedCore.ParamSpec;
import aic.R8TypedCore.Type;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import static aic.R8NativeGuardLowering.*;

/** Actual gated actor ordinary scoped-reference and borrowed whole-array argument publication. */
final class R8NativeActorLoanTransport {
    private R8NativeActorLoanTransport(){}
    record Leaf(int ordinal,int piece,int lengthPiece,int capacityPiece,List<R8LegalIR.PathStep> path,ParamSpec parameter,Type type,
                Reg source,Reg length,Reg capacity,Reg active,boolean write,boolean dynamic,ValueShape dynamicShape){
        Leaf{path=List.copyOf(path);}
        boolean moving(){return parameter.passMode().equals("MOVE");}
        boolean topAlias(){return !dynamic&&List.of("COPY","MOVE").contains(parameter.passMode())&&type.field("ownership").equals("NONOWNING");}
    }
    record Plans(List<R8NativeCallBorrow.Plan> ordinaryPlans,List<R8NativeDynamicLoan.Plan> dynamicPlans,List<Leaf> leaves){
        Plans{ordinaryPlans=List.copyOf(ordinaryPlans);dynamicPlans=List.copyOf(dynamicPlans);leaves=List.copyOf(leaves);}
    }
    static Plans plans(R8WordBuilder b,R8NativeActorServices.Request request,Label invalid){
        Environment env=request.environment();var signature=env.graph().signatures().get(request.entry().type().field("signature"));
        if(signature==null||!"DP09-PRIVATE-CALL".equals(signature.abi())||request.arguments().size()<signature.parameters().size())throw invalid("Exact actor entry signature required");
        List<R8NativeCallBorrow.Plan> ordinary=new ArrayList<>();List<R8NativeDynamicLoan.Plan> dynamic=new ArrayList<>();List<Leaf> leaves=new ArrayList<>();
        for(int i=0;i<signature.parameters().size();i++){
            var parameter=signature.parameters().get(i);Slot source=request.arguments().get(i);if(!source.type().equals(parameter.type()))throw invalid("Exact actor argument TypeId differs");
            if(R8NativeCallBorrow.needsTransport(parameter,source)){
                var plan=R8NativeCallBorrow.plan(b,env,i,parameter,source,invalid);ordinary.add(plan);
                for(var leaf:plan.leaves())leaves.add(new Leaf(i,leaf.pieceOrdinal(),-1,-1,leaf.path(),parameter,leaf.type(),leaf.source(),b.literal(0),b.literal(0),leaf.active(),leaf.write()||leaf.moving()&&"RW".equals(leaf.type().field("rights")),false,null));
            }
            if(R8NativeDynamicLoan.needsTransport(parameter,source)){
                var plan=R8NativeDynamicLoan.plan(b,env,i,parameter,source,invalid);dynamic.add(plan);
                for(var leaf:plan.leaves())leaves.add(new Leaf(i,leaf.descriptorIndex(),leaf.lengthIndex(),leaf.capacityIndex(),source.pieces().get(leaf.descriptorIndex()).path(),parameter,leaf.source().type(),
                        leaf.source().word(0,64),leaf.source().word(8,64),leaf.source().word(16,64),leaf.active(),leaf.write(),true,leaf.source()));
            }
        }
        return new Plans(ordinary,dynamic,leaves);
    }
    record Reservation(Runtime runtime,IdentityRange identities,Reg atomicGate,Reg spawnReservation,Reg evidence,Reg metadataCapacity,Reg metadataEvidence){}
    record Grant(Reg sourceOccurrence,Reg ordinal,Reg piece,Reg source,Reg type,Reg length,Reg capacity,Reg allocation,Reg generation,Reg lower,Reg upper,
                 Reg sourceLifetime,Reg sourceActor,Reg sourceActorGeneration,Reg sourceScope,Reg sourceScopeLifetime,Reg parentLease,Reg rights,Reg access,
                 Reg recipientActor,Reg recipientActorGeneration,Reg recipientScope,Reg recipientLifetime,Reg entryPlan,Reg argsEnvelope,Reg spawnReservation,
                 Reg reservationEvidence,Reg authorityEvidence,Reg lifetimeEvidence,Reg leaseEvidence,SourceEscape sourceEscape,R8NativeArenaAllocator.OrdinaryGroupClaim group){}
    record SourceEscape(Reg ticket,Reg frameReceipt,Reg captureEvidence,Reg ordinal,Reg piece,Reg originalReceipt,Reg sourceLease,Reg selectedLease,
                        Reg sourceType,Reg sourceScope,Reg sourceScopeLifetime,Reg referenceLifetime,Reg recipientScope,Reg recipientLifetime,
                        Reg destinationProfile,Reg destinationEvidence,Reg nestedReadRootLease,Reg nestedReadGroup){
        SourceEscape(Reg ticket,Reg frameReceipt,Reg captureEvidence,Reg ordinal,Reg piece,Reg originalReceipt,Reg sourceLease,Reg selectedLease,
                     Reg sourceType,Reg sourceScope,Reg sourceScopeLifetime,Reg referenceLifetime,Reg recipientScope,Reg recipientLifetime,Reg destinationProfile,Reg destinationEvidence){
            this(ticket,frameReceipt,captureEvidence,ordinal,piece,originalReceipt,sourceLease,selectedLease,sourceType,sourceScope,sourceScopeLifetime,referenceLifetime,
                    recipientScope,recipientLifetime,destinationProfile,destinationEvidence,null,null);
        }
    }
    interface Authority {
        Reg actorAliasSourceOccurrence(R8WordBuilder b,R8NativeActorServices.Request request,R8NativeActorServices.Spawn spawn,Leaf leaf,Label unavailable,Label unknown);
        Reservation reserveActorLoans(R8WordBuilder b,R8NativeActorServices.Request request,R8NativeActorServices.Spawn spawn,Plans plans,Label unavailable,Label unknown);
        Grant actorLoanLocked(R8WordBuilder b,R8NativeActorServices.Request request,R8NativeActorServices.Spawn spawn,Reservation reservation,Leaf leaf,Label unavailable,Label unknown);
        R8NativeOrdinaryLoanEntry.Retained retainedActorSourceLoansLocked(R8WordBuilder b,R8NativeActorServices.Request request,R8NativeActorServices.Spawn spawn,Reservation reservation,
                                                                        R8NativeHelperPlans.FunctionEntry expected,Label unavailable,Label unknown);
        R8NativeDynamicLoanEntry.Retained retainedActorDynamicSourceLoansLocked(R8WordBuilder b,R8NativeActorServices.Request request,R8NativeActorServices.Spawn spawn,Reservation reservation,
                                                                               R8NativeHelperPlans.FunctionEntry expected,Label unavailable,Label unknown);
        R8NativeDynamicReadLoans.Binding retainedActorDynamicReadRegistryLocked(R8WordBuilder b,R8NativeActorServices.Request request,R8NativeActorServices.Spawn spawn,Reservation reservation,
                                                                                  R8NativeHelperPlans.FunctionEntry expected,Label unavailable,Label unknown);
        /** Actual independent per-leaf retained entry receipt and group completion; no activation while child is gated. */
        Observed actorLoansCommittedLocked(R8WordBuilder b,R8NativeActorServices.Spawn spawn,Reservation reservation,List<Receipt> receipts,Reg startEvent,Reg startClock,Label unknown);
    }
    record MovingForest(OwnerGrant grant,Reg ownerCount,List<R8NativeOwnerForest.TopAliasResult> aliases,R8NativeActorOwnerTransport.Pending owners){MovingForest{aliases=List.copyOf(aliases);}}
    record Counts(Reg descriptors,Reg slices,Reg leases,Reg logicalViews){}
    record Receipt(Leaf leaf,Reg present,Reg coMoving,Reg descriptor,Reg allocation,Reg generation,Reg lease,Reg parentLease,Reg access,Reg sourceLifetime,Reg originalReceipt,R8NativeFixedBorrowGroup.Receipt group){
        List<Reg> words(){List<Reg> result=new ArrayList<>(List.of(leaf.active(),present,coMoving,leaf.source(),descriptor,allocation,generation,lease,parentLease,access,sourceLifetime,leaf.length(),leaf.capacity(),originalReceipt));result.addAll(group.words());return List.copyOf(result);}
    }
    record Observed(Reg evidence,List<Reg> originalReceipts){Observed{originalReceipts=List.copyOf(originalReceipts);}}
    private record Staged(Receipt receipt,Reg independent,Reg newLoan,Reg movingReplacement,Reg lower,Reg upper,Reg logicalView,Grant grant,R8NativeFixedBorrowGroup.Path group,Reg attempted,Reg published){}
    record Pending(Plans plans,Reservation reservation,Counts counts,List<Staged> staged,R8NativeFixedBorrowGroup.Prepared group,R8NativeNestedBorrowGroup.Plan mixed,R8NativeFixedBorrowGroup.Range groupRange){Pending{staged=List.copyOf(staged);}}
    record Publication(Pending pending,List<Slot> arguments,List<Receipt> receipts,Reg evidence,Reg startEvent,Reg startClock){Publication{arguments=List.copyOf(arguments);receipts=List.copyOf(receipts);}}
    static List<R8NativeOwnerForest.TopAlias> topAliases(R8WordBuilder b,R8NativeActorServices.Request request,R8NativeActorServices.Spawn spawn,Authority authority,Plans plans,Label unavailable,Label unknown){
        List<R8NativeOwnerForest.TopAlias> result=new ArrayList<>();for(Leaf leaf:plans.leaves())if(leaf.topAlias()){
            Reg present=and(b,leaf.active(),not(b,eq(b,leaf.source(),b.literal(0)))),occurrence=b.fresh();b.literal(occurrence,0);
            Label inactive=b.label("actor-top-alias-inactive");b.branchZero(present,inactive);b.move(occurrence,Objects.requireNonNull(authority.actorAliasSourceOccurrence(b,request,spawn,leaf,unavailable,unknown)));nonzero(b,occurrence,unknown);b.mark(inactive);
            result.add(new R8NativeOwnerForest.TopAlias(leaf.ordinal(),leaf.piece(),leaf.path(),leaf.parameter().passMode(),occurrence,present,leaf.source(),request.environment().index(b,leaf.type())));
        }return List.copyOf(result);
    }
    private static void binding(R8WordBuilder b,R8NativeActorServices.Request request,R8NativeActorServices.Spawn spawn,Reservation reserved,Label unknown){
        Runtime rt=reserved.runtime();Environment env=request.environment();if(!rt.context().equals(env.context()))throw invalid("Actual actor loan runtime context differs");
        equal(b,rt.actor(),env.actor(),unknown);equal(b,rt.scope(),env.scope(),unknown);equal(b,rt.actor(),spawn.admission().actor(),unknown);equal(b,rt.scope(),spawn.admission().actorScope(),unknown);
        equal(b,reserved.spawnReservation(),spawn.resourceReservation(),unknown);for(Reg proof:List.of(reserved.evidence(),reserved.metadataEvidence()))nonzero(b,proof,unknown);
        pointer(b,reserved.atomicGate(),4,unknown);atMost(b,reserved.identities().cursor(),reserved.identities().end(),unknown);
    }
    private static R8NativeOwnerForest.TopAliasResult coMoving(Leaf leaf,MovingForest forest){
        if(forest==null||!leaf.topAlias())return null;R8NativeOwnerForest.TopAliasResult result=null;
        for(var row:forest.aliases())if(row.alias().ordinal()==leaf.ordinal()&&row.alias().piece()==leaf.piece()){
            if(result!=null||!row.alias().path().equals(leaf.path())||!row.alias().mode().equals(leaf.parameter().passMode()))throw invalid("Exact grouped top alias population differs");result=row;
        }
        if(result==null)throw invalid("Grouped owner plan lacks actual top alias classification");return result;
    }
    private record Candidate(Reg allocation,Reg generation,Reg lower,Reg upper,Reg parent,Reg rights,Reg access,Reg lifetime,Reg logicalView,
                             Reg allocationRow,Reference ordinary,R8NativeArenaAllocator.DynamicBorrowCandidate dynamic){}
    private static Candidate independent(R8WordBuilder b,R8NativeActorServices.Request request,R8NativeActorServices.Spawn spawn,Reservation reserved,Leaf leaf,Reg directory,Label denied,Label invalid){
        var env=request.environment();Runtime rt=reserved.runtime();
        if(leaf.dynamic()){
            var c=R8NativeArenaAllocator.preflightDynamicBorrowLocked(b,rt,directory,env,leaf.dynamicShape(),spawn.actorId(),spawn.actorScope(),leaf.write(),denied,invalid);
            Reg life=field(b,c.view().allocation(),"AllocationHeader","lifetime_id");
            return new Candidate(c.view().allocationId(),c.view().generation(),b.literal(0),c.extent(),c.parent(),b.literal(leaf.write()?3:1),c.access(),life,b.literal(0),c.view().allocation(),null,c);
        }
        var c=R8NativeArenaAllocator.preflightActorOrdinaryLoanLocked(b,rt,directory,leaf.source(),env.index(b,leaf.type()),spawn.actorId(),spawn.actorScope(),leaf.write(),leaf.type().linear(),leaf.moving()&&leaf.type().linear(),denied,invalid);
        Reference ref=c.source();return new Candidate(ref.allocationId(),ref.generation(),ref.lower(),ref.upper(),c.parent(),c.rights(),c.access(),ref.life(),
                field(b,ref.payload(),"ReferencePayload","logical_view_id"),ref.allocation(),ref,null);
    }
    private static Candidate groupedCandidate(R8WordBuilder b,Environment env,Reg directory,R8NativeFixedBorrowGroup.Path path,Label denied,Label invalid){
        var actual=R8NativeFixedBorrowGroup.candidate(b,env,directory,path,denied,invalid);Reference ref=actual.source();
        return new Candidate(ref.allocationId(),ref.generation(),ref.lower(),ref.upper(),actual.parent(),actual.rights(),actual.access(),ref.life(),
                field(b,ref.payload(),"ReferencePayload","logical_view_id"),ref.allocation(),ref,null);
    }
    private static Candidate selectOrdinary(R8WordBuilder b,R8NativeActorServices.Request request,R8NativeActorServices.Spawn spawn,Reservation reserved,
                                            Leaf leaf,Reg directory,R8NativeFixedBorrowGroup.Path path,Reference source,Label denied,Label invalid){
        Reg parent=b.fresh(),rights=b.fresh(),access=b.fresh();Label separate=b.label("actor-loan-selected-independent"),done=b.label("actor-loan-source-selected");
        b.branchZero(path.receipt().group(),separate);var grouped=groupedCandidate(b,request.environment(),directory,path,denied,invalid);
        b.move(parent,grouped.parent());b.move(rights,grouped.rights());b.move(access,grouped.access());b.jump(done);
        b.mark(separate);var ordinary=independent(b,request,spawn,reserved,leaf,directory,denied,invalid);
        b.move(parent,ordinary.parent());b.move(rights,ordinary.rights());b.move(access,ordinary.access());b.mark(done);
        return new Candidate(source.allocationId(),source.generation(),source.lower(),source.upper(),parent,rights,access,source.life(),
                field(b,source.payload(),"ReferencePayload","logical_view_id"),source.allocation(),source,null);
    }
    private static void verifyGrant(R8WordBuilder b,R8NativeActorServices.Request request,R8NativeActorServices.Spawn spawn,Reservation reserved,Leaf leaf,Candidate c,Grant grant,Reg directory,Label denied,Label invalid){
        Environment env=request.environment();var admission=spawn.admission();String o="OwnerScopeRecord";Reg sourceScope=lookup(b,table(b,directory,o,invalid),env.scope(),invalid);
        equal(b,field(b,sourceScope,o,"actor_id"),env.actor(),invalid);Reg scopeLife=field(b,sourceScope,o,"lifetime_id");nonzero(b,scopeLife,invalid);
        List<Reg> supplied=List.of(grant.ordinal(),grant.piece(),grant.source(),grant.type(),grant.length(),grant.capacity(),grant.allocation(),grant.generation(),grant.lower(),grant.upper(),grant.sourceLifetime(),
                grant.sourceActor(),grant.sourceActorGeneration(),grant.sourceScope(),grant.sourceScopeLifetime(),grant.parentLease(),grant.rights(),grant.access(),grant.recipientActor(),grant.recipientActorGeneration(),
                grant.recipientScope(),grant.recipientLifetime(),grant.entryPlan(),grant.argsEnvelope(),grant.spawnReservation(),grant.reservationEvidence());
        List<Reg> expected=List.of(b.literal(leaf.ordinal()),b.literal(leaf.piece()),leaf.source(),env.index(b,leaf.type()),leaf.length(),leaf.capacity(),c.allocation(),c.generation(),c.lower(),c.upper(),c.lifetime(),
                env.actor(),admission.actorGeneration(),env.scope(),scopeLife,c.parent(),c.rights(),c.access(),spawn.actorId(),spawn.actorGeneration(),spawn.actorScope(),spawn.actorLifetime(),spawn.entryPlan(),spawn.argsEnvelope(),spawn.resourceReservation(),reserved.evidence());
        for(int i=0;i<supplied.size();i++)equal(b,supplied.get(i),expected.get(i),denied);
        for(Reg proof:List.of(grant.sourceOccurrence(),grant.authorityEvidence(),grant.lifetimeEvidence(),grant.leaseEvidence()))nonzero(b,proof,invalid);
        String a="AllocationHeader";Reg kind=field(b,c.allocationRow(),a,"kind"),owner=lookup(b,table(b,directory,o,invalid),field(b,c.allocationRow(),a,"scope_id"),invalid);
        equal(b,field(b,owner,o,"lifetime_id"),c.lifetime(),invalid);equal(b,field(b,owner,o,"actor_id"),field(b,c.allocationRow(),a,"owner_actor_id"),invalid);
        // A TLS lease cannot migrate to another actual native worker.
        Label other=b.label("actor-loan-not-tls");b.branchZero(eq(b,kind,b.literal(R8NativeSidecars.enumCode("ENUM_ALLOCATION_KIND","TLS"))),other);
        var current=R8NativeActorLowering.currentIdentity(b,env.context(),invalid);equal(b,spawn.workerId(),current.workerId(),denied);equal(b,spawn.workerGeneration(),current.workerGeneration(),denied);
        equal(b,field(b,c.allocationRow(),a,"scope_id"),current.workerScope(),denied);equal(b,c.lifetime(),current.workerLifetime(),denied);b.mark(other);
    }
    private static void verifySourceEscape(R8WordBuilder b,R8NativeActorServices.Request request,R8NativeActorServices.Spawn spawn,Reservation reserved,Authority authority,
                                           Candidate candidate,Grant grant,Reg directory,Label denied,Label invalid){
        Reference reference=candidate.ordinary();Environment env=request.environment();
        Label noSelected=b.label("actor-loan-no-selected-source"),done=b.label("actor-loan-source-escape-complete");Reg found=zero(b);
        var readFrame=env.dynamicReadFrame();R8NativeDynamicReadLoans.Origin origin=null;
        if(reference!=null&&readFrame!=null){
            var registry=readFrame.actual()==null?Objects.requireNonNull(authority.retainedActorDynamicReadRegistryLocked(b,request,spawn,reserved,readFrame.retainedEntry(),denied,invalid)):readFrame.actual();
            origin=R8NativeDynamicReadLoans.originLocked(b,env,directory,registry,reference,invalid);
        }
        if(reference!=null){
            b.branchZero(reference.leaseId(),noSelected);var bound=env.frameLoans();R8NativeOrdinaryLoanEntry.EntryRows entered=null;
            if(bound==null)b.jump(denied);
            else if(bound.retainedEntry()==null)entered=bound.actual();
            else if(R8NativeOrdinaryLoanEntry.needsCapture(bound.retainedEntry())){
                var retained=Objects.requireNonNull(authority.retainedActorSourceLoansLocked(b,request,spawn,reserved,bound.retainedEntry(),denied,invalid));
                entered=R8NativeOrdinaryLoanEntry.verifyRetained(b,env,bound.retainedEntry(),retained,directory,invalid);
            }
            if(entered!=null){
                equal(b,entered.scope(),env.scope(),invalid);equal(b,entered.lifetime(),grant.sourceScopeLifetime(),invalid);nonzero(b,entered.frameReceipt(),invalid);nonzero(b,entered.captureEvidence(),invalid);
                for(var saved:entered.loans())if(saved.passMode().equals("BORROW")){
                    Label next=b.label("actor-loan-other-source-entry");b.branchZero(saved.hasLease(),next);
                    Reg direct=R8NativeOrdinaryStorageView.ancestor(b,directory,reference,saved.lease(),invalid),nested=b.literal(0);
                    if(origin!=null)b.move(nested,and(b,origin.present(),and(b,eq(b,origin.sourceKind(),b.literal(1)),eq(b,origin.arrayLease(),saved.lease()))));
                    b.branchZero(binary(b,"OR",direct,nested),next);constant(b,and(b,direct,nested),0,invalid);constant(b,found,0,invalid);b.literal(found,1);
                    Label directSource=b.label("actor-loan-direct-ordinary-source"),sourceReady=b.label("actor-loan-ordinary-source-proven");b.branchZero(nested,directSource);SourceEscape proof=grant.sourceEscape();
                    if(origin==null||proof==null||proof.nestedReadRootLease()==null||proof.nestedReadGroup()==null)b.jump(denied);
                    else{
                        List<Reg> captured=List.of(origin.ticket(),origin.frameReceipt(),origin.captureEvidence(),origin.parameter(),origin.piece(),origin.originalReceipt(),origin.rootLease(),origin.group());
                        List<Reg> expected=List.of(entered.ticket(),entered.frameReceipt(),entered.captureEvidence(),b.literal(saved.ordinal()),b.literal(saved.piece()),saved.originalReceipt(),proof.nestedReadRootLease(),proof.nestedReadGroup());
                        for(int i=0;i<captured.size();i++)equal(b,captured.get(i),expected.get(i),denied);
                        verifyEscapeProof(b,env,spawn,candidate,proof,saved.allowedStorageDestination(),entered.ticket(),entered.frameReceipt(),entered.captureEvidence(),entered.lifetime(),saved.ordinal(),saved.piece(),saved.originalReceipt(),saved.lease(),saved.typeIndex(),candidate.allocation(),candidate.generation(),directory,denied,invalid);
                    }
                    b.jump(sourceReady);b.mark(directSource);
                    verifyEscapeProof(b,env,spawn,candidate,grant.sourceEscape(),saved.allowedStorageDestination(),entered.ticket(),entered.frameReceipt(),entered.captureEvidence(),entered.lifetime(),saved.ordinal(),saved.piece(),saved.originalReceipt(),saved.lease(),saved.typeIndex(),saved.allocation(),saved.generation(),directory,denied,invalid);
                    if(grant.sourceEscape()!=null&&grant.sourceEscape().nestedReadRootLease()!=null)constant(b,grant.sourceEscape().nestedReadRootLease(),0,denied);
                    if(grant.sourceEscape()!=null&&grant.sourceEscape().nestedReadGroup()!=null)constant(b,grant.sourceEscape().nestedReadGroup(),0,denied);b.mark(sourceReady);b.mark(next);
                }
            }
        }else b.branchZero(candidate.dynamic().view().borrowed(),noSelected);
        // A derived element reference and a nested whole-array loan both retain the actual originating dynamic BORROW policy.
        var dynamicBound=env.dynamicFrameLoans();R8NativeDynamicLoanEntry.EntryRows dynamicRows=null;
        if(dynamicBound==null)b.jump(denied);
        else if(dynamicBound.retainedEntry()==null)dynamicRows=dynamicBound.actual();
        else if(R8NativeDynamicLoanEntry.needsCapture(dynamicBound.retainedEntry())){
            var retained=Objects.requireNonNull(authority.retainedActorDynamicSourceLoansLocked(b,request,spawn,reserved,dynamicBound.retainedEntry(),denied,invalid));
            dynamicRows=R8NativeDynamicLoanEntry.verifyRetained(b,env,dynamicBound.retainedEntry(),retained,directory,invalid);
        }
        if(dynamicRows!=null){
            equal(b,dynamicRows.scope(),env.scope(),invalid);equal(b,dynamicRows.lifetime(),grant.sourceScopeLifetime(),invalid);nonzero(b,dynamicRows.frameReceipt(),invalid);nonzero(b,dynamicRows.captureEvidence(),invalid);
            for(var saved:dynamicRows.loans()){
                Label next=b.label("actor-loan-other-dynamic-source-entry");b.branchZero(saved.active(),next);
                Reg ancestor=reference!=null?R8NativeOrdinaryStorageView.ancestor(b,directory,reference,saved.lease(),invalid):R8NativeDynamicLowering.ancestor(b,candidate.dynamic().view(),directory,table(b,directory,"LeaseRecord",invalid),saved.lease(),invalid);
                Reg nested=b.literal(0);if(origin!=null)b.move(nested,and(b,origin.present(),and(b,eq(b,origin.sourceKind(),b.literal(0)),eq(b,origin.arrayLease(),saved.lease()))));
                b.branchZero(binary(b,"OR",ancestor,nested),next);constant(b,and(b,ancestor,nested),0,invalid);constant(b,found,0,invalid);b.literal(found,1);
                Label direct=b.label("actor-loan-direct-dynamic-source"),selected=b.label("actor-loan-dynamic-source-proven");b.branchZero(nested,direct);
                SourceEscape proof=grant.sourceEscape();
                if(origin==null||proof==null||proof.nestedReadRootLease()==null||proof.nestedReadGroup()==null)b.jump(denied);
                else{
                    List<Reg> actual=List.of(origin.ticket(),origin.frameReceipt(),origin.captureEvidence(),origin.parameter(),origin.piece(),origin.originalReceipt(),origin.rootLease(),origin.group());
                    List<Reg> expected=List.of(dynamicRows.ticket(),dynamicRows.frameReceipt(),dynamicRows.captureEvidence(),b.literal(saved.ordinal()),b.literal(saved.piece()),saved.originalReceipt(),proof.nestedReadRootLease(),proof.nestedReadGroup());
                    for(int i=0;i<actual.size();i++)equal(b,actual.get(i),expected.get(i),denied);
                    verifyEscapeProof(b,env,spawn,candidate,proof,saved.allowedDestination(),dynamicRows.ticket(),dynamicRows.frameReceipt(),dynamicRows.captureEvidence(),dynamicRows.lifetime(),saved.ordinal(),saved.piece(),saved.originalReceipt(),saved.lease(),saved.typeIndex(),candidate.allocation(),candidate.generation(),directory,denied,invalid);
                }
                b.jump(selected);b.mark(direct);
                verifyEscapeProof(b,env,spawn,candidate,proof,saved.allowedDestination(),dynamicRows.ticket(),dynamicRows.frameReceipt(),dynamicRows.captureEvidence(),dynamicRows.lifetime(),saved.ordinal(),saved.piece(),saved.originalReceipt(),saved.lease(),saved.typeIndex(),saved.allocation(),saved.generation(),directory,denied,invalid);
                if(proof!=null&&proof.nestedReadRootLease()!=null)constant(b,proof.nestedReadRootLease(),0,denied);if(proof!=null&&proof.nestedReadGroup()!=null)constant(b,proof.nestedReadGroup(),0,denied);
                equal(b,saved.sourceLifetime(),candidate.lifetime(),denied);b.mark(selected);b.mark(next);
            }
        }
        if(origin!=null){Label noOrigin=b.label("actor-loan-no-nested-dynamic-origin");b.branchZero(origin.present(),noOrigin);constant(b,found,1,denied);b.mark(noOrigin);}
        if(reference==null)nonzero(b,found,denied);
        b.branchZero(found,noSelected);b.jump(done);b.mark(noSelected);
        if(grant.sourceEscape()!=null){constant(b,grant.sourceEscape().originalReceipt(),0,denied);constant(b,grant.sourceEscape().sourceLease(),0,denied);if(grant.sourceEscape().nestedReadRootLease()!=null)constant(b,grant.sourceEscape().nestedReadRootLease(),0,denied);if(grant.sourceEscape().nestedReadGroup()!=null)constant(b,grant.sourceEscape().nestedReadGroup(),0,denied);}b.mark(done);
    }
    private static void verifyEscapeProof(R8WordBuilder b,Environment env,R8NativeActorServices.Spawn spawn,Candidate candidate,SourceEscape proof,R8SymbolCodec.RecordValue destination,
                                          Reg ticket,Reg frameReceipt,Reg capture,Reg sourceScopeLifetime,int ordinal,int piece,Reg originalReceipt,Reg sourceLease,Reg type,Reg allocation,Reg generation,Reg directory,Label denied,Label invalid){
        if(destination==null||proof==null){b.jump(denied);return;}
        List<Reg> supplied=List.of(proof.ticket(),proof.frameReceipt(),proof.captureEvidence(),proof.ordinal(),proof.piece(),proof.originalReceipt(),proof.sourceLease(),proof.selectedLease(),proof.sourceType(),proof.sourceScope(),proof.sourceScopeLifetime(),proof.referenceLifetime(),proof.recipientScope(),proof.recipientLifetime());
        List<Reg> expected=List.of(ticket,frameReceipt,capture,b.literal(ordinal),b.literal(piece),originalReceipt,sourceLease,candidate.parent(),type,env.scope(),sourceScopeLifetime,candidate.lifetime(),spawn.actorScope(),spawn.actorLifetime());
        for(int i=0;i<expected.size();i++)equal(b,supplied.get(i),expected.get(i),denied);equal(b,allocation,candidate.allocation(),denied);equal(b,generation,candidate.generation(),denied);
        R8NativeSharedTransport.exactProfile(b,directory,proof.destinationProfile(),destination,invalid);nonzero(b,proof.destinationEvidence(),denied);
    }
    private static Reg zero(R8WordBuilder b){Reg result=b.fresh();b.literal(result,0);return result;}
    private static void metadataCapacity(R8WordBuilder b,Reg directory,Counts counts,Label denied,Label invalid){
        List<String> kinds=List.of("DescriptorHeader","SliceDescriptor","LeaseRecord","LogicalViewRecord");
        List<Reg> requested=List.of(counts.descriptors(),counts.slices(),counts.leases(),counts.logicalViews());for(int i=0;i<kinds.size();i++){
            Table table=table(b,directory,kinds.get(i),invalid);atMost(b,checkedAdd(b,table.used(),requested.get(i),invalid),table.capacity(),denied);
        }
    }
    private static Reg metadataBytes(R8WordBuilder b,Reg directory,Candidate candidate,Leaf leaf,Reg newLoan,List<Staged> previous,Label invalid){
        Reg bytes=b.fresh();b.literal(bytes,R8NativeSidecars.stride(leaf.dynamic()?"DynamicArrayPayload":"ReferencePayload"));
        if(!leaf.dynamic())b.move(bytes,checkedAdd(b,bytes,checkedMultiply(b,referencePath(b,directory,candidate.ordinary(),invalid).used(),R8NativeSidecars.stride("PathStepRecord"),invalid),invalid));
        Label done=b.label("actor-loan-metadata-existing-lease");b.branchZero(newLoan,done);
        Table ids=slice(b,directory,field(b,candidate.allocationRow(),"AllocationHeader","lease_table_ref"),"ID_WORD",invalid);
        Reg count=b.fresh();b.move(count,checkedAdd(b,ids.used(),b.literal(1),invalid));
        for(Staged prior:previous){Reg same=and(b,prior.newLoan(),eq(b,prior.receipt().allocation(),candidate.allocation()));b.move(count,checkedAdd(b,count,same,invalid));}
        b.move(bytes,checkedAdd(b,bytes,checkedMultiply(b,count,8,invalid),invalid));b.mark(done);return bytes;
    }
    private static void pair(R8WordBuilder b,Reg directory,Staged a,Staged c,Label denied,Label invalid){
        Label distinct=b.label("actor-loans-pair-distinct");b.branchZero(a.independent(),distinct);b.branchZero(c.independent(),distinct);
        if(a.receipt().leaf().moving()&&a.receipt().leaf().type().linear()||c.receipt().leaf().moving()&&c.receipt().leaf().type().linear())constant(b,eq(b,a.receipt().leaf().source(),c.receipt().leaf().source()),0,denied);
        b.branchZero(not(b,R8NativeFixedBorrowGroup.same(b,a.receipt().group(),c.receipt().group())),distinct);
        if(a.receipt().leaf().write()||c.receipt().leaf().write()){
            b.branchZero(and(b,eq(b,a.receipt().allocation(),c.receipt().allocation()),eq(b,a.receipt().generation(),c.receipt().generation())),distinct);
            if(a.receipt().leaf().dynamic()||c.receipt().leaf().dynamic())b.jump(denied);
            else{
                Reg overlap=and(b,ult(b,a.lower(),a.upper()),and(b,ult(b,c.lower(),c.upper()),and(b,ult(b,a.lower(),c.upper()),ult(b,c.lower(),a.upper()))));constant(b,overlap,0,denied);
                Label noView=b.label("actor-loans-pair-no-logical-proof");b.branchZero(and(b,not(b,eq(b,a.logicalView(),b.literal(0))),not(b,eq(b,c.logicalView(),b.literal(0)))),noView);
                String k="LogicalViewRecord";Table views=table(b,directory,k,invalid);Reg first=lookup(b,views,a.logicalView(),invalid),second=lookup(b,views,c.logicalView(),invalid);
                Reg zeroStride=and(b,eq(b,field(b,first,k,"stride_bytes"),b.literal(0)),eq(b,field(b,second,k,"stride_bytes"),b.literal(0)));
                Reg sameIndex=and(b,eq(b,field(b,first,k,"element_type"),field(b,second,k,"element_type")),and(b,eq(b,field(b,first,k,"count"),field(b,second,k,"count")),eq(b,field(b,first,k,"index"),field(b,second,k,"index"))));
                constant(b,and(b,zeroStride,sameIndex),0,denied);b.jump(distinct);
                b.mark(noView);Reg empty=and(b,eq(b,a.lower(),a.upper()),eq(b,c.lower(),c.upper()));constant(b,and(b,empty,eq(b,a.lower(),c.lower())),0,denied);
            }
        }
        b.mark(distinct);
    }
    static Pending stage(R8WordBuilder b,R8NativeActorServices.Request request,R8NativeActorServices.Spawn spawn,Authority authority,Plans plans,MovingForest forest,Label denied,Label unknown){
        if(plans.leaves().isEmpty())return null;Environment env=request.environment();Reservation reserved=Objects.requireNonNull(authority.reserveActorLoans(b,request,spawn,plans,denied,unknown));binding(b,request,spawn,reserved,unknown);
        Runtime rt=reserved.runtime();Reg directory=directory(b,rt.context(),unknown),gate=directoryLock(b,directory);constant(b,eq(b,gate,reserved.atomicGate()),0,unknown);
        Label refused=b.label("actor-loan-preflight-denied"),invalid=b.label("actor-loan-preflight-unknown"),done=b.label("actor-loan-preflight-ready");
        Counts counts=new Counts(zero(b),zero(b),zero(b),zero(b));Reg metadata=zero(b),groupExtra=zero(b);List<Staged> staged=new ArrayList<>();acquire(b,reserved.atomicGate());acquire(b,gate);
        var groupRange=R8NativeFixedBorrowGroup.reserve(b,reserved.identities());
        for(Leaf leaf:plans.leaves()){
            Reg present=and(b,leaf.active(),not(b,eq(b,leaf.source(),b.literal(0)))),moving=zero(b),replacement=zero(b),independent=zero(b),newLoan=zero(b),lower=zero(b),upper=zero(b),logical=zero(b);
            var receipt=new Receipt(leaf,present,moving,zero(b),zero(b),zero(b),zero(b),zero(b),zero(b),zero(b),zero(b),R8NativeFixedBorrowGroup.empty(b));
            Label inactive=b.label("actor-loan-inactive"),nullValue=b.label("actor-loan-active-null"),separate=b.label("actor-loan-independent-source");
            b.branchZero(leaf.active(),inactive);b.branchZero(leaf.source(),nullValue);
            var top=coMoving(leaf,forest);if(top!=null){
                Reference source=reference(b,directory,leaf.source(),env.index(b,leaf.type()),refused,invalid);
                equal(b,top.alias().active(),and(b,present,eq(b,source.leaseId(),b.literal(0))),invalid);equal(b,top.alias().descriptor(),leaf.source(),invalid);equal(b,top.alias().typeIndex(),env.index(b,leaf.type()),invalid);
                b.branchZero(top.moving(),separate);
                equal(b,top.allocation(),source.allocationId(),invalid);equal(b,top.generation(),source.generation(),invalid);
                nonzero(b,top.replacement(),invalid);b.literal(moving,1);b.move(replacement,top.replacement());b.move(receipt.allocation(),source.allocationId());b.move(receipt.generation(),source.generation());b.move(receipt.sourceLifetime(),source.life());b.jump(inactive);b.mark(separate);
            }else b.mark(separate);
            b.literal(independent,1);
            Grant grant=Objects.requireNonNull(authority.actorLoanLocked(b,request,spawn,reserved,leaf,refused,invalid));
            Candidate candidate;R8NativeFixedBorrowGroup.Path path=null;
            if(leaf.dynamic()){
                if(grant.group()!=null)constant(b,grant.group().group(),0,refused);
                candidate=independent(b,request,spawn,reserved,leaf,directory,refused,invalid);
            }else{
                Reference source=reference(b,directory,leaf.source(),env.index(b,leaf.type()),refused,invalid);
                path=R8NativeFixedBorrowGroup.choose(b,groupRange,env,directory,leaf.type(),leaf.source(),independent,receipt.allocation(),receipt.generation(),
                        source.leaseId(),spawn.actorId(),spawn.actorScope(),receipt.descriptor(),receipt.group(),leaf.moving(),true,grant.group(),refused,invalid);
                candidate=selectOrdinary(b,request,spawn,reserved,leaf,directory,path,source,refused,invalid);
                Label noGroup=b.label("actor-loan-preserve-original-lease");b.branchZero(receipt.group().group(),noGroup);b.move(receipt.lease(),candidate.parent());b.mark(noGroup);
            }
            b.move(newLoan,not(b,R8NativeFixedBorrowGroup.selected(b,receipt.group())));
            if(forest!=null)constant(b,R8NativeOwnerForest.containsMovingAllocation(b,forest.grant(),forest.ownerCount(),candidate.allocation(),invalid),0,refused);
            verifyGrant(b,request,spawn,reserved,leaf,candidate,grant,directory,refused,invalid);
            verifySourceEscape(b,request,spawn,reserved,authority,candidate,grant,directory,refused,invalid);
            if(top!=null)equal(b,grant.sourceOccurrence(),top.alias().sourceOccurrence(),invalid);
            b.move(receipt.allocation(),candidate.allocation());b.move(receipt.generation(),candidate.generation());b.move(receipt.parentLease(),candidate.parent());b.move(receipt.access(),candidate.access());b.move(receipt.sourceLifetime(),candidate.lifetime());
            b.move(lower,candidate.lower());b.move(upper,candidate.upper());b.move(logical,candidate.logicalView());
            b.move(counts.descriptors(),checkedAdd(b,counts.descriptors(),b.literal(1),invalid));b.move(counts.leases(),checkedAdd(b,counts.leases(),newLoan,invalid));
            b.move(counts.slices(),checkedAdd(b,counts.slices(),leaf.dynamic()?b.literal(2):checkedAdd(b,b.literal(2),newLoan,invalid),invalid));b.move(counts.logicalViews(),checkedAdd(b,counts.logicalViews(),not(b,eq(b,logical,b.literal(0))),invalid));
            b.move(groupExtra,checkedAdd(b,groupExtra,and(b,R8NativeFixedBorrowGroup.selected(b,receipt.group()),eq(b,logical,b.literal(0))),invalid));
            b.move(metadata,checkedAdd(b,metadata,metadataBytes(b,directory,candidate,leaf,newLoan,staged,invalid),invalid));b.jump(inactive);
            b.mark(nullValue);if(leaf.dynamic()||!R8TypedCore.bool(leaf.type().definition(),"nullable"))b.jump(refused);b.mark(inactive);
            staged.add(new Staged(receipt,independent,newLoan,replacement,lower,upper,logical,grant,path,zero(b),zero(b)));
        }
        var mixed=forest==null?null:forest.owners().ordinaryGroup();R8NativeFixedBorrowGroup.Prepared group=null;
        if(R8NativeNestedBorrowGroup.combined(mixed)){
            List<R8NativeNestedBorrowGroup.FixedSource> sources=new ArrayList<>();
            for(Staged row:staged)if(row.group()!=null){
                Grant grant=row.grant();Leaf leaf=row.receipt().leaf();
                sources.add(new R8NativeNestedBorrowGroup.FixedSource(row.group(),leaf.ordinal(),leaf.piece(),grant.sourceOccurrence(),grant.sourceActorGeneration(),grant.sourceScopeLifetime(),
                        grant.recipientActorGeneration(),grant.recipientLifetime(),grant.authorityEvidence(),grant.lifetimeEvidence(),grant.leaseEvidence(),grant.reservationEvidence()));
            }
            R8NativeActorOwnerTransport.stageCombinedLocked(b,env,rt,directory,forest.owners(),groupRange,sources,reserved.atomicGate(),refused,invalid);
        }else{mixed=null;group=R8NativeFixedBorrowGroup.stage(b,rt,env,directory,groupRange,staged.stream().map(Staged::group).filter(Objects::nonNull).toList(),refused,invalid);}
        for(int i=0;i<staged.size();i++)for(int j=0;j<i;j++)pair(b,directory,staged.get(j),staged.get(i),refused,invalid);
        metadataCapacity(b,directory,counts,refused,invalid);atMost(b,metadata,reserved.metadataCapacity(),refused);
        Reg ids=checkedAdd(b,checkedAdd(b,checkedMultiply(b,counts.descriptors(),11,invalid),counts.logicalViews(),invalid),groupExtra,invalid);atMost(b,checkedAdd(b,reserved.identities().cursor(),ids,invalid),reserved.identities().end(),refused);
        release(b,gate);release(b,reserved.atomicGate());b.jump(done);b.mark(refused);release(b,gate);release(b,reserved.atomicGate());b.jump(denied);
        b.mark(invalid);release(b,gate);release(b,reserved.atomicGate());b.jump(unknown);b.mark(done);return new Pending(plans,reserved,counts,staged,group,mixed,groupRange);
    }
    static void excludeMetadataScratch(R8WordBuilder b,R8NativeActorMetadataPrefix.Material material,Pending pending,Label unknown){
        if(pending==null)return;
        for(Staged row:pending.staged())if(row.group()!=null&&row.group().member().claim()!=null){
            Label inactive=b.label("spawn-prefix-fixed-group-scratch-inactive");b.branchZero(row.receipt().group().group(),inactive);R8NativeActorMetadataPrefix.excludeScratch(b,material,row.group().member().claim().freeScratch(),unknown);b.mark(inactive);
        }
    }
    /** Actual fixed groups precede independent new loans; the retained shared identity cursor is advanced only in the shadow. */
    static void previewMetadataLocked(R8WordBuilder b,R8NativeActorServices.Request request,R8NativeActorServices.Spawn spawn,Authority authority,
                                      Pending pending,Runtime runtime,Reg directory,R8NativeActorMetadataPrefix.State state,R8NativeActorServices.StartProof start,
                                      Reg event,Reg clock,Label grow,Label unknown){
        if(pending==null)return;Environment env=request.environment();Reservation reserved=pending.reservation();binding(b,request,spawn,reserved,unknown);
        equal(b,reserved.identities().cursor(),pending.groupRange().start(),unknown);
        if(pending.mixed()==null){
            if(start!=null)reobserveGroupLocked(b,request,spawn,authority,pending,directory,start,event,clock,unknown);
            for(boolean controls:List.of(false,true))for(var path:pending.group().paths())if(R8NativeFixedBorrowGroup.control(path.type())==controls){
                Label inactive=b.label("spawn-prefix-fixed-group-inactive");b.branchZero(path.receipt().group(),inactive);var member=path.member();
                R8NativeActorMetadataPrefix.preview(b,state,runtime,directory,path.type(),path.source(),env.index(b,path.type()),member.actor(),member.scope(),member.lease(),member.identities(),grow,unknown);b.mark(inactive);
            }
        }
        Reg cursor=b.fresh();b.move(cursor,pending.groupRange().shadow().cursor());IdentityRange shadow=new IdentityRange(cursor,reserved.identities().end());
        Runtime metadata=R8NativeArenaAllocator.leaseMetadataRuntime(b,runtime);
        for(Staged row:pending.staged()){
            Receipt receipt=row.receipt();Leaf leaf=receipt.leaf();Label inactive=b.label("spawn-prefix-independent-inactive");b.branchZero(row.independent(),inactive);b.branchZero(row.newLoan(),inactive);
            Candidate current=independent(b,request,spawn,reserved,leaf,directory,unknown,unknown);verifyGrant(b,request,spawn,reserved,leaf,current,row.grant(),directory,unknown,unknown);verifySourceEscape(b,request,spawn,reserved,authority,current,row.grant(),directory,unknown,unknown);
            equal(b,current.allocation(),receipt.allocation(),unknown);equal(b,current.generation(),receipt.generation(),unknown);equal(b,current.parent(),receipt.parentLease(),unknown);equal(b,current.access(),receipt.access(),unknown);
            equal(b,current.lifetime(),receipt.sourceLifetime(),unknown);equal(b,current.lower(),row.lower(),unknown);equal(b,current.upper(),row.upper(),unknown);equal(b,current.logicalView(),row.logicalView(),unknown);
            Reg pathCount=leaf.dynamic()?b.literal(0):referencePath(b,directory,current.ordinary(),unknown).used();
            R8NativeActorMetadataPrefix.previewChildLoan(b,state,metadata,directory,leaf.source(),env.index(b,leaf.type()),current.allocationRow(),current.allocation(),current.generation(),current.parent(),pathCount,current.logicalView(),leaf.length(),leaf.capacity(),leaf.dynamic(),shadow,spawn.actorId(),spawn.actorScope(),!leaf.dynamic(),grow,unknown);
            b.mark(inactive);
        }
    }
    private static R8NativeOwnerForest.TopAliasResult publishedAlias(Leaf leaf,List<R8NativeOwnerForest.TopAliasResult> aliases){
        R8NativeOwnerForest.TopAliasResult result=null;for(var row:aliases)if(row.alias().ordinal()==leaf.ordinal()&&row.alias().piece()==leaf.piece()){
            if(result!=null||!row.alias().mode().equals(leaf.parameter().passMode())||!row.alias().path().equals(leaf.path()))throw invalid("Exact published top alias population differs");result=row;
        }return result;
    }
    private static void hold(R8WordBuilder b,Reg directory,Staged row){
        Label done=b.label("actor-loan-hold-done"),descriptor=b.label("actor-loan-hold-descriptor"),lease=b.label("actor-loan-hold-lease");
        b.branchZero(row.attempted(),done);var receipt=row.receipt();
        String a="AllocationHeader";Reg allocation=lookup(b,table(b,directory,a,descriptor),receipt.allocation(),descriptor);
        equal(b,field(b,allocation,a,"generation"),receipt.generation(),descriptor);setField(b,allocation,a,"state",b.literal(R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","UNKNOWN")));
        b.mark(descriptor);b.branchZero(receipt.descriptor(),lease);String h="DescriptorHeader";Reg desc=lookup(b,table(b,directory,h,lease),receipt.descriptor(),lease);
        setField(b,desc,h,"state",b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","UNKNOWN")));
        b.mark(lease);b.branchZero(receipt.lease(),done);String l="LeaseRecord";Reg record=lookup(b,table(b,directory,l,done),receipt.lease(),done);
        equal(b,field(b,record,l,"allocation_id"),receipt.allocation(),done);equal(b,field(b,record,l,"generation"),receipt.generation(),done);
        setField(b,record,l,"state",b.literal(R8NativeSidecars.enumCode("ENUM_LEASE_STATE","UNKNOWN")));b.mark(done);
    }
    static void reobserveGroupLocked(R8WordBuilder b,R8NativeActorServices.Request request,R8NativeActorServices.Spawn spawn,Authority authority,Pending pending,
                                     Reg directory,R8NativeActorServices.StartProof proof,Reg event,Reg clock,Label invalid){
        if(pending==null)return;Environment env=request.environment();Reservation reserved=pending.reservation();
        proof.verifyCarrier(b,env,directory,spawn,event,clock,invalid);
        // Reobserve the original grouped grants and source ancestry against actual gated START before any holder is changed.
        for(Staged row:pending.staged())if(row.group()!=null){
            Receipt receipt=row.receipt();Label skip=b.label("actor-loan-not-grouped");b.branchZero(receipt.group().group(),skip);
            Candidate current=groupedCandidate(b,env,directory,row.group(),invalid,invalid);
            verifyGrant(b,request,spawn,reserved,receipt.leaf(),current,row.grant(),directory,invalid,invalid);
            verifySourceEscape(b,request,spawn,reserved,authority,current,row.grant(),directory,invalid,invalid);
            equal(b,current.allocation(),receipt.allocation(),invalid);equal(b,current.generation(),receipt.generation(),invalid);equal(b,current.parent(),receipt.lease(),invalid);
            equal(b,current.lower(),row.lower(),invalid);equal(b,current.upper(),row.upper(),invalid);equal(b,current.logicalView(),row.logicalView(),invalid);equal(b,current.lifetime(),receipt.sourceLifetime(),invalid);equal(b,current.access(),receipt.access(),invalid);b.mark(skip);
        }
    }
    static Publication commitLocked(R8WordBuilder b,R8NativeActorServices.Request request,R8NativeActorServices.Spawn spawn,Authority authority,Pending pending,
                              R8NativeActorServices.StartProof proof,Reg startEvent,Reg startClock,List<Slot> arguments,
                              List<R8NativeOwnerForest.TopAliasResult> actualAliases,Reg directory,Label unknown){
        if(pending==null)return null;Environment env=request.environment();Reservation reserved=pending.reservation();Runtime rt=reserved.runtime();
        binding(b,request,spawn,reserved,unknown);Label invalid=unknown;proof.verifyCarrier(b,env,directory,spawn,startEvent,startClock,invalid);
        List<List<Reg>> words=new ArrayList<>();for(Slot argument:arguments)words.add(new ArrayList<>(argument.registers()));
        R8NativeFixedBorrowGroup.commit(b,rt,env,directory,pending.group(),invalid);
        for(Staged row:pending.staged()){
            Receipt receipt=row.receipt();Leaf leaf=receipt.leaf();Label absent=b.label("actor-loan-no-publication"),independent=b.label("actor-loan-publish-independent"),replace=b.label("actor-loan-publish-replacement");
            b.branchZero(receipt.present(),absent);b.branchZero(receipt.coMoving(),independent);
            var alias=publishedAlias(leaf,actualAliases);
            if(alias==null)b.jump(invalid);else{
                constant(b,alias.moving(),1,invalid);equal(b,alias.alias().descriptor(),leaf.source(),invalid);equal(b,alias.replacement(),row.movingReplacement(),invalid);
                equal(b,alias.allocation(),receipt.allocation(),invalid);equal(b,alias.generation(),receipt.generation(),invalid);
                Reference ref=reference(b,directory,alias.replacement(),env.index(b,leaf.type()),invalid,invalid);String h="DescriptorHeader";
                equal(b,field(b,ref.descriptor(),h,"owner_actor_id"),spawn.actorId(),invalid);equal(b,field(b,ref.descriptor(),h,"scope_id"),spawn.actorScope(),invalid);
                equal(b,ref.allocationId(),receipt.allocation(),invalid);equal(b,ref.generation(),receipt.generation(),invalid);constant(b,ref.leaseId(),0,invalid);
                b.move(receipt.descriptor(),alias.replacement());b.jump(replace);
            }
            b.mark(independent);constant(b,row.independent(),1,invalid);Label separate=b.label("actor-loan-new-child-lease");b.branchZero(receipt.group().group(),separate);
            Reference received=reference(b,directory,receipt.descriptor(),env.index(b,leaf.type()),invalid,invalid);
            equal(b,received.leaseId(),receipt.lease(),invalid);equal(b,received.allocationId(),receipt.allocation(),invalid);equal(b,received.generation(),receipt.generation(),invalid);
            equal(b,field(b,received.descriptor(),"DescriptorHeader","owner_actor_id"),spawn.actorId(),invalid);equal(b,field(b,received.descriptor(),"DescriptorHeader","scope_id"),spawn.actorScope(),invalid);
            Reg controlling=lookup(b,table(b,directory,"LeaseRecord",invalid),receipt.lease(),invalid);equal(b,field(b,controlling,"LeaseRecord","holder_scope"),spawn.actorScope(),invalid);equal(b,field(b,controlling,"LeaseRecord","access"),receipt.access(),invalid);
            b.jump(replace);b.mark(separate);Candidate candidate=independent(b,request,spawn,reserved,leaf,directory,invalid,invalid);
            verifyGrant(b,request,spawn,reserved,leaf,candidate,row.grant(),directory,invalid,invalid);
            verifySourceEscape(b,request,spawn,reserved,authority,candidate,row.grant(),directory,invalid,invalid);
            equal(b,candidate.allocation(),receipt.allocation(),invalid);equal(b,candidate.generation(),receipt.generation(),invalid);equal(b,candidate.parent(),receipt.parentLease(),invalid);
            equal(b,candidate.lifetime(),receipt.sourceLifetime(),invalid);equal(b,candidate.lower(),row.lower(),invalid);equal(b,candidate.upper(),row.upper(),invalid);equal(b,candidate.logicalView(),row.logicalView(),invalid);
            R8NativeArenaAllocator.LeaseTransition result;
            if(leaf.dynamic()){
                var prepared=R8NativeArenaAllocator.prepareDynamicBorrowLocked(b,rt,directory,candidate.dynamic(),reserved.identities(),invalid,invalid);
                b.move(receipt.descriptor(),prepared.descriptorId());b.move(receipt.lease(),prepared.leaseId());b.literal(row.attempted(),1);
                result=R8NativeArenaAllocator.commitDynamicBorrowLocked(b,prepared);
            }else{
                var candidateRef=new R8NativeArenaAllocator.CallBorrowCandidate(candidate.ordinary(),leaf.source(),env.index(b,leaf.type()),spawn.actorId(),spawn.actorScope(),candidate.rights(),candidate.access(),candidate.parent());
                var prepared=R8NativeArenaAllocator.prepareActorCallBorrowLocked(b,rt,directory,candidateRef,reserved.identities(),invalid,invalid);
                b.move(receipt.descriptor(),prepared.descriptorId());b.move(receipt.lease(),prepared.leaseId());b.literal(row.attempted(),1);
                result=R8NativeArenaAllocator.commitCallBorrowLocked(b,prepared);
            }
            b.literal(row.published(),1);equal(b,result.descriptorId(),receipt.descriptor(),invalid);equal(b,result.leaseId(),receipt.lease(),invalid);
            equal(b,result.allocationId(),receipt.allocation(),invalid);equal(b,result.generation(),receipt.generation(),invalid);equal(b,result.holderScope(),spawn.actorScope(),invalid);equal(b,result.access(),receipt.access(),invalid);
            if(leaf.moving()&&leaf.type().linear())R8NativeArenaAllocator.commitScopedAliasMoveLocked(b,rt,directory,leaf.source(),env.index(b,leaf.type()),invalid);
            b.mark(replace);nonzero(b,receipt.descriptor(),invalid);b.mark(absent);
            if(leaf.ordinal()>=arguments.size()||leaf.piece()>=words.get(leaf.ordinal()).size())throw invalid("Exact actor loan recipient piece population differs");
            Reg newWord=b.fresh();b.move(newWord,words.get(leaf.ordinal()).get(leaf.piece()));Label keep=b.label("actor-loan-keep-inactive-piece");b.branchZero(receipt.present(),keep);b.move(newWord,receipt.descriptor());b.mark(keep);words.get(leaf.ordinal()).set(leaf.piece(),newWord);
        }
        List<Receipt> receipts=pending.staged().stream().map(Staged::receipt).toList();
        Observed observed=Objects.requireNonNull(authority.actorLoansCommittedLocked(b,spawn,reserved,receipts,startEvent,startClock,invalid));nonzero(b,observed.evidence(),invalid);
        if(observed.originalReceipts().size()!=receipts.size())throw invalid("Exact actor loan receipt population differs");
        for(int i=0;i<receipts.size();i++){
            Receipt receipt=receipts.get(i);Reg actual=observed.originalReceipts().get(i);Label inactive=b.label("actor-loan-receipt-inactive"),known=b.label("actor-loan-receipt-known");
            b.branchZero(receipt.leaf().active(),inactive);nonzero(b,actual,invalid);b.jump(known);b.mark(inactive);constant(b,actual,0,invalid);b.mark(known);b.move(receipt.originalReceipt(),actual);
        }
        List<Slot> receiver=new ArrayList<>();for(int i=0;i<arguments.size();i++){
            Slot argument=arguments.get(i);receiver.add(new Slot(argument.id(),argument.type(),argument.pieces(),words.get(i)));
        }
        return new Publication(pending,receiver,receipts,observed.evidence(),startEvent,startClock);
    }
    static void holdPendingLocked(R8WordBuilder b,Reg directory,Pending pending,Label unknown){
        if(pending==null)return;R8NativeNestedBorrowGroup.hold(b,directory,pending.mixed(),unknown);R8NativeFixedBorrowGroup.hold(b,directory,pending.group(),unknown);for(Staged row:pending.staged())hold(b,directory,row);
    }
}
