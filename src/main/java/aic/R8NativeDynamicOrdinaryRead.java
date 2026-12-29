package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeArenaAllocator.CallBorrowCandidate;
import aic.R8NativeArenaAllocator.IdentityRange;
import aic.R8NativeArenaAllocator.Runtime;
import aic.R8NativeManagedLowering.Environment;
import aic.R8NativeManagedLowering.ProtectedValue;
import aic.R8NativeManagedLowering.ValueShape;
import aic.R8TypedCore.Graph;
import aic.R8TypedCore.Node;
import aic.R8TypedCore.Type;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import static aic.R8NativeGuardLowering.*;

/** Explicit referent custody for ordinary copyable references read through an actual borrowed array. */
final class R8NativeDynamicOrdinaryRead {
    private R8NativeDynamicOrdinaryRead(){}
    static boolean ordinary(Type type){return type.kind()==aic.R8TypedCore.TypeKind.REFERENCE&&type.copyable()&&type.field("ownership").equals("NONOWNING")&&type.field("rights").equals("RO")&&type.field("access_mode").equals("ORDINARY");}
    static boolean needs(Graph graph,Type type){
        if(ordinary(type))return true;
        return switch(type.kind()){
            case ARRAY,VECTOR->needs(graph,graph.type(type.elementTypeId()));
            case RECORD,TUPLE,UNION,VARIANT->type.components().stream().anyMatch(component->component.typeId()!=null&&needs(graph,graph.type(component.typeId())));
            default->false;
        };
    }
    record Reservation(R8NativeRaceLowering.Region freeScratch,Reg evidence,Reg source,Reg sourceType,Reg index,Reg sourceSite,Reg borrowed,Reg metadataCapacity,R8NativeDynamicReadLoans.Binding registry){}
    record Grant(Reg reservation,Reg event,Reg observation,Reg arrayDescriptor,Reg arrayAllocation,Reg arrayGeneration,Reg arrayLease,Reg index,
                 Reg cell,Reg path,Reg pathGeneration,Reg lower,Reg upper,Reg type,Reg descriptor,Reg allocation,Reg generation,Reg referentLower,Reg referentUpper,
                 Reg sourceActor,Reg sourceScope,Reg sourceScopeLifetime,Reg sourceLease,Reg referenceLifetime,Reg recipientActor,Reg recipientGeneration,Reg recipientScope,Reg recipientLifetime,
                 Reg authorization,Reg lifetimeEvidence,Reg sourcePolicyEvidence,Reg leaseEvidence,Reg entryTicket,Reg frameReceipt,Reg captureEvidence,Reg parameterOrdinal,Reg pieceOrdinal,Reg sourceLoanReceipt){}
    record Receipt(Reg active,Reg present,Reg cell,Reg original,Reg successor,Reg allocation,Reg generation,Reg lease,Reg originalLease){}
    interface Authority {
        Reservation reserveOrdinaryElementRead(R8WordBuilder b,Runtime runtime,Node node,ValueShape source,Reg index,Type result,long sourceSite,Label unavailable,Label unknown);
        R8NativeDynamicReadLoans.Binding retainedDynamicReadRegistryLocked(R8WordBuilder b,Runtime runtime,R8NativeHelperPlans.FunctionEntry entry,Label unavailable,Label unknown);
        R8NativeDynamicLoanEntry.Retained retainedDynamicReadFrameLocked(R8WordBuilder b,Runtime runtime,R8NativeHelperPlans.FunctionEntry entry,Label unavailable,Label unknown);
        Grant ordinaryElementReadLocked(R8WordBuilder b,Runtime runtime,Node node,Reservation reservation,R8NativeOrdinaryDispatch.Occurrence event,Reg cell,ValueShape actual,Label unavailable,Label denied,Label unknown);
        Reg ordinaryElementCopiedLocked(R8WordBuilder b,Runtime runtime,Node node,Reservation reservation,R8NativeOrdinaryDispatch.Occurrence event,List<Receipt> receipts,Label unknown);
        void ordinaryElementUnresolved(R8WordBuilder b,Runtime runtime,Node node,Reservation reservation,R8NativeOrdinaryDispatch.Occurrence event,List<Receipt> receipts,Label unknown);
    }
    record Reserved(Reservation actual,IdentityRange identities,IdentityRange shadowIdentities){}
    static Reserved reserve(R8WordBuilder b,Runtime runtime,Node node,Authority authority,ValueShape source,Reg index,ValueShape result,long sourceSite,Label unavailable,Label unknown){
        Reservation actual=Objects.requireNonNull(authority.reserveOrdinaryElementRead(b,runtime,node,source,index,result.type(),sourceSite,unavailable,unknown));
        long count=Math.max(1,result.pieces().size());Reg cursor=zero(b),end=zero(b),shadowCursor=zero(b),shadowEnd=zero(b);atMost(b,actual.borrowed(),b.literal(1),unknown);
        Label owner=b.label("nested-read-no-identity-reservation");b.branchZero(actual.borrowed(),owner);
        var identities=R8NativeArenaAllocator.reserveIdentityRange(b,runtime,b.literal(Math.multiplyExact(count,12)),unknown);var shadow=R8NativeArenaAllocator.reserveIdentityRange(b,runtime,b.literal(Math.addExact(count,1)),unknown);
        b.move(cursor,identities.cursor());b.move(end,identities.end());b.move(shadowCursor,shadow.cursor());b.move(shadowEnd,shadow.end());b.mark(owner);
        return new Reserved(actual,new IdentityRange(cursor,end),new IdentityRange(shadowCursor,shadowEnd));
    }
    record Capture(Reg ticket,Reg frameReceipt,Reg captureEvidence,Reg ordinal,Reg piece,Reg originalReceipt){}
    private static Reg zero(R8WordBuilder b){Reg value=b.fresh();b.literal(value,0);return value;}
    @FunctionalInterface interface RetainedSource {R8NativeDynamicLoanEntry.Retained actual(R8NativeHelperPlans.FunctionEntry entry);}
    static Capture capturedSource(R8WordBuilder b,Environment env,Reg directory,R8NativeDynamicRace.Footprint footprint,Reg sourceScope,Reg sourceLifetime,Reg recipientLifetime,RetainedSource source,Label unavailable,Label denied,Label invalid){
            Capture actual=new Capture(zero(b),zero(b),zero(b),zero(b),zero(b),zero(b));Reg found=zero(b);var bound=env.dynamicFrameLoans();R8NativeDynamicLoanEntry.EntryRows rows=null;
            if(bound==null)b.jump(unavailable);
            else if(bound.retainedEntry()==null)rows=bound.actual();
            else if(R8NativeDynamicLoanEntry.needsCapture(bound.retainedEntry())){
                var retained=Objects.requireNonNull(source.actual(bound.retainedEntry()));
                rows=R8NativeDynamicLoanEntry.verifyRetained(b,env,bound.retainedEntry(),retained,directory,invalid);
            }
            if(rows!=null){
                equal(b,rows.scope(),env.scope(),invalid);equal(b,rows.lifetime(),recipientLifetime,invalid);nonzero(b,rows.captureEvidence(),invalid);nonzero(b,rows.frameReceipt(),invalid);
                var array=footprint.view();
                for(var saved:rows.loans()){
                    Label other=b.label("nested-read-other-captured-array");b.branchZero(saved.active(),other);b.branchZero(eq(b,saved.lease(),array.ownerBinding()),other);
                    constant(b,found,0,invalid);b.literal(found,1);equal(b,saved.typeIndex(),env.index(b,footprint.source().type()),invalid);
                    equal(b,saved.allocation(),array.allocationId(),invalid);equal(b,saved.generation(),array.generation(),invalid);
                    equal(b,saved.length(),array.length(),invalid);equal(b,saved.capacity(),array.capacity(),invalid);equal(b,saved.ownerScope(),sourceScope,invalid);
                    equal(b,saved.sourceLifetime(),sourceLifetime,invalid);nonzero(b,saved.originalReceipt(),invalid);
                    b.move(actual.ticket(),rows.ticket());b.move(actual.frameReceipt(),rows.frameReceipt());b.move(actual.captureEvidence(),rows.captureEvidence());
                    b.literal(actual.ordinal(),saved.ordinal());b.literal(actual.piece(),saved.piece());b.move(actual.originalReceipt(),saved.originalReceipt());b.mark(other);
                }
            }
            nonzero(b,found,denied);return actual;
        }
    /** Stored source geometry with distinct ordinary-reference and dynamic-array ancestry. */
    record Source(ValueShape value,Reg allocation,Reg allocationId,Reg generation,Reg base,Reg lease,Reg index,Reg lower,Reg upper,Reg borrowed,
                  boolean ordinary,R8NativeMemoryTransaction.AccessPlan projection,long stride,Reg length,Reg capacity){
        static Source dynamic(R8NativeDynamicRace.Footprint footprint){var view=footprint.view();return new Source(footprint.source(),view.allocation(),view.allocationId(),view.generation(),view.base(),view.ownerBinding(),footprint.from(),footprint.lower(),footprint.upper(),view.borrowed(),false,null,footprint.stride(),view.length(),view.capacity());}
        static Source ordinary(R8WordBuilder b,ValueShape value,R8NativeMemoryTransaction.AccessPlan access,Reg captured,Label invalid){Reference ref=access.reference();return new Source(value,ref.allocation(),ref.allocationId(),ref.generation(),field(b,ref.allocation(),"AllocationHeader","physical_base"),captured,b.literal(0),ref.offset(),checkedAdd(b,ref.offset(),access.access().size(),invalid),b.literal(1),true,access,0,b.literal(1),b.literal(1));}
    }
    static final class Leaf {
        private final ValueShape value;private final Reg active,source,cell,present,expectedAddress,expectedCharge,attempted;private final Receipt receipt;private Grant grant;
        Leaf(R8WordBuilder b,ValueShape value,Reg active,Reg cell){this.value=value;this.active=active;this.cell=cell;source=zero(b);present=zero(b);expectedAddress=zero(b);expectedCharge=zero(b);attempted=zero(b);receipt=new Receipt(active,present,zero(b),source,zero(b),zero(b),zero(b),zero(b),zero(b));}
        ValueShape value(){return value;}Reg active(){return active;}Reg source(){return source;}Reg cell(){return cell;}Reg present(){return present;}Grant grant(){return grant;}Receipt receipt(){return receipt;}Reg expectedAddress(){return expectedAddress;}Reg expectedCharge(){return expectedCharge;}Reg attempted(){return attempted;}
    }
    static final class Reader {
        private final Runtime runtime;private final Environment env;private final Node node;private final Authority authority;private final Reserved reserved;private final Source source;
        private final R8NativeOrdinaryDispatch.Occurrence event;private final Reg directory,sourceActor,sourceScope,sourceLifetime,recipientLifetime,borrowed,readCommitted;
        private final Label unavailable,denied,invalid;private final R8NativeDynamicReadLoans.Registry registry;private final Capture capture;private final List<Leaf> leaves=new ArrayList<>();
        Reader(R8WordBuilder b,Runtime runtime,Environment env,Node node,Authority authority,Reserved reserved,R8NativeDynamicRace.Footprint footprint,R8NativeOrdinaryDispatch.Occurrence event,
               Reg directory,long site,Label unavailable,Label denied,Label invalid){
            this(b,runtime,env,node,authority,reserved,Source.dynamic(footprint),footprint,null,event,directory,site,unavailable,denied,invalid);
        }
        Reader(R8WordBuilder b,Runtime runtime,Environment env,Node node,Authority authority,Reserved reserved,Source source,Capture captured,R8NativeOrdinaryDispatch.Occurrence event,
               Reg directory,long site,Label unavailable,Label denied,Label invalid){
            this(b,runtime,env,node,authority,reserved,source,null,Objects.requireNonNull(captured),event,directory,site,unavailable,denied,invalid);
        }
        private Reader(R8WordBuilder b,Runtime runtime,Environment env,Node node,Authority authority,Reserved reserved,Source source,R8NativeDynamicRace.Footprint footprint,Capture captured,R8NativeOrdinaryDispatch.Occurrence event,
               Reg directory,long site,Label unavailable,Label denied,Label invalid){
            this.runtime=runtime;this.env=env;this.node=node;this.authority=authority;this.reserved=reserved;this.source=source;this.event=event;this.directory=directory;this.unavailable=unavailable;this.denied=denied;this.invalid=invalid;this.readCommitted=zero(b);
            borrowed=source.borrowed();String a="AllocationHeader",o="OwnerScopeRecord";
            sourceActor=field(b,source.allocation(),a,"owner_actor_id");sourceScope=field(b,source.allocation(),a,"scope_id");sourceLifetime=field(b,source.allocation(),a,"lifetime_id");
            Reg scope=lookup(b,table(b,directory,o,invalid),env.scope(),invalid);recipientLifetime=field(b,scope,o,"lifetime_id");
            var reservation=reserved.actual();equal(b,reservation.source(),source.value().word(0,64),invalid);equal(b,reservation.sourceType(),env.index(b,source.value().type()),invalid);equal(b,reservation.index(),source.index(),invalid);constant(b,reservation.sourceSite(),site,invalid);equal(b,reservation.borrowed(),borrowed,invalid);
            Label owner=b.label("nested-read-owner-no-custody");b.branchZero(borrowed,owner);nonzero(b,reservation.evidence(),unavailable);nonzero(b,recipientLifetime,invalid);nonzero(b,sourceLifetime,invalid);var binding=Objects.requireNonNull(reservation.registry());var frame=env.dynamicReadFrame();
            if(frame==null)throw invalid("Actual private-frame registry provenance unavailable");
            if(frame.retainedEntry()!=null){var retained=Objects.requireNonNull(authority.retainedDynamicReadRegistryLocked(b,runtime,frame.retainedEntry(),unavailable,invalid));R8NativeDynamicReadLoans.same(b,binding,retained,invalid);}
            registry=R8NativeDynamicReadLoans.forReadLocked(b,env,directory,binding,invalid);
            capture=captured!=null?captured:capturedSource(b,env,directory,footprint,sourceScope,sourceLifetime,recipientLifetime,entry->authority.retainedDynamicReadFrameLocked(b,runtime,entry,unavailable,invalid),unavailable,denied,invalid);
            equal(b,capture.frameReceipt(),registry.binding().frameReceipt(),invalid);b.mark(owner);
        }
        Leaf declare(R8WordBuilder b,ValueShape value,Reg cell,Reg active){
            if(!ordinary(value.type()))throw invalid("Exact copyable ordinary RO stored type required");Leaf leaf=new Leaf(b,value,active,cell);leaves.add(leaf);return leaf;
        }
        ProtectedValue observe(R8WordBuilder b,Leaf leaf){
            ValueShape value=leaf.value();Reg cell=leaf.cell(),id=leaf.source();b.move(id,value.single());
            Reg actualId=b.fresh(),actualOwner=zero(b);b.move(actualId,id);b.move(leaf.present(),not(b,eq(b,id,b.literal(0))));
            Label currentOwner=b.label("nested-read-current-owner"),nullValue=b.label("nested-read-null-reference"),done=b.label("nested-read-observation-ready");
            b.branchZero(borrowed,currentOwner);verifyCell(b,value,id,cell,invalid);b.move(leaf.receipt().cell(),field(b,cell,"TypedCellRecord","cell_id"));b.branchZero(leaf.present(),nullValue);
            leaf.grant=Objects.requireNonNull(authority.ordinaryElementReadLocked(b,runtime,node,reserved.actual(),event,cell,value,unavailable,denied,invalid));
            var candidate=R8NativeArenaAllocator.preflightStoredOrdinaryReadLocked(b,runtime,directory,id,env.index(b,value.type()),sourceActor,sourceScope,denied,invalid);verifyGrant(b,value,cell,id,leaf.grant(),candidate,unavailable,denied,invalid);
            var receipt=leaf.receipt();b.move(receipt.allocation(),candidate.source().allocationId());b.move(receipt.generation(),candidate.source().generation());b.move(receipt.originalLease(),candidate.parent());b.jump(done);
            b.mark(nullValue);if(!aic.R8TypedCore.bool(value.type().definition(),"nullable"))b.jump(denied);b.jump(done);
            b.mark(currentOwner);var actual=R8NativeManagedLowering.protectedValue(b,env,directory,value,denied,invalid);b.move(actualId,actual.id());b.move(actualOwner,actual.ownerScope());b.mark(done);
            return new ProtectedValue(actualId,actualOwner);
        }
        private void verifyCell(R8WordBuilder b,ValueShape value,Reg descriptor,Reg cell,Label unknown){
            String c="TypedCellRecord",p="PathStepRecord";nonzero(b,cell,unknown);
            equal(b,field(b,cell,c,"allocation_id"),source.allocationId(),unknown);equal(b,field(b,cell,c,"generation"),source.generation(),unknown);equal(b,field(b,cell,c,"type_index"),env.index(b,value.type()),unknown);
            expectedField(b,cell,c,"value_state",R8NativeSidecars.enumCode("ENUM_VALUE_STATE","VALID"),unknown);expectedField(b,cell,c,"initialized",R8NativeSidecars.enumCode("ENUM_INIT_STATE","INITIALIZED"),unknown);
            equal(b,field(b,cell,c,"descriptor_id"),descriptor,unknown);constant(b,field(b,cell,c,"owner_scope"),0,unknown);atMost(b,source.lower(),field(b,cell,c,"lower"),unknown);atMost(b,field(b,cell,c,"upper"),source.upper(),unknown);
            Reg pathId=field(b,cell,c,"path_slice");Table path=slice(b,directory,pathId,"PATH_STEP",unknown);
            if(source.ordinary()){
                Table base=referencePath(b,directory,source.projection().reference(),unknown);atMost(b,base.used(),path.used(),unknown);Reg i=zero(b);Label scan=b.label("nested-read-ordinary-cell-prefix"),ready=b.label("nested-read-ordinary-cell-proven");b.mark(scan);b.branchZero(ult(b,i,base.used()),ready);Reg a=row(b,path,i,unknown),o=row(b,base,i,unknown);for(int j=0;j<4;j++)equal(b,loadWord(b,a,8L*j),loadWord(b,o,8L*j),unknown);b.move(i,checkedAdd(b,i,b.literal(1),unknown));b.jump(scan);b.mark(ready);
            }else{
                nonzero(b,path.used(),unknown);Reg first=row(b,path,b.literal(0),unknown);expectedField(b,first,p,"step_kind",R8NativeSidecars.enumCode("ENUM_PATH_KIND","INDEX"),unknown);equal(b,field(b,first,p,"value_lo"),source.index(),unknown);constant(b,field(b,first,p,"value_hi"),0,unknown);constant(b,field(b,first,p,"tag_type_index"),0,unknown);
            }
        }
        private void verifyGrant(R8WordBuilder b,ValueShape value,Reg cell,Reg descriptor,Grant grant,CallBorrowCandidate candidate,Label unavailable,Label denied,Label unknown){
            String c="TypedCellRecord";var ref=candidate.source();Reg pathId=field(b,cell,c,"path_slice"),path=lookup(b,table(b,directory,"SliceDescriptor",unknown),pathId,unknown);
            List<Reg> supplied=List.of(grant.reservation(),grant.event(),grant.observation(),grant.arrayDescriptor(),grant.arrayAllocation(),grant.arrayGeneration(),grant.arrayLease(),grant.index(),grant.cell(),grant.path(),grant.pathGeneration(),grant.lower(),grant.upper(),grant.type(),grant.descriptor(),grant.allocation(),grant.generation(),grant.referentLower(),grant.referentUpper(),grant.sourceActor(),grant.sourceScope(),grant.sourceScopeLifetime(),grant.sourceLease(),grant.referenceLifetime(),grant.recipientActor(),grant.recipientGeneration(),grant.recipientScope(),grant.recipientLifetime(),grant.entryTicket(),grant.frameReceipt(),grant.captureEvidence(),grant.parameterOrdinal(),grant.pieceOrdinal(),grant.sourceLoanReceipt());
            List<Reg> expected=List.of(reserved.actual().evidence(),event.eventId(),event.observationId(),source.value().word(0,64),source.allocationId(),source.generation(),source.lease(),source.index(),field(b,cell,c,"cell_id"),pathId,field(b,path,"SliceDescriptor","generation"),field(b,cell,c,"lower"),field(b,cell,c,"upper"),env.index(b,value.type()),descriptor,ref.allocationId(),ref.generation(),ref.lower(),ref.upper(),sourceActor,sourceScope,sourceLifetime,candidate.parent(),ref.life(),env.actor(),event.actorGeneration(),env.scope(),recipientLifetime,capture.ticket(),capture.frameReceipt(),capture.captureEvidence(),capture.ordinal(),capture.piece(),capture.originalReceipt());
            for(int i=0;i<expected.size();i++)equal(b,supplied.get(i),expected.get(i),denied);
            for(Reg proof:List.of(grant.authorization(),grant.lifetimeEvidence(),grant.sourcePolicyEvidence(),grant.leaseEvidence()))nonzero(b,proof,unavailable);
        }
        private void disjoint(R8WordBuilder b,Reg a,Reg n,Reg c,Reg m){Reg end=checkedAdd(b,a,n,invalid),otherEnd=checkedAdd(b,c,m,invalid);constant(b,and(b,not(b,eq(b,n,b.literal(0))),and(b,not(b,eq(b,m,b.literal(0))),and(b,ult(b,a,otherEnd),ult(b,c,end)))),0,invalid);}
        Capture sourceCapture(){return capture;}
        record Stage(R8NativeArenaAllocator.RetirementShadow shadow,Reg descriptors,Reg slices){}
        Stage preflight(R8WordBuilder b,R8NativeRaceLowering.Prepared race,R8NativeRaceLowering.Staging raceStage,Label capacity){
            Label owner=b.label("nested-read-preflight-no-custody");b.branchZero(borrowed,owner);var scratch=reserved.actual().freeScratch();
            disjoint(b,scratch.base(),scratch.extent(),raceStage.intervals().base(),raceStage.intervals().extent());disjoint(b,scratch.base(),scratch.extent(),raceStage.slices().base(),raceStage.slices().extent());
            disjoint(b,scratch.base(),scratch.extent(),source.base(),field(b,source.allocation(),"AllocationHeader","size_bytes"));
            disjoint(b,registry.base(),registry.extent(),scratch.base(),scratch.extent());disjoint(b,registry.base(),registry.extent(),raceStage.intervals().base(),raceStage.intervals().extent());
            disjoint(b,registry.base(),registry.extent(),raceStage.slices().base(),raceStage.slices().extent());
            disjoint(b,registry.base(),registry.extent(),source.base(),field(b,source.allocation(),"AllocationHeader","size_bytes"));
            R8NativeContainedRetirement.validateScratch(b,runtime,directory,List.of(scratch),invalid);
            R8NativeArenaAllocator.requireRetirementScratchDisjointFreeLocked(b,runtime,directory,new R8NativeRaceLowering.Region(registry.base(),registry.capacity(),registry.extent(),registry.binding().charge()),invalid);
            var shadow=R8NativeArenaAllocator.prepareRetirementShadow(b,directory,scratch,capacity,invalid);Label noRaceBacking=b.label("nested-read-no-race-backing");b.branchZero(race.backing.bytes(),noRaceBacking);
            var raceBacking=R8NativeArenaAllocator.prepareMetadataBackingShadow(b,runtime,race.backing.bytes(),reserved.shadowIdentities().next(b,invalid),shadow,capacity,invalid);
            equal(b,raceBacking.address(),race.backing.address(),invalid);equal(b,raceBacking.charge(),race.backing.charge(),invalid);b.mark(noRaceBacking);
            Reg count=zero(b),logical=zero(b),metadata=zero(b);List<Leaf> prior=new ArrayList<>();
            for(Leaf leaf:leaves){Label next=b.label("nested-read-preflight-other-leaf");b.branchZero(leaf.active(),next);b.branchZero(leaf.present(),next);
                CallBorrowCandidate actual=R8NativeArenaAllocator.preflightStoredOrdinaryReadLocked(b,runtime,directory,leaf.source(),env.index(b,leaf.value().type()),sourceActor,sourceScope,denied,invalid);verifyGrant(b,leaf.value(),leaf.cell(),leaf.source(),leaf.grant(),actual,unavailable,denied,invalid);
                Reg allocation=actual.source().allocation(),listUsed=slice(b,directory,field(b,allocation,"AllocationHeader","lease_table_ref"),"ID_WORD",invalid).used(),listCount=checkedAdd(b,listUsed,b.literal(1),invalid);
                for(Leaf previous:prior){Label another=b.label("nested-read-other-prior-allocation");b.branchZero(previous.active(),another);b.branchZero(previous.present(),another);b.branchZero(eq(b,previous.receipt().allocation(),actual.source().allocationId()),another);b.move(listCount,checkedAdd(b,listCount,b.literal(1),invalid));b.mark(another);}
                Reg bytes=checkedAdd(b,b.literal(R8NativeSidecars.stride("ReferencePayload")),checkedAdd(b,checkedMultiply(b,referencePath(b,directory,actual.source(),invalid).used(),R8NativeSidecars.stride("PathStepRecord"),invalid),checkedMultiply(b,listCount,8,invalid),invalid),invalid);
                var backing=R8NativeArenaAllocator.prepareMetadataBackingShadow(b,R8NativeArenaAllocator.leaseMetadataRuntime(b,runtime),bytes,reserved.shadowIdentities().next(b,invalid),shadow,capacity,invalid);b.move(leaf.expectedAddress(),backing.address());b.move(leaf.expectedCharge(),backing.charge());
                b.move(metadata,checkedAdd(b,metadata,bytes,invalid));b.move(count,checkedAdd(b,count,b.literal(1),invalid));b.move(logical,checkedAdd(b,logical,not(b,eq(b,field(b,actual.source().payload(),"ReferencePayload","logical_view_id"),b.literal(0))),invalid));b.mark(next);prior.add(leaf);
            }
            for(String kind:List.of("DescriptorHeader","LeaseRecord")){Table table=table(b,directory,kind,invalid);atMost(b,checkedAdd(b,table.used(),count,invalid),table.capacity(),capacity);}
            Table views=table(b,directory,"LogicalViewRecord",invalid),slices=table(b,directory,"SliceDescriptor",invalid);atMost(b,checkedAdd(b,views.used(),logical,invalid),views.capacity(),capacity);
            atMost(b,checkedAdd(b,slices.used(),checkedAdd(b,race.sliceUsed,checkedMultiply(b,count,3,invalid),invalid),invalid),slices.capacity(),capacity);atMost(b,metadata,reserved.actual().metadataCapacity(),capacity);R8NativeDynamicReadLoans.reserve(b,registry,count,capacity,invalid);
            atMost(b,checkedAdd(b,reserved.identities().cursor(),checkedAdd(b,checkedMultiply(b,count,11,invalid),logical,invalid),invalid),reserved.identities().end(),capacity);Reg usedSlices=checkedMultiply(b,count,3,invalid);b.mark(owner);return new Stage(shadow,count,usedSlices);
        }
        void observed(R8WordBuilder b){b.move(readCommitted,borrowed);}
        void publish(R8WordBuilder b,Label unknown){
            Label owner=b.label("nested-read-publish-no-custody");b.branchZero(borrowed,owner);
            for(Leaf leaf:leaves){Label next=b.label("nested-read-publish-other-leaf");b.branchZero(leaf.active(),next);b.branchZero(leaf.present(),next);
                verifyCell(b,leaf.value(),leaf.source(),leaf.cell(),unknown);CallBorrowCandidate actual=R8NativeArenaAllocator.preflightStoredOrdinaryReadLocked(b,runtime,directory,leaf.source(),env.index(b,leaf.value().type()),sourceActor,sourceScope,unknown,unknown);verifyGrant(b,leaf.value(),leaf.cell(),leaf.source(),leaf.grant(),actual,unknown,unknown,unknown);
                var prepared=R8NativeArenaAllocator.prepareActorCallBorrowLocked(b,runtime,directory,actual,reserved.identities(),unknown,unknown);equal(b,prepared.metadataAddress(),leaf.expectedAddress(),unknown);equal(b,prepared.metadataCharge(),leaf.expectedCharge(),unknown);
                b.move(leaf.receipt().successor(),prepared.descriptorId());b.move(leaf.receipt().lease(),prepared.leaseId());b.literal(leaf.attempted(),1);
                var published=R8NativeArenaAllocator.commitCallBorrowLocked(b,prepared);equal(b,published.descriptorId(),leaf.receipt().successor(),unknown);equal(b,published.leaseId(),leaf.receipt().lease(),unknown);equal(b,published.holderScope(),env.scope(),unknown);
                b.move(leaf.value().single(),published.descriptorId());b.mark(next);
            }
            Reg complete=Objects.requireNonNull(authority.ordinaryElementCopiedLocked(b,runtime,node,reserved.actual(),event,receipts(),unknown));nonzero(b,complete,unknown);
            Reg nextRow=b.fresh();b.move(nextRow,registry.used());
            for(Leaf leaf:leaves){Label skip=b.label("nested-read-registry-other-leaf");b.branchZero(leaf.active(),skip);b.branchZero(leaf.present(),skip);
                R8NativeDynamicReadLoans.appendLocked(b,registry,nextRow,leaf.grant(),leaf.receipt(),event.sourceSite(),complete,source.ordinary(),unknown);b.mark(skip);}
            R8NativeDynamicReadLoans.publishCount(b,registry,nextRow,unknown);b.mark(owner);
        }
        private List<Receipt> receipts(){return leaves.stream().map(Leaf::receipt).toList();}
        void hold(R8WordBuilder b){
            Label done=b.label("nested-read-no-effect-hold");b.branchZero(readCommitted,done);R8NativeDynamicReadLoans.markUnknown(b,registry);
            for(Leaf leaf:leaves){Label skip=b.label("nested-read-held-other-leaf"),descriptor=b.label("nested-read-hold-descriptor"),lease=b.label("nested-read-hold-lease");b.branchZero(leaf.active(),skip);b.branchZero(leaf.present(),skip);b.branchZero(leaf.attempted(),skip);
                Reg a=lookup(b,table(b,directory,"AllocationHeader",descriptor),leaf.receipt().allocation(),descriptor);equal(b,field(b,a,"AllocationHeader","generation"),leaf.receipt().generation(),descriptor);setField(b,a,"AllocationHeader","state",b.literal(R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","UNKNOWN")));b.mark(descriptor);
                Reg d=lookup(b,table(b,directory,"DescriptorHeader",lease),leaf.receipt().successor(),lease);setField(b,d,"DescriptorHeader","state",b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","UNKNOWN")));b.mark(lease);
                Reg l=lookup(b,table(b,directory,"LeaseRecord",skip),leaf.receipt().lease(),skip);setField(b,l,"LeaseRecord","state",b.literal(R8NativeSidecars.enumCode("ENUM_LEASE_STATE","UNKNOWN")));b.mark(skip);}
            b.mark(done);
        }
        void unresolved(R8WordBuilder b,Label unknown){Label done=b.label("nested-read-no-unresolved-transfer");b.branchZero(readCommitted,done);authority.ordinaryElementUnresolved(b,runtime,node,reserved.actual(),event,receipts(),unknown);b.mark(done);}
    }
}
