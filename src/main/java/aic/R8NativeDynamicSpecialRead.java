package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeArenaAllocator.IdentityRange;
import aic.R8NativeArenaAllocator.Runtime;
import aic.R8NativeArenaAllocator.SharedTransportGrant;
import aic.R8NativeAggregateMemory.DynamicBacking;
import aic.R8NativeAggregateMemory.DynamicGrant;
import aic.R8NativeAggregateMemory.DynamicLocation;
import aic.R8NativeManagedLowering.Environment;
import aic.R8NativeManagedLowering.ValueShape;
import aic.R8NativeStorageCustody.Scope;
import aic.R8TypedCore.Graph;
import aic.R8TypedCore.Node;
import aic.R8TypedCore.Type;
import aic.R8TypedCore.TypeKind;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import static aic.R8NativeGuardLowering.*;

/** Copy of storable special carriers through an actual scoped whole-array read. */
final class R8NativeDynamicSpecialRead {
    private R8NativeDynamicSpecialRead(){}
    static boolean shared(Type type){return type.kind()==TypeKind.REFERENCE&&type.copyable()&&R8NativeStorageCustody.qualifiedShared(type)&&"NONOWNING".equals(type.field("ownership"));}
    static boolean needsShared(Graph graph,Type type){
        if(shared(type))return true;
        return switch(type.kind()){
            case ARRAY,VECTOR->needsShared(graph,graph.type(type.elementTypeId()));
            case RECORD,TUPLE,UNION,VARIANT->type.components().stream().anyMatch(c->c.typeId()!=null&&needsShared(graph,graph.type(c.typeId())));
            default->false;
        };
    }
    record Reservation(Reg source,Reg sourceType,Reg index,Reg sourceSite,Reg borrowed,Reg evidence,Reg atomicGate,R8NativeRaceLowering.Region freeScratch,Reg metadataCapacity){}
    record Reserved(Reservation actual,IdentityRange identities,IdentityRange shadowIdentities,boolean shared){}
    record SourceBinding(Reg event,Reg observation,Reg reservation,Reg storageReservation,Reg storageAuthorization,Reg arrayLease,Reg cell,Reg path,Reg pathGeneration,
                         Reg entryTicket,Reg frameReceipt,Reg captureEvidence,Reg parameter,Reg piece,Reg originalReceipt,Reg sourceActorGeneration,Reg evidence){}
    record RawGrant(SourceBinding binding,R8NativeRawStorageCustody.Permission source,R8NativeRawStorageCustody.Permission recipient,Reg sourceEvent,Reg sourceClock){}
    record SharedGrant(SourceBinding binding,SharedTransportGrant transport,Reg sourceEvent,Reg sourceClock){}
    record Receipt(Reg active,Reg cell,Reg path,Reg original,Reg received,Reg shared,Reg sourceBinding,Reg lease,Reg allocation,Reg generation){}
    interface Authority {
        Reservation reserveSpecialElementRead(R8WordBuilder b,Runtime runtime,Node node,ValueShape source,Reg index,Type result,long site,boolean shared,Label unavailable,Label unknown);
        RawGrant borrowedRawElementLocked(R8WordBuilder b,Runtime runtime,Node node,Reservation reservation,R8NativeOrdinaryDispatch.Occurrence event,DynamicGrant storage,
                                          R8NativeDynamicOrdinaryRead.Capture captured,ValueShape actual,Label unavailable,Label denied,Label unknown);
        SharedGrant borrowedSharedElementLocked(R8WordBuilder b,Runtime runtime,Node node,Reservation reservation,R8NativeOrdinaryDispatch.Occurrence event,DynamicGrant storage,
                                                R8NativeDynamicOrdinaryRead.Capture captured,ValueShape actual,Label unavailable,Label denied,Label unknown);
        Reg specialElementsCopiedLocked(R8WordBuilder b,Runtime runtime,Node node,Reservation reservation,R8NativeOrdinaryDispatch.Occurrence event,List<Receipt> receipts,Label unknown);
        void specialElementsUnresolved(R8WordBuilder b,Runtime runtime,Node node,Reservation reservation,R8NativeOrdinaryDispatch.Occurrence event,List<Receipt> receipts,Label unknown);
    }
    static Reserved reserve(R8WordBuilder b,Runtime runtime,Node node,Authority authority,ValueShape source,Reg index,ValueShape result,Graph graph,long site,Label unavailable,Label unknown){
        boolean shared=needsShared(graph,result.type());Reservation actual=Objects.requireNonNull(authority.reserveSpecialElementRead(b,runtime,node,source,index,result.type(),site,shared,unavailable,unknown));
        IdentityRange ids=null,shadow=null;atMost(b,actual.borrowed(),b.literal(1),unknown);
        if(shared){
            long leaves=Math.max(1,result.pieces().size());Reg first=b.literal(0),end=b.literal(0),shadowFirst=b.literal(0),shadowEnd=b.literal(0);
            Label own=b.label("special-read-owned-no-identity-reservation");b.branchZero(actual.borrowed(),own);
            var actualIds=R8NativeArenaAllocator.reserveIdentityRange(b,runtime,b.literal(Math.multiplyExact(leaves,15)),unknown);
            var actualShadow=R8NativeArenaAllocator.reserveIdentityRange(b,runtime,b.literal(Math.addExact(leaves,1)),unknown);
            b.move(first,actualIds.cursor());b.move(end,actualIds.end());b.move(shadowFirst,actualShadow.cursor());b.move(shadowEnd,actualShadow.end());b.mark(own);
            ids=new IdentityRange(first,end);shadow=new IdentityRange(shadowFirst,shadowEnd);
        }
        return new Reserved(actual,ids,shadow,shared);
    }
    static final class Leaf {
        final ValueShape result,original;final Reg active,cell,present,attempted;
        final Receipt receipt;DynamicGrant storage;SharedGrant shared;Scope source;IdentityRange identities;R8NativeArenaAllocator.StoredSharedReadPreview preview;
        Leaf(R8WordBuilder b,ValueShape result,Reg active,Reg cell){
            this.result=result;this.active=active;this.cell=cell;this.present=b.literal(0);attempted=b.literal(0);
            var part=result.pieces().get(0);original=new ValueShape(result.type(),List.of(new R8NativeManagedLowering.Piece(b.literal(0),part.bitOffset(),part.bitWidth(),part.path())));
            receipt=new Receipt(active,b.literal(0),b.literal(0),b.literal(0),b.literal(0),b.literal(0),b.literal(0),b.literal(0),b.literal(0),b.literal(0));
        }
    }
    static final class Reader {
        private final Runtime runtime,sourceRuntime;private final Environment env,sourceEnv;private final Node node;private final Authority authority;private final Reserved reserved;
        private final R8NativeDynamicOrdinaryRead.Source source;private final R8NativeOrdinaryDispatch.Occurrence event;private final Reg directory,borrowed,sourceActor,sourceScope,sourceLifetime,committed;
        private final Scope recipient;private final R8NativeDynamicOrdinaryRead.Capture captured;private final Label unavailable,denied,invalid;private final List<Leaf> leaves=new ArrayList<>();
        Reader(R8WordBuilder b,Runtime runtime,Environment env,Node node,R8NativeDynamicRace.Authority authority,Reserved reserved,R8NativeDynamicRace.Footprint footprint,
               R8NativeOrdinaryDispatch.Occurrence event,Reg directory,R8NativeDynamicOrdinaryRead.Reader ordinary,long site,Label unavailable,Label denied,Label invalid){
            this(b,runtime,env,node,authority,reserved,R8NativeDynamicOrdinaryRead.Source.dynamic(footprint),footprint,ordinary==null?null:ordinary.sourceCapture(),event,directory,site,unavailable,denied,invalid);
        }
        Reader(R8WordBuilder b,Runtime runtime,Environment env,Node node,R8NativeDynamicRace.Authority authority,Reserved reserved,R8NativeDynamicOrdinaryRead.Source source,
               R8NativeDynamicOrdinaryRead.Capture captured,R8NativeOrdinaryDispatch.Occurrence event,Reg directory,long site,Label unavailable,Label denied,Label invalid){
            this(b,runtime,env,node,authority,reserved,source,null,Objects.requireNonNull(captured),event,directory,site,unavailable,denied,invalid);
        }
        private Reader(R8WordBuilder b,Runtime runtime,Environment env,Node node,R8NativeDynamicRace.Authority authority,Reserved reserved,R8NativeDynamicOrdinaryRead.Source source,
               R8NativeDynamicRace.Footprint footprint,R8NativeDynamicOrdinaryRead.Capture capture,R8NativeOrdinaryDispatch.Occurrence event,Reg directory,long site,Label unavailable,Label denied,Label invalid){
            this.runtime=runtime;this.env=env;this.node=node;this.authority=authority;this.reserved=reserved;this.source=source;this.event=event;this.directory=directory;
            this.unavailable=unavailable;this.denied=denied;this.invalid=invalid;committed=b.literal(0);
            borrowed=source.borrowed();String a="AllocationHeader",o="OwnerScopeRecord";sourceActor=field(b,source.allocation(),a,"owner_actor_id");
            sourceScope=field(b,source.allocation(),a,"scope_id");sourceLifetime=field(b,source.allocation(),a,"lifetime_id");
            sourceRuntime=new Runtime(runtime.context(),runtime.arenaDirectory(),sourceActor,sourceScope);sourceEnv=new Environment(env.graph(),env.layouts(),env.nativeTypeIndices(),env.context(),sourceActor,sourceScope);
            Reg holder=lookup(b,table(b,directory,o,invalid),env.scope(),invalid);
            recipient=new Scope(env.actor(),event.actorGeneration(),env.scope(),field(b,holder,o,"lifetime_id"),field(b,holder,o,"scope_kind"),field(b,holder,o,"scope_identity"));
            Reservation actual=reserved.actual();equal(b,actual.source(),source.value().word(0,64),invalid);equal(b,actual.sourceType(),env.index(b,source.value().type()),invalid);
            equal(b,actual.index(),source.index(),invalid);constant(b,actual.sourceSite(),site,invalid);equal(b,actual.borrowed(),borrowed,invalid);
            Label own=b.label("special-read-owned-array");b.branchZero(borrowed,own);nonzero(b,actual.evidence(),unavailable);
            captured=capture!=null?capture:R8NativeDynamicOrdinaryRead.capturedSource(b,env,directory,footprint,sourceScope,sourceLifetime,recipient.lifetime(),entry->authority.retainedDynamicReadFrameLocked(b,runtime,entry,unavailable,invalid),unavailable,denied,invalid);
            b.mark(own);
        }
        void verifyBacking(R8WordBuilder b,DynamicBacking backing,Reg index,Label unknown){
            if(backing.future()||backing.stride()!=source.stride()||backing.ordinarySource()!=source.ordinary())throw invalid("Actual borrowed storage geometry differs");
            List<Reg> supplied=List.of(backing.descriptor(),backing.allocation(),backing.generation(),backing.ownerActor(),backing.ownerScope(),backing.lifetime(),backing.base(),backing.length(),backing.capacity(),index);
            List<Reg> actual=List.of(source.value().word(0,64),source.allocationId(),source.generation(),sourceActor,sourceScope,sourceLifetime,source.base(),source.length(),source.capacity(),source.index());
            for(int i=0;i<actual.size();i++)equal(b,supplied.get(i),actual.get(i),unknown);
            equal(b,backing.extent(),field(b,source.allocation(),"AllocationHeader","size_bytes"),unknown);equal(b,backing.charge(),field(b,source.allocation(),"AllocationHeader","charge_id"),unknown);
        }
        Leaf declare(R8WordBuilder b,ValueShape value,Reg active,Reg cell){
            if(!value.type().copyable()||!(shared(value.type())||value.type().kind()==TypeKind.RAW_PTR||value.type().kind()==TypeKind.FUNCTION_REF))throw invalid("Exact copyable storable special carrier required");
            Leaf leaf=new Leaf(b,value,active,cell);leaves.add(leaf);return leaf;
        }
        private Scope source(R8WordBuilder b,SourceBinding binding,DynamicGrant storage,Label unknown){
            String o="OwnerScopeRecord";Reg holder=lookup(b,table(b,directory,o,unknown),sourceScope,unknown);
            Scope actual=new Scope(sourceActor,binding.sourceActorGeneration(),sourceScope,sourceLifetime,field(b,holder,o,"scope_kind"),field(b,holder,o,"scope_identity"));
            nonzero(b,binding.sourceActorGeneration(),unknown);equal(b,field(b,holder,o,"actor_id"),sourceActor,unknown);equal(b,field(b,holder,o,"lifetime_id"),sourceLifetime,unknown);
            var location=storage.location();
            List<Reg> supplied=List.of(binding.event(),binding.observation(),binding.reservation(),binding.storageReservation(),binding.storageAuthorization(),binding.arrayLease(),binding.cell(),binding.path(),binding.pathGeneration(),
                    binding.entryTicket(),binding.frameReceipt(),binding.captureEvidence(),binding.parameter(),binding.piece(),binding.originalReceipt());
            List<Reg> expected=List.of(event.eventId(),event.observationId(),reserved.actual().evidence(),storage.reservation(),storage.authorization(),source.lease(),location.cellId(),location.pathId(),location.pathGeneration(),
                    captured.ticket(),captured.frameReceipt(),captured.captureEvidence(),captured.ordinal(),captured.piece(),captured.originalReceipt());
            for(int i=0;i<expected.size();i++)equal(b,supplied.get(i),expected.get(i),unknown);nonzero(b,binding.evidence(),unavailable);
            Label different=b.label("special-read-other-source-actor");b.branchZero(eq(b,actual.actor(),recipient.actor()),different);equal(b,actual.generation(),recipient.generation(),unknown);b.mark(different);return actual;
        }
        private void raw(R8WordBuilder b,Leaf leaf,R8NativeAggregateMemory.DynamicAuthority carriers){
            RawGrant grant=Objects.requireNonNull(authority.borrowedRawElementLocked(b,runtime,node,reserved.actual(),event,leaf.storage,captured,leaf.original,unavailable,denied,invalid));
            Scope actual=source(b,grant.binding(),leaf.storage,invalid);R8NativeRawStorageCustody.scope(b,directory,actual,grant.source(),unavailable,invalid);R8NativeRawStorageCustody.scope(b,directory,recipient,grant.recipient(),unavailable,invalid);
            equal(b,grant.source().profile(),grant.recipient().profile(),denied);R8NativeRawStorageCustody.sourceProof(b,directory,grant.source(),leaf.original.single(),denied,invalid);
            R8NativeRawStorageCustody.noProof(b,grant.recipient(),denied);
            Label cross=b.label("special-read-raw-interactor"),permission=b.label("special-read-raw-source-verified");
            b.branchZero(eq(b,actual.actor(),recipient.actor()),cross);
            constant(b,grant.sourceEvent(),0,invalid);constant(b,grant.sourceClock(),0,invalid);b.jump(permission);b.mark(cross);
            nonzero(b,grant.sourceClock(),denied);nonzero(b,grant.sourceEvent(),denied);verifyLastWrite(b,directory,leaf.storage.location(),grant.sourceClock(),grant.sourceEvent(),denied,invalid);
            verifySourceClockActor(b,directory,grant.sourceClock(),actual,denied,invalid);clockBefore(b,directory,grant.sourceClock(),event.clock().entries(),denied,invalid);b.mark(permission);
            var current=R8NativeSsaCarrier.validateRawBoundary(b,env,directory,node,leaf.original,false,carriers,event.sourceSite(),unavailable,denied,invalid);
            equal(b,current.targetProfile(),grant.recipient().profile(),invalid);equal(b,current.unsafeScope(),grant.recipient().unsafeScope(),invalid);equal(b,current.boundaryAuthority(),grant.recipient().scopeAuthority(),invalid);
            for(Reg noSource:List.of(current.proofId(),current.proofGeneration(),current.proofAuthority(),current.pinLease(),current.pinHolderScope()))constant(b,noSource,0,denied);
            b.move(leaf.receipt.sourceBinding(),grant.binding().evidence());b.move(leaf.receipt.received(),leaf.original.single());
        }
        Reg observe(R8WordBuilder b,Leaf leaf,DynamicGrant storage,R8NativeAggregateMemory.DynamicAuthority carriers){
            leaf.storage=storage;equal(b,storage.sourceSite(),event.sourceSite(),invalid);R8NativeManagedLowering.Piece piece=leaf.original.pieces().get(0);b.move(piece.register(),leaf.result.single());
            b.move(leaf.receipt.cell(),storage.location().cellId());b.move(leaf.receipt.path(),storage.location().pathId());b.move(leaf.receipt.original(),leaf.original.single());
            Reg id=b.literal(0);Label own=b.label("special-read-current-owner"),done=b.label("special-read-value-observed");b.branchZero(borrowed,own);
            if(leaf.result.type().kind()==TypeKind.RAW_PTR){raw(b,leaf,carriers);}
            else if(leaf.result.type().kind()==TypeKind.FUNCTION_REF){
                b.move(id,R8NativeSsaCarrier.validateStored(b,env,directory,node,leaf.original,false,carriers,leaf.cell,unavailable,denied,invalid));b.move(leaf.receipt.received(),id);b.move(leaf.receipt.sourceBinding(),storage.authorization());
            }else{
                Label empty=b.label("special-read-null-qualified-view"),viewDone=b.label("special-read-qualified-source-verified");b.move(id,leaf.original.single());b.branchZero(id,empty);b.literal(leaf.present,1);
                leaf.shared=Objects.requireNonNull(authority.borrowedSharedElementLocked(b,runtime,node,reserved.actual(),event,storage,captured,leaf.original,unavailable,denied,invalid));
                leaf.source=source(b,leaf.shared.binding(),storage,invalid);
                Reg cursor=reserved.identities().block(b,b.literal(15),invalid);leaf.identities=new IdentityRange(cursor,checkedAdd(b,cursor,b.literal(15),invalid));
                var admission=new Admission(leaf);R8NativeArenaAllocator.stageSharedRegisteredLocked(b,sourceRuntime,directory,sourceEnv,leaf.original,leaf.shared.transport(),admission,leaf.cell,denied,denied,invalid);
                b.move(leaf.receipt.shared(),leaf.shared.transport().sourceUse().sharedScopeId());b.move(leaf.receipt.sourceBinding(),leaf.shared.binding().evidence());b.jump(viewDone);
                b.mark(empty);if(!aic.R8TypedCore.bool(leaf.result.type().definition(),"nullable"))b.jump(denied);b.mark(viewDone);
            }
            b.jump(done);b.mark(own);b.move(id,R8NativeSsaCarrier.validateStored(b,env,directory,node,leaf.original,false,carriers,leaf.cell,unavailable,denied,invalid));b.mark(done);return id;
        }
        private final class Admission implements R8NativeSharedTransport.ScopeAdmission {
            private final Leaf leaf;Admission(Leaf leaf){this.leaf=leaf;}
            @Override public void verify(R8WordBuilder b,Runtime source,Reg directory,SharedTransportGrant grant,Label refused,Label unknown){
                Scope expected=leaf.source;equal(b,source.actor(),expected.actor(),refused);equal(b,source.scope(),expected.scope(),refused);
                equal(b,grant.sourceUse().atomicGate(),reserved.actual().atomicGate(),unknown);
                List<Reg> supplied=List.of(grant.sourceUse().actorGeneration(),grant.recipientActor(),grant.recipientActorGeneration(),grant.recipientScope(),grant.recipientScopeKind(),
                        grant.recipientScopeIdentity(),grant.recipientLifetime(),grant.authorityEvidence());
                List<Reg> actual=List.of(expected.generation(),recipient.actor(),recipient.generation(),recipient.scope(),recipient.kind(),recipient.identity(),recipient.lifetime(),leaf.shared.binding().evidence());
                for(int i=0;i<actual.size();i++)equal(b,supplied.get(i),actual.get(i),refused);
                Reg boundary=lookup(b,table(b,directory,"IdentityRecord",unknown),grant.boundaryIdentity(),unknown);expectedField(b,boundary,"IdentityRecord","namespace_kind",R8NativeSidecars.enumCode("ENUM_ID_NAMESPACE","BOUNDARY_CONTRACT"),unknown);
                Label cross=b.label("special-read-shared-interactor"),ready=b.label("special-read-shared-boundary");
                b.branchZero(eq(b,expected.actor(),recipient.actor()),cross);equal(b,expected.generation(),recipient.generation(),refused);
                for(Reg absent:List.of(grant.sourceClock(),grant.recipientClock(),grant.handoffEvent(),leaf.shared.sourceClock(),leaf.shared.sourceEvent()))constant(b,absent,0,unknown);b.jump(ready);
                b.mark(cross);equal(b,grant.sourceClock(),leaf.shared.sourceClock(),refused);equal(b,grant.recipientClock(),event.clock().clockId(),refused);equal(b,grant.handoffEvent(),event.eventId(),refused);
                nonzero(b,leaf.shared.sourceEvent(),refused);nonzero(b,grant.sourceClock(),refused);
                // D11 read already proves the actual bytewise prior writes precede its prepared clock; bind the selected protected leaf to those writes.
                verifyLastWrite(b,directory,leaf.storage.location(),leaf.shared.sourceClock(),leaf.shared.sourceEvent(),refused,unknown);
                verifySourceClockActor(b,directory,grant.sourceClock(),expected,refused,unknown);
                clockBefore(b,directory,grant.sourceClock(),event.clock().entries(),refused,unknown);b.mark(ready);
            }
        }
        private void verifySourceClockActor(R8WordBuilder b,Reg directory,Reg id,Scope expected,Label denied,Label unknown){
            Reg record=lookup(b,table(b,directory,"ClockRecord",unknown),id,unknown);
            Table entries=slice(b,directory,field(b,record,"ClockRecord","clock_entries"),"CLOCK_ENTRY",unknown);equal(b,entries.used(),field(b,record,"ClockRecord","entry_count"),unknown);
            Reg i=b.literal(0),found=b.literal(0);Label scan=b.label("special-read-source-clock-actor"),next=b.label("special-read-source-clock-next"),done=b.label("special-read-source-clock-proven");
            b.mark(scan);b.branchZero(ult(b,i,entries.used()),done);Reg row=row(b,entries,i,unknown);
            b.branchZero(and(b,eq(b,field(b,row,"ClockEntryRecord","actor_id"),expected.actor()),eq(b,field(b,row,"ClockEntryRecord","actor_generation"),expected.generation())),next);
            nonzero(b,field(b,row,"ClockEntryRecord","tick"),denied);constant(b,found,0,unknown);b.literal(found,1);
            b.mark(next);b.move(i,checkedAdd(b,i,b.literal(1),unknown));b.jump(scan);b.mark(done);nonzero(b,found,denied);
        }
        private void disjoint(R8WordBuilder b,R8NativeRaceLowering.Region a,Reg base,Reg bytes){
            Reg end=checkedAdd(b,a.base(),a.extent(),invalid),other=checkedAdd(b,base,bytes,invalid);
            constant(b,and(b,not(b,eq(b,a.extent(),b.literal(0))),and(b,not(b,eq(b,bytes,b.literal(0))),and(b,ult(b,a.base(),other),ult(b,base,end)))),0,invalid);
        }
        void preflight(R8WordBuilder b,R8NativeRaceLowering.Prepared race,R8NativeRaceLowering.Staging stage,R8NativeDynamicOrdinaryRead.Reader.Stage ordinary,Label capacity){
            if(!reserved.shared())return;Label done=b.label("special-read-shared-preflight-ready");b.branchZero(borrowed,done);
            R8NativeArenaAllocator.RetirementShadow shadow;Reg ordinaryDescriptors=b.literal(0),ordinarySlices=b.literal(0);
            if(ordinary!=null){shadow=ordinary.shadow();b.move(ordinaryDescriptors,ordinary.descriptors());b.move(ordinarySlices,ordinary.slices());}
            else{var scratch=reserved.actual().freeScratch();disjoint(b,scratch,stage.intervals().base(),stage.intervals().extent());disjoint(b,scratch,stage.slices().base(),stage.slices().extent());
                disjoint(b,scratch,source.base(),field(b,source.allocation(),"AllocationHeader","size_bytes"));
                R8NativeContainedRetirement.validateScratch(b,runtime,directory,List.of(scratch),invalid);
                shadow=R8NativeArenaAllocator.prepareRetirementShadow(b,directory,scratch,capacity,invalid);
                Label none=b.label("special-read-no-race-prefix");b.branchZero(race.backing.bytes(),none);
                var preview=R8NativeArenaAllocator.prepareMetadataBackingShadow(b,runtime,race.backing.bytes(),reserved.shadowIdentities().next(b,invalid),shadow,capacity,invalid);
                equal(b,preview.address(),race.backing.address(),invalid);equal(b,preview.charge(),race.backing.charge(),invalid);b.mark(none);
            }
            Reg count=b.literal(0),metadata=b.literal(0);List<Leaf> prior=new ArrayList<>();
            for(Leaf leaf:leaves)if(shared(leaf.result.type())){
                Label skip=b.label("special-read-shared-other-leaf");b.branchZero(leaf.active,skip);b.branchZero(leaf.present,skip);Reg priorSame=b.literal(0);
                for(Leaf previous:prior){Label other=b.label("special-read-shared-prior-other");b.branchZero(previous.active,other);b.branchZero(previous.present,other);b.branchZero(eq(b,previous.receipt.shared(),leaf.receipt.shared()),other);b.move(priorSame,checkedAdd(b,priorSame,b.literal(1),invalid));b.mark(other);}
                leaf.preview=R8NativeArenaAllocator.previewStoredSharedReadLocked(b,sourceRuntime,runtime,directory,sourceEnv,leaf.original,leaf.shared.transport(),new Admission(leaf),leaf.cell,leaf.identities,shadow,
                        reserved.shadowIdentities().next(b,invalid),priorSame,capacity,denied,invalid);
                b.move(count,checkedAdd(b,count,b.literal(1),invalid));b.move(metadata,checkedAdd(b,metadata,leaf.preview.bytes(),invalid));b.mark(skip);prior.add(leaf);
            }
            Table descriptors=table(b,directory,"DescriptorHeader",invalid),slices=table(b,directory,"SliceDescriptor",invalid);
            atMost(b,checkedAdd(b,descriptors.used(),checkedAdd(b,ordinaryDescriptors,count,invalid),invalid),descriptors.capacity(),capacity);
            Reg needed=checkedAdd(b,ordinarySlices,checkedAdd(b,race.sliceUsed,checkedMultiply(b,count,5,invalid),invalid),invalid);
            atMost(b,checkedAdd(b,slices.used(),needed,invalid),slices.capacity(),capacity);atMost(b,metadata,reserved.actual().metadataCapacity(),capacity);b.mark(done);
        }
        private void verifyLastWrite(R8WordBuilder b,Reg directory,DynamicLocation location,Reg clock,Reg observed,Label denied,Label unknown){
            Table intervals=table(b,directory,"RaceIntervalRecord",unknown);String i="RaceIntervalRecord";
            Reg at=b.literal(0),covered=b.literal(0),size=checkedSubtract(b,location.upper(),location.lower(),unknown);
            Label loop=b.label("special-read-source-write-scan"),next=b.label("special-read-source-write-next"),done=b.label("special-read-source-write-proven");
            b.mark(loop);b.branchZero(ult(b,at,intervals.used()),done);Reg row=row(b,intervals,at,unknown);
            b.branchZero(and(b,eq(b,field(b,row,i,"allocation_id"),location.backing().allocation()),eq(b,field(b,row,i,"generation"),location.backing().generation())),next);
            Reg lo=field(b,row,i,"lower"),hi=field(b,row,i,"upper");b.branchZero(and(b,ult(b,lo,location.upper()),ult(b,location.lower(),hi)),next);
            equal(b,field(b,row,i,"last_write_clock"),clock,denied);equal(b,field(b,row,i,"last_write_event"),observed,denied);
            Reg begin=b.fresh(),end=b.fresh();b.move(begin,lo);b.move(end,hi);
            Label max=b.label("special-read-write-start"),min=b.label("special-read-write-end");
            b.branchZero(ult(b,lo,location.lower()),max);b.move(begin,location.lower());b.mark(max);
            b.branchZero(ult(b,location.upper(),hi),min);b.move(end,location.upper());b.mark(min);
            b.move(covered,checkedAdd(b,covered,checkedSubtract(b,end,begin,unknown),unknown));b.mark(next);b.move(at,checkedAdd(b,at,b.literal(1),unknown));b.jump(loop);b.mark(done);equal(b,covered,size,unknown);
        }
        void observed(R8WordBuilder b){b.move(committed,borrowed);}
        void publish(R8WordBuilder b,Label unknown){
            Label done=b.label("special-read-no-borrowed-publication");b.branchZero(borrowed,done);
            for(Leaf leaf:leaves)if(shared(leaf.result.type())){
                Label skip=b.label("special-read-publish-other-shared-view");b.branchZero(leaf.active,skip);b.branchZero(leaf.present,skip);
                b.move(leaf.receipt.received(),leaf.preview.descriptor());b.move(leaf.receipt.lease(),leaf.preview.lease());b.move(leaf.receipt.allocation(),leaf.preview.allocation());b.move(leaf.receipt.generation(),leaf.preview.generation());
                b.literal(leaf.attempted,1);var actual=R8NativeArenaAllocator.publishStoredSharedReadLocked(b,sourceRuntime,runtime,directory,sourceEnv,leaf.original,leaf.shared.transport(),new Admission(leaf),leaf.cell,leaf.identities,leaf.preview,unknown);
                equal(b,actual.descriptorId(),leaf.receipt.received(),unknown);b.move(leaf.result.single(),actual.descriptorId());b.mark(skip);
            }
            Reg receipt=Objects.requireNonNull(authority.specialElementsCopiedLocked(b,runtime,node,reserved.actual(),event,receipts(),unknown));nonzero(b,receipt,unknown);b.mark(done);
        }
        private List<Receipt> receipts(){return leaves.stream().map(l->l.receipt).toList();}
        void hold(R8WordBuilder b){
            Label done=b.label("special-read-no-unresolved-copy");b.branchZero(committed,done);
            for(Leaf leaf:leaves)if(shared(leaf.result.type())){
                Label skip=b.label("special-read-unresolved-other"),desc=b.label("special-read-held-descriptor"),scope=b.label("special-read-held-scope");
                b.branchZero(leaf.active,skip);b.branchZero(leaf.present,skip);b.branchZero(leaf.attempted,skip);
                Reg row=lookup(b,table(b,directory,"DescriptorHeader",desc),leaf.receipt.received(),desc);setField(b,row,"DescriptorHeader","state",b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","UNKNOWN")));b.mark(desc);
                Reg shared=lookup(b,table(b,directory,"SharedScopeRecord",scope),leaf.receipt.shared(),scope);setField(b,shared,"SharedScopeRecord","quiescence",b.literal(R8NativeSidecars.enumCode("ENUM_QUIESCENCE","UNKNOWN")));b.mark(scope);
                Reg allocation=lookup(b,table(b,directory,"AllocationHeader",skip),leaf.receipt.allocation(),skip);setField(b,allocation,"AllocationHeader","state",b.literal(R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","UNKNOWN")));b.mark(skip);
            }b.mark(done);
        }
        void unresolved(R8WordBuilder b,Label unknown){Label done=b.label("special-read-not-committed");b.branchZero(committed,done);authority.specialElementsUnresolved(b,runtime,node,reserved.actual(),event,receipts(),unknown);b.mark(done);}
    }
}
