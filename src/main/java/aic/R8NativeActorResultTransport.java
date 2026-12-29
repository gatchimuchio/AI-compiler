package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeArenaAllocator.IdentityRange;
import aic.R8NativeArenaAllocator.OrdinaryGroupClaim;
import aic.R8NativeArenaAllocator.OrdinaryGroupMember;
import aic.R8NativeArenaAllocator.OrdinaryGroupProof;
import aic.R8NativeArenaAllocator.OwnerGrant;
import aic.R8NativeArenaAllocator.Runtime;
import aic.R8NativeArenaAllocator.SharedTransportGrant;
import aic.R8NativeManagedLowering.Environment;
import aic.R8NativeManagedLowering.Piece;
import aic.R8NativeManagedLowering.ValueShape;
import aic.R8NativeSsaCarrier.ActorGeometry;
import aic.R8NativeValueLowering.Slot;
import aic.R8TypedCore.Type;
import aic.R8TypedCore.TypeKind;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import static aic.R8NativeGuardLowering.*;

/** Actual typed actor result escrow, with product-owned terminal-join memory transport. */
final class R8NativeActorResultTransport {
    private R8NativeActorResultTransport(){}
    /** Actual recipient boundary of a registered terminal escrow: join or sole detached supervisor claim. */
    interface Boundary {
        Reg packet();Reg event();Reg clock();Reg evidence();
        Reg child(R8WordBuilder b);Reg childGeneration(R8WordBuilder b);Reg childScope(R8WordBuilder b);Reg childLifetime(R8WordBuilder b);Reg terminalEvent(R8WordBuilder b);Reg terminalClock(R8WordBuilder b);Reg terminalKind(R8WordBuilder b);Reg quiescence(R8WordBuilder b);Reg entryPlan(R8WordBuilder b);
        Reg escrowScope(R8WordBuilder b);Reg escrowIdentity(R8WordBuilder b);Reg escrowLifetime(R8WordBuilder b);Reg packetCustody(R8WordBuilder b);Reg packetStorage(R8WordBuilder b);Reg packetRegistration(R8WordBuilder b);
        List<Reg> layoutDigest(R8WordBuilder b);Reg functionIndex(R8WordBuilder b);Reg diagnosticRegistration(R8WordBuilder b);
        void verify(R8WordBuilder b,Environment recipient,Reg directory,boolean committed,Label unknown);
    }
    record Backing(Reg packet,Reg frameSlice,Reg bitmapSlice,Reg frameBase,Reg bitmapBase,Reg frameGeneration,Reg bitmapGeneration,Reg frameCharge,Reg bitmapCharge,Reg evidence){}
    record Escrow(Reg packet,Reg entryPlan,Reg child,Reg childGeneration,Reg terminalEvent,Reg terminalClock,Reg quiescence,
                  Reg sourceScope,Reg scopeIdentity,Reg lifetime,Reg arenaDirectory,Reg custodyEvidence,Reg closureAuthority,
                  Reg recipientActor,Reg recipientGeneration,Reg recipientScope,Reg recipientLifetime,Reg joinEvent,Reg joinClock,Reg authority,Reg instance,Backing source,Backing destination,Reg packetRegistration){}
    record ReferenceLeaf(int index,List<R8LegalIR.PathStep> path,Type type,ValueShape value,Reg active){ReferenceLeaf{path=List.copyOf(path);}}
    record GroupEvidence(Reg occurrence,Reg lifetime,Reg lease,Reg reservation){}
    record ReferenceGrant(Reg packet,Reg sourceDescriptor,Reg type,Reg sourceActor,Reg sourceGeneration,Reg sourceScope,Reg sourceLifetime,
                          Reg recipientActor,Reg recipientGeneration,Reg recipientScope,Reg recipientLifetime,Reg event,Reg clock,Reg authority,
                          Reg recipientLease,Reg receipt,IdentityRange identities,SharedTransportGrant shared,OrdinaryGroupClaim group,GroupEvidence groupEvidence){
        ReferenceGrant(Reg packet,Reg sourceDescriptor,Reg type,Reg sourceActor,Reg sourceGeneration,Reg sourceScope,Reg sourceLifetime,
                       Reg recipientActor,Reg recipientGeneration,Reg recipientScope,Reg recipientLifetime,Reg event,Reg clock,Reg authority,
                       Reg recipientLease,Reg receipt,IdentityRange identities,SharedTransportGrant shared){
            this(packet,sourceDescriptor,type,sourceActor,sourceGeneration,sourceScope,sourceLifetime,recipientActor,recipientGeneration,recipientScope,recipientLifetime,event,clock,authority,recipientLease,receipt,identities,shared,null,null);
        }
        ReferenceGrant(Reg packet,Reg sourceDescriptor,Reg type,Reg sourceActor,Reg sourceGeneration,Reg sourceScope,Reg sourceLifetime,
                       Reg recipientActor,Reg recipientGeneration,Reg recipientScope,Reg recipientLifetime,Reg event,Reg clock,Reg authority,
                       Reg recipientLease,Reg receipt,IdentityRange identities,SharedTransportGrant shared,OrdinaryGroupClaim group){
            this(packet,sourceDescriptor,type,sourceActor,sourceGeneration,sourceScope,sourceLifetime,recipientActor,recipientGeneration,recipientScope,recipientLifetime,event,clock,authority,recipientLease,receipt,identities,shared,group,null);
        }
    }
    record FunctionGrant(Reg descriptor,Reg code,Reg module,Reg moduleGeneration,Reg function,Reg signature,Reg abi,Reg codeEvidence,Reg moduleLiveness,Reg receipt){}
    record Retention(Reg packet,Reg descriptor,Reg type,Reg backing,Reg backingGeneration,Reg backingScope,Reg backingLifetime,Reg length,
                     Reg recipientActor,Reg recipientGeneration,Reg recipientScope,Reg recipientLifetime,Reg joinEvent,Reg authority,Reg evidence){}
    interface Authority {
        ReferenceGrant reference(R8WordBuilder b,Environment source,Reg directory,Escrow escrow,Boundary join,ReferenceLeaf leaf,Label unavailable,Label denied,Label unknown);
        /** Reobserve the exact retained ordinary grant after the actual boundary, never issue another reservation. */
        ReferenceGrant reobserveReference(R8WordBuilder b,Environment source,Reg directory,Escrow escrow,Boundary join,ReferenceLeaf leaf,ReferenceGrant retained,Label unknown);
        FunctionGrant function(R8WordBuilder b,Environment source,Reg directory,Escrow escrow,Boundary join,ValueShape function,Label unavailable,Label unknown);
        /** Independent existing backing/module lifetime retained through the exact joined recipient lifetime. */
        Retention retain(R8WordBuilder b,Environment source,Reg directory,Escrow escrow,Boundary join,ValueShape value,Label unavailable,Label unknown);
    }
    record Material(Escrow escrow,OwnerGrant owner,IdentityRange ownerIds,Reg atomicGate,R8NativeScopedForestShares.Material nested,Authority authority,R8NativeActorResultRaw.Authority raw,R8NativeActorResultCarrier.Material carriers,R8NativeOwnerForest.TopAliasAuthority topAuthority,R8NativeActorResultProjection.Source projection,R8NativeActorFailureDiagnostic.Material diagnostic,R8NativeActorMetadataPrefix.Material metadataPrefix){
        Material(Escrow escrow,OwnerGrant owner,IdentityRange ownerIds,Reg atomicGate,R8NativeScopedForestShares.Material nested,Authority authority){this(escrow,owner,ownerIds,atomicGate,nested,authority,null,null,null,null,null,null);}
        Material(Escrow escrow,OwnerGrant owner,IdentityRange ownerIds,Reg atomicGate,R8NativeScopedForestShares.Material nested,Authority authority,R8NativeActorResultRaw.Authority raw){this(escrow,owner,ownerIds,atomicGate,nested,authority,raw,null,null,null,null,null);}
        Material(Escrow escrow,OwnerGrant owner,IdentityRange ownerIds,Reg atomicGate,R8NativeScopedForestShares.Material nested,Authority authority,R8NativeActorResultRaw.Authority raw,R8NativeActorResultCarrier.Material carriers){this(escrow,owner,ownerIds,atomicGate,nested,authority,raw,carriers,null,null,null,null);}
        Material(Escrow escrow,OwnerGrant owner,IdentityRange ownerIds,Reg atomicGate,R8NativeScopedForestShares.Material nested,Authority authority,R8NativeActorResultRaw.Authority raw,R8NativeActorResultCarrier.Material carriers,R8NativeOwnerForest.TopAliasAuthority topAuthority){this(escrow,owner,ownerIds,atomicGate,nested,authority,raw,carriers,topAuthority,null,null,null);}
        Material(Escrow escrow,OwnerGrant owner,IdentityRange ownerIds,Reg atomicGate,R8NativeScopedForestShares.Material nested,Authority authority,R8NativeActorResultRaw.Authority raw,R8NativeActorResultCarrier.Material carriers,R8NativeOwnerForest.TopAliasAuthority topAuthority,R8NativeActorResultProjection.Source projection){this(escrow,owner,ownerIds,atomicGate,nested,authority,raw,carriers,topAuthority,projection,null,null);}
        Material(Escrow escrow,OwnerGrant owner,IdentityRange ownerIds,Reg atomicGate,R8NativeScopedForestShares.Material nested,Authority authority,R8NativeActorResultRaw.Authority raw,R8NativeActorResultCarrier.Material carriers,R8NativeOwnerForest.TopAliasAuthority topAuthority,R8NativeActorResultProjection.Source projection,R8NativeActorFailureDiagnostic.Material diagnostic){this(escrow,owner,ownerIds,atomicGate,nested,authority,raw,carriers,topAuthority,projection,diagnostic,null);}
    }
    record RefPlan(ReferenceLeaf leaf,ReferenceGrant grant,Reg predicted,R8NativeFixedBorrowGroup.Path ordinary,R8NativeFixedBorrowGroup.Receipt groupReceipt){}
    record ReferenceReceipt(int piece,List<R8LegalIR.PathStep> path,Reg active,Reg source,Reg destination,Reg observation,R8NativeFixedBorrowGroup.Receipt group){ReferenceReceipt{path=List.copyOf(path);}}
    record Pending(Environment recipient,Environment source,Runtime sourceRuntime,Reg directory,Boundary join,Material material,TerminalAdmission admission,
                   R8NativeValueFrame.FrameAccess sourceFrame,R8NativeValueFrame.FrameAccess destinationFrame,Slot exact,
                   R8NativeOwnerBoundary.Plan ownerPlan,R8NativeScopedForestShares.Pending ownerPending,List<RefPlan> references,List<R8NativeActorResultRaw.Prepared> raw,R8NativeActorResultCarrier.Group carriers,R8NativeHelperPlans.PacketChoice choice,Reg origin,R8NativeActorResultProjection.Plan projection,R8NativeActorFailureDiagnostic.Observed diagnosis,Slot projectedFailure,R8NativeActorMetadataPrefix.Snapshot metadataPrefix){Pending{references=List.copyOf(references);raw=List.copyOf(raw);}}
    record CustodyHold(List<R8NativeFixedBorrowGroup.Path> ordinary,R8NativeNestedBorrowGroup.Plan nested){CustodyHold{ordinary=List.copyOf(ordinary);}}
    record Publication(Reg packet,Reg observation,Slot typed,List<ReferenceReceipt> references,R8NativeArenaAllocator.ForestObservation forest,List<R8NativeActorResultRaw.Receipt> raw,List<R8NativeActorResultCarrier.Receipt> carriers,List<R8NativeOwnerForest.TopAliasResult> topAliases,R8NativeActorFailureDiagnostic.Observed diagnosis,CustodyHold custodyHold){Publication{references=List.copyOf(references);raw=List.copyOf(raw);carriers=List.copyOf(carriers);topAliases=List.copyOf(topAliases);}}
    static Type terminalType(Environment env,Type handle){
        if(handle.kind()!=TypeKind.TASK&&handle.kind()!=TypeKind.THREAD)throw invalid("Exact task/thread result type required");return new R8ResultTypes(env.graph(),null,()->{}).instantiate("ActorTerminalValue",List.of(handle.field("result_type")));
    }
    static List<Reg> layoutDigest(R8WordBuilder b,R8NativeHelperPlans.FrameShape layout){
        ByteBuffer bytes=ByteBuffer.wrap(HexFormat.of().parseHex(layout.ref().sha256())).order(ByteOrder.LITTLE_ENDIAN);
        if(bytes.remaining()!=32)throw invalid("Actual SHA256 terminal frame layout required");List<Reg> result=new ArrayList<>();for(int i=0;i<4;i++)result.add(b.literal(bytes.getLong()));return List.copyOf(result);
    }
    static void verifyLayout(R8WordBuilder b,Boundary join,R8NativeHelperPlans.FrameShape layout,Label unknown){
        List<Reg> actual=join.layoutDigest(b),expected=layoutDigest(b,layout);if(actual.size()!=expected.size())throw invalid("Actual registered producer layout digest incomplete");for(int i=0;i<expected.size();i++)equal(b,actual.get(i),expected.get(i),unknown);
    }
    private static final class TerminalAdmission implements R8NativeSharedTransport.ScopeAdmission {
        private final Environment recipient;private final Escrow escrow;private final Boundary join;private boolean committed;
        TerminalAdmission(Environment recipient,Escrow escrow,Boundary join){this.recipient=recipient;this.escrow=escrow;this.join=join;}
        void activate(){committed=true;}
        @Override public void verify(R8WordBuilder b,Runtime source,Reg directory,SharedTransportGrant grant,Label denied,Label unknown){
            join.verify(b,recipient,directory,committed,unknown);equal(b,source.actor(),escrow.child(),unknown);equal(b,source.scope(),escrow.sourceScope(),unknown);equal(b,grant.sourceUse().actorGeneration(),escrow.childGeneration(),unknown);equal(b,grant.recipientActor(),escrow.recipientActor(),unknown);equal(b,grant.recipientActorGeneration(),escrow.recipientGeneration(),unknown);equal(b,grant.recipientScope(),escrow.recipientScope(),unknown);equal(b,grant.recipientLifetime(),escrow.recipientLifetime(),unknown);equal(b,grant.sourceClock(),escrow.terminalClock(),unknown);equal(b,grant.recipientClock(),escrow.joinClock(),unknown);equal(b,grant.handoffEvent(),escrow.joinEvent(),unknown);equal(b,grant.authorityEvidence(),escrow.authority(),unknown);
        }
    }
    private static void binding(R8WordBuilder b,Environment recipient,Reg directory,Boundary join,Escrow escrow,Label unknown){
        var current=R8NativeActorLowering.closingIdentity(b,recipient.context(),false,unknown);List<Reg> actual=List.of(escrow.packet(),escrow.entryPlan(),escrow.child(),escrow.childGeneration(),escrow.terminalEvent(),escrow.terminalClock(),escrow.quiescence(),escrow.recipientActor(),escrow.recipientGeneration(),escrow.recipientScope(),escrow.joinEvent(),escrow.joinClock(),escrow.instance());
        List<Reg> expected=List.of(join.packet(),join.entryPlan(b),join.child(b),join.childGeneration(b),join.terminalEvent(b),join.terminalClock(b),join.quiescence(b),current.actor(),current.actorGeneration(),current.actorScope(),join.event(),join.clock(),current.runtimeInstance());for(int i=0;i<actual.size();i++)equal(b,actual.get(i),expected.get(i),unknown);
        Reg source=lookup(b,table(b,directory,"OwnerScopeRecord",unknown),escrow.sourceScope(),unknown),target=lookup(b,table(b,directory,"OwnerScopeRecord",unknown),escrow.recipientScope(),unknown);equal(b,field(b,source,"OwnerScopeRecord","actor_id"),escrow.child(),unknown);expectedField(b,source,"OwnerScopeRecord","scope_kind",R8NativeSidecars.enumCode("ENUM_SCOPE_KIND","HEAP_OWNER"),unknown);equal(b,field(b,source,"OwnerScopeRecord","scope_identity"),escrow.scopeIdentity(),unknown);equal(b,field(b,source,"OwnerScopeRecord","lifetime_id"),escrow.lifetime(),unknown);
        equal(b,field(b,target,"OwnerScopeRecord","actor_id"),escrow.recipientActor(),unknown);equal(b,field(b,target,"OwnerScopeRecord","lifetime_id"),escrow.recipientLifetime(),unknown);constant(b,eq(b,escrow.sourceScope(),join.childScope(b)),0,unknown);constant(b,eq(b,escrow.sourceScope(),escrow.recipientScope()),0,unknown);
        equal(b,escrow.sourceScope(),join.escrowScope(b),unknown);equal(b,escrow.scopeIdentity(),join.escrowIdentity(b),unknown);equal(b,escrow.lifetime(),join.escrowLifetime(b),unknown);equal(b,escrow.custodyEvidence(),join.packetCustody(b),unknown);equal(b,escrow.source().evidence(),join.packetStorage(b),unknown);equal(b,escrow.packetRegistration(),join.packetRegistration(b),unknown);nonzero(b,escrow.packetRegistration(),unknown);
        for(Reg evidence:List.of(escrow.scopeIdentity(),escrow.lifetime(),escrow.recipientLifetime(),escrow.custodyEvidence(),escrow.closureAuthority(),escrow.authority(),escrow.arenaDirectory()))nonzero(b,evidence,unknown);equal(b,escrow.source().packet(),escrow.packet(),unknown);nonzero(b,escrow.destination().packet(),unknown);constant(b,eq(b,escrow.source().packet(),escrow.destination().packet()),0,unknown);
    }
    private static void nonoverlap(R8WordBuilder b,Reg base,Reg size,Reg other,Reg amount,Label unknown){Label empty=b.label("actor-result-empty-extent");b.branchZero(size,empty);b.branchZero(amount,empty);Reg end=checkedAdd(b,base,size,unknown),otherEnd=checkedAdd(b,other,amount,unknown);constant(b,and(b,ult(b,base,otherEnd),ult(b,other,end)),0,unknown);b.mark(empty);}
    private static void protectedBacking(R8WordBuilder b,Reg directory,Reg id,Reg base,Reg generation,Reg charge,long bytes,Label unknown){
        Table actual=slice(b,directory,id,"BYTE",unknown);equal(b,actual.base(),base,unknown);constant(b,actual.used(),bytes,unknown);constant(b,actual.capacity(),bytes,unknown);constant(b,actual.extent(),bytes,unknown);equal(b,field(b,actual.descriptor(),"SliceDescriptor","generation"),generation,unknown);equal(b,field(b,actual.descriptor(),"SliceDescriptor","charge_id"),charge,unknown);nonzero(b,charge,unknown);R8NativePrivateCarrierTransfer.metadataDisjoint(b,directory,base,b.literal(bytes),unknown);
        for(String name:List.of("SliceDescriptor","AllocationHeader")){
            Table table=table(b,directory,name,unknown);Reg i=b.literal(0);Label scan=b.label("actor-result-protected-extent-scan"),skip=b.label("actor-result-protected-extent-next"),done=b.label("actor-result-protected-extent-ready");b.mark(scan);b.branchZero(ult(b,i,table.used()),done);Reg item=row(b,table,i,unknown);
            if(name.equals("SliceDescriptor"))b.branchZero(not(b,eq(b,field(b,item,name,"slice_id"),id)),skip);b.branchZero(not(b,eq(b,field(b,item,name,"state"),b.literal(R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","RETIRED")))),skip);
            nonoverlap(b,base,b.literal(bytes),field(b,item,name,name.equals("SliceDescriptor")?"base":"physical_base"),field(b,item,name,name.equals("SliceDescriptor")?"backing_extent":"size_bytes"),unknown);b.mark(skip);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);
        }
    }
    static R8NativeValueFrame.FrameAccess frame(R8WordBuilder b,Reg directory,R8NativeHelperPlans.FrameShape shape,Reg instance,Backing backing,Label unknown){
        nonzero(b,backing.evidence(),unknown);protectedBacking(b,directory,backing.frameSlice(),backing.frameBase(),backing.frameGeneration(),backing.frameCharge(),shape.totalBytes(),unknown);if(shape.initBitmapBytes()>0)protectedBacking(b,directory,backing.bitmapSlice(),backing.bitmapBase(),backing.bitmapGeneration(),backing.bitmapCharge(),shape.initBitmapBytes(),unknown);
        var actual=R8NativeValueFrame.bindFrame(b,shape,backing.frameBase(),instance,"HEAP","HEAP",unknown);equal(b,actual.bitmap(),backing.bitmapBase(),unknown);return actual;
    }
    private static void ownerBinding(R8WordBuilder b,Escrow e,OwnerGrant o,Label unknown){
        if(o==null||o.forest()==null)throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual terminal result owner forest material absent");
        List<Reg> actual=List.of(o.sourceActorGeneration(),o.recipientActor(),o.recipientActorGeneration(),o.recipientScope(),o.recipientLifetime(),o.sourceClock(),o.recipientClock(),o.handoffEvent(),o.authorityEvidence());
        List<Reg> expected=List.of(e.childGeneration(),e.recipientActor(),e.recipientGeneration(),e.recipientScope(),e.recipientLifetime(),e.terminalClock(),e.joinClock(),e.joinEvent(),e.authority());for(int i=0;i<actual.size();i++)equal(b,actual.get(i),expected.get(i),unknown);
    }
    private static void referenceBinding(R8WordBuilder b,Environment source,Escrow e,ReferenceLeaf leaf,ReferenceGrant g,Label unknown){
        List<Reg> actual=List.of(g.packet(),g.sourceDescriptor(),g.type(),g.sourceActor(),g.sourceGeneration(),g.sourceScope(),g.sourceLifetime(),g.recipientActor(),g.recipientGeneration(),g.recipientScope(),g.recipientLifetime(),g.event(),g.clock(),g.authority());
        List<Reg> expected=List.of(e.packet(),leaf.value().single(),source.index(b,leaf.type()),e.child(),e.childGeneration(),e.sourceScope(),e.lifetime(),e.recipientActor(),e.recipientGeneration(),e.recipientScope(),e.recipientLifetime(),e.joinEvent(),e.joinClock(),e.authority());for(int i=0;i<actual.size();i++)equal(b,actual.get(i),expected.get(i),unknown);nonzero(b,g.receipt(),unknown);Objects.requireNonNull(g.identities());
    }
    private static boolean shared(Type type){return Set.of("ATOMIC","MUTEX_PROTECTED").contains(type.field("access_mode"));}
    private static List<R8NativeOwnerForest.TopAlias> topInputs(R8WordBuilder b,Environment source,Reg directory,Escrow escrow,Slot packet,Label unknown){
        List<R8NativeOwnerForest.TopAlias> aliases=new ArrayList<>();for(int i=0;i<packet.pieces().size();i++){var piece=packet.pieces().get(i);Type type=piece.type();if(type.kind()!=TypeKind.REFERENCE||!"NONOWNING".equals(type.field("ownership"))||!"ORDINARY".equals(type.field("access_mode")))continue;
            Reg present=referencePresent(b,source,packet,i),unleased=b.literal(0);Label absent=b.label("actor-terminal-forest-unleased-alias");b.branchZero(present,absent);Reference actual=reference(b,directory,packet.registers().get(i),source.index(b,type),unknown,unknown);b.move(unleased,eq(b,actual.leaseId(),b.literal(0)));b.mark(absent);
            // A live ordinary loan prevents moving its backing owner. Its actual selected path belongs exclusively to the reference/group transport, even if the owner forest moves other objects.
            aliases.add(new R8NativeOwnerForest.TopAlias(0,i,piece.path(),type.linear()?"MOVE":"COPY",escrow.packet(),and(b,present,unleased),packet.registers().get(i),source.index(b,type)));
        }return List.copyOf(aliases);
    }
    private static Reg referencePresent(R8WordBuilder b,Environment source,Slot packet,int i){var piece=packet.pieces().get(i);Reg present=R8NativeSharedBoundary.activePath(b,source.graph(),packet,piece.path(),piece.type());if(R8TypedCore.bool(piece.type().definition(),"nullable"))present=and(b,present,not(b,eq(b,packet.registers().get(i),b.literal(0))));return present;}
    private static Reg independent(R8WordBuilder b,R8NativeScopedForestShares.Pending owners,int index,Reg active){
        if(owners==null)return active;for(var top:owners.topAliases())if(top.alias().piece()==index)return and(b,active,not(b,top.moving()));return active;
    }
    private static Reg inForest(R8WordBuilder b,R8NativeScopedForestShares.Pending owners,Reg allocation,Label unknown){return owners==null?b.literal(0):R8NativeOwnerForest.containsMovingAllocation(b,owners.grant(),owners.owners(),allocation,unknown);}
    private static Reg accountedReference(R8WordBuilder b,Reg directory,Reg id,R8NativeScopedForestShares.Pending owners,List<RefPlan> refs,Label unknown){
        Reg accounted=b.literal(0);for(RefPlan plan:refs)b.move(accounted,binary(b,"OR",accounted,and(b,plan.leaf().active(),eq(b,plan.leaf().value().single(),id))));if(owners==null)return accounted;for(var top:owners.topAliases())b.move(accounted,binary(b,"OR",accounted,and(b,top.moving(),eq(b,top.alias().descriptor(),id))));
        Table cells=table(b,directory,"TypedCellRecord",unknown);Reg i=b.literal(0);Label scan=b.label("actor-escrow-linear-cell-scan"),skip=b.label("actor-escrow-linear-cell-next"),done=b.label("actor-escrow-linear-cell-ready");b.mark(scan);b.branchZero(ult(b,i,cells.used()),done);Reg cell=row(b,cells,i,unknown);b.branchZero(eq(b,field(b,cell,cells.kind(),"descriptor_id"),id),skip);Reg state=field(b,cell,cells.kind(),"value_state");constant(b,eq(b,state,b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","UNKNOWN"))),0,unknown);b.branchZero(eq(b,state,b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","VALID"))),skip);b.move(accounted,binary(b,"OR",accounted,inForest(b,owners,field(b,cell,cells.kind(),"allocation_id"),unknown)));b.mark(skip);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);return accounted;
    }
    /** Independently enumerate every live source-scope descriptor; close only copyable aliases under the actual known escrow closure. */
    private static void escrowAliases(R8WordBuilder b,Environment source,Runtime runtime,Reg directory,Boundary join,Material material,Slot packet,R8NativeScopedForestShares.Pending owners,List<RefPlan> refs,R8NativeActorResultCarrier.Group carriers,boolean committed,Label unavailable,Label unknown){
        Table descriptors=table(b,directory,"DescriptorHeader",unknown);String h=descriptors.kind();Reg i=b.literal(0);Label scan=b.label("actor-escrow-descriptor-scan"),next=b.label("actor-escrow-descriptor-next"),done=b.label("actor-escrow-descriptor-ready");b.mark(scan);b.branchZero(ult(b,i,descriptors.used()),done);Reg d=row(b,descriptors,i,unknown);b.branchZero(eq(b,field(b,d,h,"scope_id"),runtime.scope()),next);equal(b,field(b,d,h,"owner_actor_id"),runtime.actor(),unknown);Reg state=field(b,d,h,"state");constant(b,eq(b,state,b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","UNKNOWN"))),0,unknown);b.branchZero(eq(b,state,b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","LIVE"))),next);Reg id=field(b,d,h,"descriptor_id"),typeIndex=field(b,d,h,"type_registry_index");
        for(Type type:source.graph().types().values())if(source.nativeTypeIndices().containsKey(type.id())){
            Label other=b.label("actor-escrow-exact-type-next");b.branchZero(eq(b,typeIndex,source.index(b,type)),other);expectedField(b,d,h,"value_kind",R8NativeSidecars.enumCode("TYPE_KIND_CODE",type.kind().wire()),unknown);
            if(type.kind()==TypeKind.REFERENCE){Reference ref=reference(b,directory,id,typeIndex,unknown,unknown);
                if(type.copyable()&&"NONOWNING".equals(type.field("ownership"))){if(!committed)b.branchZero(not(b,inForest(b,owners,ref.allocationId(),unknown)),next);R8NativeArenaAllocator.stageScopedAliasLocked(b,runtime,directory,ref,id,unavailable,unknown);if(committed)R8NativeArenaAllocator.commitScopedAliasLocked(b,runtime,directory,id,typeIndex,unknown);}
                else if(committed)b.jump(unknown);else{Reg accounted="OWNER".equals(type.field("ownership"))?inForest(b,owners,ref.allocationId(),unknown):accountedReference(b,directory,id,owners,refs,unknown);nonzero(b,accounted,unavailable);}
            }else if(type.kind()==TypeKind.DYNAMIC_ARRAY){if(committed)b.jump(unknown);else{Reg payload=fixedPayload(b,directory,d,"DYNAMIC_ARRAY_PAYLOAD",unknown);nonzero(b,inForest(b,owners,field(b,payload,"DynamicArrayPayload","allocation_id"),unknown),unavailable);}}
            else if(Set.of(TypeKind.BYTES,TypeKind.STRING,TypeKind.FUNCTION_REF).contains(type.kind())){
                Reg accounted=accountedReference(b,directory,id,owners,List.of(),unknown);if(packet!=null)for(int p=0;p<packet.pieces().size();p++){var piece=packet.pieces().get(p);if(piece.type()!=type||p>0&&packet.pieces().get(p-1).type()==type&&packet.pieces().get(p-1).path().equals(piece.path()))continue;Reg active=R8NativeSharedBoundary.activePath(b,source.graph(),packet,piece.path(),type);b.move(accounted,binary(b,"OR",accounted,and(b,active,eq(b,id,packet.registers().get(p)))));}
                nonzero(b,accounted,unavailable);
                if(type.kind()==TypeKind.FUNCTION_REF)functionRetained(b,source,directory,material.escrow(),join,material,new ValueShape(type,List.of(new Piece(id,0,64))),unavailable,unknown);
                else{Reg payload=fixedPayload(b,directory,d,"IMMUTABLE_VIEW_PAYLOAD",unknown),length=field(b,payload,"ImmutableViewPayload","length");immutableRetained(b,source,directory,material.escrow(),join,material,new ValueShape(type,List.of(new Piece(id,0,64),new Piece(length,64,64))),unavailable,unknown);}
            }else if(R8NativeActorResultCarrier.supports(type)&&!committed)nonzero(b,R8NativeActorResultCarrier.containsSource(b,carriers,id),unavailable);
            else b.jump(committed?unknown:unavailable);
            b.jump(next);b.mark(other);
        }b.jump(unknown);b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);
    }
    private static Reg stageSharedReference(R8WordBuilder b,Environment source,Runtime runtime,Reg directory,Escrow escrow,TerminalAdmission admission,ReferenceLeaf leaf,ReferenceGrant grant,Reg atomic,Label grow,Label denied,Label unknown){
        if(!shared(leaf.type())||grant.group()!=null)throw invalid("Synchronized terminal reference cannot participate in ordinary group");
        referenceBinding(b,source,escrow,leaf,grant,unknown);if(grant.shared()==null||atomic==null)throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual terminal synchronized reference material unavailable");
        var actual=grant.shared();equal(b,actual.sourceDescriptor(),leaf.value().single(),unknown);equal(b,actual.sourceType(),source.index(b,leaf.type()),unknown);equal(b,actual.targetType(),source.index(b,leaf.type()),unknown);equal(b,actual.sourceUse().atomicGate(),atomic,unknown);if(actual.sourceUse().initial()!=null)throw invalid("Terminal transfer cannot fabricate new atomic registration");
        R8NativeArenaAllocator.stageSharedRegisteredLocked(b,runtime,directory,source,leaf.value(),actual,admission,null,denied,denied,unknown);return "SHARED_SYNC".equals(leaf.type().field("ownership"))?R8NativeArenaAllocator.reservedSharedControlDescriptor(b,grant.identities(),grow,unknown):R8NativeArenaAllocator.reservedSharedViewDescriptor(b,grant.identities(),grow,unknown);
    }

    private static R8NativeFixedBorrowGroup.Path ordinaryPath(R8WordBuilder b,Environment source,Reg directory,Escrow escrow,Boundary join,ReferenceLeaf leaf,ReferenceGrant grant,R8NativeFixedBorrowGroup.Receipt receipt,Reg predicted,Reg target,Label denied,Label unknown){
        if(grant.shared()!=null||!"ORDINARY".equals(leaf.type().field("access_mode")))throw invalid("Exact ordinary terminal reference group path required");
        referenceBinding(b,source,escrow,leaf,grant,unknown);
        Reference original=reference(b,directory,leaf.value().single(),source.index(b,leaf.type()),denied,unknown);var claim=grant.group();
        Label independent=b.label("actor-terminal-ordinary-independent"),ready=b.label("actor-terminal-ordinary-selected");
        if(claim==null)b.jump(independent);
        else{
            b.branchZero(claim.group(),independent);
            if(!R8NativeFixedBorrowGroup.control(leaf.type())&&!R8NativeFixedBorrowGroup.dependent(leaf.type()))throw invalid("Unadmitted terminal ordinary group type");
            equal(b,claim.lease(),original.leaseId(),denied);equal(b,claim.lease(),grant.recipientLease(),denied);
            for(Reg proof:List.of(claim.control(),claim.lease(),claim.populationEvidence(),claim.destinationEvidence()))nonzero(b,proof,unknown);
            b.move(receipt.group(),claim.group());b.move(receipt.sourceControl(),claim.control());b.move(receipt.lease(),claim.lease());b.move(receipt.populationEvidence(),claim.populationEvidence());b.move(receipt.destinationEvidence(),claim.destinationEvidence());
            b.jump(ready);
        }
        b.mark(independent);if(claim!=null)for(Reg absent:List.of(claim.control(),claim.lease(),claim.populationEvidence(),claim.destinationEvidence()))constant(b,absent,0,denied);
        if(R8NativeFixedBorrowGroup.control(leaf.type()))b.jump(denied);b.mark(ready);
        var member=new OrdinaryGroupMember(leaf.active(),leaf.value(),escrow.recipientActor(),escrow.recipientScope(),grant.recipientLease(),b.literal(0),grant.identities(),claim);
        return new R8NativeFixedBorrowGroup.Path(leaf.type(),leaf.value().single(),original.allocationId(),original.generation(),target,member,receipt,predicted);
    }

    private static List<R8NativeFixedBorrowGroup.Path> ordinaryPaths(List<RefPlan> references){return references.stream().map(RefPlan::ordinary).filter(Objects::nonNull).toList();}

    private static void sameOrdinaryGrant(R8WordBuilder b,ReferenceGrant before,ReferenceGrant after,Label unknown){
        List<Reg> expected=List.of(before.packet(),before.sourceDescriptor(),before.type(),before.sourceActor(),before.sourceGeneration(),before.sourceScope(),before.sourceLifetime(),before.recipientActor(),before.recipientGeneration(),before.recipientScope(),before.recipientLifetime(),before.event(),before.clock(),before.authority(),before.recipientLease(),before.receipt(),before.identities().cursor(),before.identities().end());
        List<Reg> actual=List.of(after.packet(),after.sourceDescriptor(),after.type(),after.sourceActor(),after.sourceGeneration(),after.sourceScope(),after.sourceLifetime(),after.recipientActor(),after.recipientGeneration(),after.recipientScope(),after.recipientLifetime(),after.event(),after.clock(),after.authority(),after.recipientLease(),after.receipt(),after.identities().cursor(),after.identities().end());
        for(int i=0;i<expected.size();i++)equal(b,expected.get(i),actual.get(i),unknown);
        if((before.group()==null)!=(after.group()==null)||(before.groupEvidence()==null)!=(after.groupEvidence()==null)||after.shared()!=null)throw invalid("Actual retained terminal ordinary reservation changed");
        if(before.group()!=null){var old=before.group();var now=after.group();List<Reg> a=List.of(old.group(),old.control(),old.lease(),old.populationEvidence(),old.destinationEvidence()),c=List.of(now.group(),now.control(),now.lease(),now.populationEvidence(),now.destinationEvidence());for(int i=0;i<a.size();i++)equal(b,a.get(i),c.get(i),unknown);
            if((old.freeScratch()==null)!=(now.freeScratch()==null))throw invalid("Actual retained ordinary scratch presence differs");if(old.freeScratch()!=null){var first=old.freeScratch();var second=now.freeScratch();List<Reg> x=List.of(first.base(),first.capacity(),first.extent(),first.chargeId()),y=List.of(second.base(),second.capacity(),second.extent(),second.chargeId());for(int i=0;i<x.size();i++)equal(b,x.get(i),y.get(i),unknown);}
        }
        if(before.groupEvidence()!=null){var old=before.groupEvidence();var now=after.groupEvidence();List<Reg> a=List.of(old.occurrence(),old.lifetime(),old.lease(),old.reservation()),c=List.of(now.occurrence(),now.lifetime(),now.lease(),now.reservation());for(int i=0;i<a.size();i++)equal(b,a.get(i),c.get(i),unknown);}
    }
    private static void verifyOrdinarySelections(R8WordBuilder b,Environment source,Reg directory,Escrow escrow,Boundary boundary,Material material,List<RefPlan> refs,boolean reobserve,Label denied,Label unknown){
        for(RefPlan ref:refs)if(ref.ordinary()!=null){
            Label inactive=b.label("actor-terminal-ordinary-reobserve-inactive");b.branchZero(ref.leaf().active(),inactive);
            ReferenceGrant selected=ref.grant();referenceBinding(b,source,escrow,ref.leaf(),selected,unknown);
            if(reobserve){ReferenceGrant actual=Objects.requireNonNull(material.authority().reobserveReference(b,source,directory,escrow,boundary,ref.leaf(),selected,unknown));referenceBinding(b,source,escrow,ref.leaf(),actual,unknown);sameOrdinaryGrant(b,selected,actual,unknown);}
            var member=ref.ordinary().member();var claim=member.claim();var receipt=ref.groupReceipt();
            Reference original=reference(b,directory,ref.leaf().value().single(),source.index(b,ref.leaf().type()),denied,unknown);equal(b,original.allocationId(),ref.ordinary().allocation(),unknown);equal(b,original.generation(),ref.ordinary().generation(),unknown);
            if(claim==null)constant(b,receipt.group(),0,unknown);else{
                equal(b,receipt.group(),claim.group(),unknown);equal(b,receipt.sourceControl(),claim.control(),unknown);equal(b,receipt.lease(),claim.lease(),unknown);equal(b,receipt.populationEvidence(),claim.populationEvidence(),unknown);equal(b,receipt.destinationEvidence(),claim.destinationEvidence(),unknown);
            }b.mark(inactive);
        }
    }
    /** One complete ordinary population and physical reservation prefix, before any actual result handoff. */
    private static OrdinaryGroupProof ordinaryPlan(R8WordBuilder b,Environment source,Runtime runtime,Reg directory,Escrow escrow,Boundary boundary,Material material,List<RefPlan> refs,boolean reobserve,Label capacity,Label denied,Label unknown){
        List<R8NativeFixedBorrowGroup.Path> paths=ordinaryPaths(refs);if(paths.isEmpty())return null;
        verifyOrdinarySelections(b,source,directory,escrow,boundary,material,refs,reobserve,denied,unknown);
        OrdinaryGroupProof proof=R8NativeArenaAllocator.stageOrdinaryGroupLocked(b,runtime,directory,source,paths.stream().map(R8NativeFixedBorrowGroup.Path::member).toList(),capacity,denied,unknown);
        for(RefPlan ref:refs)if(ref.ordinary()!=null){
            var path=ref.ordinary();var member=path.member();Label inactive=b.label("actor-terminal-ordinary-predict-inactive"),independent=b.label("actor-terminal-ordinary-predict-independent"),ready=b.label("actor-terminal-ordinary-predicted");b.branchZero(member.active(),inactive);Reg successor=b.fresh();
            b.branchZero(R8NativeFixedBorrowGroup.selected(b,path.receipt()),independent);
            b.move(successor,R8NativeArenaAllocator.stageOrdinaryGroupedLocked(b,runtime,directory,source,proof,member,capacity,denied,unknown));b.jump(ready);
            b.mark(independent);b.move(successor,R8NativeArenaAllocator.stageOrdinaryRegisteredLocked(b,runtime,directory,source,member.source(),member.actor(),member.scope(),member.lease(),member.sourceCell(),member.identities(),capacity,denied,unknown));b.mark(ready);
            if(reobserve)equal(b,successor,path.predicted(),unknown);else b.move(path.predicted(),successor);b.mark(inactive);
        }
        for(var path:paths){
            var receipt=path.receipt();Label inactive=b.label("actor-terminal-ordinary-control-inactive");b.branchZero(receipt.group(),inactive);Reg matched=b.literal(0),controlType=b.literal(0),controlRecipient=b.literal(0);
            for(var control:paths)if(R8NativeFixedBorrowGroup.control(control.type())){
                Label other=b.label("actor-terminal-ordinary-other-control");b.branchZero(control.receipt().group(),other);b.branchZero(eq(b,control.receipt().group(),receipt.group()),other);
                equal(b,control.source(),receipt.sourceControl(),denied);equal(b,control.receipt().lease(),receipt.lease(),denied);b.move(controlType,source.index(b,control.type()));b.move(controlRecipient,control.predicted());b.move(matched,checkedAdd(b,matched,b.literal(1),unknown));b.mark(other);
            }
            constant(b,matched,1,denied);nonzero(b,controlRecipient,unknown);
            if(reobserve){equal(b,receipt.recipientControl(),controlRecipient,unknown);equal(b,receipt.controlType(),controlType,unknown);constant(b,receipt.controlCell(),0,unknown);}
            else{b.move(receipt.recipientControl(),controlRecipient);b.move(receipt.controlType(),controlType);}
            b.mark(inactive);
        }
        return proof;
    }

    private static void independentOrdinaryPlan(R8WordBuilder b,Environment source,Runtime runtime,Reg directory,List<RefPlan> refs,boolean reobserve,Label capacity,Label denied,Label unknown){
        for(RefPlan ref:refs)if(ref.ordinary()!=null){
            Label inactive=b.label("actor-terminal-mixed-independent-inactive");b.branchZero(and(b,ref.leaf().active(),not(b,R8NativeFixedBorrowGroup.selected(b,ref.groupReceipt()))),inactive);var member=ref.ordinary().member();
            Reg actual=R8NativeArenaAllocator.stageOrdinaryRegisteredLocked(b,runtime,directory,source,member.source(),member.actor(),member.scope(),member.lease(),member.sourceCell(),member.identities(),capacity,denied,unknown);
            if(reobserve)equal(b,actual,ref.predicted(),unknown);else b.move(ref.predicted(),actual);b.mark(inactive);
        }
    }

    static void function(R8WordBuilder b,Environment source,Reg directory,ValueShape value,FunctionGrant actual,Label unknown){
        equal(b,actual.descriptor(),value.single(),unknown);Reg d=valueDescriptor(b,directory,value.single(),"function_ref",source.index(b,value.type()),unknown),payload=fixedPayload(b,directory,d,"FUNCTION_REF_PAYLOAD",unknown);equal(b,field(b,payload,"FunctionRefPayload","code_identity"),actual.code(),unknown);equal(b,field(b,payload,"FunctionRefPayload","module_generation"),actual.moduleGeneration(),unknown);
        for(Reg proof:List.of(actual.code(),actual.codeEvidence(),actual.moduleLiveness(),actual.receipt()))nonzero(b,proof,unknown);Table identities=table(b,directory,"IdentityRecord",unknown);Reg module=lookup(b,identities,actual.module(),unknown),generation=lookup(b,identities,actual.moduleGeneration(),unknown),function=lookup(b,identities,actual.function(),unknown);expectedField(b,module,"IdentityRecord","namespace_kind",R8NativeSidecars.enumCode("ENUM_ID_NAMESPACE","MODULE"),unknown);expectedField(b,generation,"IdentityRecord","namespace_kind",R8NativeSidecars.enumCode("ENUM_ID_NAMESPACE","MODULE_GENERATION"),unknown);equal(b,field(b,generation,"IdentityRecord","module_index"),actual.module(),unknown);equal(b,field(b,function,"IdentityRecord","module_index"),actual.module(),unknown);Reg kind=field(b,function,"IdentityRecord","namespace_kind");require(b,binary(b,"OR",eq(b,kind,b.literal(R8NativeSidecars.enumCode("ENUM_ID_NAMESPACE","FUNCTION"))),eq(b,kind,b.literal(R8NativeSidecars.enumCode("ENUM_ID_NAMESPACE","IMPORT")))),unknown);
        for(var expected:List.of(java.util.Map.entry(actual.signature(),List.of("CALL_SIGNATURE",value.type().field("signature"))),java.util.Map.entry(actual.abi(),List.of("PROFILE",value.type().field("abi"))))){Reg identity=lookup(b,identities,expected.getKey(),unknown);expectedField(b,identity,"IdentityRecord","namespace_kind",R8NativeSidecars.enumCode("ENUM_ID_NAMESPACE",expected.getValue().get(0)),unknown);byte[] text=expected.getValue().get(1).getBytes(java.nio.charset.StandardCharsets.US_ASCII);constant(b,field(b,identity,"IdentityRecord","byte_count"),text.length,unknown);Table bytes=slice(b,directory,field(b,identity,"IdentityRecord","exact_ascii_bytes"),"BYTE",unknown);constant(b,bytes.used(),text.length,unknown);for(int i=0;i<text.length;i++)constant(b,loadByte(b,bytes.base(),i),text[i]&255,unknown);}
    }
    private static void retention(R8WordBuilder b,Environment source,Reg directory,Escrow escrow,Boundary join,ValueShape value,Retention actual,Reg backing,Reg generation,Reg scope,Reg lifetime,Reg length,Label unknown){
        List<Reg> expected=List.of(escrow.packet(),value.word(0,64),source.index(b,value.type()),backing,generation,scope,lifetime,length,escrow.recipientActor(),escrow.recipientGeneration(),escrow.recipientScope(),escrow.recipientLifetime(),join.event(),escrow.authority());List<Reg> reported=List.of(actual.packet(),actual.descriptor(),actual.type(),actual.backing(),actual.backingGeneration(),actual.backingScope(),actual.backingLifetime(),actual.length(),actual.recipientActor(),actual.recipientGeneration(),actual.recipientScope(),actual.recipientLifetime(),actual.joinEvent(),actual.authority());for(int i=0;i<expected.size();i++)equal(b,expected.get(i),reported.get(i),unknown);nonzero(b,actual.evidence(),unknown);
    }
    static void immutableRetained(R8WordBuilder b,Environment source,Reg directory,Escrow escrow,Boundary join,Material material,ValueShape value,Label unavailable,Label unknown){
        var view=R8NativeManagedLowering.immutable(b,value,source,directory,unknown);if(value.type().kind()==TypeKind.STRING)R8NativeManagedLowering.validateUtf8(b,view,unknown);if(material.authority()==null)throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual recipient immutable backing retention unavailable");Retention grant=material.authority().retain(b,source,directory,escrow,join,value,unavailable,unknown);
        Reg allocation=b.literal(0),generation=b.literal(0),scope=b.literal(0),life=b.literal(0);Label empty=b.label("actor-result-immutable-retention-empty");b.branchZero(view.length(),empty);String a="AllocationHeader",o="OwnerScopeRecord";b.move(allocation,field(b,view.allocation(),a,"allocation_id"));b.move(generation,field(b,view.allocation(),a,"generation"));b.move(scope,field(b,view.allocation(),a,"scope_id"));b.move(life,field(b,view.allocation(),a,"lifetime_id"));Reg retained=lookup(b,table(b,directory,o,unknown),scope,unknown);equal(b,field(b,retained,o,"lifetime_id"),life,unknown);equal(b,field(b,retained,o,"actor_id"),field(b,view.allocation(),a,"owner_actor_id"),unknown);constant(b,eq(b,scope,escrow.sourceScope()),0,unavailable);constant(b,eq(b,scope,join.childScope(b)),0,unavailable);nonzero(b,life,unknown);b.mark(empty);
        retention(b,source,directory,escrow,join,value,grant,allocation,generation,scope,life,view.length(),unknown);
    }
    static void functionRetained(R8WordBuilder b,Environment source,Reg directory,Escrow escrow,Boundary join,Material material,ValueShape value,Label unavailable,Label unknown){
        if(material.authority()==null)throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual terminal module retention unavailable");FunctionGrant actual=material.authority().function(b,source,directory,escrow,join,value,unavailable,unknown);function(b,source,directory,value,actual,unknown);Retention retained=material.authority().retain(b,source,directory,escrow,join,value,unavailable,unknown);retention(b,source,directory,escrow,join,value,retained,actual.code(),actual.moduleGeneration(),actual.module(),actual.moduleGeneration(),b.literal(0),unknown);
    }
    private static void terminal(R8WordBuilder b,Boundary join,Slot packet,Label unknown){terminal(b,join.terminalKind(b),packet,unknown);}
    static void terminal(R8WordBuilder b,Reg kind,Slot packet,Label unknown){
        Reg tag=null;for(int i=0;i<packet.pieces().size();i++){var piece=packet.pieces().get(i);if(piece.path().size()==1&&piece.path().get(0).kind().equals("VARIANT_TAG")){if(tag!=null||piece.bitWidth()!=8)throw invalid("Exact ActorTerminalValue discriminator expected");tag=packet.registers().get(i);}}
        if(tag==null)throw invalid("ActorTerminalValue has no exact discriminator");Reg returned=eq(b,kind,b.literal(ActorGeometry.code("TERMINAL","RETURNED"))),cancelled=eq(b,kind,b.literal(ActorGeometry.code("TERMINAL","CANCELLED"))),failure=eq(b,kind,b.literal(ActorGeometry.code("TERMINAL","FAILED")));
        Reg other=binary(b,"OR",eq(b,kind,b.literal(ActorGeometry.code("TERMINAL","TRAPPED"))),binary(b,"OR",eq(b,kind,b.literal(ActorGeometry.code("TERMINAL","TIMEOUT"))),eq(b,kind,b.literal(ActorGeometry.code("TERMINAL","LIMIT")))));
        Reg returnedValue=and(b,returned,eq(b,tag,b.literal(0))),cancelledValue=and(b,cancelled,eq(b,tag,b.literal(2)));
        Reg failureValue=and(b,failure,binary(b,"OR",eq(b,tag,b.literal(1)),eq(b,tag,b.literal(3)))),otherFailure=and(b,other,eq(b,tag,b.literal(3)));
        Reg permitted=binary(b,"OR",binary(b,"OR",returnedValue,cancelledValue),binary(b,"OR",failureValue,otherFailure));nonzero(b,permitted,unknown);
    }
    /** Entire actual typed result packet preflight before the observed terminal join. */
    static Pending stageLocked(R8WordBuilder b,Environment recipient,Reg directory,Boundary join,Type handle,R8NativeHelperPlans.FrameShape shape,Material material,Label grow,Label denied,Label unavailable,Label unknown){
        return stageTerminalLocked(b,recipient,directory,join,terminalType(recipient,handle),shape,material,grow,denied,unavailable,unknown);
    }
    static Pending stageTerminalLocked(R8WordBuilder b,Environment recipient,Reg directory,Boundary join,Type terminal,R8NativeHelperPlans.FrameShape shape,Material material,Label grow,Label denied,Label unavailable,Label unknown){
        join.verify(b,recipient,directory,false,unknown);Escrow escrow=material.escrow();binding(b,recipient,directory,join,escrow,unknown);if(shape.packet()!=null||shape.slots().size()!=1||shape.slots().get(0).type()!=terminal)throw invalid("Exact canonical ActorTerminalValue protected frame required");
        if(material.projection()!=null){
            var plan=R8NativeActorResultProjection.plan(b,recipient,join,escrow,material.projection(),shape,unavailable,unknown);var actual=plan.actual();
            var from=frame(b,directory,actual.layout(),escrow.instance(),escrow.source(),unknown);var to=frame(b,directory,shape,escrow.instance(),escrow.destination(),unknown);R8NativeValueFrame.disjoint(b,from,to,unknown);R8NativeValueFrame.requireEmpty(b,to,unknown);
            Slot packet;Reg origin=b.literal(0);if(actual.choice()==null){packet=R8NativeValueFrame.loadFrame(b,plan.source().graph(),from,unknown).get(0);terminal(b,join,packet,unknown);}
            else{var header=R8NativeValueFrame.readPacketHeader(b,from,unknown);origin=header.origin();packet=R8NativeValueFrame.loadPacketChoice(b,plan.source().graph(),from,header,actual.choice(),unknown);}
            if(!plan.failure())R8NativeValueFrame.validateRegisters(b,recipient.graph(),shape,List.of(plan.project(b,packet)),unknown);
            return stageValueLocked(b,recipient,directory,join,material,from,to,packet,actual.choice(),origin,plan,grow,denied,unavailable,unknown);
        }
        verifyLayout(b,join,shape,unknown);
        var from=frame(b,directory,shape,escrow.instance(),escrow.source(),unknown);var to=frame(b,directory,shape,escrow.instance(),escrow.destination(),unknown);R8NativeValueFrame.disjoint(b,from,to,unknown);R8NativeValueFrame.requireEmpty(b,to,unknown);Slot packet=R8NativeValueFrame.loadFrame(b,recipient.graph(),from,unknown).get(0);terminal(b,join,packet,unknown);
        return stageValueLocked(b,recipient,directory,join,material,from,to,packet,null,b.literal(0),null,grow,denied,unavailable,unknown);
    }
    static void internalTerminal(R8WordBuilder b,Reg kind,R8NativeHelperPlans.PacketChoice choice,Label unknown){
        String status=choice.kind().startsWith("ACTOR_STATUS_")?choice.kind().substring("ACTOR_STATUS_".length()):choice.exception()?"FAILED":"RETURNED";
        if(choice.kind().startsWith("ACTOR_STATUS_")&&(choice.slotIndex()!=-1||choice.typeIndex()!=0||choice.typeId()!=null||!Set.of("FAILED","CANCELLED","TRAPPED","TIMEOUT","LIMIT").contains(status)))throw invalid("Invalid selected actor status-only packet");
        constant(b,kind,ActorGeometry.code("TERMINAL",status),unknown);
    }
    static Pending stageInternalLocked(R8WordBuilder b,Environment recipient,Reg directory,Boundary join,R8NativeHelperPlans.FunctionEntry function,R8NativeHelperPlans.PacketChoice choice,Material material,Label grow,Label denied,Label unavailable,Label unknown){
        join.verify(b,recipient,directory,false,unknown);Escrow escrow=material.escrow();binding(b,recipient,directory,join,escrow,unknown);var shape=choice.kind().startsWith("ACTOR_STATUS_")?function.actorStatus():function.result();if(function.graph()!=recipient.graph()||shape.packet()==null||!shape.packet().choices().contains(choice)||material.projection()!=null)throw invalid("Exact accepted internal actor completion alternative required");constant(b,join.functionIndex(b),function.functionIndex(),unknown);verifyLayout(b,join,shape,unknown);internalTerminal(b,join.terminalKind(b),choice,unknown);
        var from=frame(b,directory,shape,escrow.instance(),escrow.source(),unknown);var to=frame(b,directory,shape,escrow.instance(),escrow.destination(),unknown);R8NativeValueFrame.disjoint(b,from,to,unknown);R8NativeValueFrame.requireEmpty(b,to,unknown);var header=R8NativeValueFrame.readPacketHeader(b,from,unknown);Slot packet=R8NativeValueFrame.loadPacketChoice(b,recipient.graph(),from,header,choice,unknown);return stageValueLocked(b,recipient,directory,join,material,from,to,packet,choice,header.origin(),null,grow,denied,unavailable,unknown);
    }
    private static Pending stageValueLocked(R8WordBuilder b,Environment recipient,Reg directory,Boundary join,Material material,R8NativeValueFrame.FrameAccess from,R8NativeValueFrame.FrameAccess to,Slot packet,R8NativeHelperPlans.PacketChoice choice,Reg origin,R8NativeActorResultProjection.Plan projection,Label grow,Label denied,Label unavailable,Label unknown){
        Escrow escrow=material.escrow();
        if(choice!=null&&choice.kind().startsWith("ACTOR_STATUS_"))R8NativeActorTerminalProducer.emptyEscrowLocked(b,directory,escrow.sourceScope(),escrow.child(),unknown);
        Environment source=projection==null?new Environment(recipient.graph(),recipient.layouts(),recipient.nativeTypeIndices(),recipient.context(),escrow.child(),escrow.sourceScope()):projection.source();Runtime runtime=new Runtime(recipient.context(),escrow.arenaDirectory(),escrow.child(),escrow.sourceScope());TerminalAdmission admission=new TerminalAdmission(recipient,escrow,join);List<RefPlan> refs=new ArrayList<>();List<R8NativeActorResultRaw.Prepared> raws=new ArrayList<>();List<R8NativeScopedForestShares.ActiveRange> ranges=new ArrayList<>();Reg topDescriptors=b.literal(0);
        boolean visible=choice==null||projection!=null&&projection.failure();
        var diagnosis=R8NativeActorFailureDiagnostic.boundary(b,source,directory,join,escrow,material.diagnostic(),visible,unknown);Slot projectedFailure=null;
        if(choice==null&&diagnosis!=null)R8NativeActorFailureDiagnostic.canonical(b,source,directory,diagnosis,packet,unknown);
        if(projection!=null&&projection.failure()){
            if(packet!=null)throw invalid("Visible actor failure cannot drop a private typed payload");
            if(diagnosis==null)throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual structured terminal diagnostic required for visible failure");
            projectedFailure=R8NativeActorFailureDiagnostic.project(b,recipient,directory,join,escrow,to.shape(),material.diagnostic(),diagnosis,unknown).value();
        }
        R8NativeOwnerBoundary.Plan owners=packet==null?null:R8NativeOwnerBoundary.plan(b,source,0,packet,unknown);R8NativeScopedForestShares.Pending pending=null;
        if(owners!=null&&!owners.leaves().isEmpty()){ownerBinding(b,escrow,material.owner(),unknown);Objects.requireNonNull(material.ownerIds());pending=R8NativeScopedForestShares.stageTerminalLocked(b,source,runtime,directory,R8NativeOwnerBoundary.roots(List.of(owners)),material.owner(),material.ownerIds(),material.atomicGate(),material.nested(),admission,topInputs(b,source,directory,escrow,packet,unknown),material.topAuthority(),grow,denied,unavailable,unknown);}
        if(packet!=null)for(int i=0;i<packet.pieces().size();i++){
            var piece=packet.pieces().get(i);Type type=piece.type();
            if(type.kind()==TypeKind.REFERENCE&&!"OWNER".equals(type.field("ownership"))){
                Reg active=independent(b,pending,i,referencePresent(b,source,packet,i));ReferenceLeaf leaf=new ReferenceLeaf(i,piece.path(),type,new ValueShape(type,List.of(new Piece(packet.registers().get(i),0,64))),active);
                Reg predicted=b.literal(0),target=b.literal(0);var groupReceipt=R8NativeFixedBorrowGroup.empty(b);Label inactive=b.label("actor-result-reference-inactive");b.branchZero(active,inactive);
                if(material.authority()==null)throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual terminal reference authority unavailable");ReferenceGrant grant=Objects.requireNonNull(material.authority().reference(b,source,directory,escrow,join,leaf,unavailable,denied,unknown));R8NativeFixedBorrowGroup.Path ordinary=null;
                if(shared(type))b.move(predicted,stageSharedReference(b,source,runtime,directory,escrow,admission,leaf,grant,material.atomicGate(),grow,denied,unknown));else ordinary=ordinaryPath(b,source,directory,escrow,join,leaf,grant,groupReceipt,predicted,target,denied,unknown);
                var range=new R8NativeScopedForestShares.ActiveRange(active,grant.identities());for(var earlier:ranges)R8NativeScopedForestShares.disjoint(b,range,earlier,unknown);if(pending!=null)R8NativeScopedForestShares.disjointAfterStage(b,pending,range,unknown);ranges.add(range);
                for(RefPlan prior:refs)if(type.linear()||prior.leaf().type().linear()){Label skip=b.label("actor-result-reference-distinct");b.branchZero(prior.leaf().active(),skip);constant(b,eq(b,prior.leaf().value().single(),leaf.value().single()),0,denied);b.mark(skip);}
                refs.add(new RefPlan(leaf,grant,predicted,ordinary,groupReceipt));b.move(topDescriptors,add(b,topDescriptors,b.literal(1)));
                b.mark(inactive);
            }else if(type.kind()==TypeKind.RAW_PTR)raws.add(R8NativeActorResultRaw.stage(b,source,directory,escrow,join,packet,i,material.raw(),unavailable,unknown));
            else if(type.kind()==TypeKind.BYTES||type.kind()==TypeKind.STRING||type.kind()==TypeKind.FUNCTION_REF||type.kind()==TypeKind.EFFECT_TOKEN)protectedLeaf(b,source,directory,escrow,join,material,packet,i,unavailable,unknown);
        }
        List<R8NativeActorResultCarrier.Leaf> carrierLeaves=packet==null?List.of():R8NativeActorResultCarrier.leaves(b,source,packet);R8NativeActorResultCarrier.Group carriers=null;if(!carrierLeaves.isEmpty()){
            carriers=R8NativeActorResultCarrier.stageLocked(b,source,directory,escrow,join,carrierLeaves,material.carriers(),grow,denied,unavailable,unknown);var range=new R8NativeScopedForestShares.ActiveRange(not(b,eq(b,carriers.count(),b.literal(0))),material.carriers().identities());for(var earlier:ranges)R8NativeScopedForestShares.disjoint(b,range,earlier,unknown);if(pending!=null)R8NativeScopedForestShares.disjointAfterStage(b,pending,range,unknown);ranges.add(range);b.move(topDescriptors,checkedAdd(b,topDescriptors,carriers.count(),unknown));
        }
        if(pending!=null&&R8NativeNestedBorrowGroup.combined(pending.ordinaryGroup())){
            verifyOrdinarySelections(b,source,directory,escrow,join,material,refs,false,denied,unknown);
            List<R8NativeNestedBorrowGroup.FixedSource> fixed=new ArrayList<>();List<R8NativeScopedForestShares.ActiveRange> outside=new ArrayList<>();
            for(RefPlan ref:refs){
                Reg selected=R8NativeFixedBorrowGroup.selected(b,ref.groupReceipt());Reg other=and(b,ref.leaf().active(),not(b,selected));outside.add(new R8NativeScopedForestShares.ActiveRange(other,ref.grant().identities()));
                if(ref.ordinary()==null)continue;var evidence=ref.grant().groupEvidence();Label absent=b.label("actor-terminal-mixed-evidence-inactive");b.branchZero(selected,absent);
                if(evidence==null)b.jump(unavailable);else{equal(b,evidence.occurrence(),escrow.packet(),unknown);for(Reg proof:List.of(evidence.lifetime(),evidence.lease(),evidence.reservation()))nonzero(b,proof,unknown);}b.mark(absent);
                Reg z=b.literal(0);fixed.add(new R8NativeNestedBorrowGroup.FixedSource(ref.ordinary(),0,ref.leaf().index(),evidence==null?z:evidence.occurrence(),ref.grant().sourceGeneration(),ref.grant().sourceLifetime(),ref.grant().recipientGeneration(),ref.grant().recipientLifetime(),ref.grant().authority(),evidence==null?z:evidence.lifetime(),evidence==null?z:evidence.lease(),evidence==null?z:evidence.reservation()));
            }
            if(carriers!=null)outside.add(new R8NativeScopedForestShares.ActiveRange(not(b,eq(b,carriers.count(),b.literal(0))),material.carriers().identities()));
            R8NativeScopedForestShares.completeTerminalGroups(b,pending,fixed,outside,grow,denied,unavailable,unknown);
            independentOrdinaryPlan(b,source,runtime,directory,refs,false,grow,denied,unknown);
        }else ordinaryPlan(b,source,runtime,directory,escrow,join,material,refs,false,grow,denied,unknown);
        Reg descriptors=topDescriptors;if(pending!=null){Reg nested=checkedAdd(b,pending.cells(),pending.linearCells(),unknown),grouped=pending.ordinaryGroup()==null?b.literal(0):pending.ordinaryGroup().storedCount();descriptors=checkedAdd(b,checkedAdd(b,descriptors,pending.successors(),unknown),checkedAdd(b,nested,grouped,unknown),unknown);}
        var prefixState=previewTopMetadata(b,source,runtime,directory,escrow,material,pending,refs,null,grow,unknown);previewNestedMetadata(b,source,runtime,directory,escrow,prefixState,pending,grow,unknown);var metadataPrefix=R8NativeActorMetadataPrefix.finish(b,prefixState,unknown);
        Reg slices=metadataPrefix==null?b.literal(0):metadataPrefix.slices(),views=metadataPrefix==null?b.literal(0):metadataPrefix.logicalViews();
        Table descriptorTable=table(b,directory,"DescriptorHeader",unknown),sliceTable=table(b,directory,"SliceDescriptor",unknown),viewTable=table(b,directory,"LogicalViewRecord",unknown);atMost(b,checkedAdd(b,descriptorTable.used(),descriptors,unknown),descriptorTable.capacity(),grow);atMost(b,checkedAdd(b,sliceTable.used(),slices,unknown),sliceTable.capacity(),grow);atMost(b,checkedAdd(b,viewTable.used(),views,unknown),viewTable.capacity(),grow);
        escrowAliases(b,source,runtime,directory,join,material,packet,pending,refs,carriers,false,unavailable,unknown);return new Pending(recipient,source,runtime,directory,join,material,admission,from,to,packet,owners,pending,refs,raws,carriers,choice,origin,projection,diagnosis,projectedFailure,metadataPrefix);
    }
    private static R8NativeActorMetadataPrefix.State previewTopMetadata(R8WordBuilder b,Environment source,Runtime runtime,Reg directory,Escrow escrow,Material material,R8NativeScopedForestShares.Pending forest,List<RefPlan> refs,R8NativeActorMetadataPrefix.Snapshot prior,Label grow,Label unknown){
        var prefix=material.metadataPrefix();if(prefix!=null){
            if(forest!=null){
                var reservation=forest.grant().forest();for(var other:List.of(reservation.owners(),reservation.aliases(),reservation.rewrites(),reservation.permissions()))R8NativeActorMetadataPrefix.excludeScratch(b,prefix,other,unknown);
                if(forest.material()!=null)R8NativeActorMetadataPrefix.excludeScratch(b,prefix,forest.material().receipts(),unknown);
                if(reservation.rawMaterial()!=null)R8NativeActorMetadataPrefix.excludeScratch(b,prefix,reservation.rawMaterial().receipts(),unknown);
                if(reservation.linearMaterial()!=null){R8NativeActorMetadataPrefix.excludeScratch(b,prefix,reservation.linearMaterial().receipts(),unknown);var group=reservation.linearMaterial().group();if(group!=null){R8NativeActorMetadataPrefix.excludeScratch(b,prefix,group.rows(),unknown);R8NativeActorMetadataPrefix.excludeScratch(b,prefix,group.freeScratch(),unknown);}}
            }
            for(RefPlan ref:refs)if(ref.grant().group()!=null){
                Label inactive=b.label("terminal-prefix-other-group-scratch-inactive");b.branchZero(R8NativeFixedBorrowGroup.selected(b,ref.groupReceipt()),inactive);R8NativeActorMetadataPrefix.excludeScratch(b,prefix,ref.grant().group().freeScratch(),unknown);b.mark(inactive);
            }
        }
        var state=R8NativeActorMetadataPrefix.begin(b,runtime,directory,prefix,prior,grow,unknown);var group=forest==null?null:forest.ordinaryGroup();boolean combined=R8NativeNestedBorrowGroup.combined(group);
        if(group!=null)for(boolean controls:List.of(false,true))R8NativeNestedBorrowGroup.previewMembers(b,source,directory,group,controls,member->R8NativeActorMetadataPrefix.preview(b,state,runtime,directory,member.value().type(),member.value().single(),source.index(b,member.value().type()),member.actor(),member.scope(),member.lease(),member.identities(),grow,unknown),unknown);
        for(boolean controls:List.of(false,true))for(RefPlan ref:refs)if(ref.ordinary()!=null&&R8NativeFixedBorrowGroup.control(ref.leaf().type())==controls){
            Reg active=ref.leaf().active();if(combined)active=and(b,active,not(b,R8NativeFixedBorrowGroup.selected(b,ref.groupReceipt())));Label inactive=b.label("terminal-prefix-ordinary-inactive");b.branchZero(active,inactive);var member=ref.ordinary().member();
            R8NativeActorMetadataPrefix.preview(b,state,runtime,directory,ref.leaf().type(),member.source().single(),source.index(b,ref.leaf().type()),member.actor(),member.scope(),member.lease(),member.identities(),grow,unknown);b.mark(inactive);
        }
        for(RefPlan ref:refs)if(ref.ordinary()==null&&R8NativeActorMetadataPrefix.allocates(ref.leaf().type())){
            Label inactive=b.label("terminal-prefix-shared-top-inactive");b.branchZero(ref.leaf().active(),inactive);ReferenceGrant grant=ref.grant();
            R8NativeActorMetadataPrefix.preview(b,state,runtime,directory,ref.leaf().type(),ref.leaf().value().single(),source.index(b,ref.leaf().type()),escrow.recipientActor(),escrow.recipientScope(),grant.recipientLease(),grant.identities(),grow,unknown);b.mark(inactive);
        }
        return state;
    }

    private static void previewNestedCopy(R8WordBuilder b,Environment source,Runtime runtime,Reg directory,Escrow escrow,R8NativeActorMetadataPrefix.State state,R8NativeActorMetadataPrefix.Stored stored,Label grow,Label unknown){
        var cell=stored.cell();R8NativeActorOwnerTransport.typedCell(b,source,cell,(type,value)->{
            if(!type.copyable())constant(b,b.literal(0),1,unknown);
            R8NativeActorMetadataPrefix.preview(b,state,runtime,directory,type,value.single(),cell.typeIndex(),escrow.recipientActor(),escrow.recipientScope(),stored.recipientLease(),stored.identities(),grow,unknown);
        },unknown);
    }
    private static void previewNestedLinear(R8WordBuilder b,Environment source,Runtime runtime,Reg directory,Escrow escrow,R8NativeActorMetadataPrefix.State state,R8NativeActorMetadataPrefix.Stored stored,Label grow,Label unknown){
        var cell=stored.cell();R8NativeNestedLinearViews.typedCell(b,source,cell,(type,value)->{
            int role="SHARED_SYNC".equals(type.field("ownership"))?R8NativeOwnerForest.SHARED_CONTROL:R8NativeFixedBorrowGroup.control(type)?R8NativeOwnerForest.BORROW_CONTROL:R8NativeOwnerForest.LINEAR_VIEW;
            constant(b,cell.role(),role,unknown);
            R8NativeActorMetadataPrefix.preview(b,state,runtime,directory,type,value.single(),cell.typeIndex(),escrow.recipientActor(),escrow.recipientScope(),stored.recipientLease(),stored.identities(),grow,unknown);
        },unknown);
    }
    /** The discovery visitor fills both staged receipt arrays in actual sorted cell identity order. Merge their exact retained rows. */
    private static void previewNestedMetadata(R8WordBuilder b,Environment source,Runtime runtime,Reg directory,Escrow escrow,R8NativeActorMetadataPrefix.State state,R8NativeScopedForestShares.Pending forest,Label grow,Label unknown){
        if(forest==null)return;var copied=forest.material();var linear=forest.grant().forest().linearMaterial();
        if(copied==null)constant(b,forest.cells(),0,unknown);if(linear==null)constant(b,forest.linearCells(),0,unknown);
        if(copied==null&&linear==null)return;
        Reg ci=b.literal(0),li=b.literal(0),prior=b.literal(0);Label scan=b.label("terminal-prefix-nested-order"),copyPath=b.label("terminal-prefix-nested-copy"),linearPath=b.label("terminal-prefix-nested-linear"),done=b.label("terminal-prefix-nested-ready");
        b.mark(scan);Reg hasCopy=ult(b,ci,forest.cells()),hasLinear=ult(b,li,forest.linearCells());b.branchZero(binary(b,"OR",hasCopy,hasLinear),done);
        if(copied==null)b.jump(linearPath);else if(linear==null)b.jump(copyPath);else{
            b.branchZero(hasCopy,linearPath);b.branchZero(hasLinear,copyPath);
            Reg a=R8NativeActorOwnerTransport.previewCellId(b,copied.receipts(),ci,unknown),c=R8NativeNestedLinearViews.previewCellId(b,linear,li,unknown);constant(b,eq(b,a,c),0,unknown);b.branchZero(ult(b,a,c),linearPath);b.jump(copyPath);
        }
        if(copied!=null){b.mark(copyPath);var actual=R8NativeActorOwnerTransport.previewStored(b,directory,copied.receipts(),ci,unknown);require(b,ult(b,prior,actual.cell().cellId()),unknown);b.move(prior,actual.cell().cellId());previewNestedCopy(b,source,runtime,directory,escrow,state,actual,grow,unknown);b.move(ci,checkedAdd(b,ci,b.literal(1),unknown));b.jump(scan);}
        if(linear!=null){b.mark(linearPath);var actual=R8NativeNestedLinearViews.previewStored(b,directory,linear,li,unknown);require(b,ult(b,prior,actual.cell().cellId()),unknown);b.move(prior,actual.cell().cellId());previewNestedLinear(b,source,runtime,directory,escrow,state,actual,grow,unknown);b.move(li,checkedAdd(b,li,b.literal(1),unknown));b.jump(scan);}
        b.mark(done);equal(b,ci,forest.cells(),unknown);equal(b,li,forest.linearCells(),unknown);
    }

    /** At the actual boundary, reuse the independent owner rediscovery to compare the complete actual nested publisher order before mutation. */
    private static final class NestedMetadataReobserve implements R8NativeScopedForestShares.ReceiptReobserve {
        private final R8WordBuilder b;private final Pending pending;private final R8NativeActorMetadataPrefix.State state;private final Escrow escrow;private final Reg directory,copyCursor,linearCursor,prior;private final Label unknown;private R8NativeActorMetadataPrefix.Snapshot verified;
        NestedMetadataReobserve(R8WordBuilder b,Pending pending,R8NativeActorMetadataPrefix.State state,Label unknown){this.b=b;this.pending=pending;this.state=state;this.escrow=pending.material().escrow();this.directory=pending.directory();this.unknown=unknown;copyCursor=b.literal(0);linearCursor=b.literal(0);prior=b.literal(0);}
        @Override public void visit(R8NativeOwnerForest.ExternalCell cell){
            var forest=pending.ownerPending();Reg grouped=R8NativeNestedBorrowGroup.retainedCell(b,forest.ordinaryGroup(),cell.cellId(),unknown);
            Label linearPath=b.label("terminal-prefix-actual-nested-linear"),ordinary=b.label("terminal-prefix-actual-nested-ordinary"),done=b.label("terminal-prefix-actual-nested-ready");b.branchZero(eq(b,grouped,b.literal(0)),done);
            b.branchZero(eq(b,cell.role(),b.literal(R8NativeOwnerForest.COPY_VIEW)),linearPath);
            R8NativeActorOwnerTransport.typedCell(b,pending.source(),cell,(type,value)->{
                if(forest.material()==null){constant(b,b.literal(0),1,unknown);return;}
                require(b,ult(b,copyCursor,forest.cells()),unknown);IdentityRange range=R8NativeActorOwnerTransport.previewRange(b,forest.material().receipts(),copyCursor,cell,unknown);
                require(b,ult(b,prior,cell.cellId()),unknown);b.move(prior,cell.cellId());R8NativeActorMetadataPrefix.preview(b,state,pending.sourceRuntime(),directory,type,value.single(),cell.typeIndex(),escrow.recipientActor(),escrow.recipientScope(),cell.sourceLease(),range,unknown,unknown);b.move(copyCursor,checkedAdd(b,copyCursor,b.literal(1),unknown));
            },ordinary);b.jump(done);b.mark(ordinary);b.jump(done);
            b.mark(linearPath);R8NativeNestedLinearViews.typedCell(b,pending.source(),cell,(type,value)->{
                var material=forest.grant().forest().linearMaterial();if(material==null){constant(b,b.literal(0),1,unknown);return;}
                require(b,ult(b,linearCursor,forest.linearCells()),unknown);var actual=R8NativeNestedLinearViews.previewRange(b,material,linearCursor,cell,unknown);
                require(b,ult(b,prior,cell.cellId()),unknown);b.move(prior,cell.cellId());R8NativeActorMetadataPrefix.preview(b,state,pending.sourceRuntime(),directory,type,value.single(),cell.typeIndex(),escrow.recipientActor(),escrow.recipientScope(),actual.recipientLease(),actual.identities(),unknown,unknown);b.move(linearCursor,checkedAdd(b,linearCursor,b.literal(1),unknown));
            },unknown);b.mark(done);
        }
        @Override public void finish(){var forest=pending.ownerPending();equal(b,copyCursor,forest.cells(),unknown);equal(b,linearCursor,forest.linearCells(),unknown);verified=R8NativeActorMetadataPrefix.finish(b,state,unknown);}
        R8NativeActorMetadataPrefix.Snapshot verified(){return verified;}
    }

    private static void protectedLeaf(R8WordBuilder b,Environment source,Reg directory,Escrow escrow,Boundary join,Material material,Slot packet,int i,Label unavailable,Label unknown){
        var piece=packet.pieces().get(i);Type type=piece.type();if(i>0&&packet.pieces().get(i-1).path().equals(piece.path())&&packet.pieces().get(i-1).type()==type)return;
        Reg active=R8NativeSharedBoundary.activePath(b,source.graph(),packet,piece.path(),type);Label inactive=b.label("actor-result-protected-inactive");b.branchZero(active,inactive);
        if(type.kind()==TypeKind.BYTES||type.kind()==TypeKind.STRING){
            if(i+1>=packet.pieces().size()||!packet.pieces().get(i+1).path().equals(piece.path())||packet.pieces().get(i+1).type()!=type)throw invalid("Exact immutable actor result extent missing");ValueShape value=new ValueShape(type,List.of(new Piece(packet.registers().get(i),0,64),new Piece(packet.registers().get(i+1),64,64)));immutableRetained(b,source,directory,escrow,join,material,value,unavailable,unknown);
        }else if(type.kind()==TypeKind.FUNCTION_REF){ValueShape value=new ValueShape(type,List.of(new Piece(packet.registers().get(i),0,64)));functionRetained(b,source,directory,escrow,join,material,value,unavailable,unknown);}
        else b.jump(unavailable);b.mark(inactive);
    }
    private static void publishReference(R8WordBuilder b,Pending pending,Reg directory,Escrow escrow,Boundary join,RefPlan ref,ReferenceReceipt receipt,OrdinaryGroupProof proof,boolean combined,List<Reg> words,Reg actualObservation,Label unknown){
        ReferenceLeaf leaf=ref.leaf();ReferenceGrant grant=ref.grant();Label inactive=b.label("actor-result-publish-reference-inactive");b.branchZero(leaf.active(),inactive);
        referenceBinding(b,pending.source(),escrow,leaf,grant,unknown);Reg actual=b.fresh();
        if(ref.ordinary()!=null){
            var member=ref.ordinary().member();Label independent=b.label("actor-result-ordinary-publish-independent"),ready=b.label("actor-result-ordinary-publish-ready");
            b.branchZero(ref.groupReceipt().group(),independent);
            if(combined){equal(b,ref.ordinary().target(),ref.predicted(),unknown);b.move(actual,ref.ordinary().target());}
            else{
                // The actual successor reservation is held even if a later publication instruction fails.
                b.move(ref.ordinary().target(),ref.predicted());b.move(actual,R8NativeArenaAllocator.publishOrdinaryGroupedLocked(b,pending.sourceRuntime(),directory,pending.source(),proof,member,unknown));
            }b.jump(ready);
            b.mark(independent);b.move(ref.ordinary().target(),ref.predicted());b.move(actual,R8NativeArenaAllocator.publishOrdinaryRegisteredLocked(b,pending.sourceRuntime(),directory,pending.source(),member.source(),member.actor(),member.scope(),member.lease(),member.sourceCell(),member.identities(),unknown));b.mark(ready);
        }else b.move(actual,R8NativeArenaAllocator.sharedRegisteredLocked(b,pending.sourceRuntime(),directory,pending.source(),leaf.value(),grant.shared(),pending.admission(),null,grant.identities(),unknown,unknown,unknown,unknown).descriptorId());
        equal(b,actual,ref.predicted(),unknown);b.move(receipt.destination(),actual);b.move(receipt.source(),leaf.value().single());b.move(receipt.observation(),actualObservation);b.move(words.get(leaf.index()),receipt.destination());b.mark(inactive);
    }

    /** Verify once-only unique control and every co-moving dependent against the actual successor and exact live lease population. */
    static void verifyOrdinaryGroups(R8WordBuilder b,Environment source,Reg directory,Escrow escrow,Slot result,List<ReferenceReceipt> receipts,boolean combined,Label unknown){
        if(result==null){if(!receipts.isEmpty())throw invalid("Unexpected actor result reference receipts without actual typed payload");return;}
        for(ReferenceReceipt receipt:receipts){
            var group=receipt.group();var piece=result.pieces().get(receipt.piece());if(!piece.path().equals(receipt.path()))throw invalid("Actual recipient reference piece path differs");
            if(!R8NativeFixedBorrowGroup.control(piece.type())&&!R8NativeFixedBorrowGroup.dependent(piece.type())){constant(b,group.group(),0,unknown);continue;}
            Label inactive=b.label("actor-terminal-ordinary-verify-group-inactive");b.branchZero(group.group(),inactive);nonzero(b,receipt.active(),unknown);
            equal(b,receipt.destination(),result.registers().get(receipt.piece()),unknown);for(Reg evidence:List.of(receipt.source(),receipt.destination(),receipt.observation(),group.sourceControl(),group.recipientControl(),group.lease(),group.populationEvidence(),group.destinationEvidence(),group.controlType()))nonzero(b,evidence,unknown);if(!combined||R8NativeFixedBorrowGroup.control(piece.type()))constant(b,group.controlCell(),0,unknown);
            Reg old=lookup(b,table(b,directory,"DescriptorHeader",unknown),receipt.source(),unknown);expectedField(b,old,"DescriptorHeader","state",R8NativeSidecars.enumCode("ENUM_VALUE_STATE","MOVED"),unknown);equal(b,field(b,old,"DescriptorHeader","owner_actor_id"),escrow.child(),unknown);equal(b,field(b,old,"DescriptorHeader","scope_id"),escrow.sourceScope(),unknown);
            Reference actual=reference(b,directory,receipt.destination(),source.index(b,piece.type()),unknown,unknown),control=reference(b,directory,group.recipientControl(),group.controlType(),unknown,unknown);
            for(Reference moved:List.of(actual,control)){
                equal(b,moved.leaseId(),group.lease(),unknown);equal(b,field(b,moved.descriptor(),"DescriptorHeader","owner_actor_id"),escrow.recipientActor(),unknown);equal(b,field(b,moved.descriptor(),"DescriptorHeader","scope_id"),escrow.recipientScope(),unknown);equal(b,field(b,moved.payload(),"ReferencePayload","owner_actor_id"),escrow.recipientActor(),unknown);equal(b,moved.allocationId(),control.allocationId(),unknown);equal(b,moved.generation(),control.generation(),unknown);
            }
            Reg lease=lookup(b,table(b,directory,"LeaseRecord",unknown),group.lease(),unknown);expectedField(b,lease,"LeaseRecord","state",R8NativeSidecars.enumCode("ENUM_LEASE_STATE","ACTIVE"),unknown);equal(b,field(b,lease,"LeaseRecord","holder_scope"),escrow.recipientScope(),unknown);equal(b,field(b,lease,"LeaseRecord","allocation_id"),actual.allocationId(),unknown);equal(b,field(b,lease,"LeaseRecord","generation"),actual.generation(),unknown);constant(b,field(b,lease,"LeaseRecord","shared_scope"),0,unknown);
            if(R8NativeFixedBorrowGroup.control(piece.type())){
                equal(b,receipt.source(),group.sourceControl(),unknown);equal(b,receipt.destination(),group.recipientControl(),unknown);equal(b,source.index(b,piece.type()),group.controlType(),unknown);
                if(!combined){
                Table descriptors=table(b,directory,"DescriptorHeader",unknown);Reg index=b.literal(0);Label scan=b.label("actor-terminal-ordinary-live-group-scan"),next=b.label("actor-terminal-ordinary-live-group-next"),done=b.label("actor-terminal-ordinary-live-group-ready");
                b.mark(scan);b.branchZero(ult(b,index,descriptors.used()),done);Reg row=row(b,descriptors,index,unknown),state=field(b,row,"DescriptorHeader","state");
                b.branchZero(eq(b,field(b,row,"DescriptorHeader","value_kind"),b.literal(R8NativeSidecars.enumCode("TYPE_KIND_CODE","reference"))),next);
                b.branchZero(binary(b,"OR",eq(b,state,b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","LIVE"))),eq(b,state,b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","UNKNOWN")))),next);
                Reg payload=fixedPayload(b,directory,row,"REFERENCE_PAYLOAD",unknown);b.branchZero(eq(b,field(b,payload,"ReferencePayload","lease_id"),group.lease()),next);constant(b,state,R8NativeSidecars.enumCode("ENUM_VALUE_STATE","LIVE"),unknown);
                Reg matched=b.literal(0),id=field(b,row,"DescriptorHeader","descriptor_id");for(var other:receipts)b.move(matched,binary(b,"OR",matched,and(b,R8NativeFixedBorrowGroup.same(b,group,other.group()),eq(b,other.destination(),id))));constant(b,matched,1,unknown);
                b.mark(next);b.move(index,add(b,index,b.literal(1)));b.jump(scan);b.mark(done);
                }
            }else{constant(b,eq(b,receipt.source(),group.sourceControl()),0,unknown);constant(b,eq(b,receipt.destination(),group.recipientControl()),0,unknown);}
            b.mark(inactive);
        }
    }

    private static CustodyHold custodyHold(Pending pending){return new CustodyHold(ordinaryPaths(pending.references()),pending.ownerPending()==null?null:pending.ownerPending().ordinaryGroup());}
    private static void holdGroups(R8WordBuilder b,Reg directory,CustodyHold hold,Label unknown){
        R8NativeFixedBorrowGroup.holdPaths(b,directory,hold.ordinary(),unknown);R8NativeNestedBorrowGroup.hold(b,directory,hold.nested(),unknown);
    }
    static void holdTerminalGroupsLocked(R8WordBuilder b,Pending pending,Reg directory,Label unknown){equal(b,pending.directory(),directory,unknown);holdGroups(b,directory,custodyHold(pending),unknown);}
    static void holdPublicationGroupsLocked(R8WordBuilder b,Publication publication,Reg directory,Label unknown){holdGroups(b,directory,publication.custodyHold(),unknown);}

    /** Commit only after actual TERMINAL_JOIN, using current recipient context and retained source escrow. */
    static Publication commitLocked(R8WordBuilder b,Pending pending,Reg actualObservation,Label unknown){
        Reg directory=pending.directory();var join=pending.join();join.verify(b,pending.recipient(),directory,true,unknown);equal(b,actualObservation,join.evidence(),unknown);pending.admission().activate();Escrow escrow=pending.material().escrow();binding(b,pending.recipient(),directory,join,escrow,unknown);
        verifyLayout(b,join,pending.sourceFrame().shape(),unknown);if(pending.projection()!=null)constant(b,join.functionIndex(b),pending.projection().actual().function().functionIndex(),unknown);
        var from=frame(b,directory,pending.sourceFrame().shape(),escrow.instance(),escrow.source(),unknown);var to=frame(b,directory,pending.destinationFrame().shape(),escrow.instance(),escrow.destination(),unknown);R8NativeValueFrame.disjoint(b,from,to,unknown);R8NativeValueFrame.requireEmpty(b,to,unknown);Slot observed;
        if(pending.choice()==null){observed=R8NativeValueFrame.loadFrame(b,pending.source().graph(),from,unknown).get(0);terminal(b,join,observed,unknown);}
        else{var header=R8NativeValueFrame.readPacketHeader(b,from,unknown);internalTerminal(b,join.terminalKind(b),pending.choice(),unknown);equal(b,header.origin(),pending.origin(),unknown);observed=R8NativeValueFrame.loadPacketChoice(b,pending.source().graph(),from,header,pending.choice(),unknown);}
        if(pending.choice()!=null&&pending.choice().kind().startsWith("ACTOR_STATUS_"))R8NativeActorTerminalProducer.emptyEscrowLocked(b,directory,escrow.sourceScope(),escrow.child(),unknown);
        boolean visible=pending.choice()==null||pending.projection()!=null&&pending.projection().failure();
        var diagnosis=R8NativeActorFailureDiagnostic.boundary(b,pending.source(),directory,join,escrow,pending.material().diagnostic(),visible,unknown);
        R8NativeActorFailureDiagnostic.same(b,pending.diagnosis(),diagnosis,unknown);
        if(pending.choice()==null&&diagnosis!=null)R8NativeActorFailureDiagnostic.canonical(b,pending.source(),directory,diagnosis,observed,unknown);
        if((observed==null)!=(pending.exact()==null))throw invalid("Exact terminal completion payload presence differs");
        if(observed!=null){for(int i=0;i<observed.registers().size();i++)equal(b,observed.registers().get(i),pending.exact().registers().get(i),unknown);
            for(var raw:pending.raw())R8NativeActorResultRaw.reobserve(b,pending.source(),directory,escrow,join,observed,raw,unknown);
            for(int i=0;i<observed.pieces().size();i++)if(Set.of(TypeKind.BYTES,TypeKind.STRING,TypeKind.FUNCTION_REF).contains(observed.pieces().get(i).type().kind()))protectedLeaf(b,pending.source(),directory,escrow,join,pending.material(),observed,i,unknown,unknown);}
        boolean combined=pending.ownerPending()!=null&&R8NativeNestedBorrowGroup.combined(pending.ownerPending().ordinaryGroup());OrdinaryGroupProof ordinary=null;
        if(combined){
            verifyOrdinarySelections(b,pending.source(),directory,escrow,join,pending.material(),pending.references(),true,unknown,unknown);
            independentOrdinaryPlan(b,pending.source(),pending.sourceRuntime(),directory,pending.references(),true,unknown,unknown,unknown);
        }else ordinary=ordinaryPlan(b,pending.source(),pending.sourceRuntime(),directory,escrow,join,pending.material(),pending.references(),true,unknown,unknown,unknown);
        List<Reg> words=pending.exact()==null?List.of():new ArrayList<>(R8NativeValueLowering.snapshotActive(b,pending.source().graph(),pending.exact(),unknown));Slot result=pending.exact()==null?null:new Slot(pending.exact().id(),pending.exact().type(),pending.exact().pieces(),words);List<ReferenceReceipt> receipts=new ArrayList<>();
        for(RefPlan ref:pending.references())receipts.add(new ReferenceReceipt(ref.leaf().index(),ref.leaf().path(),ref.leaf().active(),b.literal(0),ref.ordinary()==null?b.literal(0):ref.ordinary().target(),b.literal(0),ref.groupReceipt()));
        Label unsettled=b.label("actor-terminal-group-unsettled"),settled=b.label("actor-terminal-group-settled");
        var prefixState=previewTopMetadata(b,pending.source(),pending.sourceRuntime(),directory,escrow,pending.material(),pending.ownerPending(),pending.references(),pending.metadataPrefix(),unsettled,unsettled);
        NestedMetadataReobserve nested=pending.ownerPending()==null?null:new NestedMetadataReobserve(b,pending,prefixState,unsettled);
        R8NativeScopedForestShares.GroupPublication ownerPublication=pending.ownerPending()==null?null:R8NativeScopedForestShares.publishGroupsLocked(b,pending.ownerPending(),actualObservation,combined?ordinaryPaths(pending.references()).stream().map(R8NativeFixedBorrowGroup.Path::member).toList():List.of(),true,nested,unsettled);
        var actualPrefix=nested==null?R8NativeActorMetadataPrefix.finish(b,prefixState,unsettled):nested.verified();
        for(boolean controls:List.of(false,true))for(int i=0;i<pending.references().size();i++){RefPlan ref=pending.references().get(i);if(ref.ordinary()!=null&&R8NativeFixedBorrowGroup.control(ref.leaf().type())==controls)publishReference(b,pending,directory,escrow,join,ref,receipts.get(i),ordinary,combined,words,actualObservation,unsettled);}
        if(ordinary!=null)R8NativeArenaAllocator.retireOrdinaryGroupedDependentsLocked(b,pending.sourceRuntime(),directory,pending.source(),ordinary,unsettled);
        verifyOrdinaryGroups(b,pending.source(),directory,escrow,result,receipts,combined,unsettled);
        for(int i=0;i<pending.references().size();i++){RefPlan ref=pending.references().get(i);if(ref.ordinary()==null)publishReference(b,pending,directory,escrow,join,ref,receipts.get(i),ordinary,combined,words,actualObservation,unsettled);}
        R8NativeArenaAllocator.ForestObservation forest=null;List<R8NativeOwnerForest.TopAliasResult> topAliases=List.of();if(pending.ownerPending()!=null){var group=pending.ownerPending();OwnerGrant finalGrant=R8NativeScopedForestShares.publishRemainingLocked(b,group,ownerPublication,actualObservation,unsettled);var prepared=R8NativeOwnerForest.stageLocked(b,pending.source(),pending.sourceRuntime(),directory,R8NativeOwnerBoundary.roots(List.of(pending.ownerPlan())),finalGrant,pending.material().ownerIds(),false,group.topInputs(),group.topAuthority(),unsettled,unsettled,unsettled,unsettled,unsettled);equal(b,prepared.observation().owners(),group.owners(),unsettled);for(int i=0;i<prepared.replacements().size();i++)equal(b,prepared.replacements().get(i),group.replacements().get(i),unsettled);R8NativeOwnerForest.compareTopAliases(b,group.topAliases(),prepared.topAliases(),unsettled);R8NativeOwnerForest.commitLocked(b,prepared);forest=prepared.observation();result=R8NativeOwnerBoundary.replace(b,pending.source().graph(),List.of(pending.ownerPlan()),List.of(result),prepared,unsettled).get(0);topAliases=prepared.topAliases();result=R8NativeOwnerForest.replaceTop(b,pending.source(),List.of(result),topAliases,unsettled).get(0);R8NativeNestedBorrowGroup.verifyPublishedPopulation(b,directory,group.ordinaryGroup(),actualObservation,unsettled);}
        List<R8NativeActorResultCarrier.Receipt> carrierReceipts=List.of();if(pending.carriers()!=null){var published=R8NativeActorResultCarrier.commitLocked(b,pending.source(),directory,escrow,join,pending.carriers(),result,actualObservation,unsettled);result=published.typed();carrierReceipts=published.receipts();}
        escrowAliases(b,pending.source(),pending.sourceRuntime(),directory,join,pending.material(),pending.exact(),pending.ownerPending(),List.of(),pending.carriers(),true,unsettled,unsettled);
        if(pending.projection()!=null){
            if(pending.projection().failure()){
                if(result!=null||diagnosis==null||pending.projectedFailure()==null)throw invalid("Actual staged failure projection or source status differs");
                result=R8NativeActorFailureDiagnostic.project(b,pending.recipient(),directory,join,escrow,to.shape(),pending.material().diagnostic(),diagnosis,unsettled).value();
                for(int i=0;i<result.registers().size();i++)equal(b,result.registers().get(i),pending.projectedFailure().registers().get(i),unsettled);
            }else result=pending.projection().project(b,result);
            terminal(b,join,result,unsettled);R8NativeValueFrame.storeFrame(b,pending.recipient().graph(),to,List.of(result),unsettled);
        }
        else if(pending.choice()==null)R8NativeValueFrame.storeFrame(b,pending.recipient().graph(),to,List.of(result),unsettled);else R8NativeValueFrame.storePacket(b,pending.recipient().graph(),to,pending.choice(),result,pending.origin(),unsettled);
        R8NativeActorMetadataPrefix.verifyPublished(b,directory,actualPrefix,unsettled);
        Publication publication=new Publication(escrow.destination().packet(),actualObservation,result,receipts,forest,pending.raw().stream().map(R8NativeActorResultRaw.Prepared::receipt).toList(),carrierReceipts,topAliases,diagnosis,custodyHold(pending));
        b.jump(settled);b.mark(unsettled);holdTerminalGroupsLocked(b,pending,directory,unknown);b.jump(unknown);b.mark(settled);return publication;
    }
}
