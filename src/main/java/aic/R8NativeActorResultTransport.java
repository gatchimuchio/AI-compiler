package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeActorServices.JoinProof;
import aic.R8NativeArenaAllocator.IdentityRange;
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
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import static aic.R8NativeGuardLowering.*;

/** Actual typed actor result escrow, with product-owned terminal-join memory transport. */
final class R8NativeActorResultTransport {
    private R8NativeActorResultTransport(){}
    record Backing(Reg packet,Reg frameSlice,Reg bitmapSlice,Reg frameBase,Reg bitmapBase,Reg frameGeneration,Reg bitmapGeneration,Reg frameCharge,Reg bitmapCharge,Reg evidence){}
    record Escrow(Reg packet,Reg entryPlan,Reg child,Reg childGeneration,Reg terminalEvent,Reg terminalClock,Reg quiescence,
                  Reg sourceScope,Reg scopeIdentity,Reg lifetime,Reg arenaDirectory,Reg custodyEvidence,Reg closureAuthority,
                  Reg recipientActor,Reg recipientGeneration,Reg recipientScope,Reg recipientLifetime,Reg joinEvent,Reg joinClock,Reg authority,Reg instance,Backing source,Backing destination){}
    record ReferenceLeaf(int index,List<R8LegalIR.PathStep> path,Type type,ValueShape value,Reg active){ReferenceLeaf{path=List.copyOf(path);}}
    record ReferenceGrant(Reg packet,Reg sourceDescriptor,Reg type,Reg sourceActor,Reg sourceGeneration,Reg sourceScope,Reg sourceLifetime,
                          Reg recipientActor,Reg recipientGeneration,Reg recipientScope,Reg recipientLifetime,Reg event,Reg clock,Reg authority,
                          Reg recipientLease,Reg receipt,IdentityRange identities,SharedTransportGrant shared){}
    record FunctionGrant(Reg descriptor,Reg code,Reg module,Reg moduleGeneration,Reg function,Reg signature,Reg abi,Reg codeEvidence,Reg moduleLiveness,Reg receipt){}
    interface Authority {
        ReferenceGrant reference(R8WordBuilder b,Environment source,Reg directory,Escrow escrow,JoinProof join,ReferenceLeaf leaf,Label unavailable,Label denied,Label unknown);
        FunctionGrant function(R8WordBuilder b,Environment source,Reg directory,Escrow escrow,JoinProof join,ValueShape function,Label unavailable,Label unknown);
    }
    record Material(Escrow escrow,OwnerGrant owner,IdentityRange ownerIds,Reg atomicGate,R8NativeScopedForestShares.Material nested,Authority authority){}
    record RefPlan(ReferenceLeaf leaf,ReferenceGrant grant,Reg predicted){}
    record ReferenceReceipt(int piece,List<R8LegalIR.PathStep> path,Reg active,Reg source,Reg destination,Reg observation){ReferenceReceipt{path=List.copyOf(path);}}
    record Pending(Environment recipient,Environment source,Runtime sourceRuntime,Reg directory,JoinProof join,Material material,TerminalAdmission admission,
                   R8NativeValueFrame.FrameAccess sourceFrame,R8NativeValueFrame.FrameAccess destinationFrame,Slot exact,
                   R8NativeOwnerBoundary.Plan ownerPlan,R8NativeScopedForestShares.Pending ownerPending,List<RefPlan> references){Pending{references=List.copyOf(references);}}
    record Publication(Reg packet,Reg observation,Slot typed,List<ReferenceReceipt> references,R8NativeArenaAllocator.ForestObservation forest){Publication{references=List.copyOf(references);}}
    static Type terminalType(Environment env,Type handle){
        if(handle.kind()!=TypeKind.TASK&&handle.kind()!=TypeKind.THREAD)throw invalid("Exact task/thread result type required");return new R8ResultTypes(env.graph(),null,()->{}).instantiate("ActorTerminalValue",List.of(handle.field("result_type")));
    }
    private static final class TerminalAdmission implements R8NativeSharedTransport.ScopeAdmission {
        private final Environment recipient;private final Escrow escrow;private final JoinProof join;private boolean committed;
        TerminalAdmission(Environment recipient,Escrow escrow,JoinProof join){this.recipient=recipient;this.escrow=escrow;this.join=join;}
        void activate(){committed=true;}
        @Override public void verify(R8WordBuilder b,Runtime source,Reg directory,SharedTransportGrant grant,Label denied,Label unknown){
            join.verify(b,recipient,directory,committed,unknown);equal(b,source.actor(),escrow.child(),unknown);equal(b,source.scope(),escrow.sourceScope(),unknown);equal(b,grant.sourceUse().actorGeneration(),escrow.childGeneration(),unknown);equal(b,grant.recipientActor(),escrow.recipientActor(),unknown);equal(b,grant.recipientActorGeneration(),escrow.recipientGeneration(),unknown);equal(b,grant.recipientScope(),escrow.recipientScope(),unknown);equal(b,grant.recipientLifetime(),escrow.recipientLifetime(),unknown);equal(b,grant.sourceClock(),escrow.terminalClock(),unknown);equal(b,grant.recipientClock(),escrow.joinClock(),unknown);equal(b,grant.handoffEvent(),escrow.joinEvent(),unknown);equal(b,grant.authorityEvidence(),escrow.authority(),unknown);
        }
    }
    private static void binding(R8WordBuilder b,Environment recipient,Reg directory,JoinProof join,Escrow escrow,Label unknown){
        var current=R8NativeActorLowering.currentIdentity(b,recipient.context(),unknown);List<Reg> actual=List.of(escrow.packet(),escrow.entryPlan(),escrow.child(),escrow.childGeneration(),escrow.terminalEvent(),escrow.terminalClock(),escrow.quiescence(),escrow.recipientActor(),escrow.recipientGeneration(),escrow.recipientScope(),escrow.joinEvent(),escrow.joinClock(),escrow.instance());
        List<Reg> expected=List.of(join.packet(),join.entryPlan(b),join.child(b),join.childGeneration(b),join.terminalEvent(b),join.terminalClock(b),join.quiescence(b),current.actorId(),current.actorGeneration(),current.actorScope(),join.event(),join.clock(),current.runtimeInstance());for(int i=0;i<actual.size();i++)equal(b,actual.get(i),expected.get(i),unknown);
        Reg source=lookup(b,table(b,directory,"OwnerScopeRecord",unknown),escrow.sourceScope(),unknown),target=lookup(b,table(b,directory,"OwnerScopeRecord",unknown),escrow.recipientScope(),unknown);equal(b,field(b,source,"OwnerScopeRecord","actor_id"),escrow.child(),unknown);expectedField(b,source,"OwnerScopeRecord","scope_kind",R8NativeSidecars.enumCode("ENUM_SCOPE_KIND","HEAP_OWNER"),unknown);equal(b,field(b,source,"OwnerScopeRecord","scope_identity"),escrow.scopeIdentity(),unknown);equal(b,field(b,source,"OwnerScopeRecord","lifetime_id"),escrow.lifetime(),unknown);
        equal(b,field(b,target,"OwnerScopeRecord","actor_id"),escrow.recipientActor(),unknown);equal(b,field(b,target,"OwnerScopeRecord","lifetime_id"),escrow.recipientLifetime(),unknown);constant(b,eq(b,escrow.sourceScope(),join.childScope(b)),0,unknown);constant(b,eq(b,escrow.sourceScope(),escrow.recipientScope()),0,unknown);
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
    private static R8NativeValueFrame.FrameAccess frame(R8WordBuilder b,Reg directory,R8NativeHelperPlans.FrameShape shape,Reg instance,Backing backing,Label unknown){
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
    private static Reg inForest(R8WordBuilder b,R8NativeScopedForestShares.Pending owners,Reg allocation,Label unknown){return owners==null?b.literal(0):R8NativeOwnerForest.containsMovingAllocation(b,owners.grant(),owners.owners(),allocation,unknown);}
    private static Reg accountedReference(R8WordBuilder b,Reg directory,Reg id,R8NativeScopedForestShares.Pending owners,List<RefPlan> refs,Label unknown){
        Reg accounted=b.literal(0);for(RefPlan plan:refs)b.move(accounted,binary(b,"OR",accounted,and(b,plan.leaf().active(),eq(b,plan.leaf().value().single(),id))));if(owners==null)return accounted;
        Table cells=table(b,directory,"TypedCellRecord",unknown);Reg i=b.literal(0);Label scan=b.label("actor-escrow-linear-cell-scan"),skip=b.label("actor-escrow-linear-cell-next"),done=b.label("actor-escrow-linear-cell-ready");b.mark(scan);b.branchZero(ult(b,i,cells.used()),done);Reg cell=row(b,cells,i,unknown);b.branchZero(eq(b,field(b,cell,cells.kind(),"descriptor_id"),id),skip);Reg state=field(b,cell,cells.kind(),"value_state");constant(b,eq(b,state,b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","UNKNOWN"))),0,unknown);b.branchZero(eq(b,state,b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","VALID"))),skip);b.move(accounted,binary(b,"OR",accounted,inForest(b,owners,field(b,cell,cells.kind(),"allocation_id"),unknown)));b.mark(skip);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);return accounted;
    }
    /** Independently enumerate every live source-scope descriptor; close only copyable aliases under the actual known escrow closure. */
    private static void escrowAliases(R8WordBuilder b,Environment source,Runtime runtime,Reg directory,R8NativeScopedForestShares.Pending owners,List<RefPlan> refs,boolean committed,Label unavailable,Label unknown){
        Table descriptors=table(b,directory,"DescriptorHeader",unknown);String h=descriptors.kind();Reg i=b.literal(0);Label scan=b.label("actor-escrow-descriptor-scan"),next=b.label("actor-escrow-descriptor-next"),done=b.label("actor-escrow-descriptor-ready");b.mark(scan);b.branchZero(ult(b,i,descriptors.used()),done);Reg d=row(b,descriptors,i,unknown);b.branchZero(eq(b,field(b,d,h,"scope_id"),runtime.scope()),next);equal(b,field(b,d,h,"owner_actor_id"),runtime.actor(),unknown);Reg state=field(b,d,h,"state");constant(b,eq(b,state,b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","UNKNOWN"))),0,unknown);b.branchZero(eq(b,state,b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","LIVE"))),next);Reg id=field(b,d,h,"descriptor_id"),typeIndex=field(b,d,h,"type_registry_index");
        for(Type type:source.graph().types().values())if(source.nativeTypeIndices().containsKey(type.id())){
            Label other=b.label("actor-escrow-exact-type-next");b.branchZero(eq(b,typeIndex,source.index(b,type)),other);expectedField(b,d,h,"value_kind",R8NativeSidecars.enumCode("TYPE_KIND_CODE",type.kind().wire()),unknown);
            if(type.kind()==TypeKind.REFERENCE){Reference ref=reference(b,directory,id,typeIndex,unknown,unknown);
                if(type.copyable()&&"NONOWNING".equals(type.field("ownership"))){if(!committed)b.branchZero(not(b,inForest(b,owners,ref.allocationId(),unknown)),next);R8NativeArenaAllocator.stageScopedAliasLocked(b,runtime,directory,ref,id,unavailable,unknown);if(committed)R8NativeArenaAllocator.commitScopedAliasLocked(b,runtime,directory,id,typeIndex,unknown);}
                else if(committed)b.jump(unknown);else{Reg accounted="OWNER".equals(type.field("ownership"))?inForest(b,owners,ref.allocationId(),unknown):accountedReference(b,directory,id,owners,refs,unknown);nonzero(b,accounted,unavailable);}
            }else if(type.kind()==TypeKind.DYNAMIC_ARRAY){if(committed)b.jump(unknown);else{Reg payload=fixedPayload(b,directory,d,"DYNAMIC_ARRAY_PAYLOAD",unknown);nonzero(b,inForest(b,owners,field(b,payload,"DynamicArrayPayload","allocation_id"),unknown),unavailable);}}
            else if(!Set.of(TypeKind.BYTES,TypeKind.STRING,TypeKind.FUNCTION_REF).contains(type.kind()))b.jump(committed?unknown:unavailable);
            b.jump(next);b.mark(other);
        }b.jump(unknown);b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);
    }
    private static Reg stageReference(R8WordBuilder b,Environment source,Runtime runtime,Reg directory,Escrow escrow,TerminalAdmission admission,ReferenceLeaf leaf,ReferenceGrant grant,Reg atomic,Label grow,Label denied,Label unknown){
        referenceBinding(b,source,escrow,leaf,grant,unknown);if(shared(leaf.type())){
            if(grant.shared()==null||atomic==null)throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual terminal synchronized reference material unavailable");var actual=grant.shared();equal(b,actual.sourceDescriptor(),leaf.value().single(),unknown);equal(b,actual.sourceType(),source.index(b,leaf.type()),unknown);equal(b,actual.targetType(),source.index(b,leaf.type()),unknown);equal(b,actual.sourceUse().atomicGate(),atomic,unknown);if(actual.sourceUse().initial()!=null)throw invalid("Terminal transfer cannot fabricate new atomic registration");
            R8NativeArenaAllocator.stageSharedRegisteredLocked(b,runtime,directory,source,leaf.value(),actual,admission,null,denied,denied,unknown);return "SHARED_SYNC".equals(leaf.type().field("ownership"))?R8NativeArenaAllocator.reservedSharedControlDescriptor(b,grant.identities(),grow,unknown):R8NativeArenaAllocator.reservedSharedViewDescriptor(b,grant.identities(),grow,unknown);
        }
        if(grant.shared()!=null)throw invalid("Ordinary terminal reference cannot gain synchronization authority");return R8NativeArenaAllocator.stageOrdinaryRegisteredLocked(b,runtime,directory,source,leaf.value(),escrow.recipientActor(),escrow.recipientScope(),grant.recipientLease(),null,grant.identities(),grow,denied,unknown);
    }
    private static void function(R8WordBuilder b,Environment source,Reg directory,ValueShape value,FunctionGrant actual,Label unknown){
        equal(b,actual.descriptor(),value.single(),unknown);Reg d=valueDescriptor(b,directory,value.single(),"function_ref",source.index(b,value.type()),unknown),payload=fixedPayload(b,directory,d,"FUNCTION_REF_PAYLOAD",unknown);equal(b,field(b,payload,"FunctionRefPayload","code_identity"),actual.code(),unknown);equal(b,field(b,payload,"FunctionRefPayload","module_generation"),actual.moduleGeneration(),unknown);
        for(Reg proof:List.of(actual.code(),actual.codeEvidence(),actual.moduleLiveness(),actual.receipt()))nonzero(b,proof,unknown);Table identities=table(b,directory,"IdentityRecord",unknown);Reg module=lookup(b,identities,actual.module(),unknown),generation=lookup(b,identities,actual.moduleGeneration(),unknown),function=lookup(b,identities,actual.function(),unknown);expectedField(b,module,"IdentityRecord","namespace_kind",R8NativeSidecars.enumCode("ENUM_ID_NAMESPACE","MODULE"),unknown);expectedField(b,generation,"IdentityRecord","namespace_kind",R8NativeSidecars.enumCode("ENUM_ID_NAMESPACE","MODULE_GENERATION"),unknown);equal(b,field(b,generation,"IdentityRecord","module_index"),actual.module(),unknown);equal(b,field(b,function,"IdentityRecord","module_index"),actual.module(),unknown);Reg kind=field(b,function,"IdentityRecord","namespace_kind");require(b,binary(b,"OR",eq(b,kind,b.literal(R8NativeSidecars.enumCode("ENUM_ID_NAMESPACE","FUNCTION"))),eq(b,kind,b.literal(R8NativeSidecars.enumCode("ENUM_ID_NAMESPACE","IMPORT")))),unknown);
        for(var expected:List.of(java.util.Map.entry(actual.signature(),List.of("CALL_SIGNATURE",value.type().field("signature"))),java.util.Map.entry(actual.abi(),List.of("PROFILE",value.type().field("abi"))))){Reg identity=lookup(b,identities,expected.getKey(),unknown);expectedField(b,identity,"IdentityRecord","namespace_kind",R8NativeSidecars.enumCode("ENUM_ID_NAMESPACE",expected.getValue().get(0)),unknown);byte[] text=expected.getValue().get(1).getBytes(java.nio.charset.StandardCharsets.US_ASCII);constant(b,field(b,identity,"IdentityRecord","byte_count"),text.length,unknown);Table bytes=slice(b,directory,field(b,identity,"IdentityRecord","exact_ascii_bytes"),"BYTE",unknown);constant(b,bytes.used(),text.length,unknown);for(int i=0;i<text.length;i++)constant(b,loadByte(b,bytes.base(),i),text[i]&255,unknown);}
    }
    private static void terminal(R8WordBuilder b,JoinProof join,Slot packet,Label unknown){
        Reg tag=null;for(int i=0;i<packet.pieces().size();i++){var piece=packet.pieces().get(i);if(piece.path().size()==1&&piece.path().get(0).kind().equals("VARIANT_TAG")){if(tag!=null||piece.bitWidth()!=8)throw invalid("Exact ActorTerminalValue discriminator expected");tag=packet.registers().get(i);}}
        if(tag==null)throw invalid("ActorTerminalValue has no exact discriminator");Reg kind=join.terminalKind(b);Reg returned=eq(b,kind,b.literal(ActorGeometry.code("TERMINAL","RETURNED"))),cancelled=eq(b,kind,b.literal(ActorGeometry.code("TERMINAL","CANCELLED"))),failure=eq(b,kind,b.literal(ActorGeometry.code("TERMINAL","FAILED")));
        Reg other=binary(b,"OR",eq(b,kind,b.literal(ActorGeometry.code("TERMINAL","TRAPPED"))),binary(b,"OR",eq(b,kind,b.literal(ActorGeometry.code("TERMINAL","TIMEOUT"))),eq(b,kind,b.literal(ActorGeometry.code("TERMINAL","LIMIT")))));
        Reg returnedValue=and(b,returned,eq(b,tag,b.literal(0))),cancelledValue=and(b,cancelled,eq(b,tag,b.literal(2)));
        Reg failureValue=and(b,failure,binary(b,"OR",eq(b,tag,b.literal(1)),eq(b,tag,b.literal(3)))),otherFailure=and(b,other,eq(b,tag,b.literal(3)));
        Reg permitted=binary(b,"OR",binary(b,"OR",returnedValue,cancelledValue),binary(b,"OR",failureValue,otherFailure));nonzero(b,permitted,unknown);
    }
    /** Entire actual typed result packet preflight before the observed terminal join. */
    static Pending stageLocked(R8WordBuilder b,Environment recipient,Reg directory,JoinProof join,Type handle,R8NativeHelperPlans.FrameShape shape,Material material,Label grow,Label denied,Label unavailable,Label unknown){
        join.verify(b,recipient,directory,false,unknown);Escrow escrow=material.escrow();binding(b,recipient,directory,join,escrow,unknown);Type terminal=terminalType(recipient,handle);if(shape.packet()!=null||shape.slots().size()!=1||shape.slots().get(0).type()!=terminal)throw invalid("Exact canonical ActorTerminalValue protected frame required");
        var from=frame(b,directory,shape,escrow.instance(),escrow.source(),unknown);var to=frame(b,directory,shape,escrow.instance(),escrow.destination(),unknown);R8NativeValueFrame.disjoint(b,from,to,unknown);R8NativeValueFrame.requireEmpty(b,to,unknown);Slot packet=R8NativeValueFrame.loadFrame(b,recipient.graph(),from,unknown).get(0);terminal(b,join,packet,unknown);
        Environment source=new Environment(recipient.graph(),recipient.layouts(),recipient.nativeTypeIndices(),recipient.context(),escrow.child(),escrow.sourceScope());Runtime runtime=new Runtime(recipient.context(),escrow.arenaDirectory(),escrow.child(),escrow.sourceScope());TerminalAdmission admission=new TerminalAdmission(recipient,escrow,join);List<RefPlan> refs=new ArrayList<>();List<R8NativeScopedForestShares.ActiveRange> ranges=new ArrayList<>();Reg topDescriptors=b.literal(0),topSlices=b.literal(0),topViews=b.literal(0);
        for(int i=0;i<packet.pieces().size();i++){
            var piece=packet.pieces().get(i);Type type=piece.type();
            if(type.kind()==TypeKind.REFERENCE&&!"OWNER".equals(type.field("ownership"))){
                Reg active=R8NativeSharedBoundary.activePath(b,source.graph(),packet,piece.path(),type);ReferenceLeaf leaf=new ReferenceLeaf(i,piece.path(),type,new ValueShape(type,List.of(new Piece(packet.registers().get(i),0,64))),active);Label inactive=b.label("actor-result-reference-inactive");b.branchZero(active,inactive);
                if(material.authority()==null)throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual terminal reference authority unavailable");ReferenceGrant grant=Objects.requireNonNull(material.authority().reference(b,source,directory,escrow,join,leaf,unavailable,denied,unknown));Reg predicted=stageReference(b,source,runtime,directory,escrow,admission,leaf,grant,material.atomicGate(),grow,denied,unknown);
                var range=new R8NativeScopedForestShares.ActiveRange(active,grant.identities());for(var earlier:ranges)R8NativeScopedForestShares.disjoint(b,range,earlier,unknown);ranges.add(range);
                for(RefPlan prior:refs)if(type.linear()||prior.leaf().type().linear()){Label skip=b.label("actor-result-reference-distinct");b.branchZero(prior.leaf().active(),skip);constant(b,eq(b,prior.leaf().value().single(),leaf.value().single()),0,denied);b.mark(skip);}
                refs.add(new RefPlan(leaf,grant,predicted));b.move(topDescriptors,add(b,topDescriptors,b.literal(1)));
                if(!shared(type)){b.move(topSlices,checkedAdd(b,topSlices,b.literal(2),unknown));Reference original=reference(b,directory,leaf.value().single(),source.index(b,type),unknown,unknown);Reg view=field(b,original.payload(),"ReferencePayload","logical_view_id");b.move(topViews,checkedAdd(b,topViews,not(b,eq(b,view,b.literal(0))),unknown));}
                else if(!"SHARED_SYNC".equals(type.field("ownership")))b.move(topSlices,checkedAdd(b,topSlices,b.literal(5),unknown));b.mark(inactive);
            }else if(type.kind()==TypeKind.BYTES||type.kind()==TypeKind.STRING||type.kind()==TypeKind.FUNCTION_REF||Set.of(TypeKind.RAW_PTR,TypeKind.CAPABILITY_HANDLE,TypeKind.TASK,TypeKind.THREAD,TypeKind.EFFECT_TOKEN).contains(type.kind()))protectedLeaf(b,source,directory,escrow,join,material,packet,i,unavailable,unknown);
        }
        R8NativeOwnerBoundary.Plan owners=R8NativeOwnerBoundary.plan(b,source,0,packet,unknown);R8NativeScopedForestShares.Pending pending=null;
        if(!owners.leaves().isEmpty()){ownerBinding(b,escrow,material.owner(),unknown);Objects.requireNonNull(material.ownerIds());for(var range:ranges)R8NativeScopedForestShares.disjoint(b,new R8NativeScopedForestShares.ActiveRange(b.literal(1),material.ownerIds()),range,unknown);pending=R8NativeScopedForestShares.stageLocked(b,source,runtime,directory,R8NativeOwnerBoundary.roots(List.of(owners)),material.owner(),material.ownerIds(),material.atomicGate(),material.nested(),admission,ranges,grow,denied,unavailable,unknown);
            for(RefPlan ref:refs){Label skip=b.label("actor-result-top-reference-forest-check");b.branchZero(ref.leaf().active(),skip);Reference actual=reference(b,directory,ref.leaf().value().single(),source.index(b,ref.leaf().type()),denied,unknown);b.branchZero(R8NativeOwnerForest.containsMovingAllocation(b,material.owner(),pending.owners(),actual.allocationId(),unknown),skip);b.jump(unavailable);b.mark(skip);}
        }
        Reg descriptors=topDescriptors,slices=topSlices,views=topViews;if(pending!=null){Reg nested=checkedAdd(b,pending.cells(),pending.linearCells(),unknown);descriptors=checkedAdd(b,checkedAdd(b,descriptors,pending.successors(),unknown),nested,unknown);slices=checkedAdd(b,slices,checkedMultiply(b,nested,5,unknown),unknown);views=checkedAdd(b,views,pending.linearCells(),unknown);}
        Table descriptorTable=table(b,directory,"DescriptorHeader",unknown),sliceTable=table(b,directory,"SliceDescriptor",unknown),viewTable=table(b,directory,"LogicalViewRecord",unknown);atMost(b,checkedAdd(b,descriptorTable.used(),descriptors,unknown),descriptorTable.capacity(),grow);atMost(b,checkedAdd(b,sliceTable.used(),slices,unknown),sliceTable.capacity(),grow);atMost(b,checkedAdd(b,viewTable.used(),views,unknown),viewTable.capacity(),grow);
        escrowAliases(b,source,runtime,directory,pending,refs,false,unavailable,unknown);return new Pending(recipient,source,runtime,directory,join,material,admission,from,to,packet,owners,pending,refs);
    }
    private static void protectedLeaf(R8WordBuilder b,Environment source,Reg directory,Escrow escrow,JoinProof join,Material material,Slot packet,int i,Label unavailable,Label unknown){
        var piece=packet.pieces().get(i);Type type=piece.type();if(i>0&&packet.pieces().get(i-1).path().equals(piece.path())&&packet.pieces().get(i-1).type()==type)return;
        Reg active=R8NativeSharedBoundary.activePath(b,source.graph(),packet,piece.path(),type);Label inactive=b.label("actor-result-protected-inactive");b.branchZero(active,inactive);
        if(type.kind()==TypeKind.BYTES||type.kind()==TypeKind.STRING){
            if(i+1>=packet.pieces().size()||!packet.pieces().get(i+1).path().equals(piece.path())||packet.pieces().get(i+1).type()!=type)throw invalid("Exact immutable actor result extent missing");ValueShape value=new ValueShape(type,List.of(new Piece(packet.registers().get(i),0,64),new Piece(packet.registers().get(i+1),64,64)));var view=R8NativeManagedLowering.immutable(b,value,source,directory,unknown);if(type.kind()==TypeKind.STRING)R8NativeManagedLowering.validateUtf8(b,view,unknown);
        }else if(type.kind()==TypeKind.FUNCTION_REF){if(material.authority()==null)throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual terminal function identity authority unavailable");ValueShape value=new ValueShape(type,List.of(new Piece(packet.registers().get(i),0,64)));function(b,source,directory,value,material.authority().function(b,source,directory,escrow,join,value,unavailable,unknown),unknown);}
        else b.jump(unavailable);b.mark(inactive);
    }
    /** Commit only after actual TERMINAL_JOIN, using current recipient context and retained source escrow. */
    static Publication commitLocked(R8WordBuilder b,Pending pending,Reg actualObservation,Label unknown){
        Reg directory=pending.directory();var join=pending.join();join.verify(b,pending.recipient(),directory,true,unknown);equal(b,actualObservation,join.evidence(),unknown);pending.admission().activate();Escrow escrow=pending.material().escrow();binding(b,pending.recipient(),directory,join,escrow,unknown);
        var from=frame(b,directory,pending.sourceFrame().shape(),escrow.instance(),escrow.source(),unknown);var to=frame(b,directory,pending.destinationFrame().shape(),escrow.instance(),escrow.destination(),unknown);R8NativeValueFrame.disjoint(b,from,to,unknown);R8NativeValueFrame.requireEmpty(b,to,unknown);Slot observed=R8NativeValueFrame.loadFrame(b,pending.recipient().graph(),from,unknown).get(0);terminal(b,join,observed,unknown);
        for(int i=0;i<observed.registers().size();i++)equal(b,observed.registers().get(i),pending.exact().registers().get(i),unknown);
        for(int i=0;i<observed.pieces().size();i++)if(Set.of(TypeKind.BYTES,TypeKind.STRING,TypeKind.FUNCTION_REF).contains(observed.pieces().get(i).type().kind()))protectedLeaf(b,pending.source(),directory,escrow,join,pending.material(),observed,i,unknown,unknown);
        List<Reg> words=new ArrayList<>(R8NativeValueLowering.snapshotActive(b,pending.source().graph(),pending.exact(),unknown));Slot result=new Slot(pending.exact().id(),pending.exact().type(),pending.exact().pieces(),words);List<ReferenceReceipt> receipts=new ArrayList<>();
        for(RefPlan ref:pending.references()){ReferenceLeaf leaf=ref.leaf();ReferenceGrant grant=ref.grant();Reg successor=b.literal(0),sourceId=b.literal(0),evidence=b.literal(0);Label inactive=b.label("actor-result-publish-reference-inactive");b.branchZero(leaf.active(),inactive);referenceBinding(b,pending.source(),escrow,leaf,grant,unknown);Reg actual;
            if(shared(leaf.type()))actual=R8NativeArenaAllocator.sharedRegisteredLocked(b,pending.sourceRuntime(),directory,pending.source(),leaf.value(),grant.shared(),pending.admission(),null,grant.identities(),unknown,unknown,unknown,unknown).descriptorId();else actual=R8NativeArenaAllocator.publishOrdinaryRegisteredLocked(b,pending.sourceRuntime(),directory,pending.source(),leaf.value(),escrow.recipientActor(),escrow.recipientScope(),grant.recipientLease(),null,grant.identities(),unknown);
            equal(b,actual,ref.predicted(),unknown);b.move(successor,actual);b.move(sourceId,leaf.value().single());b.move(evidence,actualObservation);b.mark(inactive);b.move(words.get(leaf.index()),successor);receipts.add(new ReferenceReceipt(leaf.index(),leaf.path(),leaf.active(),sourceId,successor,evidence));}
        R8NativeArenaAllocator.ForestObservation forest=null;if(pending.ownerPending()!=null){OwnerGrant finalGrant=R8NativeScopedForestShares.publishLocked(b,pending.ownerPending(),actualObservation,unknown);var prepared=R8NativeOwnerForest.stageLocked(b,pending.source(),pending.sourceRuntime(),directory,R8NativeOwnerBoundary.roots(List.of(pending.ownerPlan())),finalGrant,pending.material().ownerIds(),unknown,unknown,unknown,unknown,unknown);equal(b,prepared.observation().owners(),pending.ownerPending().owners(),unknown);for(int i=0;i<prepared.replacements().size();i++)equal(b,prepared.replacements().get(i),pending.ownerPending().replacements().get(i),unknown);R8NativeOwnerForest.commitLocked(b,prepared);forest=prepared.observation();result=R8NativeOwnerBoundary.replace(b,pending.source().graph(),List.of(pending.ownerPlan()),List.of(result),prepared,unknown).get(0);}
        escrowAliases(b,pending.source(),pending.sourceRuntime(),directory,null,List.of(),true,unknown,unknown);
        R8NativeValueFrame.storeFrame(b,pending.recipient().graph(),to,List.of(result),unknown);return new Publication(escrow.destination().packet(),actualObservation,result,receipts,forest);
    }
}
