package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeActorServices.DetachedProof;
import aic.R8NativeManagedLowering.Environment;
import aic.R8NativeManagedLowering.Piece;
import aic.R8NativeManagedLowering.ValueShape;
import aic.R8NativeValueLowering.Slot;
import aic.R8TypedCore.TypeKind;
import java.util.List;
import java.util.Objects;
import static aic.R8NativeGuardLowering.*;

/** Known detached actor preserves its exact typed result in actual supervisor custody before source settlement. */
final class R8NativeDetachedResultSettlement {
    private R8NativeDetachedResultSettlement(){}
    static final long RELEASED=1,RETAINED_EVIDENCE=2;
    record Material(R8NativeHelperPlans.FunctionEntry function,R8NativeHelperPlans.FrameShape terminalLayout,Reg entryPlan,Reg functionIndex,
                    Reg packetRegistration,Reg supervisorCustody,Reg sourceReleasePermission,R8NativeActorResultTransport.Material transfer){}
    record ChoicePreserved(Reg active,R8NativeHelperPlans.PacketChoice choice,Reg origin,R8NativeActorResultTransport.Publication publication){}
    record Preserved(Material material,R8NativeActorResultTransport.Publication publication,List<ChoicePreserved> internalChoices,Reg recipientPacket,Reg observation,Reg originalPacket,Reg registration,Reg claim,
                     Reg custody,Reg claimEvent,Reg claimClock,Reg supervisorCustody,Reg sourcePermission){Preserved{internalChoices=List.copyOf(internalChoices);}}
    record Settlement(Reg status,Reg sourcePacket,Reg recipientPacket,Reg claim,Reg registration,Reg originalCustody,Reg supervisorCustody,
                      Reg sourcePermission,Reg sourceClosure,Reg recipientRetention,Reg sourceDisposition,Reg observation,Reg cleanup){}
    private static Reg freeze(R8WordBuilder b,Reg value){Reg result=b.fresh();b.move(result,value);return result;}
    /** The actual claim is already committed and physical reaping/quiescence complete. No new source actor execution. */
    static Preserved preserveLocked(R8WordBuilder b,Environment reaper,Reg directory,DetachedProof proof,Material material,Label grow,Label denied,Label unavailable,Label unknown){
        proof.verify(b,reaper,directory,true,unknown);Objects.requireNonNull(material);var function=Objects.requireNonNull(material.function());if(function.graph()!=reaper.graph()||reaper.graph().functions().get(function.function().id())!=function.function()||material.transfer().projection()!=null)throw invalid("Exact accepted detached completion function and unchanged private custody layout required");
        equal(b,material.entryPlan(),proof.entryPlan(b),unknown);constant(b,material.functionIndex(),function.functionIndex(),unknown);equal(b,material.functionIndex(),proof.functionIndex(b),unknown);equal(b,material.packetRegistration(),proof.packetRegistration(b),unknown);nonzero(b,material.supervisorCustody(),unavailable);nonzero(b,material.sourceReleasePermission(),unavailable);
        var result=function.function().signature().resultType();String resultId=result==null?"void":result.id();String terminalId=R8ResultTypes.helperId("ActorTerminalValue",List.of(resultId));var terminal=reaper.graph().types().get(terminalId);var layout=material.terminalLayout();
        R8NativeActorResultTransport.Publication publication=null;List<ChoicePreserved> internal=new java.util.ArrayList<>();
        if(terminal!=null){if(layout==null||layout.packet()!=null||layout.slots().size()!=1||layout.slots().get(0).type()!=terminal)throw invalid("Exact detached ActorTerminalValue frame differs");var pending=R8NativeActorResultTransport.stageTerminalLocked(b,reaper,directory,proof,terminal,layout,material.transfer(),grow,denied,unavailable,unknown);publication=R8NativeActorResultTransport.commitLocked(b,pending,proof.evidence(),unknown);}
        else{
            if(layout!=function.result()&&layout!=function.actorStatus()||layout.packet()==null)throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual detached internal completion requires selected function or observed status packet");R8NativeActorResultTransport.verifyLayout(b,proof,layout,unknown);var escrow=material.transfer().escrow();var from=R8NativeActorResultTransport.frame(b,directory,layout,escrow.instance(),escrow.source(),unknown);var header=R8NativeValueFrame.readPacketHeader(b,from,unknown);Reg matched=b.literal(0);
            for(var choice:layout.packet().choices()){Reg active=and(b,eq(b,header.kind(),b.literal(choice.code())),eq(b,header.typeIndex(),b.literal(choice.typeIndex())));Label inactive=b.label("detached-internal-choice-inactive");b.branchZero(active,inactive);constant(b,matched,0,unknown);b.literal(matched,1);var pending=R8NativeActorResultTransport.stageInternalLocked(b,reaper,directory,proof,function,choice,material.transfer(),grow,denied,unavailable,unknown);var retained=R8NativeActorResultTransport.commitLocked(b,pending,proof.evidence(),unknown);internal.add(new ChoicePreserved(active,choice,freeze(b,pending.origin()),retained));b.mark(inactive);}constant(b,matched,1,unknown);
        }
        return new Preserved(material,publication,internal,freeze(b,material.transfer().escrow().destination().packet()),freeze(b,proof.evidence()),freeze(b,proof.packet()),freeze(b,proof.packetRegistration(b)),freeze(b,proof.claim()),freeze(b,proof.packetCustody(b)),freeze(b,proof.event()),freeze(b,proof.clock()),freeze(b,material.supervisorCustody()),freeze(b,material.sourceReleasePermission()));
    }
    static void holdPreservedGroupsLocked(R8WordBuilder b,Reg directory,Preserved preserved,Label unknown){
        if(preserved.publication()!=null)R8NativeActorResultTransport.holdPublicationGroupsLocked(b,preserved.publication(),directory,unknown);
        else for(var choice:preserved.internalChoices()){
            Label inactive=b.label("detached-unknown-group-choice-inactive");b.branchZero(choice.active(),inactive);
            R8NativeActorResultTransport.holdPublicationGroupsLocked(b,choice.publication(),directory,unknown);b.mark(inactive);
        }
    }
    private static void sourceState(R8WordBuilder b,Reg directory,Reg id,Reg generation,Reg charge,Reg disposition,Label unknown){
        Reg row=lookup(b,table(b,directory,"SliceDescriptor",unknown),id,unknown);equal(b,field(b,row,"SliceDescriptor","generation"),generation,unknown);equal(b,field(b,row,"SliceDescriptor","charge_id"),charge,unknown);Reg state=field(b,row,"SliceDescriptor","state");Label retained=b.label("detached-source-retained"),done=b.label("detached-source-settled");b.branchZero(eq(b,disposition,b.literal(RELEASED)),retained);constant(b,state,R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","RETIRED"),unknown);b.jump(done);b.mark(retained);constant(b,disposition,RETAINED_EVIDENCE,unknown);constant(b,state,R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","LIVE"),unknown);b.mark(done);
    }
    /** A fresh proof is supplied under reacquired gates after the external source-packet settlement. */
    static Reg verifySettledLocked(R8WordBuilder b,Environment reaper,Reg directory,DetachedProof proof,Preserved preserved,Settlement actual,Label unknown){
        proof.verify(b,reaper,directory,true,unknown);R8NativeActorResultTransport.verifyLayout(b,proof,preserved.material().terminalLayout(),unknown);equal(b,proof.functionIndex(b),preserved.material().functionIndex(),unknown);List<Reg> expected=List.of(preserved.originalPacket(),preserved.registration(),preserved.claim(),preserved.custody(),preserved.claimEvent(),preserved.claimClock());List<Reg> current=List.of(proof.packet(),proof.packetRegistration(b),proof.claim(),proof.packetCustody(b),proof.event(),proof.clock());for(int i=0;i<expected.size();i++)equal(b,expected.get(i),current.get(i),unknown);
        constant(b,actual.status(),0,unknown);List<Reg> found=List.of(actual.sourcePacket(),actual.recipientPacket(),actual.claim(),actual.registration(),actual.originalCustody(),actual.supervisorCustody(),actual.sourcePermission());List<Reg> bound=List.of(preserved.originalPacket(),preserved.recipientPacket(),preserved.claim(),preserved.registration(),preserved.custody(),preserved.supervisorCustody(),preserved.sourcePermission());for(int i=0;i<found.size();i++)equal(b,found.get(i),bound.get(i),unknown);for(Reg evidence:List.of(actual.sourceClosure(),actual.recipientRetention(),actual.observation(),actual.cleanup()))nonzero(b,evidence,unknown);
        var escrow=preserved.material().transfer().escrow();var old=escrow.source();sourceState(b,directory,old.frameSlice(),old.frameGeneration(),old.frameCharge(),actual.sourceDisposition(),unknown);if(preserved.material().terminalLayout().initBitmapBytes()>0)sourceState(b,directory,old.bitmapSlice(),old.bitmapGeneration(),old.bitmapCharge(),actual.sourceDisposition(),unknown);
        var retained=R8NativeActorResultTransport.frame(b,directory,preserved.material().terminalLayout(),escrow.instance(),escrow.destination(),unknown);
        var diagnosis=R8NativeActorFailureDiagnostic.boundary(b,reaper,directory,proof,escrow,preserved.material().transfer().diagnostic(),preserved.publication()!=null,unknown);
        if(preserved.publication()!=null){Slot observed=R8NativeValueFrame.loadFrame(b,reaper.graph(),retained,unknown).get(0);sameValue(b,observed,preserved.publication().typed(),unknown);R8NativeActorResultTransport.terminal(b,proof.terminalKind(b),observed,unknown);R8NativeActorFailureDiagnostic.same(b,preserved.publication().diagnosis(),diagnosis,unknown);if(diagnosis!=null)R8NativeActorFailureDiagnostic.canonical(b,reaper,directory,diagnosis,observed,unknown);verifyRetained(b,reaper,directory,proof,preserved.material().transfer(),observed,preserved.publication(),unknown);}
        else{var header=R8NativeValueFrame.readPacketHeader(b,retained,unknown);Reg matched=b.literal(0);for(ChoicePreserved choice:preserved.internalChoices()){Label inactive=b.label("detached-retained-choice-inactive");b.branchZero(choice.active(),inactive);constant(b,matched,0,unknown);b.literal(matched,1);equal(b,header.origin(),choice.origin(),unknown);R8NativeActorResultTransport.internalTerminal(b,proof.terminalKind(b),choice.choice(),unknown);Slot observed=R8NativeValueFrame.loadPacketChoice(b,reaper.graph(),retained,header,choice.choice(),unknown);sameValue(b,observed,choice.publication().typed(),unknown);R8NativeActorFailureDiagnostic.same(b,choice.publication().diagnosis(),diagnosis,unknown);verifyRetained(b,reaper,directory,proof,preserved.material().transfer(),observed,choice.publication(),unknown);b.mark(inactive);}constant(b,matched,1,unknown);}return actual.observation();
    }
    private static void sameValue(R8WordBuilder b,Slot observed,Slot exact,Label unknown){if((observed==null)!=(exact==null))throw invalid("Actual supervisor completion payload presence differs");if(observed==null)return;if(observed.type()!=exact.type()||observed.pieces().size()!=exact.pieces().size())throw invalid("Actual supervisor typed packet shape differs");for(int i=0;i<observed.registers().size();i++)equal(b,observed.registers().get(i),exact.registers().get(i),unknown);}
    private static void verifyRetained(R8WordBuilder b,Environment reaper,Reg directory,DetachedProof proof,R8NativeActorResultTransport.Material material,Slot value,R8NativeActorResultTransport.Publication publication,Label unknown){
        var escrow=material.escrow();var combinedPlan=publication.custodyHold().nested();boolean combined=R8NativeNestedBorrowGroup.combined(combinedPlan);
        R8NativeActorResultTransport.verifyOrdinaryGroups(b,reaper,directory,escrow,value,publication.references(),combined,unknown);R8NativeNestedBorrowGroup.verifyPublishedPopulation(b,directory,combinedPlan,publication.observation(),unknown);
        if(value==null)return;Environment source=new Environment(reaper.graph(),reaper.layouts(),reaper.nativeTypeIndices(),reaper.context(),escrow.child(),escrow.sourceScope());
        for(int i=0;i<value.pieces().size();i++){
            var piece=value.pieces().get(i);var type=piece.type();if(!java.util.Set.of(TypeKind.REFERENCE,TypeKind.DYNAMIC_ARRAY,TypeKind.BYTES,TypeKind.STRING,TypeKind.FUNCTION_REF,TypeKind.CAPABILITY_HANDLE,TypeKind.TASK,TypeKind.THREAD).contains(type.kind())||i>0&&value.pieces().get(i-1).path().equals(piece.path())&&value.pieces().get(i-1).type()==type)continue;Reg active=R8NativeSharedBoundary.activePath(b,reaper.graph(),value,piece.path(),type);Label inactive=b.label("detached-retained-leaf-inactive");b.branchZero(active,inactive);Reg id=value.registers().get(i);
            if(type.kind()==TypeKind.REFERENCE){if(R8TypedCore.bool(type.definition(),"nullable"))b.branchZero(id,inactive);Reference ref=reference(b,directory,id,reaper.index(b,type),unknown,unknown);R8NativeManagedLowering.liveIdentity(b,ref,type,reaper,directory,unknown,unknown);}
            else if(type.kind()==TypeKind.DYNAMIC_ARRAY)R8NativeManagedLowering.protectedValue(b,reaper,directory,new ValueShape(type,List.of(new Piece(id,0,64),new Piece(value.registers().get(i+1),64,64),new Piece(value.registers().get(i+2),128,64))),unknown,unknown);
            else if(type.kind()==TypeKind.BYTES||type.kind()==TypeKind.STRING)R8NativeActorResultTransport.immutableRetained(b,source,directory,escrow,proof,material,new ValueShape(type,List.of(new Piece(id,0,64),new Piece(value.registers().get(i+1),64,64))),unknown,unknown);
            else if(type.kind()==TypeKind.FUNCTION_REF)R8NativeActorResultTransport.functionRetained(b,source,directory,escrow,proof,material,new ValueShape(type,List.of(new Piece(id,0,64))),unknown,unknown);
            else if(R8NativeActorResultCarrier.supports(type)){int index=i;var receipt=publication.carriers().stream().filter(r->r.piece()==index).findFirst().orElseThrow(()->invalid("Actual retained supervisor carrier receipt missing"));equal(b,receipt.recipient(),id,unknown);Reg descriptor=valueDescriptor(b,directory,id,type.kind().wire(),reaper.index(b,type),unknown);equal(b,field(b,descriptor,"DescriptorHeader","owner_actor_id"),escrow.recipientActor(),unknown);equal(b,field(b,descriptor,"DescriptorHeader","scope_id"),escrow.recipientScope(),unknown);equal(b,field(b,descriptor,"DescriptorHeader","payload_ref"),receipt.payload(),unknown);String kind=type.kind()==TypeKind.CAPABILITY_HANDLE?"CapabilityPayload":"ActorHandlePayload";Reg payload=fixedPayload(b,directory,descriptor,type.kind()==TypeKind.CAPABILITY_HANDLE?"CAPABILITY_PAYLOAD":"ACTOR_HANDLE_PAYLOAD",unknown);equal(b,field(b,payload,kind,"handle"),receipt.handle(),unknown);equal(b,field(b,payload,kind,"generation"),receipt.generation(),unknown);equal(b,field(b,payload,kind,"owner_actor"),escrow.recipientActor(),unknown);}
            b.mark(inactive);
        }
    }
}
