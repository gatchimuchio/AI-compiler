package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeManagedLowering.Environment;
import aic.R8NativeSharedTransport.FrameAdmission;
import aic.R8NativeSsaCarrier.RawGrant;
import aic.R8TypedCore.TypeKind;
import java.util.List;
import static aic.R8NativeGuardLowering.*;

/** Actual unsafe-domain permission for private-frame raw bits transport, preserving no address proof. */
final class R8NativePrivateRawBoundary {
    private R8NativePrivateRawBoundary(){}
    record Recipient(Reg frameTicket,Reg boundaryIdentity,Reg frameAuthority,Reg sourceSite,Reg ordinal,Reg piece,
                     Reg actor,Reg generation,Reg scope,Reg scopeIdentity,Reg lifetime,Reg profile,Reg addressSpace,
                     Reg unsafeScope,Reg unsafeAuthority,Reg type,Reg bits,Reg evidence,
                     Reg proof,Reg proofGeneration,Reg proofAuthority,Reg pinLease,Reg pinHolderScope){}
    interface Authority {
        Recipient recipient(R8WordBuilder b,Environment env,Reg directory,R8NativePrivateCarrierTransfer.Leaf leaf,RawGrant source,FrameAdmission frame,Label unavailable,Label denied,Label unknown);
    }
    /** Explicit raw bits and retained admission evidence. Source proof/pin evidence records only the validated source. */
    record Receipt(Reg bits,Reg sourceScope,Reg sourceLifetime,Reg recipientScope,Reg recipientLifetime,Reg profile,Reg addressSpace,
                   Reg sourceUnsafeScope,Reg sourceUnsafeAuthority,Reg recipientUnsafeScope,Reg recipientUnsafeAuthority,Reg sourcePermission,
                   Reg sourceProof,Reg sourceProofGeneration,Reg sourceProofAuthority,Reg sourcePin,Reg sourcePinScope,Reg evidence){
        List<Reg> words(){return List.of(bits,sourceScope,sourceLifetime,recipientScope,recipientLifetime,profile,addressSpace,sourceUnsafeScope,sourceUnsafeAuthority,recipientUnsafeScope,recipientUnsafeAuthority,sourcePermission,sourceProof,sourceProofGeneration,sourceProofAuthority,sourcePin,sourcePinScope,evidence);}
    }
    static Receipt blank(R8WordBuilder b){return new Receipt(b.literal(0),b.literal(0),b.literal(0),b.literal(0),b.literal(0),b.literal(0),b.literal(0),b.literal(0),b.literal(0),b.literal(0),b.literal(0),b.literal(0),b.literal(0),b.literal(0),b.literal(0),b.literal(0),b.literal(0),b.literal(0));}
    static void verify(R8WordBuilder b,Environment env,Reg directory,R8NativePrivateCarrierTransfer.Leaf leaf,RawGrant source,Recipient actual,FrameAdmission frame,Receipt saved,Label unavailable,Label denied,Label unknown){
        if(leaf.type().kind()!=TypeKind.RAW_PTR||!List.of("COPY","MOVE").contains(leaf.mode()))throw invalid("Exact raw frame bits transport required");
        Reg bits=leaf.value().single();var granted=source.grant();
        List<Reg> found=List.of(actual.frameTicket(),actual.boundaryIdentity(),actual.frameAuthority(),actual.sourceSite(),actual.ordinal(),actual.piece(),actual.actor(),actual.generation(),actual.scope(),actual.scopeIdentity(),actual.lifetime(),actual.profile(),actual.addressSpace(),actual.type(),actual.bits());
        List<Reg> expected=List.of(frame.frameTicket(),frame.boundaryIdentity(),frame.authorityEvidence(),frame.occurrence().slot().semanticSite(),b.literal(leaf.ordinal()),b.literal(leaf.descriptorIndex()),granted.actor(),granted.actorGeneration(),frame.recipientScope(),frame.recipientScopeIdentity(),frame.recipientLifetime(),source.targetProfile(),source.addressSpaceIdentity(),granted.typeIndex(),bits);
        for(int i=0;i<found.size();i++)equal(b,found.get(i),expected.get(i),unknown);
        Reg sourceScope=lookup(b,table(b,directory,"OwnerScopeRecord",unknown),granted.scope(),unknown);equal(b,field(b,sourceScope,"OwnerScopeRecord","actor_id"),granted.actor(),denied);expectedField(b,sourceScope,"OwnerScopeRecord","scope_kind",R8NativeSidecars.enumCode("ENUM_SCOPE_KIND","FUNCTION_FRAME"),denied);
        Reg sourceLife=field(b,sourceScope,"OwnerScopeRecord","lifetime_id");nonzero(b,sourceLife,unknown);nonzero(b,actual.unsafeAuthority(),unavailable);nonzero(b,actual.evidence(),unavailable);
        Reg unsafe=lookup(b,table(b,directory,"IdentityRecord",unknown),actual.unsafeScope(),unknown),kind=field(b,unsafe,"IdentityRecord","namespace_kind");
        require(b,binary(b,"OR",eq(b,kind,b.literal(R8NativeSidecars.enumCode("ENUM_ID_NAMESPACE","SCOPE"))),eq(b,kind,b.literal(R8NativeSidecars.enumCode("ENUM_ID_NAMESPACE","BOUNDARY_CONTRACT")))),denied);
        for(Reg absent:List.of(actual.proof(),actual.proofGeneration(),actual.proofAuthority(),actual.pinLease(),actual.pinHolderScope()))constant(b,absent,0,denied);
        List<Reg> values=List.of(bits,granted.scope(),sourceLife,actual.scope(),actual.lifetime(),actual.profile(),actual.addressSpace(),source.unsafeScope(),source.boundaryAuthority(),actual.unsafeScope(),actual.unsafeAuthority(),granted.permission(),source.proofId(),source.proofGeneration(),source.proofAuthority(),source.pinLease(),source.pinHolderScope(),actual.evidence());
        for(int i=0;i<values.size();i++)b.move(saved.words().get(i),values.get(i));
    }
}
