package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeGuardLowering.Table;
import aic.R8TypedCore.TypeKind;
import java.nio.charset.StandardCharsets;
import java.util.List;
import static aic.R8NativeGuardLowering.*;

/** Copy of typed raw bits across an explicitly admitted storage scope, without manufacturing address authority. */
final class R8NativeRawStorageCustody {
    record Permission(Reg actor,Reg generation,Reg scope,Reg lifetime,Reg profile,Reg unsafeScope,Reg scopeAuthority,
                      Reg proof,Reg proofGeneration,Reg proofAuthority,Reg pinLease,Reg pinHolderScope){}
    record Grant(R8NativeOrdinaryDispatch.StorageGrant storage,R8NativeStorageCustody.ReceiptBinding binding,
                 Permission source,Permission recipient,Reg evidence){}
    private R8NativeRawStorageCustody(){}
    private static void profile(R8WordBuilder b,Reg directory,Reg profile,Label invalid){
        Reg row=lookup(b,table(b,directory,"ProfileRecord",invalid),profile,invalid),identity=lookup(b,table(b,directory,"IdentityRecord",invalid),field(b,row,"ProfileRecord","id_index"),invalid);
        expectedField(b,identity,"IdentityRecord","namespace_kind",R8NativeSidecars.enumCode("ENUM_ID_NAMESPACE","PROFILE"),invalid);
        byte[] expected=b.target().id.getBytes(StandardCharsets.US_ASCII);constant(b,field(b,identity,"IdentityRecord","byte_count"),expected.length,invalid);
        Table bytes=slice(b,directory,field(b,identity,"IdentityRecord","exact_ascii_bytes"),"BYTE",invalid);constant(b,bytes.used(),expected.length,invalid);
        for(int i=0;i<expected.length;i++)constant(b,loadByte(b,bytes.base(),i),Byte.toUnsignedInt(expected[i]),invalid);
    }
    private static void scope(R8WordBuilder b,Reg directory,R8NativeStorageCustody.Scope scope,Permission actual,Label unavailable,Label invalid){
        List<Reg> observed=List.of(actual.actor(),actual.generation(),actual.scope(),actual.lifetime()),expected=List.of(scope.actor(),scope.generation(),scope.scope(),scope.lifetime());
        for(int i=0;i<observed.size();i++)equal(b,observed.get(i),expected.get(i),invalid);
        nonzero(b,actual.scopeAuthority(),unavailable);Reg identity=lookup(b,table(b,directory,"IdentityRecord",invalid),actual.unsafeScope(),invalid),kind=field(b,identity,"IdentityRecord","namespace_kind");
        require(b,binary(b,"OR",eq(b,kind,b.literal(R8NativeSidecars.enumCode("ENUM_ID_NAMESPACE","SCOPE"))),eq(b,kind,b.literal(R8NativeSidecars.enumCode("ENUM_ID_NAMESPACE","BOUNDARY_CONTRACT")))),invalid);profile(b,directory,actual.profile(),invalid);
    }
    private static void sourceProof(R8WordBuilder b,Reg directory,Permission actual,Reg bits,Label denied,Label invalid){
        Label bitsOnly=b.label("raw-storage-custody-bits-only"),noPin=b.label("raw-storage-custody-no-pin"),done=b.label("raw-storage-custody-source-ready");
        b.branchZero(actual.proof(),bitsOnly);Reg proof=lookup(b,table(b,directory,"RawProofRecord",invalid),actual.proof(),invalid);
        expectedField(b,proof,"RawProofRecord","width_bits",64,invalid);equal(b,field(b,proof,"RawProofRecord","address_bits"),bits,invalid);
        List<String> fields=List.of("target_profile","unsafe_scope","generation","authority_record","pin_lease");List<Reg> expected=List.of(actual.profile(),actual.unsafeScope(),actual.proofGeneration(),actual.proofAuthority(),actual.pinLease());
        for(int i=0;i<fields.size();i++)equal(b,field(b,proof,"RawProofRecord",fields.get(i)),expected.get(i),invalid);
        nonzero(b,actual.proofAuthority(),invalid);nonzero(b,actual.proofGeneration(),invalid);b.branchZero(actual.pinLease(),noPin);
        Reg lease=lookup(b,table(b,directory,"LeaseRecord",invalid),actual.pinLease(),invalid),state=field(b,lease,"LeaseRecord","state");
        constant(b,eq(b,state,b.literal(R8NativeSidecars.enumCode("ENUM_LEASE_STATE","UNKNOWN"))),0,invalid);constant(b,state,R8NativeSidecars.enumCode("ENUM_LEASE_STATE","ACTIVE"),denied);
        nonzero(b,field(b,lease,"LeaseRecord","pin_count"),denied);equal(b,field(b,lease,"LeaseRecord","holder_scope"),actual.pinHolderScope(),denied);
        Reg holder=lookup(b,table(b,directory,"OwnerScopeRecord",invalid),actual.pinHolderScope(),invalid);equal(b,field(b,holder,"OwnerScopeRecord","actor_id"),actual.actor(),denied);nonzero(b,field(b,holder,"OwnerScopeRecord","lifetime_id"),invalid);
        Reg allocation=lookup(b,table(b,directory,"AllocationHeader",invalid),field(b,lease,"LeaseRecord","allocation_id"),invalid);Reg status=field(b,allocation,"AllocationHeader","state");
        constant(b,eq(b,status,b.literal(R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","UNKNOWN"))),0,invalid);constant(b,status,R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","LIVE"),denied);
        equal(b,field(b,allocation,"AllocationHeader","generation"),field(b,lease,"LeaseRecord","generation"),invalid);nonzero(b,field(b,allocation,"AllocationHeader","pin_count"),denied);
        Reg base=field(b,allocation,"AllocationHeader","physical_base"),lower=checkedAdd(b,base,field(b,lease,"LeaseRecord","lower"),invalid),upper=checkedAdd(b,base,field(b,lease,"LeaseRecord","upper"),invalid);
        atMost(b,lower,bits,denied);atMost(b,bits,upper,denied);b.jump(done);
        b.mark(noPin);constant(b,actual.pinHolderScope(),0,invalid);b.jump(done);
        b.mark(bitsOnly);noProof(b,actual,invalid);b.mark(done);
    }
    private static void noProof(R8WordBuilder b,Permission actual,Label invalid){for(Reg absent:List.of(actual.proof(),actual.proofGeneration(),actual.proofAuthority(),actual.pinLease(),actual.pinHolderScope()))constant(b,absent,0,invalid);}
    static void verify(R8WordBuilder b,R8NativeStorageCustody.Context context,R8NativeStorageCustody.Grant custody,R8NativeStorageCustody.Leaf leaf,Grant actual,Label unavailable,Label denied,Label invalid){
        if(leaf.value().type().kind()!=TypeKind.RAW_PTR)throw invalid("Exact raw storage carrier required");
        R8NativeStorageCustody.verifyReceipt(b,context,custody,actual.binding(),invalid);nonzero(b,actual.evidence(),unavailable);Reg bits=leaf.value().single();
        R8NativeStorageCustody.verifyLeafStorage(b,context,leaf,actual.storage(),bits,unavailable,invalid);
        scope(b,context.directory(),context.source(),actual.source(),unavailable,invalid);scope(b,context.directory(),context.recipient(),actual.recipient(),unavailable,invalid);
        equal(b,actual.source().profile(),actual.recipient().profile(),denied);sourceProof(b,context.directory(),actual.source(),bits,denied,invalid);
        // The typed storage value carries bits only. No source pin/proof is transferred or recreated in the target scope.
        noProof(b,actual.recipient(),denied);
    }
}
