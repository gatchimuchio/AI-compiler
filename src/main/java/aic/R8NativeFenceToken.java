package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.Objects;
import static aic.R8NativeGuardLowering.*;

/** Linear managed fence token retirement and actual charged successor publication under the same D11 gates. */
final class R8NativeFenceToken {
    private static final String D="DescriptorHeader",T="EffectTokenPayload",S="SliceDescriptor",ID="IdentityRecord";
    record Input(Reg descriptor,Reg domain,Reg sequence,Reg predecessor){}
    record Prepared(Reg original,Reg successor){}
    private final R8NativeArenaAllocator.Runtime runtime;
    private final Reg token,type,successor,slice,sliceGeneration,interval;
    private final byte[] domainText;

    R8NativeFenceToken(R8WordBuilder b,R8NativeArenaAllocator.Runtime runtime,Reg token,Reg type,String domain,Label unknown){
        this.runtime=Objects.requireNonNull(runtime);this.token=Objects.requireNonNull(token);this.type=Objects.requireNonNull(type);
        domainText=domain.getBytes(StandardCharsets.US_ASCII);
        if(domainText.length==0||!domain.equals(new String(domainText,StandardCharsets.US_ASCII)))throw invalid("Exact native fence token domain identity unavailable");
        var ids=R8NativeArenaAllocator.reserveIdentityRange(b,runtime,b.literal(4),unknown);
        successor=ids.next(b,unknown);slice=ids.next(b,unknown);sliceGeneration=ids.next(b,unknown);interval=ids.next(b,unknown);
    }
    Reg successor(){return successor;}
    private static Reg code(R8WordBuilder b,String domain,String value){return b.literal(R8NativeSidecars.enumCode(domain,value));}

    /** Observe the actual current token before staging its event. No token/clock state changes here. */
    Input inspect(R8WordBuilder b,Label unknown){
        Reg directory=directory(b,runtime.context(),unknown);
        Reg descriptor=valueDescriptor(b,directory,token,"effect_token",type,unknown),payload=fixedPayload(b,directory,descriptor,"EFFECT_TOKEN_PAYLOAD",unknown);
        equal(b,field(b,descriptor,D,"owner_actor_id"),runtime.actor(),unknown);equal(b,field(b,descriptor,D,"scope_id"),runtime.scope(),unknown);
        Reg domain=field(b,payload,T,"domain"),sequence=field(b,payload,T,"sequence"),predecessor=field(b,payload,T,"predecessor");
        nonzero(b,domain,unknown);equal(b,eq(b,sequence,b.literal(0)),eq(b,predecessor,b.literal(0)),unknown);
        Reg identity=lookup(b,table(b,directory,ID,unknown),domain,unknown);
        expectedField(b,identity,ID,"namespace_kind",R8NativeSidecars.enumCode("ENUM_ID_NAMESPACE","EFFECT_DOMAIN"),unknown);constant(b,field(b,identity,ID,"byte_count"),domainText.length,unknown);
        Table text=slice(b,directory,field(b,identity,ID,"exact_ascii_bytes"),"BYTE",unknown);constant(b,text.used(),domainText.length,unknown);
        for(int i=0;i<domainText.length;i++)constant(b,loadByte(b,text.base(),i),domainText[i]&255,unknown);
        Table descriptors=table(b,directory,D,unknown);Reg index=b.literal(0);Label scan=b.label("fence-token-chain-scan"),next=b.label("fence-token-chain-next"),done=b.label("fence-token-chain-checked");
        b.mark(scan);b.branchZero(ult(b,index,descriptors.used()),done);Reg candidate=row(b,descriptors,index,unknown);
        b.branchZero(eq(b,field(b,candidate,D,"value_kind"),code(b,"TYPE_KIND_CODE","effect_token")),next);
        b.branchZero(eq(b,field(b,candidate,D,"owner_actor_id"),runtime.actor()),next);
        Reg state=field(b,candidate,D,"state");
        // An unresolved same-actor token cannot be used to prove the absence of another live chain.
        constant(b,eq(b,state,code(b,"ENUM_VALUE_STATE","UNKNOWN")),0,unknown);
        b.branchZero(eq(b,state,code(b,"ENUM_VALUE_STATE","LIVE")),next);
        Reg other=fixedPayload(b,directory,candidate,"EFFECT_TOKEN_PAYLOAD",unknown);
        b.branchZero(eq(b,field(b,other,T,"domain"),domain),next);equal(b,field(b,candidate,D,"descriptor_id"),token,unknown);
        b.mark(next);b.move(index,checkedAdd(b,index,b.literal(1),unknown));b.jump(scan);b.mark(done);
        return new Input(descriptor,domain,sequence,predecessor);
    }

    /** All failures are before the physical fence. The original remains live until the actual
     * token and immutable clock reservations have successfully been prepared. */
    Prepared begin(R8WordBuilder b,Input before,R8NativeAtomicLowering.Receipt event,Label unknown){
        Reg directory=directory(b,runtime.context(),unknown),nextSequence=checkedAdd(b,before.sequence(),b.literal(1),unknown);nonzero(b,event.eventId(),unknown);
        Table descriptors=table(b,directory,D,unknown),slices=table(b,directory,S,unknown);
        Reg original=valueDescriptor(b,directory,token,"effect_token",type,unknown),originalPayload=fixedPayload(b,directory,original,"EFFECT_TOKEN_PAYLOAD",unknown);
        equal(b,original,before.descriptor(),unknown);equal(b,field(b,originalPayload,T,"domain"),before.domain(),unknown);equal(b,field(b,originalPayload,T,"sequence"),before.sequence(),unknown);equal(b,field(b,originalPayload,T,"predecessor"),before.predecessor(),unknown);
        // The descriptor identity is freshly reserved from the monotone protected ledger.
        // Inserting it cannot shift the older input token's row.
        require(b,ult(b,token,successor),unknown);
        var backing=R8NativeArenaAllocator.prepareMetadataBacking(b,runtime,directory,b.literal(R8NativeSidecars.stride(T)),interval,unknown,unknown);
        Reg one=b.literal(1),bytes=b.literal(R8NativeSidecars.stride(T));
        var sliceRecord=new R8NativeMemoryTransaction.NewRecord(S,Map.of("slice_id",slice,"generation",sliceGeneration,"element_kind",code(b,"ENUM_SLICE_KIND","EFFECT_TOKEN_PAYLOAD"),
                "element_stride",bytes,"used_count",one,"capacity_count",one,"base",backing.address(),"backing_extent",bytes,
                "charge_id",backing.charge(),"state",code(b,"ENUM_ALLOC_STATE","LIVE")));
        var descriptorRecord=new R8NativeMemoryTransaction.NewRecord(D,Map.of("descriptor_id",successor,"value_kind",code(b,"TYPE_KIND_CODE","effect_token"),"type_registry_index",type,
                "state",code(b,"ENUM_VALUE_STATE","UNKNOWN"),"owner_actor_id",runtime.actor(),"scope_id",runtime.scope(),"payload_ref",slice,
                "charge_id",field(b,descriptors.descriptor(),"TableDescriptor","charge_id")));
        var si=R8NativeMemoryTransaction.prepareInsertion(b,slices,java.util.List.of("slice_id"),java.util.List.of(sliceRecord),unknown);
        var di=R8NativeMemoryTransaction.prepareInsertion(b,descriptors,java.util.List.of("descriptor_id"),java.util.List.of(descriptorRecord),unknown);
        Reg destination=di.singleAddress();atMost(b,checkedAdd(b,original,b.literal(R8NativeSidecars.stride(D)),unknown),destination,unknown);
        pointer(b,backing.address(),8,unknown);nonzero(b,backing.charge(),unknown);
        // Publication below is private and covered by the operation's existing atomic/directory gates.
        R8NativeArenaAllocator.commitMetadataBacking(b,backing);
        setField(b,backing.address(),T,"sequence",nextSequence);setField(b,backing.address(),T,"domain",before.domain());setField(b,backing.address(),T,"predecessor",event.eventId());
        R8NativeMemoryTransaction.applyInsertion(b,si);R8NativeMemoryTransaction.applyInsertion(b,di);
        setField(b,original,D,"state",code(b,"ENUM_VALUE_STATE","UNKNOWN"));physicalFence(b);
        return new Prepared(original,destination);
    }
    /** Only after the emitted physical fence and actual clock/event settlement. */
    static void commit(R8WordBuilder b,Prepared actual){
        setField(b,actual.original(),D,"state",code(b,"ENUM_VALUE_STATE","MOVED"));
        physicalFence(b);setField(b,actual.successor(),D,"state",code(b,"ENUM_VALUE_STATE","LIVE"));
    }
    private static AicException invalid(String reason){return new AicException("E_ENFORCEMENT_UNAVAILABLE",reason);}
}
