package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeActorLowering.IdentityCurrent;
import aic.R8NativeManagedLowering.Environment;
import aic.R8NativeManagedLowering.ValueShape;
import aic.R8NativeSsaCarrier.*;
import aic.R8TypedCore.Node;
import aic.R8TypedCore.Type;
import aic.R8TypedCore.TypeKind;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Set;
import static aic.R8NativeGuardLowering.*;

/** Same-scope SSA custody of the installed ROOT, CONSOLE, FILE and effect-token payloads.
 * The reserved issuer scope, LIVE descriptor and exact current admitted semantic
 * occurrence are all observed. No descriptor or payload is generated here. */
final class R8InstalledSsaCarrierAuthority implements R8NativeSsaCarrier.Authority {
    private static final String DESCRIPTOR="DescriptorHeader",IDENTITY="IdentityRecord",OWNER="OwnerScopeRecord",CAPABILITY="CapabilityPayload",TOKEN="EffectTokenPayload";
    private final R8NativeActorLowering actors;
    private final R8LegalIR.Operation operation;
    R8InstalledSsaCarrierAuthority(R8NativeActorLowering actors,R8LegalIR.Operation operation){this.actors=actors;this.operation=operation;}
    static String issuerPrefix(String role){return "linux-protected-carrier/"+role+"/";}
    @Override public boolean supportsCarrier(Type type){
        return type.kind()==TypeKind.EFFECT_TOKEN||type.kind()==TypeKind.CAPABILITY_HANDLE&&Set.of("ROOT","CONSOLE","FILE").contains(type.field("kind_id"));
    }
    private Grant admission(R8WordBuilder b,Environment env,Node source,ValueShape value,boolean moving,IdentityCurrent current,Label unknown){
        if(source!=operation.node()||!supportsCarrier(value.type()))throw invalid("Actual installed SSA carrier operation differs");
        var actual=actors.activeAdmission(b,env.context(),operation,unknown);
        equal(b,actual.slot().actorId(),current.actorId(),unknown);equal(b,actual.slot().actorGeneration(),current.actorGeneration(),unknown);
        equal(b,actual.slot().eventSequence(),current.occurrenceSequence(),unknown);equal(b,actual.ordinal(),current.admissionOrdinal(),unknown);
        return new Grant(current.runtimeInstance(),current.runLedgerIdentity(),current.ledgerGeneration(),current.authority(),current.actorId(),current.actorGeneration(),
                current.actorScope(),current.frameSlot(),actual.slot().semanticSite(),current.occurrenceSequence(),actual.ordinal(),env.index(b,value.type()),value.single(),
                b.literal(moving?1:0),current.frameSlot(),actual.ordinal());
    }
    private record Selected(Reg descriptor,Reg payloadId,Reg payload,Reg state){}
    private Selected current(R8WordBuilder b,Environment env,Reg directory,ValueShape value,IdentityCurrent actual,String kind,Label denied,Label unknown){
        nonzero(b,value.single(),denied);
        Reg descriptor=lookup(b,table(b,directory,DESCRIPTOR,unknown),value.single(),denied),state=field(b,descriptor,DESCRIPTOR,"state");
        constant(b,eq(b,state,b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","UNKNOWN"))),0,unknown);constant(b,state,R8NativeSidecars.enumCode("ENUM_VALUE_STATE","LIVE"),denied);
        expectedField(b,descriptor,DESCRIPTOR,"value_kind",R8NativeSidecars.enumCode("TYPE_KIND_CODE",value.type().kind().wire()),unknown);
        equal(b,field(b,descriptor,DESCRIPTOR,"type_registry_index"),env.index(b,value.type()),unknown);
        equal(b,field(b,descriptor,DESCRIPTOR,"owner_actor_id"),actual.actorId(),denied);equal(b,field(b,descriptor,DESCRIPTOR,"scope_id"),actual.actorScope(),denied);
        Reg owner=lookup(b,table(b,directory,OWNER,unknown),actual.actorScope(),unknown);equal(b,field(b,owner,OWNER,"actor_id"),actual.actorId(),denied);
        nonzero(b,field(b,owner,OWNER,"lifetime_id"),unknown);
        return new Selected(descriptor,field(b,descriptor,DESCRIPTOR,"payload_ref"),fixedPayload(b,directory,descriptor,kind,unknown),field(b,descriptor,DESCRIPTOR,"state"));
    }
    @Override public CapabilityGrant capability(R8WordBuilder b,Environment env,Reg directory,Node source,ValueShape value,boolean moving,IdentityCurrent current,Label unavailable,Label denied,Label unknown){
        Grant grant=admission(b,env,source,value,moving,current,unknown);var selected=current(b,env,directory,value,current,"CAPABILITY_PAYLOAD",denied,unknown);
        String kind=value.type().field("kind_id");boolean entryCapability=Set.of("ROOT","CONSOLE").contains(kind);Reg proof=identity(b,directory,"SCOPE",issuerPrefix(kind.equals("ROOT")?"entry-root":kind.equals("CONSOLE")?"entry-console":"service-file"),selected.payloadId(),unavailable,unknown);
        Reg payload=selected.payload(),handle=field(b,payload,CAPABILITY,"handle"),generation=field(b,payload,CAPABILITY,"generation"),owner=field(b,payload,CAPABILITY,"owner_actor"),scope=field(b,payload,CAPABILITY,"scope"),life=field(b,payload,CAPABILITY,"lifetime");
        equal(b,owner,current.actorId(),denied);for(Reg r:List.of(handle,generation,scope,life))nonzero(b,r,unknown);
        Reg scopeProof=proof,lifetimeProof=proof;
        if(entryCapability){
            Reg rootScope=lookup(b,table(b,directory,IDENTITY,unknown),scope,unknown);expectedField(b,rootScope,IDENTITY,"namespace_kind",R8NativeSidecars.enumCode("ENUM_ID_NAMESPACE","SCOPE"),unknown);scopeProof=field(b,rootScope,IDENTITY,"identity_index");
            lifetimeProof=threadLifetime(b,directory,current.actorId(),life,denied,unknown);
        }
        unique(b,directory,selected.descriptor(),current.actorId(),"capability_handle","CAPABILITY_PAYLOAD",CAPABILITY,"handle",handle,generation,denied,unknown);
        Reg kindId=identity(b,directory,"CAPABILITY",kind,null,unavailable,unknown),rightsId=identity(b,directory,"CAPABILITY",value.type().field("rights_class"),null,unavailable,unknown);
        Reg live=eq(b,selected.state(),b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","LIVE")));
        return new CapabilityGrant(grant,handle,generation,owner,scope,life,kindId,rightsId,value.single(),b.literal(1),live,proof,scopeProof,lifetimeProof,grant.permission());
    }
    @Override public TokenGrant token(R8WordBuilder b,Environment env,Reg directory,Node source,ValueShape value,boolean moving,IdentityCurrent current,Label unavailable,Label denied,Label unknown){
        Grant grant=admission(b,env,source,value,moving,current,unknown);var selected=current(b,env,directory,value,current,"EFFECT_TOKEN_PAYLOAD",denied,unknown);
        Reg payload=selected.payload(),domain=field(b,payload,TOKEN,"domain"),sequence=field(b,payload,TOKEN,"sequence"),predecessor=field(b,payload,TOKEN,"predecessor");
        equal(b,eq(b,sequence,b.literal(0)),eq(b,predecessor,b.literal(0)),unknown);
        Reg expectedDomain=identity(b,directory,"EFFECT_DOMAIN",value.type().field("effect_domain"),null,unavailable,unknown);equal(b,domain,expectedDomain,unknown);
        Reg proof=b.fresh("actual-token-issuer-scope");Label successor=b.label("installed-token-issued-successor"),done=b.label("installed-token-issuer-known");b.branchZero(eq(b,sequence,b.literal(0)),successor);
        b.move(proof,identity(b,directory,"SCOPE",issuerPrefix("entry-token"),selected.payloadId(),unavailable,unknown));b.jump(done);b.mark(successor);
        b.move(proof,identity(b,directory,"SCOPE",issuerPrefix("service-token"),selected.payloadId(),unavailable,unknown));nonzero(b,predecessor,unknown);b.mark(done);
        unique(b,directory,selected.descriptor(),current.actorId(),"effect_token","EFFECT_TOKEN_PAYLOAD",TOKEN,"domain",domain,null,denied,unknown);
        return new TokenGrant(grant,domain,sequence,predecessor,value.single(),eq(b,selected.state(),b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","LIVE"))),domain,proof);
    }
    /** Exact still-live unique owner, or the single live head of the same actor/domain chain. */
    private static void unique(R8WordBuilder b,Reg directory,Reg selected,Reg actor,String type,String sliceKind,String geometry,String identity,Reg id,Reg generation,Label denied,Label unknown){
        Table descriptors=table(b,directory,DESCRIPTOR,unknown);Reg cursor=b.fresh("ssa-custody-scan");b.literal(cursor,0);
        Reg kind=b.literal(R8NativeSidecars.enumCode("TYPE_KIND_CODE",type)),live=b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","LIVE")),held=b.literal(R8NativeSidecars.enumCode("ENUM_VALUE_STATE","UNKNOWN"));
        Label loop=b.label("scan-live-protected-chain"),next=b.label("next-protected-chain-entry"),done=b.label("unique-protected-chain");
        b.mark(loop);b.branchZero(ult(b,cursor,descriptors.used()),done);Reg row=row(b,descriptors,cursor,unknown);
        b.branchZero(eq(b,field(b,row,DESCRIPTOR,"owner_actor_id"),actor),next);b.branchZero(eq(b,field(b,row,DESCRIPTOR,"value_kind"),kind),next);
        Reg state=field(b,row,DESCRIPTOR,"state");constant(b,eq(b,state,held),0,unknown);b.branchZero(eq(b,state,live),next);
        Reg payload=fixedPayload(b,directory,row,sliceKind,unknown);b.branchZero(eq(b,field(b,payload,geometry,identity),id),next);
        if(generation!=null)b.branchZero(eq(b,field(b,payload,geometry,"generation"),generation),next);equal(b,row,selected,denied);
        b.mark(next);b.move(cursor,checkedAdd(b,cursor,b.literal(1),unknown));b.jump(loop);b.mark(done);
    }
    private static Reg threadLifetime(R8WordBuilder b,Reg directory,Reg actor,Reg lifetime,Label denied,Label unknown){
        Table owners=table(b,directory,OWNER,unknown);Reg cursor=b.fresh(),result=b.fresh("actual-root-thread-lifetime");b.literal(cursor,0);b.literal(result,0);
        Label loop=b.label("scan-root-lifetime"),next=b.label("next-root-lifetime"),done=b.label("root-lifetime-known");b.mark(loop);b.branchZero(ult(b,cursor,owners.used()),done);
        Reg owner=row(b,owners,cursor,unknown);b.branchZero(eq(b,field(b,owner,OWNER,"actor_id"),actor),next);
        b.branchZero(eq(b,field(b,owner,OWNER,"scope_kind"),b.literal(R8NativeSidecars.enumCode("ENUM_SCOPE_KIND","THREAD"))),next);
        b.branchZero(eq(b,field(b,owner,OWNER,"lifetime_id"),lifetime),next);constant(b,result,0,unknown);b.move(result,field(b,owner,OWNER,"owner_scope_id"));
        b.mark(next);b.move(cursor,checkedAdd(b,cursor,b.literal(1),unknown));b.jump(loop);b.mark(done);nonzero(b,result,denied);return result;
    }
    /** Find the exact independently registered namespace/ASCII identity, including
     * an optional fixed-width hexadecimal payload identity. No arbitrary numeric
     * source value is accepted as a registry receipt. */
    static Reg identity(R8WordBuilder b,Reg directory,String namespace,String text,Reg payload,Label unavailable,Label unknown){
        byte[] prefix=text.getBytes(StandardCharsets.US_ASCII);if(!text.equals(new String(prefix,StandardCharsets.US_ASCII)))throw invalid("Actual protected carrier registry identity is not ASCII");
        int length=prefix.length+(payload==null?0:16);Table identities=table(b,directory,IDENTITY,unknown);Reg cursor=b.fresh(),result=b.fresh("actual-protected-carrier-registry-identity");b.literal(cursor,0);b.literal(result,0);
        Label loop=b.label("scan-exact-carrier-registry"),next=b.label("next-carrier-registry-entry"),done=b.label("actual-carrier-registry-resolved");
        b.mark(loop);b.branchZero(ult(b,cursor,identities.used()),done);Reg entry=row(b,identities,cursor,unknown);
        b.branchZero(eq(b,field(b,entry,IDENTITY,"namespace_kind"),b.literal(R8NativeSidecars.enumCode("ENUM_ID_NAMESPACE",namespace))),next);
        for(String parent:List.of("module_index","function_index","block_index","nominal_parent_scope_index"))b.branchZero(eq(b,field(b,entry,IDENTITY,parent),b.literal(0)),next);
        b.branchZero(eq(b,field(b,entry,IDENTITY,"byte_count"),b.literal(length)),next);Table bytes=slice(b,directory,field(b,entry,IDENTITY,"exact_ascii_bytes"),"BYTE",unknown);constant(b,bytes.used(),length,unknown);
        for(int i=0;i<prefix.length;i++)b.branchZero(eq(b,loadByte(b,bytes.base(),i),b.literal(prefix[i]&255)),next);
        if(payload!=null){
            for(int i=0;i<16;i++){
                Reg nibble=and(b,binary(b,"LSHR",payload,b.literal(4L*(15-i))),b.literal(15));
                Reg hex=b.fresh();Label letter=b.label("hex-alpha"),matched=b.label("hex-digit-ready");b.branchZero(ult(b,nibble,b.literal(10)),letter);b.move(hex,add(b,nibble,b.literal('0')));b.jump(matched);b.mark(letter);b.move(hex,add(b,nibble,b.literal('a'-10)));b.mark(matched);
                b.branchZero(eq(b,loadByte(b,bytes.base(),prefix.length+i),hex),next);
            }
        }
        constant(b,result,0,unknown);b.move(result,field(b,entry,IDENTITY,"identity_index"));b.mark(next);b.move(cursor,checkedAdd(b,cursor,b.literal(1),unknown));b.jump(loop);b.mark(done);nonzero(b,result,unavailable);return result;
    }
    @Override public FunctionGrant function(R8WordBuilder b,Environment env,Reg directory,Node source,ValueShape value,boolean moving,IdentityCurrent current,Label unavailable,Label denied,Label unknown){throw invalid("Function reference authority outside installed same-scope service carriers");}
    @Override public RawGrant raw(R8WordBuilder b,Environment env,Reg directory,Node source,ValueShape value,boolean moving,IdentityCurrent current,Label unavailable,Label denied,Label unknown){throw invalid("Raw authority outside installed same-scope service carriers");}
    @Override public ActorGrant actor(R8WordBuilder b,Environment env,Reg directory,Node source,ValueShape value,boolean moving,IdentityCurrent current,Label unavailable,Label denied,Label unknown){throw invalid("Actor authority outside installed same-scope service carriers");}
    @Override public ReferenceGrant reference(R8WordBuilder b,Environment env,Reg directory,Node source,ValueShape value,boolean moving,IdentityCurrent current,Label unavailable,Label denied,Label unknown){throw invalid("Reference authority outside installed same-scope service carriers");}
}
