package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeActorResultTransport.Boundary;
import aic.R8NativeActorResultTransport.Escrow;
import aic.R8NativeManagedLowering.Environment;
import aic.R8NativeRawStorageCustody.Permission;
import aic.R8NativeStorageCustody.Scope;
import aic.R8NativeValueLowering.Slot;
import aic.R8TypedCore.Type;
import aic.R8TypedCore.TypeKind;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Objects;
import static aic.R8NativeGuardLowering.*;

/** Actual terminal result raw bits with independently admitted unsafe domains. */
final class R8NativeActorResultRaw {
    private R8NativeActorResultRaw(){}
    record Grant(Reg packet,Reg terminalEvent,Reg terminalClock,Reg joinEvent,Reg joinClock,Reg authority,Reg piece,Reg type,Reg bits,Reg addressSpace,Permission source,Permission recipient,Reg observation){}
    interface Authority {Grant raw(R8WordBuilder b,Environment source,Reg directory,Escrow escrow,Boundary join,Slot value,int index,Reg active,Label unavailable,Label unknown);}
    record Receipt(int piece,List<R8LegalIR.PathStep> path,Reg active,Reg bits,Reg sourceScope,Reg sourceLifetime,Reg targetScope,Reg targetLifetime,Reg profile,Reg addressSpace,
                   Reg sourceUnsafeScope,Reg sourceUnsafeAuthority,Reg targetUnsafeScope,Reg targetUnsafeAuthority,Reg sourceProof,Reg sourceProofGeneration,Reg sourceProofAuthority,Reg sourcePin,Reg sourcePinScope,Reg evidence){Receipt{path=List.copyOf(path);}}
    record Prepared(int index,Type type,Reg active,Grant grant,Receipt receipt){}
    private static Reg freeze(R8WordBuilder b,Reg value){Reg saved=b.fresh();b.move(saved,value);return saved;}
    private static Permission freeze(R8WordBuilder b,Permission p){return new Permission(freeze(b,p.actor()),freeze(b,p.generation()),freeze(b,p.scope()),freeze(b,p.lifetime()),freeze(b,p.profile()),freeze(b,p.unsafeScope()),freeze(b,p.scopeAuthority()),freeze(b,p.proof()),freeze(b,p.proofGeneration()),freeze(b,p.proofAuthority()),freeze(b,p.pinLease()),freeze(b,p.pinHolderScope()));}
    private static Grant freeze(R8WordBuilder b,Grant g){return new Grant(freeze(b,g.packet()),freeze(b,g.terminalEvent()),freeze(b,g.terminalClock()),freeze(b,g.joinEvent()),freeze(b,g.joinClock()),freeze(b,g.authority()),freeze(b,g.piece()),freeze(b,g.type()),freeze(b,g.bits()),freeze(b,g.addressSpace()),freeze(b,g.source()),freeze(b,g.recipient()),freeze(b,g.observation()));}
    private static void verify(R8WordBuilder b,Environment source,Reg directory,Escrow escrow,Boundary join,Type type,int index,Reg bits,Grant g,Label unavailable,Label unknown){
        if(type.kind()!=TypeKind.RAW_PTR)throw invalid("Exact actor terminal raw pointer leaf required");List<Reg> actual=List.of(g.packet(),g.terminalEvent(),g.terminalClock(),g.joinEvent(),g.joinClock(),g.authority(),g.piece(),g.type(),g.bits());List<Reg> expected=List.of(escrow.packet(),escrow.terminalEvent(),escrow.terminalClock(),join.event(),join.clock(),escrow.authority(),b.literal(index),source.index(b,type),bits);for(int i=0;i<actual.size();i++)equal(b,actual.get(i),expected.get(i),unknown);nonzero(b,g.observation(),unavailable);
        Reg target=lookup(b,table(b,directory,"OwnerScopeRecord",unknown),escrow.recipientScope(),unknown);Scope from=new Scope(escrow.child(),escrow.childGeneration(),escrow.sourceScope(),escrow.lifetime(),b.literal(R8NativeSidecars.enumCode("ENUM_SCOPE_KIND","HEAP_OWNER")),escrow.scopeIdentity());Scope to=new Scope(escrow.recipientActor(),escrow.recipientGeneration(),escrow.recipientScope(),escrow.recipientLifetime(),field(b,target,"OwnerScopeRecord","scope_kind"),field(b,target,"OwnerScopeRecord","scope_identity"));
        R8NativeRawStorageCustody.scope(b,directory,from,g.source(),unavailable,unknown);R8NativeRawStorageCustody.scope(b,directory,to,g.recipient(),unavailable,unknown);equal(b,g.source().profile(),g.recipient().profile(),unknown);R8NativeRawStorageCustody.sourceProof(b,directory,g.source(),bits,unknown,unknown);R8NativeRawStorageCustody.noProof(b,g.recipient(),unknown);
        Reg address=lookup(b,table(b,directory,"IdentityRecord",unknown),g.addressSpace(),unknown),kind=field(b,address,"IdentityRecord","namespace_kind");require(b,binary(b,"OR",eq(b,kind,b.literal(R8NativeSidecars.enumCode("ENUM_ID_NAMESPACE","PROFILE"))),eq(b,kind,b.literal(R8NativeSidecars.enumCode("ENUM_ID_NAMESPACE","BOUNDARY_CONTRACT")))),unknown);
        byte[] text=type.field("address_space").getBytes(StandardCharsets.US_ASCII);constant(b,field(b,address,"IdentityRecord","byte_count"),text.length,unknown);Table bytes=slice(b,directory,field(b,address,"IdentityRecord","exact_ascii_bytes"),"BYTE",unknown);constant(b,bytes.used(),text.length,unknown);for(int i=0;i<text.length;i++)constant(b,loadByte(b,bytes.base(),i),text[i]&255,unknown);
    }
    static Prepared stage(R8WordBuilder b,Environment source,Reg directory,Escrow escrow,Boundary join,Slot packet,int index,Authority authority,Label unavailable,Label unknown){
        var piece=packet.pieces().get(index);Type type=piece.type();if(type.kind()!=TypeKind.RAW_PTR||piece.bitWidth()!=64)throw invalid("Exact target-64 raw actor result required");Reg active=R8NativeSharedBoundary.activePath(b,source.graph(),packet,piece.path(),type);Reg bits=b.literal(0),sourceScope=b.literal(0),sourceLife=b.literal(0),targetScope=b.literal(0),targetLife=b.literal(0),profile=b.literal(0),address=b.literal(0),unsafe=b.literal(0),authoritySource=b.literal(0),unsafeTarget=b.literal(0),authorityTarget=b.literal(0),proof=b.literal(0),proofGeneration=b.literal(0),proofAuthority=b.literal(0),pin=b.literal(0),pinScope=b.literal(0),receipt=b.literal(0);Label inactive=b.label("actor-result-raw-inactive");b.branchZero(active,inactive);
        if(authority==null)throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual terminal unsafe-domain raw transport unavailable");Grant g=freeze(b,Objects.requireNonNull(authority.raw(b,source,directory,escrow,join,packet,index,active,unavailable,unknown)));verify(b,source,directory,escrow,join,type,index,packet.registers().get(index),g,unavailable,unknown);
        List<Reg> saved=List.of(bits,sourceScope,sourceLife,targetScope,targetLife,profile,address,unsafe,authoritySource,unsafeTarget,authorityTarget,proof,proofGeneration,proofAuthority,pin,pinScope,receipt),observed=List.of(g.bits(),g.source().scope(),g.source().lifetime(),g.recipient().scope(),g.recipient().lifetime(),g.source().profile(),g.addressSpace(),g.source().unsafeScope(),g.source().scopeAuthority(),g.recipient().unsafeScope(),g.recipient().scopeAuthority(),g.source().proof(),g.source().proofGeneration(),g.source().proofAuthority(),g.source().pinLease(),g.source().pinHolderScope(),g.observation());for(int i=0;i<saved.size();i++)b.move(saved.get(i),observed.get(i));b.mark(inactive);
        return new Prepared(index,type,active,g,new Receipt(index,piece.path(),active,bits,sourceScope,sourceLife,targetScope,targetLife,profile,address,unsafe,authoritySource,unsafeTarget,authorityTarget,proof,proofGeneration,proofAuthority,pin,pinScope,receipt));
    }
    static void reobserve(R8WordBuilder b,Environment source,Reg directory,Escrow escrow,Boundary join,Slot packet,Prepared prepared,Label unknown){
        Reg active=R8NativeSharedBoundary.activePath(b,source.graph(),packet,prepared.receipt().path(),prepared.type());equal(b,active,prepared.active(),unknown);Label inactive=b.label("actor-result-raw-reobserve-inactive");b.branchZero(active,inactive);equal(b,packet.registers().get(prepared.index()),prepared.receipt().bits(),unknown);verify(b,source,directory,escrow,join,prepared.type(),prepared.index(),prepared.receipt().bits(),prepared.grant(),unknown,unknown);b.mark(inactive);
    }
}
