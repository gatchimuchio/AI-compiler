package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeManagedLowering.Environment;
import aic.R8NativeManagedLowering.ImmutableView;
import aic.R8NativeManagedLowering.Piece;
import aic.R8NativeManagedLowering.ValueShape;
import aic.R8NativeValueLowering.Slot;
import aic.R8NativeSsaCarrier.ActorGeometry;
import aic.R8TypedCore.Type;
import aic.R8TypedCore.TypeKind;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import static aic.R8NativeGuardLowering.*;

/** Product verification and typed projection of an actual registered actor/runtime diagnosis. */
final class R8NativeActorFailureDiagnostic {
    private R8NativeActorFailureDiagnostic(){}
    static final long BYTES=224,MAGIC=0x3147414944434941L,VERSION=1;
    private static final long ESCAPED_BYTES=192,ESCAPED_MAGIC=0x0031435345434941L;
    private static final long INSTANCE=16,PACKET=24,ENTRY=32,ACTOR=40,GENERATION=48,KIND=56,COMPLETION=64,CLOSURE=72,
            OBSERVATION=80,TAG=88,CATEGORY=96,NATIVE_PRESENT=104,NATIVE_SLICE=112,NATIVE_LENGTH=120,NATIVE_GENERATION=128,NATIVE_CHARGE=136,
            NATIVE_EVIDENCE=144,SERVICE=152,CODE=184,EXCEPTION_REGISTRATION=216;

    /** The actual immutable protected record is issued from the observed diagnostic, independently from the requested result. */
    record Registration(String serviceId,String code,String variant,Reg identity,Reg generation,Reg charge){
        Registration(Reg identity,Reg generation,Reg charge){this(null,null,null,identity,generation,charge);}
        Registration{Objects.requireNonNull(identity);Objects.requireNonNull(generation);Objects.requireNonNull(charge);}
    }
    record Text(Reg descriptor,Reg length,Reg allocation,Reg generation,Reg scope,Reg lifetime,Reg recipientActor,Reg recipientGeneration,
                Reg recipientScope,Reg recipientLifetime,Reg diagnostic,Reg observation){}
    record Material(Registration actual,Text code,Text nativeCode,Escaped escaped){
        Material(Registration actual,Text code,Text nativeCode){this(actual,code,nativeCode,null);}
        Material{Objects.requireNonNull(actual);}
    }
    /** Exact current retained leaf of a separately registered escaping exception packet. */
    record EscapedLeaf(int piece,List<R8LegalIR.PathStep> path,Reg value,Reg type,Reg registration,Reg custody,Reg transfer,
                       Reg observation,Reg backingScope,Reg backingLifetime,
                       R8NativeActorResultTransport.FunctionGrant function,R8NativePrivateCarrierTransfer.RegistryRow capability,
                       R8NativeActorResultCarrier.ActorRow actor,R8NativeRawStorageCustody.Permission raw,Reg addressSpace){EscapedLeaf{path=List.copyOf(path);}}
    /** Actual independently preserved escaping typed exception, never used as ServiceError text. */
    record Escaped(R8NativeHelperPlans.FunctionEntry function,R8NativeHelperPlans.PacketChoice choice,
                   Reg completion,Reg frameClosure,Reg origin,Reg supervisorActor,Reg supervisorGeneration,Reg supervisorScope,
                   Reg supervisorIdentity,Reg supervisorLifetime,Reg custody,Reg registration,Reg registrationGeneration,
                   Reg registrationCharge,Reg transferObservation,R8NativeActorResultTransport.Backing backing,List<EscapedLeaf> leaves){
        Escaped{leaves=List.copyOf(leaves);}
    }
    record Observed(Registration actual,Reg identity,Reg generation,Reg charge,Reg row,Reg present,Reg nativePresent,Reg nativeLength,Reg nativeAddress,Reg exceptionRegistration,Reg tag,Reg category,List<Reg> words){
        Observed{words=List.copyOf(words);}
    }
    record Projection(Material material,Observed observed,Slot value){}

    private static long hashWord(String name,int index){return ByteBuffer.wrap(HexFormat.of().parseHex(Archive.sha256(name.getBytes(StandardCharsets.UTF_8)))).order(ByteOrder.LITTLE_ENDIAN).getLong(index*8);}
    private static Map<String,Integer> categories(){
        Map<String,Integer> result=new LinkedHashMap<>();
        for(var row:R8Product.current().linesAsset("DP07_ResultTypeRegistry.jsonl"))if("FailureCategory".equals(row.get("id")))for(Object item:Json.array(Json.object(row.get("definition_template")).get("alternatives"))){
            var alternative=Json.object(item);if(result.put(Json.text(alternative.get("id")),Integer.parseInt(Json.text(alternative.get("tag_value"))))!=null)throw invalid("Duplicate exact registered failure category");
        }
        if(result.isEmpty())throw invalid("Registered actor diagnostic category absent");return Map.copyOf(result);
    }
    private static Reg hashMatches(R8WordBuilder b,Reg row,long offset,String text){
        Reg result=b.literal(1);for(int i=0;i<4;i++)result=and(b,result,eq(b,word(b,row,offset+i*8),b.literal(hashWord(text,i))));return result;
    }
    private static void registered(R8WordBuilder b,Reg row,Registration actual,Reg category,Label unknown){
        var codes=R8Product.current().linesAsset("DP10_FinalServiceErrorRegistry.jsonl");Map<String,Integer> categories=categories();Map<String,Integer> services=new LinkedHashMap<>();
        for(var entry:codes)for(Object value:Json.array(entry.get("permitted_service_ids")))services.computeIfAbsent(Json.text(value),key->services.size());
        if(services.isEmpty()||services.size()>64)throw invalid("Exact selected service registry exceeds diagnostic bitset");
        Reg serviceMask=b.literal(0);
        for(var service:services.entrySet()){
            Label next=b.label("actor-diagnostic-service-next");b.branchZero(hashMatches(b,row,SERVICE,service.getKey()),next);constant(b,serviceMask,0,unknown);b.literal(serviceMask,1L<<service.getValue());b.mark(next);
        }
        nonzero(b,serviceMask,unknown);if(actual.serviceId()!=null)nonzero(b,hashMatches(b,row,SERVICE,actual.serviceId()),unknown);
        Reg codeMatches=b.literal(0);
        for(var entry:codes){
            String code=Json.text(entry.get("code"));Label next=b.label("actor-diagnostic-code-next");b.branchZero(hashMatches(b,row,CODE,code),next);constant(b,codeMatches,0,unknown);b.literal(codeMatches,1);
            long allowed=0;for(Object value:Json.array(entry.get("permitted_service_ids")))allowed|=1L<<services.get(Json.text(value));
            nonzero(b,and(b,serviceMask,b.literal(allowed)),unknown);Integer tag=categories.get(Json.text(entry.get("category")));if(tag==null)throw invalid("Diagnostic code category absent");constant(b,category,tag,unknown);b.mark(next);
        }
        constant(b,codeMatches,1,unknown);if(actual.code()!=null)nonzero(b,hashMatches(b,row,CODE,actual.code()),unknown);
    }
    private static Reg word(R8WordBuilder b,Reg row,long offset){return b.loadWord(row,offset);}
    private static Reg or(R8WordBuilder b,Reg a,Reg c){return b.binary("OR",a,c);}
    static Reg failure(R8WordBuilder b,Reg kind){
        Reg result=b.literal(0);for(String name:List.of("FAILED","TRAPPED","TIMEOUT","LIMIT"))result=or(b,result,eq(b,kind,b.literal(R8NativeSsaCarrier.ActorGeometry.code("TERMINAL",name))));return result;
    }
    private static Reg backing(R8WordBuilder b,Reg directory,Reg id,Reg generation,Reg charge,Reg bytes,Label unknown){
        Table actual=slice(b,directory,id,"BYTE",unknown);equal(b,actual.used(),bytes,unknown);equal(b,actual.capacity(),bytes,unknown);equal(b,actual.extent(),bytes,unknown);equal(b,field(b,actual.descriptor(),"SliceDescriptor","generation"),generation,unknown);equal(b,field(b,actual.descriptor(),"SliceDescriptor","charge_id"),charge,unknown);nonzero(b,charge,unknown);R8NativePrivateCarrierTransfer.metadataDisjoint(b,directory,actual.base(),bytes,unknown);
        for(String kind:List.of("SliceDescriptor","AllocationHeader")){Table inventory=table(b,directory,kind,unknown);Reg i=b.literal(0);Label scan=b.label("actor-diagnostic-backing-scan"),next=b.label("actor-diagnostic-backing-next"),done=b.label("actor-diagnostic-backing-ready");b.mark(scan);b.branchZero(ult(b,i,inventory.used()),done);Reg item=row(b,inventory,i,unknown);boolean descriptor=kind.equals("SliceDescriptor");if(descriptor)b.branchZero(not(b,eq(b,field(b,item,kind,"slice_id"),id)),next);b.branchZero(not(b,eq(b,field(b,item,kind,"state"),b.literal(R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","RETIRED")))),next);Reg base=field(b,item,kind,descriptor?"base":"physical_base"),extent=field(b,item,kind,descriptor?"backing_extent":"size_bytes");Label empty=b.label("actor-diagnostic-empty-backing");b.branchZero(extent,empty);constant(b,and(b,ult(b,actual.base(),checkedAdd(b,base,extent,unknown)),ult(b,base,checkedAdd(b,actual.base(),bytes,unknown))),0,unknown);b.mark(empty);b.mark(next);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);}
        return actual.base();
    }
    static Observed observe(R8WordBuilder b,Reg directory,Registration actual,Reg instance,Reg packet,Reg entryPlan,Reg child,Reg childGeneration,Reg kind,Label unknown){
        Objects.requireNonNull(actual);
        Reg identity=b.fresh(),generation=b.fresh(),charge=b.fresh();b.move(identity,actual.identity());b.move(generation,actual.generation());b.move(charge,actual.charge());
        Reg row=b.literal(0),present=b.literal(0),nativePresent=b.literal(0),length=b.literal(0),address=b.literal(0),exception=b.literal(0),tag=b.literal(0),category=b.literal(0);
        List<Reg> words=new ArrayList<>();for(long offset=0;offset<BYTES;offset+=8)words.add(b.literal(0));
        Label absent=b.label("actor-diagnostic-registration-absent"),ready=b.label("actor-diagnostic-registration-ready");
        b.branchZero(identity,absent);b.literal(present,1);b.move(row,backing(b,directory,identity,generation,charge,b.literal(BYTES),unknown));constant(b,word(b,row,0),MAGIC,unknown);constant(b,word(b,row,8),VERSION,unknown);
        List<Reg> expected=List.of(instance,packet,entryPlan,child,childGeneration,kind);for(int i=0;i<expected.size();i++)equal(b,word(b,row,INSTANCE+i*8),expected.get(i),unknown);
        for(long off:List.of(COMPLETION,CLOSURE,OBSERVATION))nonzero(b,word(b,row,off),unknown);
        b.move(tag,word(b,row,TAG));b.move(category,word(b,row,CATEGORY));b.move(exception,word(b,row,EXCEPTION_REGISTRATION));
        Reg failed=eq(b,kind,b.literal(R8NativeSsaCarrier.ActorGeometry.code("TERMINAL","FAILED")));
        require(b,or(b,and(b,failed,eq(b,tag,b.literal(1))),and(b,failure(b,kind),eq(b,tag,b.literal(3)))),unknown);
        if(actual.variant()!=null)constant(b,tag,switch(actual.variant()){case "RETURN_ERROR"->1;case "FAILED"->3;default->throw invalid("Exact actor failure result alternative required");},unknown);
        registered(b,row,actual,category,unknown);
        b.move(nativePresent,word(b,row,NATIVE_PRESENT));b.move(length,word(b,row,NATIVE_LENGTH));atMost(b,nativePresent,b.literal(1),unknown);Label noNative=b.label("actor-diagnostic-native-absent"),empty=b.label("actor-diagnostic-native-empty"),done=b.label("actor-diagnostic-native-ready");b.branchZero(nativePresent,noNative);nonzero(b,word(b,row,NATIVE_EVIDENCE),unknown);b.branchZero(length,empty);
        Reg nativeBase=backing(b,directory,word(b,row,NATIVE_SLICE),word(b,row,NATIVE_GENERATION),word(b,row,NATIVE_CHARGE),length,unknown);b.move(address,nativeBase);R8NativeManagedLowering.validateUtf8(b,new ImmutableView(address,length,b.literal(0),null),unknown);b.jump(done);
        b.mark(noNative);constant(b,length,0,unknown);constant(b,word(b,row,NATIVE_EVIDENCE),0,unknown);b.mark(empty);for(long off:List.of(NATIVE_SLICE,NATIVE_GENERATION,NATIVE_CHARGE))constant(b,word(b,row,off),0,unknown);b.mark(done);
        for(int i=0;i<words.size();i++)b.move(words.get(i),word(b,row,(long)i*8));
        b.jump(ready);b.mark(absent);for(Reg value:List.of(generation,charge))constant(b,value,0,unknown);b.mark(ready);
        return new Observed(actual,identity,generation,charge,row,present,nativePresent,length,address,exception,tag,category,words);
    }

    static void same(R8WordBuilder b,Observed staged,Observed actual,Label unknown){
        if((staged==null)!=(actual==null))throw invalid("Actual terminal diagnostic presence differs");
        if(staged==null)return;
        if(!Objects.equals(staged.actual().serviceId(),actual.actual().serviceId())||!Objects.equals(staged.actual().code(),actual.actual().code())||!Objects.equals(staged.actual().variant(),actual.actual().variant())||staged.words().size()!=actual.words().size())throw invalid("Actual selected terminal diagnostic differs");
        equal(b,staged.present(),actual.present(),unknown);equal(b,staged.identity(),actual.identity(),unknown);equal(b,staged.generation(),actual.generation(),unknown);equal(b,staged.charge(),actual.charge(),unknown);
        for(int i=0;i<staged.words().size();i++)equal(b,staged.words().get(i),actual.words().get(i),unknown);
    }
    static Observed boundary(R8WordBuilder b,Environment source,Reg directory,R8NativeActorResultTransport.Boundary join,R8NativeActorResultTransport.Escrow escrow,Material material,boolean visible,Label unknown){
        if(material==null){
            constant(b,join.diagnosticRegistration(b),0,unknown);
            if(visible)constant(b,failure(b,join.terminalKind(b)),0,unknown);
            return null;
        }
        equal(b,material.actual().identity(),join.diagnosticRegistration(b),unknown);
        Observed observed=observe(b,directory,material.actual(),escrow.instance(),join.packet(),join.entryPlan(b),join.child(b),join.childGeneration(b),join.terminalKind(b),unknown);
        if(visible)equal(b,observed.present(),failure(b,join.terminalKind(b)),unknown);
        Escaped escaped=material.escaped();Reg retained=b.literal(0);
        if(escaped!=null){
            Label absent=b.label("actor-diagnostic-no-escaped-custody");b.branchZero(escaped.registration(),absent);nonzero(b,observed.present(),unknown);constant(b,join.functionIndex(b),escaped.function().functionIndex(),unknown);
            b.move(retained,escaped(b,source,directory,escaped.function(),join.packet(),join.child(b),join.childScope(b),escrow.sourceScope(),escrow.instance(),word(b,observed.row(),COMPLETION),word(b,observed.row(),CLOSURE),escaped,unknown));b.mark(absent);
        }
        equal(b,observed.exceptionRegistration(),retained,unknown);
        return observed;
    }

    static void producer(R8WordBuilder b,Observed observed,Reg completion,Reg closure,Reg escapedRegistration,Label unknown){
        Label absent=b.label("actor-diagnostic-no-producer-registration");b.branchZero(observed.present(),absent);
        equal(b,word(b,observed.row(),COMPLETION),completion,unknown);equal(b,word(b,observed.row(),CLOSURE),closure,unknown);b.mark(absent);equal(b,observed.exceptionRegistration(),escapedRegistration,unknown);
    }

    private static boolean escapedProtected(Type type){
        return Set.of(TypeKind.REFERENCE,TypeKind.DYNAMIC_ARRAY,TypeKind.TASK,TypeKind.THREAD,TypeKind.CAPABILITY_HANDLE,TypeKind.EFFECT_TOKEN,TypeKind.BYTES,TypeKind.STRING,TypeKind.FUNCTION_REF,TypeKind.RAW_PTR).contains(type.kind());
    }
    private static void identity(R8WordBuilder b,Reg directory,Reg id,Set<String> namespaces,String exact,Label unknown){
        Reg row=lookup(b,table(b,directory,"IdentityRecord",unknown),id,unknown),kind=field(b,row,"IdentityRecord","namespace_kind"),admitted=b.literal(0);
        for(String name:namespaces)admitted=or(b,admitted,eq(b,kind,b.literal(R8NativeSidecars.enumCode("ENUM_ID_NAMESPACE",name))));nonzero(b,admitted,unknown);
        byte[] text=exact.getBytes(StandardCharsets.US_ASCII);constant(b,field(b,row,"IdentityRecord","byte_count"),text.length,unknown);Table bytes=slice(b,directory,field(b,row,"IdentityRecord","exact_ascii_bytes"),"BYTE",unknown);constant(b,bytes.used(),text.length,unknown);for(int i=0;i<text.length;i++)constant(b,loadByte(b,bytes.base(),i),Byte.toUnsignedInt(text[i]),unknown);
    }
    private static void retainedCapability(R8WordBuilder b,Environment env,Reg directory,Type selected,Reg id,Escaped actual,EscapedLeaf held,Label unknown){
        Reg descriptor=valueDescriptor(b,directory,id,selected.kind().wire(),env.index(b,selected),unknown),payload=fixedPayload(b,directory,descriptor,"CAPABILITY_PAYLOAD",unknown);
        equal(b,field(b,descriptor,"DescriptorHeader","owner_actor_id"),actual.supervisorActor(),unknown);equal(b,field(b,descriptor,"DescriptorHeader","scope_id"),actual.supervisorScope(),unknown);equal(b,field(b,payload,"CapabilityPayload","owner_actor"),actual.supervisorActor(),unknown);
        var row=Objects.requireNonNull(held.capability(),"Actual retained capability registry required");if(row.layout().type()!=TypeKind.CAPABILITY_HANDLE)throw invalid("Exact retained capability registry layout required");
        nonzero(b,row.generation(),unknown);nonzero(b,row.monitorEvidence(),unknown);nonzero(b,row.selectedAuthority(),unknown);equal(b,row.evidence(),held.observation(),unknown);
        R8NativePrivateCarrierTransfer.registryExtent(b,directory,row.base(),row.extent(),row.row(),row.layout().bytes(),row.charge(),unknown);
        for(var expected:List.of(Map.entry("descriptor",id),Map.entry("holder_actor",actual.supervisorActor()),Map.entry("holder_scope",actual.supervisorScope()),Map.entry("owner_actor",actual.supervisorActor()),Map.entry("owner_scope",actual.supervisorScope()),Map.entry("handle",field(b,payload,"CapabilityPayload","handle")),Map.entry("generation",field(b,payload,"CapabilityPayload","generation")),Map.entry("resource_scope",field(b,payload,"CapabilityPayload","scope")),Map.entry("lifetime",field(b,payload,"CapabilityPayload","lifetime")),Map.entry("owning",b.literal(1)),Map.entry("handle_count",b.literal(1)),Map.entry("active_uses",b.literal(0))))equal(b,word(b,row.row(),row.layout().offset(expected.getKey())),expected.getValue(),unknown);
        Reg state=word(b,row.row(),row.layout().offset("state")),usable=eq(b,state,b.literal(row.layout().liveCode()));if(row.layout().partialKnownCode()!=null)usable=or(b,usable,eq(b,state,b.literal(row.layout().partialKnownCode())));nonzero(b,usable,unknown);
        identity(b,directory,word(b,row.row(),row.layout().offset("kind")),Set.of("CAPABILITY"),selected.field("kind_id"),unknown);identity(b,directory,word(b,row.row(),row.layout().offset("rights")),Set.of("CAPABILITY"),selected.field("rights_class"),unknown);
    }
    private static void retainedActor(R8WordBuilder b,Environment env,Reg directory,Type selected,Reg id,Escaped actual,EscapedLeaf held,Label unknown){
        Reg descriptor=valueDescriptor(b,directory,id,selected.kind().wire(),env.index(b,selected),unknown),payload=fixedPayload(b,directory,descriptor,"ACTOR_HANDLE_PAYLOAD",unknown);
        equal(b,field(b,descriptor,"DescriptorHeader","owner_actor_id"),actual.supervisorActor(),unknown);equal(b,field(b,descriptor,"DescriptorHeader","scope_id"),actual.supervisorScope(),unknown);equal(b,field(b,payload,"ActorHandlePayload","owner_actor"),actual.supervisorActor(),unknown);
        var carrier=Objects.requireNonNull(held.actor(),"Actual retained actor registry required");Reg registry=carrier.registry();String root=ActorGeometry.ROOT,kind=ActorGeometry.ROW;pointer(b,registry,8,unknown);
        constant(b,ActorGeometry.get(b,registry,root,"magic"),ActorGeometry.magic(),unknown);constant(b,ActorGeometry.get(b,registry,root,"version"),ActorGeometry.version(),unknown);constant(b,ActorGeometry.get(b,registry,root,"header_bytes"),ActorGeometry.stride(root),unknown);
        Reg ledger=field(b,directory,"MemoryDirectoryPrefix","shared_ledger_ptr");for(String field:List.of("runtime_instance","domain_generation","process_scope"))equal(b,ActorGeometry.get(b,registry,root,field),field(b,directory,"MemoryDirectoryPrefix",field),unknown);for(String field:List.of("run_ledger_identity","ledger_generation","authority_id"))equal(b,ActorGeometry.get(b,registry,root,field),field(b,ledger,"LedgerDirectoryPrefix",field),unknown);
        equal(b,ActorGeometry.get(b,registry,root,"realm_id"),carrier.realm(),unknown);equal(b,ActorGeometry.get(b,registry,root,"realm_generation"),carrier.realmGeneration(),unknown);nonzero(b,carrier.registryPin(),unknown);nonzero(b,carrier.typedResultEvidence(),unknown);
        equal(b,carrier.resultType(),env.index(b,env.graph().type(selected.field("result_type"))),unknown);
        Reg base=ActorGeometry.get(b,registry,root,"base"),used=ActorGeometry.get(b,registry,root,"used"),capacity=ActorGeometry.get(b,registry,root,"capacity"),extent=ActorGeometry.get(b,registry,root,"extent");atMost(b,used,capacity,unknown);equal(b,extent,checkedMultiply(b,capacity,ActorGeometry.stride(kind),unknown),unknown);require(b,ult(b,carrier.rowIndex(),used),unknown);
        Reg row=checkedAdd(b,base,checkedMultiply(b,carrier.rowIndex(),ActorGeometry.stride(kind),unknown),unknown);R8NativePrivateCarrierTransfer.registryExtent(b,directory,base,extent,row,ActorGeometry.stride(kind),ActorGeometry.get(b,registry,root,"charge_id"),unknown);
        for(var expected:List.of(Map.entry("handle_id",field(b,payload,"ActorHandlePayload","handle")),Map.entry("handle_generation",field(b,payload,"ActorHandlePayload","generation")),Map.entry("handle_descriptor",id),Map.entry("holder_actor",actual.supervisorActor()),Map.entry("holder_generation",actual.supervisorGeneration()),Map.entry("holder_scope",actual.supervisorScope()),Map.entry("entry_plan",carrier.entryPlan())))equal(b,ActorGeometry.get(b,row,kind,expected.getKey()),expected.getValue(),unknown);
        constant(b,ActorGeometry.get(b,row,kind,"kind"),ActorGeometry.code("KIND",selected.kind()==TypeKind.THREAD?"THREAD":"TASK"),unknown);constant(b,ActorGeometry.get(b,row,kind,"handle_state"),ActorGeometry.code("HANDLE","JOINABLE"),unknown);Reg admitted=b.literal(0),actorState=ActorGeometry.get(b,row,kind,"actor_state");for(String state:List.of("STARTED","RUNNING","TERMINAL"))admitted=or(b,admitted,eq(b,actorState,b.literal(ActorGeometry.code("ACTOR",state))));nonzero(b,admitted,unknown);
    }
    private static void retainedImmutable(R8WordBuilder b,Environment supervisor,Reg directory,Type type,Reg id,Reg length,Escaped actual,EscapedLeaf held,Reg childScope,Reg escrowScope,Label unknown){
        ImmutableView view=R8NativeManagedLowering.immutable(b,new ValueShape(type,List.of(new Piece(id,0,64),new Piece(length,64,64))),supervisor,directory,unknown);if(type.kind()==TypeKind.STRING)R8NativeManagedLowering.validateUtf8(b,view,unknown);
        Label empty=b.label("actor-escaped-immutable-empty"),done=b.label("actor-escaped-immutable-retained");b.branchZero(length,empty);Reg descriptor=valueDescriptor(b,directory,id,type.kind().wire(),supervisor.index(b,type),unknown);
        equal(b,field(b,descriptor,"DescriptorHeader","owner_actor_id"),actual.supervisorActor(),unknown);equal(b,field(b,descriptor,"DescriptorHeader","scope_id"),actual.supervisorScope(),unknown);Reg scope=lookup(b,table(b,directory,"OwnerScopeRecord",unknown),held.backingScope(),unknown);
        equal(b,field(b,view.allocation(),"AllocationHeader","scope_id"),held.backingScope(),unknown);equal(b,field(b,view.allocation(),"AllocationHeader","lifetime_id"),held.backingLifetime(),unknown);equal(b,field(b,scope,"OwnerScopeRecord","lifetime_id"),held.backingLifetime(),unknown);equal(b,field(b,scope,"OwnerScopeRecord","actor_id"),field(b,view.allocation(),"AllocationHeader","owner_actor_id"),unknown);
        nonzero(b,held.backingLifetime(),unknown);constant(b,eq(b,held.backingScope(),childScope),0,unknown);constant(b,eq(b,held.backingScope(),escrowScope),0,unknown);b.jump(done);
        b.mark(empty);constant(b,held.backingScope(),0,unknown);constant(b,held.backingLifetime(),0,unknown);b.mark(done);
    }

    static Reg escaped(R8WordBuilder b,Environment env,Reg directory,R8NativeHelperPlans.FunctionEntry function,Reg terminalPacket,Reg child,Reg childScope,
                       Reg escrowScope,Reg instance,Reg completion,Reg closure,Escaped actual,Label unknown){
        if(actual==null)return b.literal(0);if(actual.function()!=function||!actual.choice().exception()||!function.result().packet().choices().contains(actual.choice()))throw invalid("Exact preserved private escaping exception choice required");
        equal(b,actual.completion(),completion,unknown);equal(b,actual.frameClosure(),closure,unknown);for(Reg evidence:List.of(actual.origin(),actual.supervisorGeneration(),actual.supervisorIdentity(),actual.supervisorLifetime(),actual.custody(),actual.registration(),actual.transferObservation()))nonzero(b,evidence,unknown);
        constant(b,eq(b,actual.supervisorActor(),child),0,unknown);constant(b,eq(b,actual.supervisorScope(),childScope),0,unknown);constant(b,eq(b,actual.supervisorScope(),escrowScope),0,unknown);constant(b,eq(b,actual.backing().packet(),terminalPacket),0,unknown);
        Reg scope=lookup(b,table(b,directory,"OwnerScopeRecord",unknown),actual.supervisorScope(),unknown);equal(b,field(b,scope,"OwnerScopeRecord","actor_id"),actual.supervisorActor(),unknown);expectedField(b,scope,"OwnerScopeRecord","scope_kind",R8NativeSidecars.enumCode("ENUM_SCOPE_KIND","HEAP_OWNER"),unknown);equal(b,field(b,scope,"OwnerScopeRecord","scope_identity"),actual.supervisorIdentity(),unknown);equal(b,field(b,scope,"OwnerScopeRecord","lifetime_id"),actual.supervisorLifetime(),unknown);
        var packet=actual.backing();Reg registration=backing(b,directory,actual.registration(),actual.registrationGeneration(),actual.registrationCharge(),b.literal(ESCAPED_BYTES),unknown);
        List<Reg> bound=List.of(b.literal(ESCAPED_MAGIC),b.literal(VERSION),instance,terminalPacket,b.literal(function.functionIndex()),b.literal(actual.choice().code()),b.literal(actual.choice().typeIndex()),completion,closure,actual.origin(),actual.supervisorActor(),actual.supervisorGeneration(),actual.supervisorScope(),actual.supervisorIdentity(),actual.supervisorLifetime(),actual.custody(),packet.packet(),packet.frameSlice(),packet.bitmapSlice(),packet.frameGeneration(),packet.frameCharge(),packet.bitmapGeneration(),packet.bitmapCharge(),actual.transferObservation());
        if(bound.size()*8!=ESCAPED_BYTES)throw invalid("Exact escaping exception custody record geometry differs");for(int i=0;i<bound.size();i++)equal(b,word(b,registration,i*8L),bound.get(i),unknown);
        var frame=R8NativeActorResultTransport.frame(b,directory,function.result(),instance,packet,unknown);var header=R8NativeValueFrame.readPacketHeader(b,frame,unknown);equal(b,header.origin(),actual.origin(),unknown);Slot value=R8NativeValueFrame.loadPacketChoice(b,function.graph(),frame,header,actual.choice(),unknown);if(value==null)throw invalid("Actual typed escaping exception payload absent");
        Environment supervisor=new Environment(function.graph(),function.layouts(),function.typeIndices(),env.context(),actual.supervisorActor(),actual.supervisorScope());
        int population=0;
        for(int i=0;i<value.pieces().size();i++){
            var piece=value.pieces().get(i);var type=piece.type();if(!escapedProtected(type)||i>0&&value.pieces().get(i-1).type()==type&&value.pieces().get(i-1).path().equals(piece.path()))continue;
            final int index=i;var held=actual.leaves().stream().filter(l->l.piece()==index).findFirst().orElseThrow(()->invalid("Exact escaped typed protected leaf receipt absent"));if(!held.path().equals(piece.path()))throw invalid("Actual escaped typed protected leaf path differs");population++;
            Reg active=R8NativeSharedBoundary.activePath(b,function.graph(),value,piece.path(),type);Label inactive=b.label("actor-escaped-exception-inactive");b.branchZero(active,inactive);Reg id=value.registers().get(i);
            equal(b,held.value(),id,unknown);equal(b,held.type(),supervisor.index(b,type),unknown);equal(b,held.registration(),actual.registration(),unknown);equal(b,held.custody(),actual.custody(),unknown);equal(b,held.transfer(),actual.transferObservation(),unknown);nonzero(b,held.observation(),unknown);
            switch(type.kind()){
                case REFERENCE->{R8NativeManagedLowering.protectedValue(b,supervisor,directory,new ValueShape(type,List.of(new Piece(id,0,64))),unknown,unknown);}
                case DYNAMIC_ARRAY->R8NativeManagedLowering.protectedValue(b,supervisor,directory,new ValueShape(type,List.of(new Piece(id,0,64),new Piece(value.registers().get(i+1),64,64),new Piece(value.registers().get(i+2),128,64))),unknown,unknown);
                case TASK,THREAD->retainedActor(b,supervisor,directory,type,id,actual,held,unknown);
                case CAPABILITY_HANDLE->retainedCapability(b,supervisor,directory,type,id,actual,held,unknown);
                case BYTES,STRING->retainedImmutable(b,supervisor,directory,type,id,value.registers().get(i+1),actual,held,childScope,escrowScope,unknown);
                case FUNCTION_REF->{var functionGrant=Objects.requireNonNull(held.function(),"Actual retained escaping exception function authority required");R8NativeActorResultTransport.function(b,supervisor,directory,new ValueShape(type,List.of(new Piece(id,0,64))),functionGrant,unknown);equal(b,held.backingScope(),functionGrant.module(),unknown);equal(b,held.backingLifetime(),functionGrant.moduleGeneration(),unknown);}
                case RAW_PTR->{var target=Objects.requireNonNull(held.raw(),"Actual retained escaping exception unsafe-domain permission required");var owner=new R8NativeStorageCustody.Scope(actual.supervisorActor(),actual.supervisorGeneration(),actual.supervisorScope(),actual.supervisorLifetime(),b.literal(R8NativeSidecars.enumCode("ENUM_SCOPE_KIND","HEAP_OWNER")),actual.supervisorIdentity());R8NativeRawStorageCustody.scope(b,directory,owner,target,unknown,unknown);R8NativeRawStorageCustody.noProof(b,target,unknown);identity(b,directory,held.addressSpace(),Set.of("PROFILE","BOUNDARY_CONTRACT"),type.field("address_space"),unknown);}
                case EFFECT_TOKEN->b.jump(unknown); // No existing child effect chain may gain a distinct supervisor actor.
                default->throw invalid("Unexpected protected escaping exception type");
            }b.mark(inactive);
        }
        if(population!=actual.leaves().size())throw invalid("Unexpected or repeated escaping typed protected leaf receipt");
        return actual.registration();
    }

    private static ImmutableView text(R8WordBuilder b,Environment recipient,Reg directory,R8NativeActorResultTransport.Escrow escrow,Reg childScope,Observed diagnostic,Text actual,Type type,Label unknown){
        for(Reg value:List.of(actual.recipientActor(),actual.recipientGeneration(),actual.recipientScope(),actual.recipientLifetime(),actual.diagnostic()))nonzero(b,value,unknown);
        equal(b,actual.recipientActor(),escrow.recipientActor(),unknown);equal(b,actual.recipientGeneration(),escrow.recipientGeneration(),unknown);equal(b,actual.recipientScope(),escrow.recipientScope(),unknown);equal(b,actual.recipientLifetime(),escrow.recipientLifetime(),unknown);equal(b,actual.diagnostic(),diagnostic.identity(),unknown);nonzero(b,actual.observation(),unknown);
        var value=new ValueShape(type,List.of(new Piece(actual.descriptor(),0,64),new Piece(actual.length(),64,64)));ImmutableView view=R8NativeManagedLowering.immutable(b,value,recipient,directory,unknown);R8NativeManagedLowering.validateUtf8(b,view,unknown);
        Label empty=b.label("actor-diagnostic-recipient-empty"),done=b.label("actor-diagnostic-recipient-retained");b.branchZero(actual.length(),empty);Reg allocation=view.allocation();String a="AllocationHeader",s="OwnerScopeRecord";equal(b,field(b,allocation,a,"allocation_id"),actual.allocation(),unknown);equal(b,field(b,allocation,a,"generation"),actual.generation(),unknown);equal(b,field(b,allocation,a,"scope_id"),actual.scope(),unknown);equal(b,field(b,allocation,a,"lifetime_id"),actual.lifetime(),unknown);Reg scope=lookup(b,table(b,directory,s,unknown),actual.scope(),unknown);equal(b,field(b,scope,s,"actor_id"),field(b,allocation,a,"owner_actor_id"),unknown);equal(b,field(b,scope,s,"lifetime_id"),actual.lifetime(),unknown);constant(b,eq(b,actual.scope(),escrow.sourceScope()),0,unknown);constant(b,eq(b,actual.scope(),childScope),0,unknown);nonzero(b,actual.lifetime(),unknown);Reg descriptor=valueDescriptor(b,directory,actual.descriptor(),"string",recipient.index(b,type),unknown);equal(b,field(b,descriptor,"DescriptorHeader","owner_actor_id"),escrow.recipientActor(),unknown);equal(b,field(b,descriptor,"DescriptorHeader","scope_id"),escrow.recipientScope(),unknown);b.jump(done);
        b.mark(empty);for(Reg valueWord:List.of(actual.descriptor(),actual.allocation(),actual.generation(),actual.scope(),actual.lifetime()))constant(b,valueWord,0,unknown);b.mark(done);return view;
    }
    private static void code(R8WordBuilder b,Observed actual,ImmutableView target,Label unknown){
        Reg match=b.literal(0);for(var entry:R8Product.current().linesAsset("DP10_FinalServiceErrorRegistry.jsonl")){
            String expected=Json.text(entry.get("code"));Label next=b.label("actor-diagnostic-compare-code-next");b.branchZero(hashMatches(b,actual.row(),CODE,expected),next);constant(b,match,0,unknown);b.literal(match,1);byte[] encoded=expected.getBytes(StandardCharsets.UTF_8);constant(b,target.length(),encoded.length,unknown);for(int i=0;i<encoded.length;i++)constant(b,loadByte(b,target.address(),i),Byte.toUnsignedInt(encoded[i]),unknown);b.mark(next);
        }constant(b,match,1,unknown);
    }
    private static void nativeCode(R8WordBuilder b,Observed actual,ImmutableView target,Label unknown){
        equal(b,target.length(),actual.nativeLength(),unknown);Reg i=b.literal(0);Label scan=b.label("actor-diagnostic-native-code-compare"),done=b.label("actor-diagnostic-native-code-equal");b.mark(scan);b.branchZero(ult(b,i,target.length()),done);equal(b,loadByte(b,add(b,target.address(),i),0),loadByte(b,add(b,actual.nativeAddress(),i),0),unknown);b.move(i,add(b,i,b.literal(1)));b.jump(scan);b.mark(done);
    }

    /** Validates the actual canonical source ServiceError against the diagnostic registration. */
    static void canonical(R8WordBuilder b,Environment source,Reg directory,Observed actual,Slot packet,Label unknown){
        Label absent=b.label("actor-diagnostic-no-canonical-registration");b.branchZero(actual.present(),absent);
        Reg tag=null;for(int i=0;i<packet.pieces().size();i++){var piece=packet.pieces().get(i);if(piece.path().size()==1&&piece.path().get(0).kind().equals("VARIANT_TAG")){if(tag!=null)throw invalid("Duplicate canonical actor discriminator");tag=packet.registers().get(i);}}
        if(tag==null)throw invalid("ActorTerminalValue discriminator missing");equal(b,tag,actual.tag(),unknown);
        for(var alternative:List.of(Map.entry("RETURN_ERROR",1),Map.entry("FAILED",3))){
            Label inactive=b.label("actor-diagnostic-canonical-alternative-inactive");b.branchZero(eq(b,tag,b.literal(alternative.getValue())),inactive);
            List<Reg> codeWords=new ArrayList<>(),nativeWords=new ArrayList<>();Reg category=null,present=null;
            for(int i=0;i<packet.pieces().size();i++){
                var piece=packet.pieces().get(i);var path=piece.path();Reg value=packet.registers().get(i);
                if(path.size()<2||!path.get(0).kind().equals("VARIANT_PAYLOAD")||!path.get(0).id().equals(alternative.getKey()))continue;
                switch(path.get(1).id()){
                    case "category"->{if(path.size()!=3||!path.get(2).kind().equals("VARIANT_TAG"))throw invalid("Actual FailureCategory discriminator missing");category=value;}
                    case "code"->codeWords.add(value);
                    case "native_code"->{if(path.size()!=3)throw invalid("Actual native code selector/payload missing");if(path.get(2).kind().equals("VARIANT_TAG"))present=value;else if(path.get(2).kind().equals("VARIANT_PAYLOAD")&&path.get(2).id().equals("SOME"))nativeWords.add(value);else throw invalid("Unexpected native code variant path");}
                    default->throw invalid("Unexpected ServiceError field");
                }
            }
            if(category==null||present==null||codeWords.size()!=2||nativeWords.size()!=2)throw invalid("Exact actual canonical ServiceError piece population differs");equal(b,category,actual.category(),unknown);equal(b,present,actual.nativePresent(),unknown);
            Type string=source.graph().type("string");var code=R8NativeManagedLowering.immutable(b,new ValueShape(string,List.of(new Piece(codeWords.get(0),0,64),new Piece(codeWords.get(1),64,64))),source,directory,unknown);code(b,actual,code,unknown);
            Label noNative=b.label("actor-diagnostic-canonical-native-absent");b.branchZero(present,noNative);var nativeValue=R8NativeManagedLowering.immutable(b,new ValueShape(string,List.of(new Piece(nativeWords.get(0),0,64),new Piece(nativeWords.get(1),64,64))),source,directory,unknown);nativeCode(b,actual,nativeValue,unknown);b.mark(noNative);b.mark(inactive);
        }b.mark(absent);
    }

    static Projection project(R8WordBuilder b,Environment recipient,Reg directory,R8NativeActorResultTransport.Boundary join,R8NativeActorResultTransport.Escrow escrow,R8NativeHelperPlans.FrameShape destination,Material material,Observed actual,Label unknown){
        Objects.requireNonNull(material);Objects.requireNonNull(actual);equal(b,material.actual().identity(),join.diagnosticRegistration(b),unknown);nonzero(b,actual.present(),unknown);
        Type string=recipient.graph().type("string");if(string==null||string.kind()!=R8TypedCore.TypeKind.STRING)throw invalid("Recipient exact ServiceError string type absent");
        ImmutableView code=text(b,recipient,directory,escrow,join.childScope(b),actual,Objects.requireNonNull(material.code()),string,unknown);code(b,actual,code,unknown);
        Text nativeText=Objects.requireNonNull(material.nativeCode());Label absent=b.label("actor-diagnostic-projected-absent"),ready=b.label("actor-diagnostic-projected-ready");b.branchZero(actual.nativePresent(),absent);ImmutableView nativeView=text(b,recipient,directory,escrow,join.childScope(b),actual,nativeText,string,unknown);nativeCode(b,actual,nativeView,unknown);b.jump(ready);b.mark(absent);for(Reg value:List.of(nativeText.descriptor(),nativeText.length(),nativeText.allocation(),nativeText.generation(),nativeText.scope(),nativeText.lifetime()))constant(b,value,0,unknown);b.mark(ready);
        var shape=destination.slots().get(0);var layout=recipient.layouts().get(shape.type().id());Type service=recipient.graph().type(R8ResultTypes.helperId("ServiceError",List.of()));if(service==null)throw invalid("Recipient exact ServiceError type required");
        for(String name:List.of("RETURN_ERROR","FAILED"))if(shape.type().components().stream().noneMatch(c->c.id().equals(name)&&service.id().equals(c.typeId())))throw invalid("Recipient exact actor error alternative absent");
        var serviceLayout=recipient.layouts().get(service.id());long errorOffset=layout.variant().payloadOffset().longValueExact();List<Reg> words=new ArrayList<>();
        for(var item:shape.pieces()){
            var piece=item.piece();var path=piece.path();Reg value=b.literal(0);
            if(path.size()==1&&path.get(0).kind().equals("VARIANT_TAG"))value=actual.tag();
            else if(!path.isEmpty()&&path.get(0).kind().equals("VARIANT_PAYLOAD")&&List.of("RETURN_ERROR","FAILED").contains(path.get(0).id())){
                Label inactive=b.label("actor-diagnostic-recipient-alternative-inactive");b.branchZero(eq(b,actual.tag(),b.literal(path.get(0).id().equals("RETURN_ERROR")?1:3)),inactive);
                if(path.size()<2)throw invalid("Exact ServiceError record field path required");String name=path.get(1).id();
                var member=serviceLayout.slots().stream().filter(s->s.id().equals(name)).findFirst().orElseThrow(()->invalid("Exact ServiceError member layout absent"));long local=piece.byteOffset()-errorOffset-member.offset().longValueExact();
                Reg selected=switch(name){
                    case "category"->{if(path.size()!=3||!path.get(2).kind().equals("VARIANT_TAG"))throw invalid("Exact FailureCategory discriminator path required");yield actual.category();}
                    case "code"->{if(path.size()!=2||piece.type()!=string||piece.bitWidth()!=64||local!=0&&local!=8)throw invalid("Exact diagnostic code word required");yield local==0?material.code().descriptor():material.code().length();}
                    case "native_code"->{if(path.size()!=3)throw invalid("Exact diagnostic native code selector/payload required");if(path.get(2).kind().equals("VARIANT_TAG"))yield actual.nativePresent();if(!path.get(2).kind().equals("VARIANT_PAYLOAD")||!path.get(2).id().equals("SOME")||piece.type()!=string||piece.bitWidth()!=64)throw invalid("Exact native code SOME payload required");long payload=recipient.layouts().get(member.typeId()).variant().payloadOffset().longValueExact();if(local!=payload&&local!=payload+8)throw invalid("Exact native code word offset required");yield local==payload?nativeText.descriptor():nativeText.length();}
                    default->throw invalid("Unexpected ServiceError record member");
                };b.move(value,selected);b.mark(inactive);
            }words.add(value);
        }
        Slot result=new Slot(shape.logical(),shape.type(),shape.pieces().stream().map(R8NativeHelperPlans.PieceShape::piece).toList(),words);R8NativeValueFrame.validateRegisters(b,recipient.graph(),destination,List.of(result),unknown);return new Projection(material,actual,result);
    }
}
