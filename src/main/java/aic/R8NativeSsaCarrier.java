package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeActorLowering.IdentityCurrent;
import aic.R8NativeManagedLowering.Environment;
import aic.R8NativeManagedLowering.ValueShape;
import aic.R8TypedCore.Node;
import aic.R8TypedCore.Type;
import aic.R8TypedCore.TypeKind;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import static aic.R8NativeGuardLowering.*;

/** SSA-only validation of actual protected carriers. Validating or transferring a carrier creates no new authority or storage cell. */
final class R8NativeSsaCarrier {
    private static final String DESCRIPTOR="DescriptorHeader",IDENTITY="IdentityRecord",CAP="CapabilityPayload",TOKEN="EffectTokenPayload",HANDLE="ActorHandlePayload",FUNCTION="FunctionRefPayload",RAW="RawProofRecord",LEASE="LeaseRecord",ALLOCATION="AllocationHeader",SHARED="SharedScopeRecord";
    private R8NativeSsaCarrier(){}
    static boolean supports(Type type){
        if(type==null)return false;
        return switch(type.kind()){
            case FUNCTION_REF,RAW_PTR,CAPABILITY_HANDLE,TASK,THREAD,EFFECT_TOKEN->true;
            case REFERENCE->!R8NativeManagedLowering.supportsProtectedLeaf(type);
            default->false;
        };
    }
    /** Exact admitted original semantic occurrence, slot/operand provenance, current value, and same-scope transfer authority. */
    record Grant(Reg runtimeInstance,Reg runLedger,Reg ledgerGeneration,Reg authority,Reg actor,Reg actorGeneration,Reg scope,Reg frameSlot,
                 Reg sourceSite,Reg sequence,Reg admissionOrdinal,Reg typeIndex,Reg bits,Reg moving,Reg slotEvidence,Reg permission){}
    record FunctionGrant(Grant grant,Reg codeIdentity,Reg moduleIdentity,Reg moduleGeneration,Reg functionIdentity,Reg signatureIdentity,Reg abiIdentity,Reg codeEvidence,Reg moduleLiveness){}
    /** Raw bits-only values have zero optional proof/pin fields. The actual unsafe-domain and target scope are independently admitted. */
    record RawGrant(Grant grant,Reg targetProfile,Reg addressSpaceIdentity,Reg unsafeScope,Reg boundaryAuthority,Reg proofId,Reg proofGeneration,Reg proofAuthority,Reg pinLease,Reg pinHolderScope){}
    /** The D20 resource registry binds the still-live usable entry, nominal kind/rights, actual holder and resource owner. */
    record CapabilityGrant(Grant grant,Reg handle,Reg generation,Reg registeredOwner,Reg resourceScope,Reg lifetime,
                           Reg kindIdentity,Reg rightsIdentity,Reg currentDescriptor,Reg owning,Reg usable,Reg registryEvidence,Reg scopeEvidence,Reg lifetimeEvidence,Reg movePermission){}
    /** The actual actor-service registry row is protected by an already held common-monitor/stable observation authority. */
    record ActorGrant(Grant grant,Reg registry,Reg rowIndex,Reg realm,Reg realmGeneration,Reg handle,Reg handleGeneration,Reg entryPlan,Reg resultTypeIndex,Reg registryPin,Reg typedResultEvidence){}
    /** Current chain head and actual predecessor/entry evidence from the same run/domain. */
    record TokenGrant(Grant grant,Reg domain,Reg sequence,Reg predecessor,Reg currentDescriptor,Reg live,Reg chainIdentity,Reg lineageEvidence){}
    /** Exact protected shared/nonordinary reference authority, with actual scope and qualified view membership. */
    record ReferenceGrant(Grant grant,Reg allocation,Reg generation,Reg offset,Reg lower,Reg upper,Reg rights,Reg lifetime,Reg lease,Reg leaseHolder,
                          Reg share,Reg syncBinding,Reg logicalView,Reg scopeEvidence,Reg membershipEvidence){}
    /** Exact validated carrier and, for actor handles, its actual pinned protected registry row. */
    record BoundaryCarrier(Reg identity,Reg descriptor,Reg payload,FunctionGrant function,CapabilityGrant capability,ActorGrant actor,Reg actorRow,TokenGrant token){}
    interface Authority {
        default boolean supportsCarrier(Type type){return true;}
        FunctionGrant function(R8WordBuilder b,Environment env,Reg directory,Node source,ValueShape value,boolean moving,IdentityCurrent current,Label unavailable,Label denied,Label unknown);
        RawGrant raw(R8WordBuilder b,Environment env,Reg directory,Node source,ValueShape value,boolean moving,IdentityCurrent current,Label unavailable,Label denied,Label unknown);
        CapabilityGrant capability(R8WordBuilder b,Environment env,Reg directory,Node source,ValueShape value,boolean moving,IdentityCurrent current,Label unavailable,Label denied,Label unknown);
        ActorGrant actor(R8WordBuilder b,Environment env,Reg directory,Node source,ValueShape value,boolean moving,IdentityCurrent current,Label unavailable,Label denied,Label unknown);
        TokenGrant token(R8WordBuilder b,Environment env,Reg directory,Node source,ValueShape value,boolean moving,IdentityCurrent current,Label unavailable,Label denied,Label unknown);
        ReferenceGrant reference(R8WordBuilder b,Environment env,Reg directory,Node source,ValueShape value,boolean moving,IdentityCurrent current,Label unavailable,Label denied,Label unknown);
    }
    private record Context(R8WordBuilder b,Environment env,Reg directory,Node source,ValueShape value,boolean moving,IdentityCurrent current,Label unavailable,Label denied,Label unknown){}
    private static Reg code(R8WordBuilder b,String type,String selected){return b.literal(R8NativeSidecars.enumCode(type,selected));}
    private static void equal(R8WordBuilder b,Reg left,Reg right,Label invalid){R8NativeGuardLowering.equal(b,left,right,invalid);}
    static Reg validate(R8WordBuilder b,Environment env,Reg directory,Node source,ValueShape value,boolean moving,Authority authority,Label unavailable,Label denied,Label unknown){
        return validateStored(b,env,directory,source,value,moving,authority,null,unavailable,denied,unknown);
    }
    /** The caller has observed the exact current typed cell under access/ownership guards; a MOVE may consume only this stored owner. */
    static Reg validateStored(R8WordBuilder b,Environment env,Reg directory,Node source,ValueShape value,boolean moving,Authority authority,Reg storedCell,Label unavailable,Label denied,Label unknown){
        if(!supports(value.type())||moving&&!value.type().movable())throw invalid("Exact nonordinary SSA carrier lifecycle required");
        env.actualContext();if(authority==null||!authority.supportsCarrier(value.type())){b.jump(unavailable);return b.literal(0);}
        IdentityCurrent current=R8NativeActorLowering.currentIdentity(b,env.context(),unknown);equal(b,current.actorId(),env.actor(),unknown);equal(b,current.actorScope(),env.scope(),unknown);
        Context c=new Context(b,env,directory,source,value,moving,current,unavailable,denied,unknown);Reg result=switch(value.type().kind()){
            case FUNCTION_REF->function(c,authority.function(b,env,directory,source,value,moving,current,unavailable,denied,unknown));
            case RAW_PTR->raw(c,authority.raw(b,env,directory,source,value,moving,current,unavailable,denied,unknown));
            case CAPABILITY_HANDLE->capability(c,authority.capability(b,env,directory,source,value,moving,current,unavailable,denied,unknown));
            case TASK,THREAD->actor(c,authority.actor(b,env,directory,source,value,moving,current,unavailable,denied,unknown));
            case EFFECT_TOKEN->token(c,authority.token(b,env,directory,source,value,moving,current,unavailable,denied,unknown));
            case REFERENCE->reference(c,authority.reference(b,env,directory,source,value,moving,current,unavailable,denied,unknown));
            default->throw invalid("Invalid SSA carrier kind");
        };
        if(moving&&value.type().linear()){
            Reg permitted=storedCell==null?b.literal(0):storedCell,cellId=storedCell==null?b.literal(0):field(b,storedCell,"TypedCellRecord","cell_id");
            if(storedCell!=null){equal(b,field(b,storedCell,"TypedCellRecord","descriptor_id"),result,unknown);expectedField(b,storedCell,"TypedCellRecord","value_state",R8NativeSidecars.enumCode("ENUM_VALUE_STATE","VALID"),denied);}
            R8NativeManagedLowering.guardStoredOwner(b,directory,result,permitted,denied,unknown);R8NativeManagedLowering.guardCleanup(b,directory,result,cellId,denied,unknown);
        }
        return result;
    }
    /** Private frame transport reuses the actual original occurrence's carrier validation and retains its precise registry material. */
    static BoundaryCarrier validateBoundary(R8WordBuilder b,Environment env,Reg directory,Node source,ValueShape value,boolean moving,Authority authority,Label unavailable,Label denied,Label unknown){
        Type type=value.type();if(!List.of(TypeKind.FUNCTION_REF,TypeKind.CAPABILITY_HANDLE,TypeKind.TASK,TypeKind.THREAD,TypeKind.EFFECT_TOKEN).contains(type.kind())||moving&&!type.movable())throw invalid("Exact native private carrier transport type required");
        env.actualContext();if(authority==null)throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual private carrier registry authority unavailable");IdentityCurrent current=R8NativeActorLowering.currentIdentity(b,env.context(),unknown);equal(b,current.actorId(),env.actor(),unknown);equal(b,current.actorScope(),env.scope(),unknown);
        Context c=new Context(b,env,directory,source,value,moving,current,unavailable,denied,unknown);FunctionGrant f=null;CapabilityGrant capability=null;ActorGrant actor=null;TokenGrant token=null;Reg id,actorRow=null;String payloadKind;
        switch(type.kind()){
            case FUNCTION_REF->{f=authority.function(b,env,directory,source,value,moving,current,unavailable,denied,unknown);id=function(c,f);payloadKind="FUNCTION_REF_PAYLOAD";}
            case CAPABILITY_HANDLE->{capability=authority.capability(b,env,directory,source,value,moving,current,unavailable,denied,unknown);id=capability(c,capability);payloadKind="CAPABILITY_PAYLOAD";}
            case TASK,THREAD->{
                actor=authority.actor(b,env,directory,source,value,moving,current,unavailable,denied,unknown);id=actor(c,actor);payloadKind="ACTOR_HANDLE_PAYLOAD";
                Reg base=ActorGeometry.get(b,actor.registry(),ActorGeometry.ROOT,"base");actorRow=checkedAdd(b,base,checkedMultiply(b,actor.rowIndex(),ActorGeometry.stride(ActorGeometry.ROW),unknown),unknown);
                if(moving)for(String waiter:List.of("join_waiter_actor","join_waiter_generation","join_waiter_reservation"))constant(b,ActorGeometry.get(b,actorRow,ActorGeometry.ROW,waiter),0,denied);
            }
            case EFFECT_TOKEN->{token=authority.token(b,env,directory,source,value,moving,current,unavailable,denied,unknown);id=token(c,token);payloadKind="EFFECT_TOKEN_PAYLOAD";}
            default->throw invalid("Unadmitted native private carrier transport kind");
        }
        if(moving&&type.linear()){R8NativeManagedLowering.guardStoredOwner(b,directory,id,b.literal(0),denied,unknown);R8NativeManagedLowering.guardCleanup(b,directory,id,b.literal(0),denied,unknown);}
        Reg descriptor=descriptor(c),payload=fixedPayload(b,directory,descriptor,payloadKind,unknown);return new BoundaryCarrier(id,descriptor,payload,f,capability,actor,actorRow,token);
    }
    /** Raw private transport validates the actual source occurrence but retains bits only. */
    static RawGrant validateRawBoundary(R8WordBuilder b,Environment env,Reg directory,Node source,ValueShape value,boolean moving,Authority authority,Reg sourceSite,Label unavailable,Label denied,Label unknown){
        if(value.type().kind()!=TypeKind.RAW_PTR||moving&&!value.type().movable())throw invalid("Exact native raw boundary carrier required");
        env.actualContext();IdentityCurrent current=R8NativeActorLowering.currentIdentity(b,env.context(),unknown);equal(b,current.actorId(),env.actor(),unknown);equal(b,current.actorScope(),env.scope(),unknown);
        Context c=new Context(b,env,directory,source,value,moving,current,unavailable,denied,unknown);RawGrant actual=authority.raw(b,env,directory,source,value,moving,current,unavailable,denied,unknown);
        equal(b,actual.grant().sourceSite(),sourceSite,unknown);raw(c,actual);return actual;
    }
    private static void grant(Context c,Grant actual){
        R8WordBuilder b=c.b();IdentityCurrent now=c.current();List<Reg> found=List.of(actual.runtimeInstance(),actual.runLedger(),actual.ledgerGeneration(),actual.authority(),actual.actor(),actual.actorGeneration(),actual.scope(),actual.frameSlot(),actual.sequence(),actual.admissionOrdinal(),actual.typeIndex(),actual.bits());
        List<Reg> expected=List.of(now.runtimeInstance(),now.runLedgerIdentity(),now.ledgerGeneration(),now.authority(),now.actorId(),now.actorGeneration(),now.actorScope(),now.frameSlot(),now.occurrenceSequence(),now.admissionOrdinal(),c.env().index(b,c.value().type()),c.value().single());
        for(int i=0;i<found.size();i++)equal(b,found.get(i),expected.get(i),c.unknown());constant(b,actual.moving(),c.moving()?1:0,c.unknown());for(Reg r:List.of(actual.sourceSite(),actual.slotEvidence(),actual.permission()))nonzero(b,r,c.unavailable());
    }
    private static Reg descriptor(Context c){
        R8WordBuilder b=c.b();Reg id=c.value().single();nonzero(b,id,c.denied());Reg row=lookup(b,table(b,c.directory(),DESCRIPTOR,c.unknown()),id,c.denied()),state=field(b,row,DESCRIPTOR,"state");
        require(b,not(b,eq(b,state,code(b,"ENUM_VALUE_STATE","UNKNOWN"))),c.unknown());constant(b,state,R8NativeSidecars.enumCode("ENUM_VALUE_STATE","LIVE"),c.denied());expectedField(b,row,DESCRIPTOR,"value_kind",R8NativeSidecars.enumCode("TYPE_KIND_CODE",c.value().type().kind().wire()),c.unknown());equal(b,field(b,row,DESCRIPTOR,"type_registry_index"),c.env().index(b,c.value().type()),c.unknown());return row;
    }
    private static void currentHolder(Context c,Reg descriptor){R8WordBuilder b=c.b();equal(b,field(b,descriptor,DESCRIPTOR,"owner_actor_id"),c.current().actorId(),c.denied());equal(b,field(b,descriptor,DESCRIPTOR,"scope_id"),c.current().actorScope(),c.denied());}
    private static Reg identity(Context c,Reg id,String namespace,String text){
        R8WordBuilder b=c.b();Reg row=lookup(b,table(b,c.directory(),IDENTITY,c.unknown()),id,c.unknown());expectedField(b,row,IDENTITY,"namespace_kind",R8NativeSidecars.enumCode("ENUM_ID_NAMESPACE",namespace),c.unknown());
        if(text!=null)identityText(c,row,text);return row;
    }
    private static void identityText(Context c,Reg row,String text){
        R8WordBuilder b=c.b();byte[] ascii=text.getBytes(StandardCharsets.US_ASCII);if(ascii.length==0||!text.equals(new String(ascii,StandardCharsets.US_ASCII)))throw invalid("Exact registered carrier ASCII identity required");constant(b,field(b,row,IDENTITY,"byte_count"),ascii.length,c.unknown());Table bytes=slice(b,c.directory(),field(b,row,IDENTITY,"exact_ascii_bytes"),"BYTE",c.unknown());constant(b,bytes.used(),ascii.length,c.unknown());for(int i=0;i<ascii.length;i++)constant(b,loadByte(b,bytes.base(),i),ascii[i]&255,c.unknown());
    }
    private static Reg function(Context c,FunctionGrant actual){
        grant(c,actual.grant());R8WordBuilder b=c.b();Reg row=descriptor(c),payload=fixedPayload(b,c.directory(),row,"FUNCTION_REF_PAYLOAD",c.unknown());nonzero(b,actual.codeEvidence(),c.unavailable());nonzero(b,actual.moduleLiveness(),c.unavailable());nonzero(b,actual.codeIdentity(),c.unknown());
        equal(b,field(b,payload,FUNCTION,"code_identity"),actual.codeIdentity(),c.unknown());equal(b,field(b,payload,FUNCTION,"module_generation"),actual.moduleGeneration(),c.unknown());identity(c,actual.moduleIdentity(),"MODULE",null);
        Reg generation=identity(c,actual.moduleGeneration(),"MODULE_GENERATION",null);equal(b,field(b,generation,IDENTITY,"module_index"),actual.moduleIdentity(),c.unknown());Reg function=lookup(b,table(b,c.directory(),IDENTITY,c.unknown()),actual.functionIdentity(),c.unknown()),kind=field(b,function,IDENTITY,"namespace_kind");
        require(b,binary(b,"OR",eq(b,kind,code(b,"ENUM_ID_NAMESPACE","FUNCTION")),eq(b,kind,code(b,"ENUM_ID_NAMESPACE","IMPORT"))),c.unknown());equal(b,field(b,function,IDENTITY,"module_index"),actual.moduleIdentity(),c.unknown());identity(c,actual.signatureIdentity(),"CALL_SIGNATURE",c.value().type().field("signature"));identity(c,actual.abiIdentity(),"PROFILE",c.value().type().field("abi"));return c.value().single();
    }
    private static Reg raw(Context c,RawGrant actual){
        grant(c,actual.grant());R8WordBuilder b=c.b();nonzero(b,actual.boundaryAuthority(),c.unavailable());Reg profile=lookup(b,table(b,c.directory(),"ProfileRecord",c.unknown()),actual.targetProfile(),c.unknown());identity(c,field(b,profile,"ProfileRecord","id_index"),"PROFILE",b.target().id);
        Reg addressSpace=lookup(b,table(b,c.directory(),IDENTITY,c.unknown()),actual.addressSpaceIdentity(),c.unknown()),addressKind=field(b,addressSpace,IDENTITY,"namespace_kind");require(b,binary(b,"OR",eq(b,addressKind,code(b,"ENUM_ID_NAMESPACE","PROFILE")),eq(b,addressKind,code(b,"ENUM_ID_NAMESPACE","BOUNDARY_CONTRACT"))),c.unknown());identityText(c,addressSpace,c.value().type().field("address_space"));
        Reg scope=lookup(b,table(b,c.directory(),IDENTITY,c.unknown()),actual.unsafeScope(),c.unknown()),scopeKind=field(b,scope,IDENTITY,"namespace_kind");require(b,binary(b,"OR",eq(b,scopeKind,code(b,"ENUM_ID_NAMESPACE","SCOPE")),eq(b,scopeKind,code(b,"ENUM_ID_NAMESPACE","BOUNDARY_CONTRACT"))),c.unknown());
        Label bitsOnly=b.label("ssa-raw-bits-only"),noPin=b.label("ssa-raw-proof-no-pin"),done=b.label("ssa-raw-carrier-ready");b.branchZero(actual.proofId(),bitsOnly);Reg proof=lookup(b,table(b,c.directory(),RAW,c.unknown()),actual.proofId(),c.unknown());expectedField(b,proof,RAW,"width_bits",64,c.unknown());equal(b,field(b,proof,RAW,"address_bits"),c.value().single(),c.unknown());
        List<String> fields=List.of("target_profile","unsafe_scope","authority_record","generation","pin_lease");List<Reg> values=List.of(actual.targetProfile(),actual.unsafeScope(),actual.proofAuthority(),actual.proofGeneration(),actual.pinLease());for(int i=0;i<fields.size();i++)equal(b,field(b,proof,RAW,fields.get(i)),values.get(i),c.unknown());nonzero(b,actual.proofAuthority(),c.unknown());nonzero(b,actual.proofGeneration(),c.unknown());
        b.branchZero(actual.pinLease(),noPin);Reg lease=lookup(b,table(b,c.directory(),LEASE,c.unknown()),actual.pinLease(),c.unknown());leaseLive(c,lease);nonzero(b,field(b,lease,LEASE,"pin_count"),c.denied());equal(b,field(b,lease,LEASE,"holder_scope"),actual.pinHolderScope(),c.denied());Reg holder=lookup(b,table(b,c.directory(),"OwnerScopeRecord",c.unknown()),actual.pinHolderScope(),c.unknown());equal(b,field(b,holder,"OwnerScopeRecord","actor_id"),c.current().actorId(),c.denied());
        Reg alloc=lookup(b,table(b,c.directory(),ALLOCATION,c.unknown()),field(b,lease,LEASE,"allocation_id"),c.unknown()),state=field(b,alloc,ALLOCATION,"state");require(b,not(b,eq(b,state,code(b,"ENUM_ALLOC_STATE","UNKNOWN"))),c.unknown());constant(b,state,R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","LIVE"),c.denied());equal(b,field(b,alloc,ALLOCATION,"generation"),field(b,lease,LEASE,"generation"),c.denied());Reg base=field(b,alloc,ALLOCATION,"physical_base"),lo=field(b,lease,LEASE,"lower"),hi=field(b,lease,LEASE,"upper");pointer(b,base,1,c.unknown());atMost(b,lo,hi,c.unknown());atMost(b,hi,field(b,alloc,ALLOCATION,"size_bytes"),c.unknown());atMost(b,checkedAdd(b,base,lo,c.unknown()),c.value().single(),c.denied());atMost(b,c.value().single(),checkedAdd(b,base,hi,c.unknown()),c.denied());b.jump(done);
        b.mark(noPin);constant(b,actual.pinHolderScope(),0,c.unknown());b.jump(done);b.mark(bitsOnly);for(Reg r:List.of(actual.proofGeneration(),actual.proofAuthority(),actual.pinLease(),actual.pinHolderScope()))constant(b,r,0,c.unknown());b.mark(done);
        // A raw pointer comparison/owner ID would be authority reconstructed from bits. SSA transfer preserves only its typed bits and actual scope.
        return b.literal(0);
    }
    private static void leaseLive(Context c,Reg lease){R8WordBuilder b=c.b();Reg state=field(b,lease,LEASE,"state");require(b,not(b,eq(b,state,code(b,"ENUM_LEASE_STATE","UNKNOWN"))),c.unknown());constant(b,state,R8NativeSidecars.enumCode("ENUM_LEASE_STATE","ACTIVE"),c.denied());}
    private static Reg capability(Context c,CapabilityGrant actual){
        grant(c,actual.grant());R8WordBuilder b=c.b();Reg row=descriptor(c),payload=fixedPayload(b,c.directory(),row,"CAPABILITY_PAYLOAD",c.unknown());currentHolder(c,row);equal(b,actual.currentDescriptor(),c.value().single(),c.denied());
        for(int i=0;i<5;i++)equal(b,field(b,payload,CAP,List.of("handle","generation","owner_actor","scope","lifetime").get(i)),List.of(actual.handle(),actual.generation(),actual.registeredOwner(),actual.resourceScope(),actual.lifetime()).get(i),c.unknown());
        for(Reg r:List.of(actual.handle(),actual.generation(),actual.registeredOwner(),actual.resourceScope(),actual.lifetime()))nonzero(b,r,c.unknown());atMost(b,actual.owning(),b.literal(1),c.unknown());constant(b,actual.usable(),1,c.denied());for(Reg r:List.of(actual.registryEvidence(),actual.scopeEvidence(),actual.lifetimeEvidence()))nonzero(b,r,c.unavailable());if(c.moving())nonzero(b,actual.movePermission(),c.denied());
        identity(c,actual.kindIdentity(),"CAPABILITY",c.value().type().field("kind_id"));identity(c,actual.rightsIdentity(),"CAPABILITY",c.value().type().field("rights_class"));return c.value().single();
    }
    private static Reg token(Context c,TokenGrant actual){
        grant(c,actual.grant());R8WordBuilder b=c.b();Reg row=descriptor(c),payload=fixedPayload(b,c.directory(),row,"EFFECT_TOKEN_PAYLOAD",c.unknown());currentHolder(c,row);equal(b,actual.currentDescriptor(),c.value().single(),c.denied());constant(b,actual.live(),1,c.denied());
        equal(b,field(b,payload,TOKEN,"domain"),actual.domain(),c.unknown());equal(b,field(b,payload,TOKEN,"sequence"),actual.sequence(),c.unknown());equal(b,field(b,payload,TOKEN,"predecessor"),actual.predecessor(),c.unknown());identity(c,actual.domain(),"EFFECT_DOMAIN",c.value().type().field("effect_domain"));nonzero(b,actual.chainIdentity(),c.unavailable());nonzero(b,actual.lineageEvidence(),c.unavailable());
        equal(b,eq(b,actual.sequence(),b.literal(0)),eq(b,actual.predecessor(),b.literal(0)),c.unknown());return c.value().single();
    }
    static final class ActorGeometry {
        static final Map<String,Object> CONTRACT=Json.object(R8Product.current().objectAsset(R8NativeActorServices.ASSET).get("correction"));
        static final String ROOT="NativeActorServiceRegistry",ROW="NativeActorServiceRecord";
        static long magic(){byte[] bytes=Json.text(CONTRACT.get("magic")).replace("\\0","\0").getBytes(StandardCharsets.US_ASCII);if(bytes.length!=8)throw invalid("Exact protected actor registry magic required");return ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN).getLong();}
        static long version(){return Long.parseLong(CONTRACT.get("version").toString());}
        static Map<String,Object> layout(String kind){return Json.object(Json.object(CONTRACT.get("records")).get(kind));}
        static long stride(String kind){return Long.parseLong(layout(kind).get("stride_bytes").toString());}
        static long field(String kind,String name){return Long.parseLong(Json.object(layout(kind).get("fields")).get(name).toString());}
        static long code(String kind,String value){return Long.parseLong(Json.object(Json.object(CONTRACT.get("enums")).get(kind)).get(value).toString());}
        static Reg get(R8WordBuilder b,Reg row,String kind,String field){return loadWord(b,row,field(kind,field));}
        static void set(R8WordBuilder b,Reg row,String kind,String field,Reg value){b.storeWord(row,field(kind,field),value);}
    }
    private static Reg actor(Context c,ActorGrant actual){
        grant(c,actual.grant());R8WordBuilder b=c.b();Reg d=descriptor(c),payload=fixedPayload(b,c.directory(),d,"ACTOR_HANDLE_PAYLOAD",c.unknown());currentHolder(c,d);equal(b,field(b,payload,HANDLE,"owner_actor"),c.current().actorId(),c.denied());equal(b,field(b,payload,HANDLE,"handle"),actual.handle(),c.unknown());equal(b,field(b,payload,HANDLE,"generation"),actual.handleGeneration(),c.unknown());
        for(Reg r:List.of(actual.handle(),actual.handleGeneration(),actual.realm(),actual.realmGeneration(),actual.entryPlan()))nonzero(b,r,c.unknown());nonzero(b,actual.registryPin(),c.unavailable());nonzero(b,actual.typedResultEvidence(),c.unavailable());
        Reg registry=actual.registry();String root=ActorGeometry.ROOT,record=ActorGeometry.ROW;pointer(b,registry,8,c.unknown());constant(b,ActorGeometry.get(b,registry,root,"magic"),ActorGeometry.magic(),c.unknown());constant(b,ActorGeometry.get(b,registry,root,"version"),ActorGeometry.version(),c.unknown());constant(b,ActorGeometry.get(b,registry,root,"header_bytes"),ActorGeometry.stride(root),c.unknown());
        List<String> registryFields=List.of("runtime_instance","domain_generation","run_ledger_identity","ledger_generation","authority_id","process_scope","realm_id","realm_generation");List<Reg> expected=List.of(c.current().runtimeInstance(),field(b,c.directory(),"MemoryDirectoryPrefix","domain_generation"),c.current().runLedgerIdentity(),c.current().ledgerGeneration(),c.current().authority(),c.current().processScope(),actual.realm(),actual.realmGeneration());
        for(int i=0;i<registryFields.size();i++)equal(b,ActorGeometry.get(b,registry,root,registryFields.get(i)),expected.get(i),c.unknown());
        Reg base=ActorGeometry.get(b,registry,root,"base"),used=ActorGeometry.get(b,registry,root,"used"),capacity=ActorGeometry.get(b,registry,root,"capacity"),extent=ActorGeometry.get(b,registry,root,"extent");pointer(b,base,8,c.unknown());nonzero(b,ActorGeometry.get(b,registry,root,"charge_id"),c.unknown());equal(b,checkedMultiply(b,capacity,ActorGeometry.stride(record),c.unknown()),extent,c.unknown());atMost(b,used,capacity,c.unknown());require(b,ult(b,actual.rowIndex(),used),c.unknown());
        Reg displacement=checkedMultiply(b,actual.rowIndex(),ActorGeometry.stride(record),c.unknown());atMost(b,b.literal(ActorGeometry.stride(record)),checkedSubtract(b,extent,displacement,c.unknown()),c.unknown());Reg actor=checkedAdd(b,base,displacement,c.unknown());
        List<String> actorFields=List.of("handle_id","handle_generation","handle_descriptor","holder_actor","holder_generation","holder_scope","entry_plan");List<Reg> actorExpected=List.of(actual.handle(),actual.handleGeneration(),c.value().single(),c.current().actorId(),c.current().actorGeneration(),c.current().actorScope(),actual.entryPlan());for(int i=0;i<actorFields.size();i++)equal(b,ActorGeometry.get(b,actor,record,actorFields.get(i)),actorExpected.get(i),c.denied());
        constant(b,ActorGeometry.get(b,actor,record,"kind"),ActorGeometry.code("KIND",c.value().type().kind()==TypeKind.THREAD?"THREAD":"TASK"),c.unknown());for(String name:List.of("actor_id","actor_generation","actor_scope","actor_lifetime","birth_observation","start_event"))nonzero(b,ActorGeometry.get(b,actor,record,name),c.unknown());
        Reg handleState=ActorGeometry.get(b,actor,record,"handle_state"),actorState=ActorGeometry.get(b,actor,record,"actor_state");require(b,not(b,eq(b,handleState,b.literal(ActorGeometry.code("HANDLE","UNKNOWN")))),c.unknown());constant(b,handleState,ActorGeometry.code("HANDLE","JOINABLE"),c.denied());require(b,not(b,eq(b,actorState,b.literal(ActorGeometry.code("ACTOR","UNKNOWN")))),c.unknown());
        Reg admitted=b.literal(0);for(String state:List.of("STARTED","RUNNING","TERMINAL"))admitted=binary(b,"OR",admitted,eq(b,actorState,b.literal(ActorGeometry.code("ACTOR",state))));nonzero(b,admitted,c.denied());equal(b,actual.resultTypeIndex(),c.env().index(b,c.env().graph().type(c.value().type().field("result_type"))),c.unknown());return c.value().single();
    }
    private static Reg reference(Context c,ReferenceGrant actual){
        grant(c,actual.grant());R8WordBuilder b=c.b();Type type=c.value().type();Reg id=c.value().single();Label nullRef=b.label("ssa-qualified-null"),done=b.label("ssa-qualified-reference-ready");b.branchZero(id,nullRef);
        Reference ref=R8NativeGuardLowering.reference(b,c.directory(),id,c.env().index(b,type),c.denied(),c.unknown());currentHolder(c,ref.descriptor());equal(b,field(b,ref.payload(),"ReferencePayload","owner_actor_id"),c.current().actorId(),c.denied());
        List<Reg> found=List.of(actual.allocation(),actual.generation(),actual.offset(),actual.lower(),actual.upper(),actual.rights(),actual.lifetime(),actual.lease(),actual.logicalView());List<Reg> expected=List.of(ref.allocationId(),ref.generation(),ref.offset(),ref.lower(),ref.upper(),ref.rights(),ref.life(),ref.leaseId(),field(b,ref.payload(),"ReferencePayload","logical_view_id"));for(int i=0;i<found.size();i++)equal(b,found.get(i),expected.get(i),c.unknown());
        nonzero(b,actual.scopeEvidence(),c.unavailable());nonzero(b,actual.membershipEvidence(),c.unavailable());constant(b,ref.rights(),type.field("rights").equals("RW")?3:1,c.denied());nonzero(b,ref.leaseId(),c.denied());
        Reg lease=lookup(b,table(b,c.directory(),LEASE,c.unknown()),ref.leaseId(),c.unknown());leaseLive(c,lease);equal(b,field(b,lease,LEASE,"allocation_id"),ref.allocationId(),c.unknown());equal(b,field(b,lease,LEASE,"generation"),ref.generation(),c.unknown());equal(b,field(b,lease,LEASE,"holder_scope"),actual.leaseHolder(),c.denied());atMost(b,field(b,lease,LEASE,"lower"),ref.lower(),c.denied());atMost(b,ref.upper(),field(b,lease,LEASE,"upper"),c.denied());expectedField(b,lease,LEASE,"access",R8NativeSidecars.enumCode("ENUM_LEASE_ACCESS","SHARED_SYNC"),c.denied());
        nonzero(b,actual.share(),c.denied());equal(b,field(b,lease,LEASE,"shared_scope"),actual.share(),c.unknown());Reg shared=lookup(b,table(b,c.directory(),SHARED,c.unknown()),actual.share(),c.unknown()),mode=field(b,shared,SHARED,"mode"),quiescence=field(b,shared,SHARED,"quiescence");require(b,not(b,eq(b,quiescence,code(b,"ENUM_QUIESCENCE","UNKNOWN"))),c.unknown());constant(b,quiescence,R8NativeSidecars.enumCode("ENUM_QUIESCENCE","ACTIVE"),c.denied());
        String access=type.field("access_mode");if(access.equals("ATOMIC"))constant(b,mode,R8NativeSidecars.enumCode("ENUM_SHARED_MODE","ATOMIC_ONLY"),c.denied());else if(access.equals("MUTEX_PROTECTED"))constant(b,mode,R8NativeSidecars.enumCode("ENUM_SHARED_MODE","MUTEX_PROTECTED"),c.denied());else require(b,binary(b,"OR",eq(b,mode,code(b,"ENUM_SHARED_MODE","ATOMIC_ONLY")),eq(b,mode,code(b,"ENUM_SHARED_MODE","MUTEX_PROTECTED"))),c.denied());
        equal(b,field(b,ref.allocation(),ALLOCATION,"shared_mode"),mode,c.unknown());equal(b,field(b,shared,SHARED,"original_owner"),field(b,ref.allocation(),ALLOCATION,"scope_id"),c.unknown());equal(b,field(b,ref.allocation(),ALLOCATION,"sync_binding_id"),actual.syncBinding(),c.unknown());nonzero(b,actual.syncBinding(),c.denied());
        equal(b,field(b,shared,SHARED,"original_owner"),field(b,ref.allocation(),ALLOCATION,"scope_id"),c.unknown());
        Reg heldScope=lookup(b,table(b,c.directory(),"OwnerScopeRecord",c.unknown()),actual.leaseHolder(),c.unknown());nonzero(b,field(b,heldScope,"OwnerScopeRecord","actor_id"),c.unknown());nonzero(b,field(b,heldScope,"OwnerScopeRecord","lifetime_id"),c.unknown());
        if(type.field("ownership").equals("SHARED_SYNC")){
            equal(b,actual.leaseHolder(),c.current().actorScope(),c.denied());Reg scope=lookup(b,table(b,c.directory(),"OwnerScopeRecord",c.unknown()),actual.leaseHolder(),c.unknown());
            equal(b,field(b,scope,"OwnerScopeRecord","actor_id"),c.current().actorId(),c.denied());constant(b,field(b,lease,LEASE,"parent_lease"),0,c.unknown());
            constant(b,sharedListContains(b,c.directory(),field(b,shared,SHARED,"dependent_views"),id,c.unknown()),0,c.unknown());
        }else{sharedMember(b,c.directory(),ref,shared,c.current().actorId(),c.current().actorScope(),c.denied(),c.unknown());}
        Label noView=b.label("ssa-qualified-no-view");b.branchZero(actual.logicalView(),noView);Reg view=lookup(b,table(b,c.directory(),"LogicalViewRecord",c.unknown()),actual.logicalView(),c.unknown());equal(b,field(b,view,"LogicalViewRecord","allocation_id"),ref.allocationId(),c.unknown());equal(b,field(b,view,"LogicalViewRecord","generation"),ref.generation(),c.unknown());atMost(b,field(b,view,"LogicalViewRecord","index"),field(b,view,"LogicalViewRecord","count"),c.denied());expectedField(b,view,"LogicalViewRecord","owner_kind",R8NativeSidecars.enumCode("ENUM_OWNER_KIND","LEASE"),c.unknown());equal(b,field(b,view,"LogicalViewRecord","owner_or_lease_id"),ref.leaseId(),c.unknown());b.mark(noView);b.jump(done);
        b.mark(nullRef);if(!R8TypedCore.bool(type.definition(),"nullable"))b.jump(c.denied());for(Reg r:List.of(actual.allocation(),actual.generation(),actual.offset(),actual.lower(),actual.upper(),actual.rights(),actual.lifetime(),actual.lease(),actual.leaseHolder(),actual.share(),actual.syncBinding(),actual.logicalView()))constant(b,r,0,c.unknown());b.mark(done);return id;
    }
    private record Key(Reg identity,Reg generation,Reg offset,Reg present){}
    private static Key referenceKey(R8WordBuilder b,Environment env,Reg directory,ValueShape value,Label unknown){
        Reg id=value.single(),identity=b.fresh(),generation=b.fresh(),offset=b.fresh(),present=b.fresh();for(Reg r:List.of(identity,generation,offset,present))b.literal(r,0);Label done=b.label("ssa-compare-null-reference");b.branchZero(id,done);Reference ref=R8NativeGuardLowering.reference(b,directory,id,env.index(b,value.type()),unknown,unknown);b.move(identity,ref.allocationId());b.move(generation,ref.generation());b.move(offset,ref.offset());b.literal(present,1);b.mark(done);return new Key(identity,generation,offset,present);
    }
    static Reg equal(R8WordBuilder b,Environment env,Reg directory,Node source,ValueShape left,ValueShape right,Authority authority,Label unavailable,Label denied,Label unknown){
        if(!left.type().equals(right.type())||!supports(left.type())||!left.type().comparable()||(left.type().kind()!=TypeKind.FUNCTION_REF&&left.type().kind()!=TypeKind.REFERENCE))throw invalid("Only an exact comparable function/reference carrier has direct SSA equality");
        validate(b,env,directory,source,left,false,authority,unavailable,denied,unknown);validate(b,env,directory,source,right,false,authority,unavailable,denied,unknown);
        if(left.type().kind()==TypeKind.REFERENCE){Key a=referenceKey(b,env,directory,left,unknown),c=referenceKey(b,env,directory,right,unknown);return and(b,eq(b,a.present(),c.present()),and(b,eq(b,a.identity(),c.identity()),and(b,eq(b,a.generation(),c.generation()),eq(b,a.offset(),c.offset()))));}
        Reg a=valueDescriptor(b,directory,left.single(),"function_ref",env.index(b,left.type()),unknown),c=valueDescriptor(b,directory,right.single(),"function_ref",env.index(b,right.type()),unknown),ap=fixedPayload(b,directory,a,"FUNCTION_REF_PAYLOAD",unknown),cp=fixedPayload(b,directory,c,"FUNCTION_REF_PAYLOAD",unknown);
        return and(b,eq(b,field(b,ap,FUNCTION,"code_identity"),field(b,cp,FUNCTION,"code_identity")),eq(b,field(b,ap,FUNCTION,"module_generation"),field(b,cp,FUNCTION,"module_generation")));
    }
}
