package aic;

import aic.R8GuardChannel.Ref;
import aic.R8NativeLedgerBootstrap.Region;
import aic.R8NativeSidecars.RecordImage;
import aic.R8LinuxLinkMeter.CallbackAccess;
import aic.R8LinuxLinkMeter.CallbackRegion;
import aic.R8LinuxServiceCallback.Invocation;
import aic.R8LinuxServiceCallback.Source;
import aic.R8LinuxServiceCallback.Successor;
import aic.R8LinuxServiceCallback.FileOpen;
import aic.R8LinuxServiceCallback.OpenHandle;
import aic.R8LinuxServiceCallback.CountedBuffer;
import aic.R8LinuxServiceCallback.FileIdentityObservation;
import aic.R8LinuxServiceCallback.IdentityClaim;
import aic.R8LinuxServiceCallback.ClaimBytes;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.*;

/** Controller-owned observation of the current native service occurrence and its protected token chain. */
final class R8LinuxServiceSourceAuthority implements R8LinuxServiceCallback.SourceAuthority {
    static final String DESCRIPTOR="DescriptorHeader",SLICE="SliceDescriptor",TOKEN="EffectTokenPayload",CAPABILITY="CapabilityPayload",OWNER="OwnerScopeRecord";
    record Slot(long id,long generation,long address){}
    record Pool(Region backing,List<Slot> slots,Region capabilityBacking,List<Slot> capabilitySlots){
        Pool{slots=List.copyOf(slots);capabilitySlots=List.copyOf(capabilitySlots);require((capabilityBacking==null)==capabilitySlots.isEmpty(),"Actual file capability reservation geometry differs");}
        long additionalDescriptorCount(){return Math.addExact((long)slots.size(),capabilitySlots.size());}
    }
    private record Row(long address,byte[] bytes,RecordImage image){long word(String name){return image.word(name).longValueExact();}}
    private record Table(R8NativeMemoryBootstrap.Table grant,long header,long used){}
    private record Occurrence(long actor,long generation,long scope,long worker,long workerGeneration,long sequence,long ordinal,long reservation,long outcomeSequence,Ref proof){}
    private record Pending(long replacement,Slot slot,Row original,long type,long scope){}
    private record PendingOpen(long descriptor,Slot payload,long type,long resourceScope,long lifetime,Ref proof){}
    private record IssuedFile(long descriptor,long payload,long actor,long type,long scope,long lifetime,R8LinuxServiceEffects.HandleKey handle,Ref evidence){}
    private record PathRead(Row descriptor,Row view,Row allocation,long address,long extent,byte[] bytes,Ref immutableRegistration){}
    private final R8LinuxStartupCoordinator.Target target;
    private final R8GuardSupervisor supervisor;
    private final R8EffectBroker.Lease lease;
    private final R8NativeServiceEvidenceRegistry registry;
    private final R8LinuxServiceEffects backend;
    private final R8NativeMemoryBootstrap.Result memory;
    private final R8NativeRuntimeTablesBootstrap.Result runtime;
    private final R8NativeRuntimeTablesBootstrap.WorkerRoot root;
    private final Pool pool;
    private final List<R8LinuxEntryIssuance.Issued> issued;
    private final long deadline;
    private final Map<Long,Pending> pending=new HashMap<>();
    private final Map<Long,Successor> settled=new HashMap<>();
    private final Set<Long> originalContinuations=new HashSet<>();
    private final Map<Long,PendingOpen> pendingOpen=new HashMap<>();
    private final Map<Long,IssuedFile> issuedFiles=new HashMap<>();
    private final Map<Long,IssuedFile> issuedByToken=new HashMap<>();
    private final Map<Long,Ref> refusedOpen=new HashMap<>();
    private final Map<Long,Ref> retiredHandles=new HashMap<>();
    private record DiagnosticReservation(long rowOrdinal,Row free,long arena,long arenaBase,long charge,long lower,long upper,Ref evidence){}
    private final Map<Long,DiagnosticReservation> diagnosticReservations=new HashMap<>();
    private int nextSlot,nextCapability;

    R8LinuxServiceSourceAuthority(R8LinuxStartupCoordinator.Target target,R8EffectBroker.Lease lease,R8NativeServiceEvidenceRegistry registry,R8LinuxServiceEffects backend,
                                 R8NativeMemoryBootstrap.Result memory,R8NativeRuntimeTablesBootstrap.Result runtime,R8NativeRuntimeTablesBootstrap.WorkerRoot root,Pool pool,long deadline){
        this(target,lease,registry,backend,memory,runtime,root,pool,List.of(),deadline);
    }
    R8LinuxServiceSourceAuthority(R8LinuxStartupCoordinator.Target target,R8EffectBroker.Lease lease,R8NativeServiceEvidenceRegistry registry,R8LinuxServiceEffects backend,
                                 R8NativeMemoryBootstrap.Result memory,R8NativeRuntimeTablesBootstrap.Result runtime,R8NativeRuntimeTablesBootstrap.WorkerRoot root,Pool pool,List<R8LinuxEntryIssuance.Issued> issued,long deadline){
        this.target=Objects.requireNonNull(target);supervisor=target.local().supervisor();this.lease=Objects.requireNonNull(lease);this.registry=Objects.requireNonNull(registry);this.backend=Objects.requireNonNull(backend);
        this.memory=Objects.requireNonNull(memory);this.runtime=Objects.requireNonNull(runtime);this.root=Objects.requireNonNull(root);this.pool=Objects.requireNonNull(pool);this.issued=List.copyOf(issued);this.deadline=deadline;
        require(lease.id.equals(target.local().lease().leaseId())&&runtime.publication().roots().get(root.worker()).equals(root)&&root.memoryDirectory().equals(memory.publication().directoryAddress()),"Actual native service authority differs from held target");
    }

    static Pool preallocate(R8ProtectedNativeManagedPlan.Binding binding,R8GuardSupervisor supervisor,R8LinuxRuntimeBackings physical,R8LinuxRuntimeRegistry registry,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        Map<String,Object> selected=supervisor.readNativeAdmissionContent(binding.actualControllerAdmission());Ref containment=Ref.read(selected.get("actual_containment_ref"));supervisor.verifyControllerNativeProof(containment);
        long maximum=Math.min(binding.stepAllowance(),binding.grant().profile().cap("record_count")),count=0,openCount=0;
        for(Object raw:Json.array(supervisor.readNativeAdmissionContent(containment).get("actual_effect_bounds"))){var effect=Json.object(raw);long uses=R8Budget.unsigned(effect.get("uses"));count=Math.addExact(count,Math.min(uses,maximum-count));if("io.file.open".equals(effect.get("service_id")))openCount=Math.addExact(openCount,Math.min(uses,maximum-openCount));}
        require(count>0,"Actual service token continuation reservation unavailable");
        int stride=R8NativeSidecars.stride(TOKEN),capacity=Math.toIntExact(count);Region backing=physical.allocate("NATIVE_SERVICE_TOKEN_SUCCESSORS",Math.multiplyExact(count,stride),8,check);
        List<Slot> slots=new ArrayList<>(capacity);for(int i=0;i<capacity;i++){
            check.check();long id=registry.id(),generation=registry.id(),at=Math.addExact(backing.address().longValueExact(),Math.multiplyExact((long)i,stride));
            registry.add(SLICE,id,generation,code("ENUM_SLICE_KIND","EFFECT_TOKEN_PAYLOAD"),stride,1,1,at,stride,backing.charge(),code("ENUM_ALLOC_STATE","LIVE"));slots.add(new Slot(id,generation,at));
        }
        Region capability=null;List<Slot> handles=new ArrayList<>();
        if(openCount>0){int capStride=R8NativeSidecars.stride(CAPABILITY);capability=physical.allocate("NATIVE_SERVICE_FILE_CAPABILITY_RESULTS",Math.multiplyExact(openCount,capStride),8,check);
            for(long i=0;i<openCount;i++){check.check();long id=registry.id(),generation=registry.id(),at=Math.addExact(capability.address().longValueExact(),Math.multiplyExact(i,capStride));registry.add(SLICE,id,generation,code("ENUM_SLICE_KIND","CAPABILITY_PAYLOAD"),capStride,1,1,at,capStride,capability.charge(),code("ENUM_ALLOC_STATE","LIVE"));handles.add(new Slot(id,generation,at));}}
        return new Pool(backing,slots,capability,handles);
    }

    @Override public List<CallbackRegion> writable(){
        var descriptor=memory.admission().tables().stream().filter(t->DESCRIPTOR.equals(t.geometry().id())).findFirst().orElseThrow();
        List<CallbackRegion> result=new ArrayList<>(List.of(new CallbackRegion(directoryGate(),4),new CallbackRegion(Math.addExact(tableAddress(descriptor),24),8),new CallbackRegion(descriptor.backing().address().longValueExact(),descriptor.backing().bytes()),new CallbackRegion(pool.backing().address().longValueExact(),pool.backing().bytes()),new CallbackRegion(Math.addExact(root.ledger().longValueExact(),128),8)));
        if(pool.capabilityBacking()!=null)result.add(new CallbackRegion(pool.capabilityBacking().address().longValueExact(),pool.capabilityBacking().bytes()));
        for(String kind:List.of("AllocationHeader","InitMapRecord","SliceDescriptor","FreeIntervalRecord")){
            var table=memory.admission().tables().stream().filter(t->kind.equals(t.geometry().id())).findFirst().orElseThrow();
            result.add(new CallbackRegion(Math.addExact(tableAddress(table),24),8));result.add(new CallbackRegion(table.backing().address().longValueExact(),table.backing().bytes()));
        }
        return List.copyOf(result);
    }

    @Override public synchronized Source observe(Invocation call,CallbackAccess access)throws IOException{
        require(System.nanoTime()-deadline<0,"Actual service authority deadline reached");
        var site=target.local().startupSources().services().get(call.sourceSite());require(site!=null&&Set.of("io.stream.seek","io.file.open","file.identity.observe","io.handle.close","io.stream.read","io.stream.write","io.stream.flush").contains(site.service()),"Actual retained service site is unavailable");
        boolean fileOpen=site.service().equals("io.file.open"),observeIdentity=site.service().equals("file.identity.observe");
        boolean close=site.service().equals("io.handle.close"),flush=site.service().equals("io.stream.flush");
        boolean countedRead=site.service().equals("io.stream.read"),countedWrite=site.service().equals("io.stream.write");
        boolean counted=countedRead||countedWrite;
        var module=target.local().startupSources().modules().stream().filter(m->m.module().equals(site.module())).findFirst().orElseThrow();
        Ref typed=module.inputs().get("typed_ir_ref"),service=site.plan().pinned().get("service_binding_ref");
        var attributes=supervisor.readNativeAdmissionContent(site.attributes());var source=Json.object(attributes.get("source"));
        String identity=R8ServiceDomain.bindingIdentity(site.module().moduleId(),Json.text(Json.array(source.get("function_scope")).get(0)),Json.text(source.get("original_id")),site.service());
        Map<String,Object> ir=supervisor.readNativeAdmissionContent(typed);var typedBinding=R8ServiceEvidence.table(ir,"SERVICE_BINDING/"+identity);
        require(site.service().equals(R8ServiceEvidence.serviceNodes(ir).get(identity))&&typedBinding.artifactId().equals(service.artifactId())&&typedBinding.sha256().equals(service.sha256())&&typedBinding.sizeBytes()==service.sizeBytes()&&typedBinding.location().equals(service.location()),"Actual service source is missing from the accepted TypedIR");
        Map<String,Object> binding=supervisor.readNativeAdmissionContent(service);
        var indices=Json.object(supervisor.readNativeAdmissionContent(module.inputs().get("native_registry_ref")).get("type_indices"));
        var declarations=new LinkedHashMap<String,Map<String,Object>>();for(Object raw:Json.array(Json.object(ir.get("module")).get("types"))){var type=Json.object(raw);require(declarations.putIfAbsent(Json.text(type.get("id")),type)==null,"Actual TypedIR type is ambiguous");}
        var helper=supervisor.readNativeAdmissionContent(site.plan().helper());var argumentLayout=supervisor.readNativeAdmissionContent(reference(helper,"args_layout_ref"));
        String rootOrHandleType=argumentType(argumentLayout,declarations,"capability_handle"),tokenType=argumentType(argumentLayout,declarations,"effect_token");
        long handleType=R8Budget.unsigned(indices.get(rootOrHandleType)),tokenTypeIndex=R8Budget.unsigned(indices.get(tokenType));
        var handleDeclaration=Json.object(declarations.get(rootOrHandleType).get("definition"));var tokenDeclaration=Json.object(declarations.get(tokenType).get("definition"));
        var rights=R8ServiceRegistry.capabilityClass(Json.text(handleDeclaration.get("kind_id")),Json.text(handleDeclaration.get("rights_class")));
        require(rootOrHandleType.equals(rights.typeId())&&rights.kind().equals(binding.get("capability_kind"))&&rights.rightsClass().equals(binding.get("rights_class")),"Actual service authorization type differs from the selected binding");
        Occurrence occurrence=occurrence(call.sourceSite(),access);long handleId=call.word(fileOpen||observeIdentity?"root":"handle");
        Row handle=descriptor(access,handleId,"capability_handle",handleType,occurrence),token=descriptor(access,call.word("effect"),"effect_token",tokenTypeIndex,occurrence);
        Row capability=payload(access,handle,"CAPABILITY_PAYLOAD",CAPABILITY),effectToken=payload(access,token,"EFFECT_TOKEN_PAYLOAD",TOKEN);
        require(capability.word("owner_actor")==occurrence.actor()&&capability.word("lifetime")>0&&capability.word("scope")>0,"Actual capability payload custody differs");
        var handleKey=new R8LinuxServiceEffects.HandleKey(n(capability.word("handle")),n(capability.word("generation")));
        String domain=Json.text(binding.get("effect_domain"));require(domain.equals(tokenDeclaration.get("effect_domain")),"Actual token nominal domain differs");long domainId=effectToken.word("domain");verifyDomain(access,domainId,domain);
        long sequence=effectToken.word("sequence"),predecessor=effectToken.word("predecessor");require(sequence>=0&&predecessor>=0&&(sequence==0)==(predecessor==0),"Actual token chain predecessor differs");
        long tokenPayload=token.word("payload_ref");Map<String,Object> canonical=canonicalToken(occurrence,domain,tokenPayload,sequence);
        Ref predecessorRef=null,entryTokenRef=null;
        if(predecessor==0){
            var initial=entry(tokenPayload,"EFFECT_TOKEN",occurrence,tokenType,tokenTypeIndex);
            require(domain.equals(initial.effectDomain())&&initial.resourceScope()==domainId,"Actual authorized entry effect domain differs");entryTokenRef=initial.proof();
        }else{
            predecessorRef=registry.retainedEvent(n(predecessor));require(predecessorRef!=null,"Actual predecessor effect observation is not durably retained");
            var before=supervisor.readNativeAdmissionContent(predecessorRef);Map<String,Object> continuation=Json.object(before.get("token_out"));
            require("KNOWN".equals(continuation.get("kind"))&&canonical.equals(continuation.get("value")),"Actual predecessor did not issue the selected live token");
        }
        Map<String,Object> attrs=Json.object(Json.object(attributes.get("source_syntax")).get("attrs"));Map<String,Object> budget=Json.object(attrs.getOrDefault("declared_limit",attrs.get("budget_ref")));
        String effectId=Json.text(budget.get("effect_permission_ref"));
        R8EffectBroker.EffectKey effect;FileOpen open=null;FileIdentityObservation identityObservation=null;CountedBuffer countedBuffer=null;Ref handleAdmission,handleOrigin,pathProof=null;
        Map<String,Object> operands;
        if(fileOpen){
            require(rights.kind().equals("ROOT")&&call.word("path_encoding")==0&&call.word("mode")>=0&&call.word("mode")<R8LinuxServiceEffects.OpenMode.values().length,"Actual POSIX rooted file open operands differ");
            var initial=entry(handle.word("payload_ref"),"ROOT",occurrence,rootOrHandleType,handleType);
            require(initial.handle()==capability.word("handle")&&initial.handleGeneration()==capability.word("generation")&&initial.resourceScope()==capability.word("scope")&&initial.lifetime()==capability.word("lifetime")&&initial.root()!=null&&initial.rootIdentity().equals(R8FileIdentity.identity(initial.root())),"Actual authorized entry root payload differs");
            var mode=R8LinuxServiceEffects.OpenMode.values()[Math.toIntExact(call.word("mode"))];var modeRow=Json.object(Json.array(R8Product.current().linesAsset("DP10_FinalOpenedFileResult.jsonl").get(0).get("modes")).get(mode.ordinal()));
            require(mode.name().equals(modeRow.get("mode"))&&rights.rights().containsAll(R8ServiceRegistry.strings(modeRow.get("root_required_rights")))&&(mode==R8LinuxServiceEffects.OpenMode.OPEN_EXISTING_R||initial.rootAccess()!=R8Policy.RootAccess.READ_ONLY),"Actual root lacks selected open-mode rights");
            String normal=Json.text(Json.object(binding.get("normal_type")).get("value"));var resultDeclaration=declarations.get(normal);require(resultDeclaration!=null&&"variant".equals(resultDeclaration.get("kind")),"Actual OpenedFile variant is unavailable");
            var alternatives=Json.array(Json.object(resultDeclaration.get("definition")).get("alternatives"));require(alternatives.size()==6,"Actual OpenedFile mode population differs");var alternative=Json.object(alternatives.get(mode.ordinal()));
            require(mode.name().equals(alternative.get("id"))&&Integer.toString(mode.ordinal()).equals(alternative.get("tag_value")),"Actual OpenedFile selected mode differs");
            String issuedType=Json.text(Json.object(alternative.get("payload_type")).get("value"));var issuedDeclaration=Json.object(declarations.get(issuedType).get("definition"));var fileRights=R8ServiceRegistry.capabilityClass(Json.text(issuedDeclaration.get("kind_id")),Json.text(issuedDeclaration.get("rights_class")));
            require(issuedType.equals(fileRights.typeId())&&"FILE".equals(fileRights.kind())&&fileRights.rights().containsAll(R8ServiceRegistry.strings(modeRow.get("minimum_file_rights")))&&R8ServiceRegistry.strings(modeRow.get("maximum_file_rights")).containsAll(fileRights.rights()),"Actual selected file result violates the adopted mode-specific rights class");
            require(argumentLayoutContains(argumentLayout,R8ResultTypes.helperId("PathBytes",List.of())),"Actual file open path is not the adopted nominal type");
            PathRead path=readPath(access,call,R8Budget.unsigned(indices.get("bytes")),occurrence);
            effect=new R8EffectBroker.EffectKey(effectId,site.service(),initial.resourceId());
            var admission=backend.inspectOpen(effect,initial.root(),path.bytes(),mode,initial.rootAccess(),initial.rootIdentity(),deadline);
            // The root issuance is independently retained and its exact source
            // slots are the authorized namespace for this handle opening.
            verifyRootSlot(initial,admission,path.bytes());
            open=new FileOpen(initial.root(),path.bytes(),mode,admission,R8Budget.unsigned(indices.get(issuedType)),initial.handle(),initial.handleGeneration(),initial.resourceScope(),initial.lifetime(),path.address(),path.extent());
            handleAdmission=admission.evidence();handleOrigin=initial.proof();
            pathProof=evidence("linux-service-path-readback","ACTUAL_LINUX_SERVICE_PATH_READBACK","actual_descriptor_ref",retainBytes("linux-service-path-descriptor",path.descriptor().bytes()).wire(),"actual_view_ref",retainBytes("linux-service-path-view",path.view().bytes()).wire(),"actual_allocation_ref",retainBytes("linux-service-path-allocation",path.allocation().bytes()).wire(),"actual_path_ref",retainBytes("linux-service-path-bytes",path.bytes()).wire(),"actual_address",Long.toString(path.address()),"actual_extent",Long.toString(path.extent()),"actual_immutable_constant_registration_ref",path.immutableRegistration()==null?null:path.immutableRegistration().wire(),"actual_open_admission_ref",handleAdmission.wire());
            operands=Json.obj("root_descriptor",Long.toString(handleId),"mode",mode.name(),"path_sha256",Archive.sha256(path.bytes()),"file_type",issuedType,"actual_path_ref",pathProof.wire());
        }else if(observeIdentity){
            require(rights.kind().equals("ROOT")&&rights.rights().contains("IDENTIFY")&&call.word("path_encoding")==0,"Actual rooted identity source lacks exact IDENTIFY authority");
            var initial=entry(handle.word("payload_ref"),"ROOT",occurrence,rootOrHandleType,handleType);
            require(initial.handle()==capability.word("handle")&&initial.handleGeneration()==capability.word("generation")&&initial.resourceScope()==capability.word("scope")&&initial.lifetime()==capability.word("lifetime")&&initial.root()!=null&&initial.rootIdentity().equals(R8FileIdentity.identity(initial.root())),"Actual authorized identity root custody differs");
            require(argumentLayoutContains(argumentLayout,R8ResultTypes.helperId("PathBytes",List.of())),"Actual identity path nominal type differs");
            PathRead path=readPath(access,call,R8Budget.unsigned(indices.get("bytes")),occurrence);
            effect=new R8EffectBroker.EffectKey(effectId,site.service(),initial.resourceId());var admission=backend.inspectIdentity(effect,initial.root(),path.bytes(),initial.rootAccess(),initial.rootIdentity(),deadline);verifyRootSlot(initial,admission,path.bytes());
            identityObservation=new FileIdentityObservation(initial.root(),path.bytes(),admission,initial.handle(),initial.handleGeneration(),initial.resourceScope(),initial.lifetime(),path.address(),path.extent());
            handleAdmission=admission.evidence();handleOrigin=initial.proof();
            pathProof=evidence("linux-service-identity-path-readback","ACTUAL_LINUX_SERVICE_PATH_READBACK","actual_descriptor_ref",retainBytes("linux-service-path-descriptor",path.descriptor().bytes()).wire(),"actual_view_ref",retainBytes("linux-service-path-view",path.view().bytes()).wire(),"actual_allocation_ref",retainBytes("linux-service-path-allocation",path.allocation().bytes()).wire(),"actual_path_ref",retainBytes("linux-service-path-bytes",path.bytes()).wire(),"actual_address",Long.toString(path.address()),"actual_extent",Long.toString(path.extent()),"actual_immutable_constant_registration_ref",path.immutableRegistration()==null?null:path.immutableRegistration().wire(),"actual_identity_admission_ref",handleAdmission.wire());
            operands=Json.obj("root_descriptor",Long.toString(handleId),"path_sha256",Archive.sha256(path.bytes()),"actual_path_ref",pathProof.wire());
        }else{
            String right=close?"CLOSE":flush?"FLUSH":countedRead?"READ":countedWrite?"WRITE":"SEEK";
            require(rights.rights().contains(right),"Actual file capability lacks selected service right");
            IssuedFile actual=issuedFiles.get(handle.word("payload_ref"));require(actual!=null&&actual.actor()==occurrence.actor()&&actual.type()==handleType&&actual.handle().equals(handleKey)&&actual.scope()==capability.word("scope")&&actual.lifetime()==capability.word("lifetime"),"Actual held seek capability has no retained file issuance");
            supervisor.verifyControllerNativeProof(actual.evidence());handleOrigin=actual.evidence();require(!retiredHandles.containsKey(actual.payload()),"Actual file handle already retired");
            if(close){effect=backend.closeEffect(handleKey,effectId);handleAdmission=backend.inspectClose(handleKey,effect,deadline).evidence();operands=Json.obj("handle_descriptor",Long.toString(handleId),"handle",capability.word("handle"),"handle_generation",capability.word("generation"));}
            else if(flush){effect=backend.flushEffect(handleKey,effectId);handleAdmission=backend.inspectFlush(handleKey,effect,deadline).evidence();operands=Json.obj("handle_descriptor",Long.toString(handleId),"handle",capability.word("handle"),"handle_generation",capability.word("generation"));}
            else if(counted){
                String bufferType=argumentType(argumentLayout,declarations,"reference");long bufferTypeIndex=R8Budget.unsigned(indices.get(bufferType));
                var bufferDeclaration=Json.object(declarations.get(bufferType).get("definition"));
                require("ORDINARY".equals(bufferDeclaration.get("access_mode")),"Actual counted stream reference requires ordinary access");
                countedBuffer=countedBuffer(access,call,bufferTypeIndex,occurrence,countedRead);
                effect=backend.countedEffect(handleKey,effectId,site.service());
                var admitted=backend.inspectCounted(handleKey,effect,countedRead,countedBuffer.requested(),deadline);
                handleAdmission=admitted.evidence();
                operands=Json.obj("handle_descriptor",Long.toString(handleId),"handle",capability.word("handle"),"handle_generation",capability.word("generation"),
                        "buffer_descriptor",Long.toString(countedBuffer.descriptor()),"buffer_type",bufferType,"requested",Long.toString(countedBuffer.requested()),
                        "actual_buffer_ref",countedBuffer.evidence().wire());
            }else{effect=backend.seekEffect(handleKey,effectId);var origin=R8LinuxServiceEffects.Origin.values()[Math.toIntExact(call.word("origin"))];var admitted=backend.inspectSeek(handleKey,effect,origin,deadline);
            handleAdmission=admitted.evidence();operands=Json.obj("handle_descriptor",Long.toString(handleId),"handle",capability.word("handle"),"handle_generation",capability.word("generation"),"offset",Long.toString(call.word("offset")),"origin",origin.name());}
        }
        target.local().binding().grant().requireEffect(effect.effectId(),effect.serviceId(),lease.plan.operationId(),effect.resourceId());
        Ref physical=evidence("linux-service-source-readback","ACTUAL_LINUX_SERVICE_SOURCE_READBACK","actual_occurrence_ref",occurrence.proof().wire(),"actual_handle_descriptor_ref",retainBytes("linux-service-handle-descriptor",handle.bytes()).wire(),"actual_capability_payload_ref",retainBytes("linux-service-handle-payload",capability.bytes()).wire(),"actual_token_descriptor_ref",retainBytes("linux-service-token-descriptor",token.bytes()).wire(),"actual_token_payload_ref",retainBytes("linux-service-token-payload",effectToken.bytes()).wire(),"actual_predecessor_ref",predecessorRef==null?null:predecessorRef.wire(),"actual_entry_token_ref",entryTokenRef==null?null:entryTokenRef.wire(),"actual_handle_issuance_ref",handleOrigin.wire(), "actual_path_ref",pathProof==null?null:pathProof.wire(),"actual_counted_buffer_ref",countedBuffer==null?null:countedBuffer.evidence().wire(),"actual_handle_admission_ref",handleAdmission.wire());
        Ref values=evidence("linux-service-input-values","ACTUAL_LINUX_SERVICE_INPUT_VALUES","actual_source_ref",physical.wire(),"actual_operands",operands,"effect_token",canonical);
        Ref authority=evidence("linux-service-input-authority","ACTUAL_LINUX_SERVICE_INPUT_AUTHORITY","actual_source_ref",physical.wire(),"actual_service_binding_ref",service.wire(),"actual_effect_id",effect.effectId(),"actual_effect_resource_id",effect.resourceId(),"actual_handle_admission_ref",handleAdmission.wire(),"actual_authorization_ref",lease.plan.authorization().wire());
        return new Source(physical,typed,identity,effect,fileOpen||observeIdentity?null:handleKey,handleId,occurrence.actor(),occurrence.generation(),occurrence.scope(),occurrence.worker(),occurrence.workerGeneration(),occurrence.sequence(),occurrence.ordinal(),occurrence.reservation(),occurrence.outcomeSequence(),call.word("effect"),tokenPayload,domainId,sequence,predecessor,canonical,values,authority,predecessorRef,open,countedBuffer,identityObservation);
    }

    private static Ref reference(Map<String,Object> source,String key){var ref=R8EvidenceStore.ContentRef.read(source.get(key));require(ref.present(),"Actual native source reference unavailable: "+key);return new Ref(ref.artifactId(),ref.sha256(),ref.sizeBytes(),ref.mediaType(),ref.location());}
    private static boolean argumentLayoutContains(Map<String,Object> layout,String type){return Json.array(layout.get("slots")).stream().map(Json::object).anyMatch(slot->type.equals(slot.get("type_id")));}
    private static String argumentType(Map<String,Object> layout,Map<String,Map<String,Object>> types,String kind){
        List<String> candidates=Json.array(layout.get("slots")).stream().map(Json::object).map(slot->Json.text(slot.get("type_id"))).filter(id->types.containsKey(id)&&kind.equals(types.get(id).get("kind"))).toList();require(candidates.size()==1,"Exact actual native service argument type unavailable: "+kind);return candidates.get(0);
    }
    private R8LinuxEntryIssuance.Issued entry(long payload,String kind,Occurrence source,String type,long typeIndex){
        var candidates=issued.stream().filter(value->value.payloadId()==payload&&kind.equals(String.valueOf(value.kind()))).toList();require(candidates.size()==1,"Actual trusted entry issuance was not retained: "+kind);
        var actual=candidates.get(0);require(actual.actor()==source.actor()&&actual.generation()==source.generation()&&actual.typeId().equals(type)&&actual.typeIndex()==typeIndex,"Actual trusted entry issuance type/actor differs");supervisor.verifyControllerNativeProof(actual.proof());return actual;
    }
    private void verifyRootSlot(R8LinuxEntryIssuance.Issued initial,R8LinuxServiceEffects.OpenAdmission admission,byte[] relative){
        Map<String,Object> proof=supervisor.readNativeAdmissionContent(initial.proof());
        require("ACTUAL_LINUX_ENTRY_ISSUANCE".equals(proof.get("kind"))&&initial.rootIdentity().equals(admission.rootIdentity()),"Actual root issuance or root identity differs from open admission");
        List<R8EffectBroker.FileAllowance> allowed=lease.reservation.files().stream().filter(slot->slot.slotId().equals(admission.fileSlot())).toList();require(allowed.size()==1,"Actual open file slot not uniquely reserved");var file=allowed.get(0);
        require(file.path().startsWith(initial.root())&&Arrays.equals(initial.root().relativize(file.path()).toString().getBytes(StandardCharsets.UTF_8),relative),"Actual root-issued relative file slot differs");
        var matches=Json.array(proof.get("actual_file_slots")).stream().map(Json::object).filter(slot->admission.fileSlot().equals(slot.get("slot_id"))&&file.path().toString().equals(slot.get("path"))&&file.access().name().equals(slot.get("access"))&&Boolean.valueOf(file.existing()).equals(slot.get("existing"))&&initial.rootIdentity().equals(slot.get("root_identity"))).toList();
        require(matches.size()==1,"Actual owner-approved entry root did not authorize this file slot");
    }
    private PathRead readPath(CallbackAccess access,Invocation call,long type,Occurrence occurrence)throws IOException{
        long length=call.word("path_length");require(length>0&&length<=4095,"Actual rooted path extent exceeds Linux admission");
        Row descriptor=find(access,table(access,DESCRIPTOR),call.word("path_descriptor"));
        require(descriptor.word("value_kind")==code("TYPE_KIND_CODE","bytes")&&descriptor.word("type_registry_index")==type&&descriptor.word("state")==code("ENUM_VALUE_STATE","LIVE")&&descriptor.word("owner_actor_id")==occurrence.actor(),"Actual pathname descriptor type/state/actor differs");
        Row view=payload(access,descriptor,"IMMUTABLE_VIEW_PAYLOAD","ImmutableViewPayload"),allocation=find(access,table(access,"AllocationHeader"),view.word("allocation_id"));
        long offset=view.word("offset"),size=allocation.word("size_bytes");require(view.word("length")==length&&allocation.word("generation")==view.word("generation")&&allocation.word("state")==code("ENUM_ALLOC_STATE","LIVE")&&allocation.word("rights_mask")==1&&offset>=0&&offset<=size&&length<=size-offset&&allocation.word("physical_base")>0,"Actual immutable pathname view backing differs");
        long address=Math.addExact(allocation.word("physical_base"),offset),charge=allocation.word("charge_id");
        require(target.local().runtimeBackings().regions().stream().anyMatch(r->r.charge()==charge&&address>=r.address().longValueExact()&&address-r.address().longValueExact()<=r.bytes()-length),"Actual pathname storage is outside protected admitted backing");
        Row init=find(access,table(access,"InitMapRecord"),allocation.word("init_bitmap_ref"));require(init.word("byte_size")==size,"Actual pathname initialization map extent differs");
        long first=offset/8,last=(Math.addExact(offset,length)-1)/8;byte[] known=null;
        if(init.word("evidence")==code("ENUM_INIT_EVIDENCE","PARTIAL"))known=pathBits(access,init.word("known_bits"),size,first,last);else require(init.word("evidence")==code("ENUM_INIT_EVIDENCE","KNOWN"),"Actual path initialization is unresolved");
        byte[] initialized=pathBits(access,init.word("initialized_bits"),size,first,last);
        for(long bit=offset;bit<offset+length;bit++){int index=Math.toIntExact(bit/8-first),mask=1<<(bit%8);require((initialized[index]&mask)!=0&&(known==null||(known[index]&mask)!=0),"Actual pathname byte uninitialized or unknown");}
        byte[] bytes=access.read(address,Math.toIntExact(length));require(bytes.length==length&&Arrays.equals(bytes,access.read(address,bytes.length)),"Actual stopped pathname readback differs");
        Ref immutableRegistration=null;
        if(descriptor.word("scope_id")!=occurrence.scope())immutableRegistration=verifyImmutablePath(access,call,occurrence,descriptor,view,allocation,type,bytes);
        return new PathRead(descriptor,view,allocation,address,size-offset,bytes,immutableRegistration);
    }
    /** A module's literal is admissible only through the independently retained
     * startup registration and fresh stopped native backing readback. Ordinary
     * handles, tokens and scope-owned paths keep their original custody checks. */
    private Ref verifyImmutablePath(CallbackAccess access,Invocation call,Occurrence occurrence,Row descriptor,Row view,Row allocation,long type,byte[] bytes)throws IOException{
        var site=target.local().startupSources().services().get(call.sourceSite());require(site!=null,"Actual immutable pathname module is unavailable");
        long scopeId=descriptor.word("scope_id"),contract=allocation.word("region_contract_id");Row scope=find(access,table(access,OWNER),scopeId);
        require(scope.word("scope_kind")==code("ENUM_SCOPE_KIND","MODULE")&&scope.word("actor_id")==occurrence.actor()&&scope.word("lifetime_id")>0&&allocation.word("scope_id")==scopeId&&allocation.word("owner_actor_id")==occurrence.actor()&&allocation.word("lifetime_id")==scope.word("lifetime_id")&&allocation.word("kind")==code("ENUM_ALLOCATION_KIND","STATIC")&&view.word("offset")==0&&allocation.word("size_bytes")==bytes.length,"Actual immutable module pathname custody differs");
        String key=R8NativeImmutableConstantLowering.key(site.module(),"bytes",bytes);byte[] expected=key.getBytes(StandardCharsets.US_ASCII);
        Row identity=find(access,table(access,"IdentityRecord"),contract);
        require(identity.word("namespace_kind")==code("ENUM_ID_NAMESPACE","BOUNDARY_CONTRACT")&&identity.word("module_index")==0&&identity.word("function_index")==0&&identity.word("block_index")==0&&identity.word("nominal_parent_scope_index")==0&&identity.word("byte_count")==expected.length,"Actual immutable pathname region identity differs");
        Row identityBytes=find(access,table(access,SLICE),identity.word("exact_ascii_bytes"));
        require(identityBytes.word("element_kind")==code("ENUM_SLICE_KIND","BYTE")&&identityBytes.word("used_count")==expected.length&&identityBytes.word("state")==code("ENUM_ALLOC_STATE","LIVE"),"Actual immutable pathname identity bytes unavailable");
        protectedExtent(identityBytes,expected.length);require(Arrays.equals(expected,access.read(identityBytes.word("base"),expected.length)),"Actual immutable pathname identity readback differs");
        supervisor.verifyControllerNativeProof(memory.admission().actualAdmission());var admission=supervisor.readNativeAdmissionContent(memory.admission().actualAdmission());
        Ref retained=reference(admission,"actual_immutable_constant_registration_ref");supervisor.verifyControllerNativeProof(retained);Map<String,Object> registration=supervisor.readNativeAdmissionContent(retained);
        require("ACTUAL_NATIVE_IMMUTABLE_CONSTANT_REGISTRATION".equals(registration.get("kind"))&&target.local().binding().plan().identity().equals(registration.get("identity")),"Actual immutable pathname startup registration differs");
        List<Map<String,Object>> matches=Json.array(registration.get("constants")).stream().map(Json::object).filter(row->site.module().wire().equals(row.get("module"))&&"bytes".equals(row.get("type_id"))&&Long.toString(type).equals(row.get("type_index"))&&key.equals(row.get("region_identity"))&&Long.toString(contract).equals(row.get("region_contract"))&&Long.toString(descriptor.word("descriptor_id")).equals(row.get("descriptor_id"))&&Long.toString(descriptor.word("payload_ref")).equals(row.get("payload_id"))&&Long.toString(allocation.word("allocation_id")).equals(row.get("allocation_id"))&&Long.toString(allocation.word("generation")).equals(row.get("allocation_generation"))&&Long.toString(scopeId).equals(row.get("module_scope"))&&Long.toString(scope.word("lifetime_id")).equals(row.get("module_lifetime"))&&Long.toString(allocation.word("physical_base")).equals(row.get("physical_address"))&&Long.toString(allocation.word("charge_id")).equals(row.get("backing_charge"))&&Integer.toString(bytes.length).equals(row.get("content_bytes"))&&Archive.sha256(bytes).equals(row.get("content_sha256"))).toList();
        require(matches.size()==1,"Actual immutable pathname has no unique retained startup backing registration");return retained;
    }
    private byte[] pathBits(CallbackAccess access,long id,long size,long first,long last)throws IOException{
        Row slice=find(access,table(access,SLICE),id);long byteSize=Math.addExact(size,7)/8;
        require(slice.word("element_kind")==code("ENUM_SLICE_KIND","INIT_BITMAP")&&slice.word("element_stride")==1&&slice.word("used_count")==byteSize&&slice.word("state")==code("ENUM_ALLOC_STATE","LIVE")&&last<byteSize,"Actual path bitmap extent differs");protectedExtent(slice,byteSize);byte[] bits=access.read(Math.addExact(slice.word("base"),first),Math.toIntExact(last-first+1));require(bits.length==last-first+1,"Actual path bitmap readback differs");return bits;
    }

    private record CountedPin(Row descriptor,Row reference,Row allocation,Row lease,long address,long offset,long extent){}
    private void inBacking(long charge,long address,long extent){
        require(charge>0&&address>0&&extent>0&&target.local().runtimeBackings().regions().stream()
                .anyMatch(r->r.charge()==charge&&address>=r.address().longValueExact()&&extent<=r.bytes()&&address-r.address().longValueExact()<=r.bytes()-extent),
                "Actual counted storage is outside protected admitted backing");
    }
    private CountedPin countedPin(CallbackAccess access,long descriptorId,long type,long leaseId,long requested,Occurrence occurrence,boolean receiving,boolean released)throws IOException{
        Row descriptor=descriptor(access,descriptorId,"reference",type,occurrence);
        Row reference=payload(access,descriptor,"REFERENCE_PAYLOAD","ReferencePayload");
        Row allocation=find(access,table(access,"AllocationHeader"),reference.word("allocation_id"));
        long offset=reference.word("offset"),size=allocation.word("size_bytes"),end=Math.addExact(offset,requested);
        long rights=receiving?3:1,charge=allocation.word("charge_id");
        require(requested>0&&reference.word("generation")==allocation.word("generation")
                &&allocation.word("state")==code("ENUM_ALLOC_STATE","LIVE")
                &&allocation.word("shared_mode")==code("ENUM_SHARED_MODE","EXCLUSIVE")
                &&allocation.word("owner_actor_id")==occurrence.actor()&&reference.word("owner_actor_id")==occurrence.actor()
                &&reference.word("lifetime_id")==allocation.word("lifetime_id")&&(reference.word("rights_mask")&rights)==rights
                &&(allocation.word("rights_mask")&rights)==rights&&reference.word("lower_bound")<=offset&&offset>=0
                &&end<=reference.word("upper_bound")&&reference.word("upper_bound")<=size,"Actual counted reference identity, range or authority differs");
        long base=allocation.word("physical_base"),charged=allocation.word("charged_extent_bytes");
        require(charged>=size,"Actual counted allocation charge extent differs");inBacking(charge,base,charged);
        Row pin=find(access,table(access,"LeaseRecord"),leaseId);
        long expectedState=code("ENUM_LEASE_STATE",released?"RELEASED":"ACTIVE"),expectedPins=released?0:1;
        require(pin.word("state")==expectedState&&pin.word("pin_count")==expectedPins&&allocation.word("pin_count")==expectedPins
                &&pin.word("allocation_id")==reference.word("allocation_id")&&pin.word("generation")==reference.word("generation")
                &&pin.word("holder_scope")==occurrence.scope()&&pin.word("lower")==offset&&pin.word("upper")==end
                &&pin.word("access")==code("ENUM_LEASE_ACCESS",receiving?"WRITE":"READ")&&pin.word("parent_lease")==reference.word("lease_id")
                &&pin.word("shared_scope")==0,"Actual counted ordinary pin custody differs");
        require(containsId(access,allocation.word("lease_table_ref"),leaseId),"Actual counted pin is absent from the allocation lease index");
        return new CountedPin(descriptor,reference,allocation,pin,Math.addExact(base,offset),offset,requested);
    }
    private List<Long> ids(CallbackAccess access,long sliceId)throws IOException{
        Row slice=find(access,table(access,SLICE),sliceId);
        long used=slice.word("used_count");
        require(slice.word("element_kind")==code("ENUM_SLICE_KIND","ID_WORD")&&slice.word("element_stride")==8
                &&used>=0&&used<=slice.word("capacity_count")&&used<=target.local().binding().grant().profile().cap("record_count")
                &&slice.word("state")==code("ENUM_ALLOC_STATE","LIVE"),"Actual protected ID index geometry differs");
        if(used==0)return List.of();
        long bytes=Math.multiplyExact(used,8);protectedExtent(slice,bytes);
        List<Long> values=new ArrayList<>();long prior=0;
        for(long i=0;i<used;i++){
            long id=ByteBuffer.wrap(access.read(Math.addExact(slice.word("base"),Math.multiplyExact(i,8)),8)).order(ByteOrder.LITTLE_ENDIAN).getLong();
            require(id>prior,"Actual protected ID index is not strictly ordered");values.add(id);prior=id;
        }
        return List.copyOf(values);
    }
    private boolean containsId(CallbackAccess access,long sliceId,long wanted)throws IOException{return ids(access,sliceId).contains(wanted);}
    private void verifyCountedInit(CallbackAccess access,CountedPin actual,long count)throws IOException{
        if(count==0)return;
        long size=actual.allocation().word("size_bytes"),offset=actual.offset(),first=offset/8,last=(Math.addExact(offset,count)-1)/8;
        Row init=find(access,table(access,"InitMapRecord"),actual.allocation().word("init_bitmap_ref"));
        require(init.word("byte_size")==size,"Actual counted initialization map extent differs");
        byte[] known=null;
        if(init.word("evidence")==code("ENUM_INIT_EVIDENCE","PARTIAL"))known=pathBits(access,init.word("known_bits"),size,first,last);
        else require(init.word("evidence")==code("ENUM_INIT_EVIDENCE","KNOWN"),"Actual counted initialization is unresolved");
        byte[] initialized=pathBits(access,init.word("initialized_bits"),size,first,last);
        for(long at=offset;at<offset+count;at++){int index=Math.toIntExact(at/8-first),mask=1<<(at%8);
            require((initialized[index]&mask)!=0&&(known==null||(known[index]&mask)!=0),"Actual counted prefix is not fully initialized and known");}
    }
    private void verifyCountedCells(CallbackAccess access,CountedPin actual,long count,boolean afterReceive)throws IOException{
        if(count==0)return;
        long id=actual.reference().word("allocation_id"),generation=actual.reference().word("generation"),end=Math.addExact(actual.offset(),count);
        Table cells=table(access,"TypedCellRecord"),types=table(access,"TypeLayoutRecord");
        for(long cellId:ids(access,actual.allocation().word("cell_table_ref"))){
            Row cell=find(access,cells,cellId);long lo=cell.word("lower"),hi=cell.word("upper");
            require(cell.word("allocation_id")==id&&cell.word("generation")==generation&&lo>=0&&lo<=hi&&hi<=actual.allocation().word("size_bytes"),"Actual counted typed cell index differs");
            if(lo>=hi||hi<=actual.offset()||lo>=end)continue;
            long state=cell.word("value_state");
            require(state!=code("ENUM_VALUE_STATE","UNKNOWN"),"Actual counted typed cell custody unresolved");
            if(state==code("ENUM_VALUE_STATE","VALID")){
                require(!afterReceive&&cell.word("owner_scope")==0&&(find(access,types,cell.word("type_index")).word("lifecycle_flags")&128)==0,"Actual counted receive overlaps an undisposed typed owner or retains a stale cell");
            }
        }
    }
    private static long eventWord(byte[] bytes,int offset){return ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN).getLong(offset);}
    private byte[] countedPinEvent(CallbackAccess access,Occurrence current,long site,CountedPin actual,long observation,boolean released)throws IOException{
        long guard=root.guard().longValueExact();byte[] prefix=access.read(guard,176);
        require(eventWord(prefix,0)==ByteBuffer.wrap("AICGOP1\0".getBytes(StandardCharsets.US_ASCII)).order(ByteOrder.LITTLE_ENDIAN).getLong()
                &&eventWord(prefix,8)==4&&eventWord(prefix,24)==target.local().binding().runtime().runtimeInstance()
                &&eventWord(prefix,32)==target.local().binding().runtime().ledgerId()
                &&eventWord(prefix,40)==target.local().binding().runtime().generation()
                &&eventWord(prefix,48)==target.local().binding().runtime().authorityId(),"Actual counted memory event root differs");
        inBacking(eventWord(prefix,72),guard,176);
        long base=eventWord(prefix,104),capacity=eventWord(prefix,112),charge=eventWord(prefix,120),used=eventWord(prefix,160);
        int stride=R8NativeOperationGuardRoot.MEMORY_EVENT_BYTES;
        require(used>0&&used<=capacity&&capacity<=target.local().binding().grant().profile().cap("record_count"),"Actual counted memory event capacity differs");
        inBacking(charge,base,Math.multiplyExact(capacity,stride));byte[] selected=null;
        long accessCode=actual.lease().word("access");
        for(long i=0;i<used;i++){
            require(System.nanoTime()-deadline<0,"Actual counted pin observation deadline reached");
            byte[] row=access.read(Math.addExact(base,Math.multiplyExact(i,stride)),stride);
            if(observation>0&&eventWord(row,0)!=observation)continue;
            if(eventWord(row,72)!=R8NativeOperationEvents.LEASE||eventWord(row,152)!=actual.lease().word("lease_id")||eventWord(row,208)!=(released?1:0))continue;
            require(selected==null&&eventWord(row,80)==R8NativeOperationEvents.KNOWN&&eventWord(row,16)==eventWord(prefix,24)
                    &&eventWord(row,24)==eventWord(prefix,40)&&eventWord(row,32)==site&&eventWord(row,40)==current.actor()
                    &&eventWord(row,48)==current.generation()&&eventWord(row,56)==current.sequence()&&eventWord(row,64)==current.ordinal()
                    &&eventWord(row,88)==charge&&eventWord(row,104)==current.scope()&&eventWord(row,128)==current.worker()
                    &&eventWord(row,136)==current.workerGeneration()&&eventWord(row,144)==actual.descriptor().word("descriptor_id")
                    &&eventWord(row,160)==actual.reference().word("allocation_id")&&eventWord(row,168)==actual.reference().word("generation")
                    &&eventWord(row,176)==current.scope()&&eventWord(row,184)==actual.offset()
                    &&eventWord(row,192)==Math.addExact(actual.offset(),actual.extent())&&eventWord(row,200)==accessCode
                    &&(released?eventWord(row,216)>0:eventWord(row,216)==0),"Actual counted pin event does not bind exact occurrence and range");
            selected=row;
        }
        require(selected!=null,"Actual counted pin event is not durably recorded in protected memory");return selected;
    }
    private CountedBuffer countedBuffer(CallbackAccess access,Invocation call,long type,Occurrence current,boolean receiving)throws IOException{
        long requested=call.word("length"),descriptorId=call.word("buffer"),leaseId=call.word("pin"),observation=call.word("pin_observation");
        require(requested>=0&&requested<=target.local().binding().grant().profile().cap("per_file_bytes")&&requested<=Integer.MAX_VALUE-8L,"Actual counted request exceeds admitted byte extent");
        if(requested==0){
            require(leaseId==0&&observation==0,"Zero counted request must not pin or touch bytes");
            Ref proof=evidence("linux-counted-zero-buffer","ACTUAL_LINUX_COUNTED_BUFFER_ADMISSION","actual_occurrence_ref",current.proof().wire(),"source_site",Long.toString(call.sourceSite()),
                    "actor",Long.toString(current.actor()),"scope",Long.toString(current.scope()),"descriptor",Long.toString(descriptorId),"requested","0","pin","0","receiving",receiving);
            return new CountedBuffer(descriptorId,type,0,0,0,0,0,0,0,0,0,current.scope(),current.actor(),call.sourceSite(),receiving,proof);
        }
        require(observation>0,"Actual counted pin observation unavailable");
        var actual=countedPin(access,descriptorId,type,leaseId,requested,current,receiving,false);
        byte[] pinEvent=countedPinEvent(access,current,call.sourceSite(),actual,observation,false);
        if(receiving)verifyCountedCells(access,actual,requested,false);else verifyCountedInit(access,actual,requested);
        Ref proof=evidence("linux-counted-buffer-admission","ACTUAL_LINUX_COUNTED_BUFFER_ADMISSION","actual_occurrence_ref",current.proof().wire(),
                "source_site",Long.toString(call.sourceSite()),"actor",Long.toString(current.actor()),"scope",Long.toString(current.scope()),"descriptor",Long.toString(descriptorId),
                "type_index",Long.toString(type),"allocation",Long.toString(actual.reference().word("allocation_id")),"generation",Long.toString(actual.reference().word("generation")),
                "offset",Long.toString(actual.offset()),"address",Long.toString(actual.address()),"extent",Long.toString(requested),"requested",Long.toString(requested),
                "pin",Long.toString(leaseId),"pin_observation",Long.toString(observation),"backing_charge",Long.toString(actual.allocation().word("charge_id")),"receiving",receiving,
                "actual_descriptor_ref",retainBytes("linux-counted-reference-descriptor",actual.descriptor().bytes()).wire(),
                "actual_reference_ref",retainBytes("linux-counted-reference-payload",actual.reference().bytes()).wire(),
                "actual_allocation_ref",retainBytes("linux-counted-allocation",actual.allocation().bytes()).wire(),
                "actual_pin_ref",retainBytes("linux-counted-pin",actual.lease().bytes()).wire(),"actual_pin_event_ref",retainBytes("linux-counted-pin-event",pinEvent).wire());
        return new CountedBuffer(descriptorId,type,actual.reference().word("allocation_id"),actual.reference().word("generation"),actual.offset(),actual.address(),requested,requested,
                leaseId,observation,actual.allocation().word("charge_id"),current.scope(),current.actor(),call.sourceSite(),receiving,proof);
    }
    private Occurrence countedOccurrence(Source source,CallbackAccess access)throws IOException{
        CountedBuffer buffer=Objects.requireNonNull(source.counted());supervisor.verifyControllerNativeProof(buffer.evidence());
        Occurrence current=occurrence(buffer.sourceSite(),access);
        require(current.actor()==source.actor()&&current.generation()==source.actorGeneration()&&current.scope()==source.scope()
                &&current.sequence()==source.semanticSequence()&&current.ordinal()==source.ordinal()&&current.reservation()==source.outcomeReservation(),"Actual counted source occurrence changed");return current;
    }
    private CountedPin reobserveCounted(Source source,CallbackAccess access,Occurrence current,boolean released)throws IOException{
        CountedBuffer buffer=source.counted();var actual=countedPin(access,buffer.descriptor(),buffer.typeIndex(),buffer.pinLease(),buffer.requested(),current,buffer.receiving(),released);
        require(actual.reference().word("allocation_id")==buffer.allocation()&&actual.reference().word("generation")==buffer.generation()
                &&actual.address()==buffer.address()&&actual.offset()==buffer.offset()&&actual.allocation().word("charge_id")==buffer.backingCharge(),"Actual counted buffer admission changed");return actual;
    }
    @Override public synchronized Ref verifyCountedPrefix(Source source,CallbackAccess access,byte[] expected,long count)throws IOException{
        CountedBuffer buffer=Objects.requireNonNull(source.counted());Occurrence current=countedOccurrence(source,access);
        require(buffer.requested()>0&&count>=0&&count<=buffer.requested()&&expected.length==count,"Actual counted prefix differs from admitted bound");
        var actual=reobserveCounted(source,access,current,false);countedPinEvent(access,current,buffer.sourceSite(),actual,buffer.pinObservation(),false);
        verifyCountedInit(access,actual,count);if(buffer.receiving())verifyCountedCells(access,actual,count,true);
        if(count>0)require(Arrays.equals(access.read(actual.address(),expected.length),expected),"Actual counted buffer prefix differs from confirmed OS bytes");
        return evidence("linux-counted-prefix-verification","ACTUAL_LINUX_COUNTED_PREFIX_VERIFICATION","actual_buffer_ref",buffer.evidence().wire(),
                "actual_occurrence_ref",current.proof().wire(),"confirmed_count",Long.toString(count),"actual_prefix_sha256",Archive.sha256(expected),"actual_init_prefix_confirmed",true,"actual_cells_invalidated",buffer.receiving());
    }
    @Override public synchronized Ref verifyCountedRelease(Source source,CallbackAccess access)throws IOException{
        CountedBuffer buffer=Objects.requireNonNull(source.counted());Occurrence current=countedOccurrence(source,access);
        if(buffer.requested()==0)return evidence("linux-counted-zero-pin-settlement","ACTUAL_LINUX_COUNTED_PIN_SETTLEMENT","actual_buffer_ref",buffer.evidence().wire(),"actual_occurrence_ref",current.proof().wire(),"no_pin",true);
        var actual=reobserveCounted(source,access,current,true);
        byte[] release=countedPinEvent(access,current,buffer.sourceSite(),actual,0,true);
        return evidence("linux-counted-pin-settlement","ACTUAL_LINUX_COUNTED_PIN_SETTLEMENT","actual_buffer_ref",buffer.evidence().wire(),
                "actual_occurrence_ref",current.proof().wire(),"actual_released_lease_ref",retainBytes("linux-counted-released-lease",actual.lease().bytes()).wire(),
                "actual_release_event_ref",retainBytes("linux-counted-release-event",release).wire(),"release_observation",Long.toString(eventWord(release,0)));
    }
    @Override public synchronized Successor zeroCounted(Source source,CallbackAccess access)throws IOException{
        require(source.counted()!=null&&source.counted().requested()==0&&!pending.containsKey(source.token())&&!settled.containsKey(source.token()),"Actual zero-count token custody differs");
        return transferOriginal(source,null,access);
    }
    @Override public synchronized Successor rejectCounted(Source source,R8LinuxServiceEffects.Result refusal,CallbackAccess access)throws IOException{
        supervisor.verifyControllerNativeProof(refusal.evidence());require(source.counted()!=null&&refusal.start()==R8EffectRuntime.Start.NOT_STARTED&&refusal.kind()==R8EffectRuntime.Kind.NOT_STARTED&&refusal.nativeError()==0&&"RESOURCE.LIMIT".equals(refusal.facts().get("registered_code"))&&Boolean.FALSE.equals(refusal.facts().get("actual_dispatch_started")),"Actual prestart refusal reason unavailable");return transferOriginal(source,refusal.evidence(),access);
    }
    private Successor transferOriginal(Source source,Ref refusal,CallbackAccess access)throws IOException{
        require(!pending.containsKey(source.token())&&!settled.containsKey(source.token()),"Actual unstarted token custody differs");
        countedOccurrence(source,access);Table descriptors=table(access,DESCRIPTOR);Row original=find(access,descriptors,source.token());
        require(original.word("state")==code("ENUM_VALUE_STATE","LIVE")&&original.word("payload_ref")==source.tokenPayload()&&original.word("owner_actor_id")==source.actor()&&original.word("scope_id")==source.scope(),"Actual zero-count original token differs");
        Row token=payload(access,original,"EFFECT_TOKEN_PAYLOAD",TOKEN);
        require(token.word("sequence")==source.sequence()&&token.word("domain")==source.domain()&&token.word("predecessor")==source.predecessor(),"Actual zero-count token chain changed");
        Ref proof=evidence("linux-counted-unstarted-token","ACTUAL_LINUX_COUNTED_UNSTARTED_TOKEN_TRANSFER","actual_source_ref",source.evidence().wire(),"actual_original_descriptor_ref",retainBytes("linux-counted-zero-token-descriptor",original.bytes()).wire(),"actual_original_payload_ref",retainBytes("linux-counted-zero-token-payload",token.bytes()).wire(),"actual_external_dispatch",false,"actual_refusal_ref",refusal==null?null:refusal.wire());
        var successor=new Successor(source.token(),source.tokenPayload(),code("ENUM_VALUE_STATE","LIVE"),proof,source.canonicalToken());settled.put(source.token(),successor);originalContinuations.add(source.token());return successor;
    }

    @Override public synchronized long identity(CallbackAccess access)throws IOException{
        long ledger=root.ledger().longValueExact();Row actual=row(access,"LedgerDirectoryPrefix",ledger);
        require(actual.word("runtime_instance")==target.local().binding().runtime().runtimeInstance()&&actual.word("run_ledger_identity")==target.local().binding().runtime().ledgerId()&&actual.word("ledger_generation")==target.local().binding().runtime().generation()&&actual.word("authority_id")==target.local().binding().runtime().authorityId()&&actual.word("ledger_lock")==0,"Actual protected identity ledger differs or is locked");
        long id=actual.word("next_identity");require(id>0&&id<Long.MAX_VALUE,"Actual protected identity space exhausted");access.compareAndWrite(Math.addExact(ledger,128),word(id),word(id+1));return id;
    }
    @Override public synchronized Ref begin(Source source,CallbackAccess access)throws IOException{
        require(!pending.containsKey(source.token())&&!settled.containsKey(source.token())&&nextSlot<pool.slots().size(),"Actual successor backing or token already reserved");
        Table table=table(access,DESCRIPTOR);require(table.grant().capacity()-table.used()>=(source.open()==null?1:2),"Actual protected service result descriptor table exhausted");
        Row prior=find(access,table,source.token());require(prior.word("state")==code("ENUM_VALUE_STATE","LIVE")&&prior.word("owner_actor_id")==source.actor()&&prior.word("scope_id")==source.scope()&&prior.word("payload_ref")==source.tokenPayload(),"Actual pre-start token custody changed");
        long successor=identity(access);if(table.used()>0)require(rowAt(access,table,table.used()-1).word("descriptor_id")<successor,"Actual successor descriptor identity is not monotone");
        Slot slot=pool.slots().get(nextSlot);Row payload=find(access,table(access,SLICE),slot.id());require(payload.word("generation")==slot.generation()&&payload.word("base")==slot.address()&&payload.word("charge_id")==pool.backing().charge()&&Arrays.equals(access.read(slot.address(),24),new byte[24]),"Actual successor payload reservation differs");
        long address=Math.addExact(table.grant().backing().address().longValueExact(),Math.multiplyExact(table.used(),64));require(Arrays.equals(access.read(address,64),new byte[64]),"Actual successor descriptor slot is not virgin");
        locked(access,()->access.compareAndWrite(Math.addExact(prior.address(),24),word(code("ENUM_VALUE_STATE","LIVE")),word(code("ENUM_VALUE_STATE","UNKNOWN"))));
        pending.put(source.token(),new Pending(successor,slot,prior,prior.word("type_registry_index"),prior.word("scope_id")));nextSlot++;
        return evidence("linux-service-token-start","ACTUAL_LINUX_SERVICE_TOKEN_START_RESERVATION","actual_source_ref",source.evidence().wire(),"original_token",Long.toString(source.token()),"reserved_successor",Long.toString(successor),"actual_payload_slice",Long.toString(slot.id()),"actual_original_state","UNKNOWN");
    }
    @Override public synchronized Ref reserveDiagnostic(Source source,CallbackAccess access)throws IOException{
        require(!diagnosticReservations.containsKey(source.token()),"Actual diagnostic reservation already exists");
        boolean identity=source.identityObservation()!=null;long reserveBytes=identity?512:192;
        for(var demand:Map.of(DESCRIPTOR,identity?4:source.open()==null?3:4,"AllocationHeader",identity?3:2,"InitMapRecord",identity?3:2,SLICE,identity?12:8,"FreeIntervalRecord",2).entrySet()){
            var t=table(access,demand.getKey());require(t.grant().capacity()-t.used()>=demand.getValue(),"Actual terminal diagnostic metadata capacity unavailable: "+demand.getKey());
        }
        ServiceArena selected=serviceArena(source,access);long id=selected.id(),base=selected.base(),extent=selected.extent(),charge=selected.charge();byte[] arena=selected.image();
        Table free=table(access,"FreeIntervalRecord");for(long i=0;i<free.used();i++){
            Row row=rowAt(access,free,i);if(row.word("arena_id")!=id||row.word("state")!=code("ENUM_ALLOC_STATE","LIVE"))continue;
            long lower=row.word("lower"),upper=row.word("upper"),start=Math.addExact(lower,(-Math.addExact(base,lower))&7);
            require(lower>=0&&upper>lower&&upper<=extent,"Actual diagnostic free interval differs");if(upper-start<reserveBytes)continue;
            Ref proof=evidence("linux-service-diagnostic-backing","ACTUAL_LINUX_SERVICE_DIAGNOSTIC_BACKING","actual_source_ref",source.evidence().wire(),"actual_arena_ref",retainBytes("linux-service-diagnostic-arena",arena).wire(),"actual_free_interval_ref",retainBytes("linux-service-diagnostic-free",row.bytes()).wire(),"address",Long.toString(Math.addExact(base,start)),"extent",Long.toString(reserveBytes),"arena_charge",Long.toString(charge));
            diagnosticReservations.put(source.token(),new DiagnosticReservation(i,row,id,base,charge,start,upper,proof));return proof;
        }
        throw blocked("Actual terminal diagnostic heap capacity unavailable before dispatch");
    }
    private record ServiceArena(long id,long base,long extent,long charge,byte[] image,Region physical){}
    private ServiceArena serviceArena(Source source,CallbackAccess access)throws IOException{
        byte[] guard=access.read(root.guard().longValueExact(),176);var run=target.local().binding().runtime();
        require(eventWord(guard,0)==ByteBuffer.wrap("AICGOP1\0".getBytes(StandardCharsets.US_ASCII)).order(ByteOrder.LITTLE_ENDIAN).getLong()&&eventWord(guard,8)==4&&eventWord(guard,24)==run.runtimeInstance()&&eventWord(guard,32)==run.ledgerId()&&eventWord(guard,40)==run.generation()&&eventWord(guard,48)==run.authorityId(),"Actual service operation guard differs");inBacking(eventWord(guard,72),root.guard().longValueExact(),176);
        long directory=eventWord(guard,56),directoryCharge=eventWord(guard,64);inBacking(directoryCharge,directory,112);
        byte[] header=access.read(directory,112);long used=eventWord(header,64),capacity=eventWord(header,72),arenaBase=eventWord(header,56);
        require(eventWord(header,0)==ByteBuffer.wrap("AICARN1\0".getBytes(StandardCharsets.US_ASCII)).order(ByteOrder.LITTLE_ENDIAN).getLong()&&eventWord(header,8)==1&&eventWord(header,16)==112&&eventWord(header,24)==run.runtimeInstance()&&eventWord(header,32)==run.ledgerId()&&eventWord(header,40)==run.generation()&&eventWord(header,48)==run.authorityId()&&used>0&&used<=capacity&&capacity<=target.local().binding().grant().profile().cap("record_count")&&eventWord(header,80)==Math.multiplyExact(capacity,80),"Actual service arena directory differs");
        inBacking(eventWord(header,96),arenaBase,Math.multiplyExact(capacity,80));ServiceArena selected=null;long previous=0;
        for(long i=0;i<used;i++){
            byte[] row=access.read(Math.addExact(arenaBase,Math.multiplyExact(i,80)),80);long id=eventWord(row,0);require(id>previous,"Actual arena identity order differs");previous=id;
            if(eventWord(row,16)!=code("ENUM_ALLOCATION_KIND","HEAP")||eventWord(row,24)!=code("ENUM_ALLOC_STATE","LIVE")||eventWord(row,64)!=3||(eventWord(row,72)!=0&&eventWord(row,72)!=source.scope()))continue;
            long base=eventWord(row,32),extent=eventWord(row,40),charge=eventWord(row,48);inBacking(charge,base,extent);
            Region physical=target.local().runtimeBackings().regions().stream().filter(r->r.charge()==charge&&r.address().longValueExact()==base&&r.bytes()==extent).findFirst().orElseThrow(()->blocked("Actual whole service heap arena backing unavailable"));
            require(selected==null,"Actual eligible service heap arena ambiguous");selected=new ServiceArena(id,base,extent,charge,row,physical);
        }
        return Objects.requireNonNull(selected,"Actual eligible service heap arena unavailable");
    }
    @Override public synchronized Map<R8LinuxServiceRuntimeRoot.Role,R8LinuxServiceRuntimeRoot.Backing> reserveTerminalRoles(Source source,Map<R8LinuxServiceRuntimeRoot.Role,long[]> shapes,CallbackAccess a)throws IOException{
        ServiceArena arena=serviceArena(source,a);require(!shapes.isEmpty()&&shapes.size()<=8,"Actual service role shape population differs");
        Table allocation=table(a,"AllocationHeader"),free=table(a,"FreeIntervalRecord");
        require(allocation.grant().capacity()-allocation.used()>=shapes.size()&&free.grant().capacity()-free.used()>=shapes.size()+1,"Actual service role allocation and release capacity unavailable");
        Row owner=find(a,table(a,OWNER),source.scope());require(owner.word("actor_id")==source.actor()&&owner.word("scope_kind")==code("ENUM_SCOPE_KIND","FUNCTION_FRAME"),"Actual service role owner scope differs");
        long life=owner.word("lifetime_id"),scopeIdentity=owner.word("scope_identity"),alignment=8,total=0;
        List<Long> starts=new ArrayList<>();for(long[] shape:shapes.values()){require(shape.length==2&&shape[0]>0&&shape[1]>0&&(shape[1]&(shape[1]-1))==0,"Actual service role geometry differs");alignment=Math.max(alignment,shape[1]);total=Math.addExact(total,Math.max(8,shape[1])-1)&-Math.max(8,shape[1]);starts.add(total);total=Math.addExact(total,shape[0]);}total=Math.addExact(total,7)&~7L;
        Row chosen=null;long ordinal=-1,lower=0;for(long i=0;i<free.used();i++){Row row=rowAt(a,free,i);if(row.word("arena_id")!=arena.id()||row.word("state")!=code("ENUM_ALLOC_STATE","LIVE"))continue;long lo=row.word("lower"),hi=row.word("upper"),at=Math.addExact(lo,(-Math.addExact(arena.base(),lo))&(alignment-1));require(lo>=0&&hi>lo&&hi<=arena.extent(),"Actual service role free interval differs");if(at<=hi&&total<=hi-at){chosen=row;ordinal=i;lower=at;break;}}
        require(chosen!=null,"Actual service role heap reserve exhausted");long upper=Math.addExact(lower,total);Map<R8LinuxServiceRuntimeRoot.Role,R8LinuxServiceRuntimeRoot.Backing> result=new LinkedHashMap<>();List<byte[]> rows=new ArrayList<>();int i=0;
        for(var item:shapes.entrySet()){
            long at=Math.addExact(arena.base(),Math.addExact(lower,starts.get(i))),size=item.getValue()[0],align=item.getValue()[1],charged=(i+1==starts.size()?total:starts.get(i+1))-starts.get(i),id=identity(a),receipt=identity(a),exclusive=identity(a);i++;
            byte[] row=words(id,1,code("ENUM_ALLOCATION_KIND","HEAP"),code("ENUM_ALLOC_STATE","LIVE"),size,align,at,charged,source.actor(),source.scope(),3,code("ENUM_SHARED_MODE","EXCLUSIVE"),0,0,0,0,0,arena.charge(),arena.id(),life);rows.add(row);
            Region region=new Region(arena.physical().allocation(),n(at),size);result.put(item.getKey(),new R8LinuxServiceRuntimeRoot.Backing(region,n(at),receipt,source.actor(),source.scope(),scopeIdentity,life,arena.id(),id,1,exclusive,null));
        }
        List<byte[]> replacements=new ArrayList<>();long prior=chosen.word("interval_id");if(chosen.word("lower")<lower)replacements.add(words(prior,arena.id(),chosen.word("lower"),lower,chosen.word("charge_id"),code("ENUM_ALLOC_STATE","LIVE")));if(upper<chosen.word("upper"))replacements.add(words(replacements.isEmpty()?prior:identity(a),arena.id(),upper,chosen.word("upper"),chosen.word("charge_id"),code("ENUM_ALLOC_STATE","LIVE")));
        long first=ordinal,nextUsed=free.used()-1+replacements.size();List<byte[]> tail=new ArrayList<>(replacements);for(long cursor=ordinal+1;cursor<free.used();cursor++)tail.add(rowAt(a,free,cursor).bytes());Row old=chosen;
        locked(a,()->{require(Arrays.equals(old.bytes(),rowAt(a,free,first).bytes()),"Actual service role free interval changed");long cursor=first;for(byte[] row:tail){long at=free.grant().backing().address().longValueExact()+cursor*row.length;a.compareAndWrite(at,a.read(at,row.length),row);cursor++;}a.compareAndWrite(free.header()+24,word(free.used()),word(nextUsed));for(byte[] row:rows)appendDiagnosticRow(a,"AllocationHeader",row);});
        int rowIndex=0;
        for(var entry:result.entrySet()){
            var backing=entry.getValue();long at=backing.region().address().longValueExact();Row actual=find(a,table(a,"AllocationHeader"),backing.allocation());
            require(Arrays.equals(actual.bytes(),rows.get(rowIndex++)),"Actual service role allocation readback differs");
            Ref proof=evidence("linux-service-terminal-role-allocation","ACTUAL_LINUX_SERVICE_TERMINAL_ROLE_ALLOCATION","actual_source_ref",source.evidence().wire(),"actual_free_interval_ref",retainBytes("linux-service-terminal-prior-free",chosen.bytes()).wire(),"actual_arena_ref",retainBytes("linux-service-terminal-arena",arena.image()).wire(),"actual_allocation_row_ref",retainBytes("linux-service-terminal-allocation-row",actual.bytes()).wire(),"role",entry.getKey().name(),"address",Long.toString(at),"extent",Long.toString(backing.region().bytes()),"charged_extent",Long.toString(actual.word("charged_extent_bytes")),"allocation_id",Long.toString(backing.allocation()),"allocation_generation",Long.toString(backing.generation()),"exclusive_reservation",Long.toString(backing.exclusiveReservation()),"backing_receipt",Long.toString(backing.receipt()));
            int bytes=Math.toIntExact(backing.region().bytes());byte[] current=a.read(at,bytes),zero=new byte[bytes];if(!Arrays.equals(current,zero))a.writeTerminalStorage(proof,at,current,zero);require(Arrays.equals(a.read(at,bytes),zero),"Actual service role initialization unresolved");
            entry.setValue(new R8LinuxServiceRuntimeRoot.Backing(backing.region(),backing.registeredBase(),backing.receipt(),backing.owner(),backing.scope(),backing.scopeIdentity(),backing.lifetime(),backing.contract(),backing.allocation(),backing.generation(),backing.exclusiveReservation(),proof));
        }
        return Map.copyOf(result);
    }
    @Override public synchronized Ref observeTerminalRelease(Source source,R8LinuxServiceRuntimeRoot.Backing backing,long observation,CallbackAccess a)throws IOException{
        Occurrence current=occurrence(sourceSite(source),a);
        require(current.actor()==source.actor()&&current.sequence()==source.semanticSequence()&&current.ordinal()==source.ordinal(),"Actual service release occurrence differs");
        Row row=find(a,table(a,"AllocationHeader"),backing.allocation());long at=backing.region().address().longValueExact(),extent=row.word("charged_extent_bytes");
        require(row.word("generation")==backing.generation()&&row.word("state")==code("ENUM_ALLOC_STATE","RETIRED")&&row.word("physical_base")==at&&row.word("size_bytes")==backing.region().bytes()&&row.word("charge_id")==backing.region().charge()&&row.word("region_contract_id")==backing.contract()&&row.word("scope_id")==backing.scope(),"Actual service release allocation differs");
        ServiceArena arena=serviceArena(source,a);long lower=at-arena.base(),upper=Math.addExact(lower,extent);Table free=table(a,"FreeIntervalRecord");Row returned=null;for(long i=0;i<free.used();i++){Row candidate=rowAt(a,free,i);if(candidate.word("arena_id")==arena.id()&&candidate.word("state")==code("ENUM_ALLOC_STATE","LIVE")&&candidate.word("lower")<=lower&&candidate.word("upper")>=upper){require(returned==null,"Actual returned service interval overlaps");returned=candidate;}}
        require(returned!=null&&Arrays.equals(a.read(at,Math.toIntExact(extent)),new byte[Math.toIntExact(extent)]),"Actual service role charged extent not returned and zeroed");
        byte[] guard=a.read(root.guard().longValueExact(),176);long base=eventWord(guard,104),capacity=eventWord(guard,112),used=eventWord(guard,160),charge=eventWord(guard,120);int stride=R8NativeOperationGuardRoot.MEMORY_EVENT_BYTES;require(used<=capacity,"Actual release event table differs");inBacking(charge,base,Math.multiplyExact(capacity,stride));byte[] released=null;
        for(long i=0;i<used;i++){byte[] data=a.read(Math.addExact(base,Math.multiplyExact(i,stride)),stride);if(eventWord(data,0)!=observation)continue;require(released==null&&eventWord(data,72)==8&&eventWord(data,80)==R8NativeOperationEvents.KNOWN&&eventWord(data,32)==sourceSite(source)&&eventWord(data,40)==current.actor()&&eventWord(data,48)==current.generation()&&eventWord(data,56)==current.sequence()&&eventWord(data,64)==current.ordinal()&&eventWord(data,144)==backing.allocation()&&eventWord(data,152)==backing.generation()&&eventWord(data,160)==backing.exclusiveReservation()&&eventWord(data,168)==backing.receipt()&&eventWord(data,176)==at&&eventWord(data,184)==backing.region().bytes()&&eventWord(data,192)==backing.region().charge(),"Actual native service role release event differs");released=data;}
        require(released!=null,"Actual native service role release event missing");return evidence("linux-service-terminal-role-released","ACTUAL_LINUX_SERVICE_TERMINAL_ROLE_RELEASE_OBSERVATION","actual_source_ref",source.evidence().wire(),"actual_admission_ref",backing.dynamicAdmission().wire(),"actual_retired_allocation_ref",retainBytes("linux-service-terminal-role-retired-row",row.bytes()).wire(),"actual_returned_interval_ref",retainBytes("linux-service-terminal-returned-interval",returned.bytes()).wire(),"actual_release_event_ref",retainBytes("linux-service-terminal-role-release-event",released).wire(),"actual_returned_charge_bytes",Long.toString(extent),"actual_arena_charge",Long.toString(arena.charge()),"actual_parent_arena_charge_still_reserved",true);
    }
    private long sourceSite(Source source){var proof=supervisor.readNativeAdmissionContent(source.evidence());var actual=supervisor.readNativeAdmissionContent(Ref.read(proof.get("actual_occurrence_ref")));return R8Budget.unsigned(actual.get("source_site"));}
    private static String nativeErrorCode(String service,int errno){
        String selected=switch(errno){case 1,13->"IO.ACCESS_DENIED";case 2->"IO.NOT_FOUND";case 4->"INTERRUPTED.ACTUAL_INTERRUPT";case 5,28,32->"IO.FAILURE";case 9->"INVALIDATED.HANDLE_OR_GENERATION";case 11->"IO.TEMPORARY_UNAVAILABLE";case 12,23,24->"RESOURCE.LIMIT";case 17->"IO.ALREADY_EXISTS";case 20,36,40->"IO.INVALID_PATH";case 22->service.equals("io.file.open")?"NATIVE.UNCLASSIFIED":"IO.UNSUPPORTED_MODE";case 29,95->"IO.UNSUPPORTED_MODE";case 38->"UNSUPPORTED.PROFILE";default->"NATIVE.UNCLASSIFIED";};
        return R8Product.current().linesAsset("DP10_FinalServiceErrorRegistry.jsonl").stream().anyMatch(row->selected.equals(row.get("code"))&&Json.array(row.get("permitted_service_ids")).contains(service))?selected:"NATIVE.UNCLASSIFIED";
    }
    private record DiagnosticText(long descriptor,long allocation,long payload,long bitmap,long cells,long leases,long init,long lower,long upper,byte[] bytes){}
    private DiagnosticText diagnosticText(CallbackAccess a,long lower,byte[] bytes)throws IOException{
        long total=(Math.addExact(Math.addExact(Math.addExact((bytes.length+7L)&~7L,32),Math.addExact(bytes.length,7)/8),7))&~7L;
        return new DiagnosticText(identity(a),identity(a),identity(a),identity(a),identity(a),identity(a),identity(a),lower,Math.addExact(lower,total),bytes);
    }
    private void appendDiagnosticRow(CallbackAccess a,String kind,byte[] bytes)throws IOException{
        Table t=table(a,kind);require(t.used()<t.grant().capacity()&&bytes.length==t.grant().geometry().stride(),"Actual diagnostic metadata row capacity differs");
        R8NativeSidecars.decode(kind,bytes,0);if(t.used()>0)require(rowAt(a,t,t.used()-1).word(t.grant().geometry().fields().get(0).name())<eventWord(bytes,0),"Actual diagnostic metadata identity ordering differs");
        long at=Math.addExact(t.grant().backing().address().longValueExact(),Math.multiplyExact(t.used(),bytes.length));a.compareAndWrite(at,a.read(at,bytes.length),bytes);a.compareAndWrite(t.header()+24,word(t.used()),word(t.used()+1));
    }
    private byte[] diagnosticSlice(long id,String element,long stride,long count,long base,long extent,long charge){return words(id,1,code("ENUM_SLICE_KIND",element),stride,count,count,base,extent,charge,code("ENUM_ALLOC_STATE","LIVE"));}
    private void publishDiagnosticText(CallbackAccess a,Source source,DiagnosticReservation r,DiagnosticText text,long type,long life)throws IOException{publishImmutable(a,source,r,text,type,"string",life);}
    private void publishImmutable(CallbackAccess a,Source source,DiagnosticReservation r,DiagnosticText text,long type,String kind,long life)throws IOException{
        long base=Math.addExact(r.arenaBase(),text.lower()),payloadOffset=(text.bytes().length+7L)&~7L,payloadAt=base+payloadOffset,bitmapAt=payloadAt+32,bitmapBytes=(text.bytes().length+7L)/8,extent=text.upper()-text.lower();
        ByteBuffer storage=ByteBuffer.allocate(Math.toIntExact(extent)).order(ByteOrder.LITTLE_ENDIAN);storage.put(text.bytes());storage.position(Math.toIntExact(payloadOffset));storage.putLong(text.allocation()).putLong(1).putLong(0).putLong(text.bytes().length);
        byte[] bits=new byte[Math.toIntExact(bitmapBytes)];for(int i=0;i<text.bytes().length;i++)bits[i/8]|=(byte)(1<<(i&7));storage.put(bits);
        a.writeDiagnosticStorage(r.evidence(),base,a.read(base,storage.capacity()),storage.array());
        appendDiagnosticRow(a,SLICE,diagnosticSlice(text.payload(),"IMMUTABLE_VIEW_PAYLOAD",32,1,payloadAt,32,r.charge()));
        appendDiagnosticRow(a,SLICE,diagnosticSlice(text.bitmap(),"INIT_BITMAP",1,bitmapBytes,bitmapAt,bitmapBytes,r.charge()));
        appendDiagnosticRow(a,SLICE,diagnosticSlice(text.cells(),"ID_WORD",8,0,0,0,r.charge()));appendDiagnosticRow(a,SLICE,diagnosticSlice(text.leases(),"ID_WORD",8,0,0,0,r.charge()));
        appendDiagnosticRow(a,"InitMapRecord",words(text.init(),text.bytes().length,text.bitmap(),0,code("ENUM_INIT_EVIDENCE","KNOWN"),table(a,"InitMapRecord").grant().backing().charge()));
        appendDiagnosticRow(a,"AllocationHeader",words(text.allocation(),1,code("ENUM_ALLOCATION_KIND","HEAP"),code("ENUM_ALLOC_STATE","LIVE"),text.bytes().length,1,base,extent,source.actor(),source.scope(),1,code("ENUM_SHARED_MODE","EXCLUSIVE"),0,text.init(),text.cells(),text.leases(),0,r.charge(),r.arena(),life));
        appendDiagnosticRow(a,DESCRIPTOR,words(text.descriptor(),code("TYPE_KIND_CODE",kind),type,code("ENUM_VALUE_STATE","LIVE"),source.actor(),source.scope(),text.payload(),table(a,DESCRIPTOR).grant().backing().charge()));
        require(Arrays.equals(a.read(base,text.bytes().length),text.bytes()),"Actual immutable diagnostic bytes differ");
    }
    @Override public synchronized IdentityClaim publishFileIdentity(Source source,R8LinuxServiceEffects.Result terminal,CallbackAccess a)throws IOException{
        require(source.identityObservation()!=null&&settled.containsKey(source.token())&&terminal.kind()==R8EffectRuntime.Kind.COMPLETED&&Boolean.TRUE.equals(terminal.facts().get("actual_identity_descriptor_held")),"Actual file identity typed result unavailable");
        var held=backend.heldIdentity(terminal);var reservation=Objects.requireNonNull(diagnosticReservations.get(source.token()),"Actual immutable identity result reservation unavailable");
        byte[] obs=held.observation().artifactId().getBytes(StandardCharsets.UTF_8),rootId=held.rootIdentity().getBytes(StandardCharsets.UTF_8),digest=HexFormat.of().parseHex(held.identitySha256());
        require(obs.length>0&&obs.length<=128&&rootId.length==64&&digest.length==32,"Actual file identity claim bound differs");
        long life=find(a,table(a,OWNER),source.scope()).word("lifetime_id");var module=target.local().startupSources().modules().stream().filter(m->source.typedIr().equals(m.inputs().get("typed_ir_ref"))).findFirst().orElseThrow();var indices=Json.object(supervisor.readNativeAdmissionContent(module.inputs().get("native_registry_ref")).get("type_indices"));
        long stringType=R8Budget.unsigned(indices.get("string")),bytesType=R8Budget.unsigned(indices.get("bytes"));
        var first=diagnosticText(a,reservation.lower(),obs);var second=diagnosticText(a,(first.upper()+7)&~7L,rootId);var third=diagnosticText(a,(second.upper()+7)&~7L,digest);long upper=(third.upper()+7)&~7L;
        require(upper<=reservation.upper()&&upper-reservation.lower()<=512,"Actual identity result exceeds reserved storage");
        Table free=table(a,"FreeIntervalRecord");Row chosen=rowAt(a,free,reservation.rowOrdinal());require(Arrays.equals(chosen.bytes(),reservation.free().bytes()),"Actual identity result free interval changed before allocation");
        List<byte[]> replacements=new ArrayList<>();long prior=chosen.word("interval_id");
        if(chosen.word("lower")<reservation.lower())replacements.add(words(prior,reservation.arena(),chosen.word("lower"),reservation.lower(),reservation.charge(),code("ENUM_ALLOC_STATE","LIVE")));
        if(upper<chosen.word("upper"))replacements.add(words(replacements.isEmpty()?prior:identity(a),reservation.arena(),upper,chosen.word("upper"),reservation.charge(),code("ENUM_ALLOC_STATE","LIVE")));
        long nextUsed=free.used()-1+replacements.size();require(nextUsed<=free.grant().capacity(),"Actual identity result free interval split exceeds capacity");
        List<byte[]> tail=new ArrayList<>(replacements);for(long i=reservation.rowOrdinal()+1;i<free.used();i++)tail.add(rowAt(a,free,i).bytes());
        locked(a,()->{long cursor=reservation.rowOrdinal();for(byte[] row:tail){long at=free.grant().backing().address().longValueExact()+cursor*row.length;a.compareAndWrite(at,a.read(at,row.length),row);cursor++;}a.compareAndWrite(free.header()+24,word(free.used()),word(nextUsed));publishImmutable(a,source,reservation,first,stringType,"string",life);publishImmutable(a,source,reservation,second,stringType,"string",life);publishImmutable(a,source,reservation,third,bytesType,"bytes",life);});
        // Each claim carries a copyable value. The live identity authority stays in
        // the controller's actual fd registry, bound to source owner and expiry.
        long row=identity(a),expiry=identity(a),evidenceId=identity(a);
        ClaimBytes observation=claimBytes(a,reservation,first),root=claimBytes(a,reservation,second),hash=claimBytes(a,reservation,third);
        Ref proof=evidence("linux-service-file-identity-claim","ACTUAL_LINUX_FILE_IDENTITY_CLAIM","actual_source_ref",source.evidence().wire(),"actual_terminal_ref",terminal.evidence().wire(),"actual_reservation_ref",reservation.evidence().wire(),"actual_lease",held.lease().id().toString(),"actual_generation",held.lease().generation().toString(),"actual_lease_registry_entry",Long.toString(row),"actual_expiry_evidence",Long.toString(expiry),"actual_grant_expiry",target.local().binding().grant().expiry().toString(),"actual_identity_evidence",Long.toString(evidenceId),"actual_actor",Long.toString(source.actor()),"actual_actor_generation",Long.toString(source.actorGeneration()),"actual_owner_scope",Long.toString(source.scope()),"actual_root_id",held.rootIdentity(),"actual_observation_id",held.observation().artifactId(),"actual_digest",held.identitySha256(),"actual_claim_descriptors",List.of(Long.toString(observation.descriptor()),Long.toString(root.descriptor()),Long.toString(hash.descriptor())));
        diagnosticReservations.remove(source.token());return new IdentityClaim(observation,root,hash,held.lease().id().longValueExact(),held.lease().generation().longValueExact(),row,expiry,reservation.charge(),evidenceId,proof);
    }
    private ClaimBytes claimBytes(CallbackAccess a,DiagnosticReservation r,DiagnosticText text)throws IOException{
        long at=Math.addExact(r.arenaBase(),text.lower());require(Arrays.equals(a.read(at,text.bytes().length),text.bytes()),"Actual identity claim immutable bytes changed");
        Row descriptor=find(a,table(a,DESCRIPTOR),text.descriptor()),allocation=find(a,table(a,"AllocationHeader"),text.allocation());
        require(descriptor.word("payload_ref")==text.payload()&&allocation.word("physical_base")==at&&allocation.word("size_bytes")==text.bytes().length&&allocation.word("charge_id")==r.charge(),"Actual identity claim physical registry differs");
        return new ClaimBytes(text.descriptor(),at,text.bytes().length,text.bytes().length,r.charge(),identity(a));
    }
    @Override public synchronized R8LinuxServiceCallback.Diagnostic diagnostic(Source source,R8LinuxServiceEffects.Result terminal,CallbackAccess a)throws IOException{
        supervisor.verifyControllerNativeProof(terminal.evidence());boolean unstarted=terminal.start()==R8EffectRuntime.Start.NOT_STARTED&&terminal.kind()==R8EffectRuntime.Kind.NOT_STARTED&&terminal.nativeError()==0&&"RESOURCE.LIMIT".equals(terminal.facts().get("registered_code"))&&Boolean.FALSE.equals(terminal.facts().get("actual_dispatch_started"));require((unstarted||terminal.start()==R8EffectRuntime.Start.STARTED&&terminal.kind()==R8EffectRuntime.Kind.KNOWN_ERROR&&terminal.nativeError()>0)&&settled.containsKey(source.token()),"Actual known diagnostic source or token settlement differs");
        var reservation=Objects.requireNonNull(diagnosticReservations.get(source.token()),"Actual diagnostic reservation unavailable");String service=source.effect().serviceId(),codeValue=unstarted?"RESOURCE.LIMIT":nativeErrorCode(service,terminal.nativeError()),nativeCode=unstarted?"":Integer.toUnsignedString(terminal.nativeError());
        var error=R8Product.current().linesAsset("DP10_FinalServiceErrorRegistry.jsonl").stream().filter(row->codeValue.equals(row.get("code"))&&Json.array(row.get("permitted_service_ids")).contains(service)).findFirst().orElseThrow();String category=Json.text(error.get("category"));
        var categoryType=R8Product.current().linesAsset("DP07_ResultTypeRegistry.jsonl").stream().filter(row->"FailureCategory".equals(row.get("id"))).findFirst().orElseThrow();long tag=R8Budget.unsigned(Json.array(Json.object(categoryType.get("definition_template")).get("alternatives")).stream().map(Json::object).filter(row->category.equals(row.get("id"))).findFirst().orElseThrow().get("tag_value"));
        var module=target.local().startupSources().modules().stream().filter(m->source.typedIr().equals(m.inputs().get("typed_ir_ref"))).findFirst().orElseThrow();long type=R8Budget.unsigned(Json.object(supervisor.readNativeAdmissionContent(module.inputs().get("native_registry_ref")).get("type_indices")).get("string"));
        long life=find(a,table(a,OWNER),source.scope()).word("lifetime_id");var first=diagnosticText(a,reservation.lower(),codeValue.getBytes(StandardCharsets.UTF_8));long secondLower=first.upper()+((-Math.addExact(reservation.arenaBase(),first.upper()))&7);var second=unstarted?null:diagnosticText(a,secondLower,nativeCode.getBytes(StandardCharsets.UTF_8));long end=second==null?first.upper():second.upper();
        require(end-reservation.lower()<=192&&end<=reservation.upper(),"Actual diagnostic exceeds pre-dispatch reserved extent");
        Table free=table(a,"FreeIntervalRecord");Row current=rowAt(a,free,reservation.rowOrdinal());require(Arrays.equals(current.bytes(),reservation.free().bytes()),"Actual reserved diagnostic free interval changed before settlement");
        List<byte[]> replacements=new ArrayList<>();long priorId=current.word("interval_id");for(long[] range:List.of(new long[]{current.word("lower"),first.lower()},new long[]{first.upper(),second==null?first.upper():second.lower()},new long[]{end,current.word("upper")}))if(range[0]<range[1]){long id=replacements.isEmpty()?priorId:identity(a);replacements.add(words(id,reservation.arena(),range[0],range[1],current.word("charge_id"),code("ENUM_ALLOC_STATE","LIVE")));}
        long nextUsed=free.used()-1+replacements.size();require(nextUsed<=free.grant().capacity(),"Actual diagnostic free interval split exceeds reserved capacity");List<byte[]> tail=new ArrayList<>(replacements);for(long i=reservation.rowOrdinal()+1;i<free.used();i++)tail.add(rowAt(a,free,i).bytes());
        locked(a,()->{long cursor=reservation.rowOrdinal();for(byte[] bytes:tail){long at=free.grant().backing().address().longValueExact()+cursor*bytes.length;a.compareAndWrite(at,a.read(at,bytes.length),bytes);cursor++;}a.compareAndWrite(free.header()+24,word(free.used()),word(nextUsed));publishDiagnosticText(a,source,reservation,first,type,life);if(second!=null)publishDiagnosticText(a,source,reservation,second,type,life);});
        var observed=evidence("linux-service-diagnostic","ACTUAL_LINUX_SERVICE_TYPED_DIAGNOSTIC","actual_kernel_terminal_ref",terminal.evidence().wire(),"actual_reservation_ref",reservation.evidence().wire(),"code",codeValue,"category",category,"native_code",nativeCode,"actual_code_descriptor",Long.toString(first.descriptor()),"actual_native_descriptor",second==null?"0":Long.toString(second.descriptor()),"actual_code_bytes_ref",retainBytes("linux-diagnostic-code",a.read(reservation.arenaBase()+first.lower(),first.bytes().length)).wire(),"actual_native_code_bytes_ref",second==null?null:retainBytes("linux-diagnostic-native-code",a.read(reservation.arenaBase()+second.lower(),second.bytes().length)).wire());diagnosticReservations.remove(source.token());
        if(source.open()!=null){var pendingHandle=Objects.requireNonNull(pendingOpen.get(source.token()),"Actual failed open lacks its retained capability reservation");require(Boolean.TRUE.equals(terminal.facts().get("actual_final_openat2_failure"))&&Boolean.TRUE.equals(terminal.facts().get("actual_name_unchanged"))&&Boolean.FALSE.equals(terminal.facts().get("handle_issued"))&&Arrays.equals(a.read(pendingHandle.payload().address(),R8NativeSidecars.stride(CAPABILITY)),new byte[R8NativeSidecars.stride(CAPABILITY)]),"Actual failed open result capability reservation changed");Ref proof=evidence("linux-service-open-unissued-capability","ACTUAL_LINUX_OPEN_UNISSUED_CAPABILITY","actual_reservation_ref",pendingHandle.proof().wire(),"actual_terminal_ref",terminal.evidence().wire(),"actual_diagnostic_ref",observed.wire(),"actual_descriptor_id",Long.toString(pendingHandle.descriptor()),"actual_payload_slot_unused",true);pendingOpen.remove(source.token());refusedOpen.put(source.token(),proof);}
        return new R8LinuxServiceCallback.Diagnostic(codeValue,category,tag,nativeCode,first.descriptor(),second==null?0:second.descriptor(),observed);
    }
    @Override public synchronized void reserveOpenHandle(Source source,CallbackAccess access)throws IOException{
        require(source.open()!=null&&pending.containsKey(source.token())&&!pendingOpen.containsKey(source.token())&&nextCapability<pool.capabilitySlots().size(),"Actual open result capability reservation unavailable");
        Table descriptors=table(access,DESCRIPTOR);require(descriptors.grant().capacity()-descriptors.used()>=2,"Actual file capability descriptor backing exhausted");
        long descriptor=identity(access),resourceScope=identity(access),lifetime=identity(access);
        require(descriptor>pending.get(source.token()).replacement(),"Actual file capability descriptor identity ordering differs");
        Slot slot=pool.capabilitySlots().get(nextCapability);Row payload=find(access,table(access,SLICE),slot.id());int stride=R8NativeSidecars.stride(CAPABILITY);
        require(payload.word("generation")==slot.generation()&&payload.word("element_kind")==code("ENUM_SLICE_KIND","CAPABILITY_PAYLOAD")&&payload.word("element_stride")==stride&&payload.word("used_count")==1&&payload.word("capacity_count")==1&&payload.word("base")==slot.address()&&payload.word("state")==code("ENUM_ALLOC_STATE","LIVE")&&payload.word("charge_id")==pool.capabilityBacking().charge()&&Arrays.equals(access.read(slot.address(),stride),new byte[stride]),"Actual reserved file capability payload differs");
        long at=Math.addExact(descriptors.grant().backing().address().longValueExact(),Math.multiplyExact(descriptors.used()+1,64));require(Arrays.equals(access.read(at,64),new byte[64]),"Actual file result descriptor slot is not virgin");
        Ref reservation=evidence("linux-service-file-capability-reservation","ACTUAL_LINUX_SERVICE_FILE_CAPABILITY_RESERVATION","actual_source_ref",source.evidence().wire(),"actual_open_admission_ref",source.open().admission().evidence().wire(),"actual_descriptor_id",Long.toString(descriptor),"actual_payload_slice_id",Long.toString(slot.id()),"actual_type_index",Long.toString(source.open().handleTypeIndex()),"actual_resource_scope",Long.toString(resourceScope),"actual_lifetime",Long.toString(lifetime),"actual_pre_dispatch_slot_ref",retainBytes("linux-service-file-capability-slot",payload.bytes()).wire());
        pendingOpen.put(source.token(),new PendingOpen(descriptor,slot,source.open().handleTypeIndex(),resourceScope,lifetime,reservation));nextCapability++;
        supervisor.verifyControllerNativeProof(reservation);
    }
    @Override public synchronized OpenHandle publishOpenHandle(Source source,R8LinuxServiceEffects.Result terminal,CallbackAccess access)throws IOException{
        require(source.open()!=null&&settled.containsKey(source.token()),"Actual file handle publication requires completed token settlement");
        var reserved=pendingOpen.get(source.token());require(reserved!=null,"Actual file handle did not reserve capability backing before start");
        var handle=backend.verifyOpened(source.effect(),source.open().admission(),source.open().mode(),terminal);
        Table descriptors=table(access,DESCRIPTOR);require(descriptors.used()>0&&descriptors.used()<descriptors.grant().capacity()&&rowAt(access,descriptors,descriptors.used()-1).word("descriptor_id")<reserved.descriptor(),"Actual file descriptor append custody differs");
        long at=Math.addExact(descriptors.grant().backing().address().longValueExact(),Math.multiplyExact(descriptors.used(),64));int stride=R8NativeSidecars.stride(CAPABILITY);
        byte[] capability=words(handle.id().longValueExact(),reserved.resourceScope(),handle.generation().longValueExact(),source.actor(),reserved.lifetime());
        byte[] descriptor=words(reserved.descriptor(),code("TYPE_KIND_CODE","capability_handle"),reserved.type(),code("ENUM_VALUE_STATE","UNKNOWN"),source.actor(),source.scope(),reserved.payload().id(),descriptors.grant().backing().charge());
        require(capability.length==stride&&Arrays.equals(access.read(reserved.payload().address(),stride),new byte[stride])&&Arrays.equals(access.read(at,64),new byte[64]),"Actual protected file capability backing changed before publication");
        locked(access,()->{
            access.compareAndWrite(reserved.payload().address(),new byte[stride],capability);
            access.compareAndWrite(at,new byte[64],descriptor);
            access.compareAndWrite(Math.addExact(descriptors.header(),24),word(descriptors.used()),word(Math.addExact(descriptors.used(),1)));
            access.compareAndWrite(Math.addExact(at,24),word(code("ENUM_VALUE_STATE","UNKNOWN")),word(code("ENUM_VALUE_STATE","LIVE")));
        });
        Row actual=descriptor(access,reserved.descriptor(),"capability_handle",reserved.type(),new Occurrence(source.actor(),source.actorGeneration(),source.scope(),source.worker(),source.workerGeneration(),source.semanticSequence(),source.ordinal(),source.outcomeReservation(),source.outcomeSequence(),source.evidence()));Row value=payload(access,actual,"CAPABILITY_PAYLOAD",CAPABILITY);
        require(actual.address()==at&&actual.word("payload_ref")==reserved.payload().id()&&Arrays.equals(capability,value.bytes()),"Actual opened file capability readback differs");
        long evidenceId=identity(access);Ref proof=evidence("linux-service-file-capability-issuance","ACTUAL_LINUX_SERVICE_FILE_CAPABILITY_ISSUANCE","actual_source_ref",source.evidence().wire(),"actual_kernel_terminal_ref",terminal.evidence().wire(),"actual_open_admission_ref",source.open().admission().evidence().wire(),"actual_capability_reservation_ref",reserved.proof().wire(),"actual_registration_id",Long.toString(evidenceId),"actual_descriptor_ref",retainBytes("linux-service-file-capability-descriptor",actual.bytes()).wire(),"actual_payload_ref",retainBytes("linux-service-file-capability-payload",value.bytes()).wire(),"actual_handle",handle.id().toString(),"actual_handle_generation",handle.generation().toString(),"actual_payload_slice",Long.toString(reserved.payload().id()));
        var issued=new IssuedFile(reserved.descriptor(),reserved.payload().id(),source.actor(),reserved.type(),reserved.resourceScope(),reserved.lifetime(),handle,proof);
        require(issuedFiles.putIfAbsent(reserved.payload().id(),issued)==null&&issuedByToken.putIfAbsent(source.token(),issued)==null,"Actual file capability payload issuance repeated");pendingOpen.remove(source.token());
        return new OpenHandle(reserved.descriptor(),reserved.resourceScope(),reserved.lifetime(),evidenceId,proof);
    }
    @Override public synchronized Successor settle(Source source,long event,R8LinuxServiceEffects.Result terminal,CallbackAccess access)throws IOException{
        Pending reserved=Objects.requireNonNull(pending.get(source.token()),"Actual token start reservation unavailable");supervisor.verifyControllerNativeProof(terminal.evidence());
        require(event>0&&terminal.start()==R8EffectRuntime.Start.STARTED&&Set.of(R8EffectRuntime.Kind.COMPLETED,R8EffectRuntime.Kind.KNOWN_ERROR,R8EffectRuntime.Kind.PARTIAL).contains(terminal.kind()),"Actual token successor requires known dispatch terminal");
        Table table=table(access,DESCRIPTOR);Row prior=find(access,table,source.token());require(prior.address()==reserved.original().address()&&prior.word("state")==code("ENUM_VALUE_STATE","UNKNOWN")&&table.used()<table.grant().capacity()&&rowAt(access,table,table.used()-1).word("descriptor_id")<reserved.replacement(),"Actual token settlement custody changed");
        long successorAddress=Math.addExact(table.grant().backing().address().longValueExact(),Math.multiplyExact(table.used(),64)),nextSequence=Math.addExact(source.sequence(),1);
        byte[] token=words(nextSequence,source.domain(),event),descriptor=words(reserved.replacement(),code("TYPE_KIND_CODE","effect_token"),reserved.type(),code("ENUM_VALUE_STATE","UNKNOWN"),source.actor(),reserved.scope(),reserved.slot().id(),table.grant().backing().charge());
        locked(access,()->{
            access.compareAndWrite(reserved.slot().address(),new byte[24],token);access.compareAndWrite(successorAddress,new byte[64],descriptor);
            access.compareAndWrite(Math.addExact(table.header(),24),word(table.used()),word(Math.addExact(table.used(),1)));
            access.compareAndWrite(Math.addExact(prior.address(),24),word(code("ENUM_VALUE_STATE","UNKNOWN")),word(code("ENUM_VALUE_STATE","MOVED")));
            access.compareAndWrite(Math.addExact(successorAddress,24),word(code("ENUM_VALUE_STATE","UNKNOWN")),word(code("ENUM_VALUE_STATE","LIVE")));
        });
        Map<String,Object> canonical=new LinkedHashMap<>(source.canonicalToken());canonical.put("token_id","token-"+reserved.slot().id());canonical.put("sequence",Long.toString(nextSequence));
        Ref proof=evidence("linux-service-token-settlement","ACTUAL_LINUX_SERVICE_TOKEN_SETTLEMENT","actual_source_ref",source.evidence().wire(),"actual_kernel_terminal_ref",terminal.evidence().wire(),"actual_event",Long.toString(event),"actual_original_descriptor_ref",retainBytes("linux-service-original-retired",access.read(prior.address(),64)).wire(),"actual_successor_descriptor_ref",retainBytes("linux-service-successor-live",access.read(successorAddress,64)).wire(),"actual_successor_payload_ref",retainBytes("linux-service-successor-payload",access.read(reserved.slot().address(),24)).wire());
        Successor successor=new Successor(reserved.replacement(),reserved.slot().id(),code("ENUM_VALUE_STATE","MOVED"),proof,canonical);pending.remove(source.token());settled.put(source.token(),successor);return successor;
    }
    @Override public synchronized Ref retireClosedHandle(Source source,R8LinuxServiceEffects.Result terminal,CallbackAccess access)throws IOException{
        supervisor.verifyControllerNativeProof(terminal.evidence());require("io.handle.close".equals(source.effect().serviceId())&&terminal.kind()==R8EffectRuntime.Kind.COMPLETED&&Boolean.TRUE.equals(terminal.facts().get("actual_handle_closed")),"Actual file close was not confirmed");
        var key=Json.object(terminal.facts().get("owned_handle"));require(source.handle().id().toString().equals(key.get("id"))&&source.handle().generation().toString().equals(key.get("generation")),"Actual closed handle differs from source generation");
        Table descriptors=table(access,DESCRIPTOR);Row current=find(access,descriptors,source.handleDescriptor());long payloadId=current.word("payload_ref");
        var issued=issuedFiles.get(payloadId);require(issued!=null&&issued.handle().equals(source.handle())&&current.word("state")==code("ENUM_VALUE_STATE","LIVE")&&!retiredHandles.containsKey(payloadId),"Actual close descriptor custody differs");
        List<Row> aliases=new ArrayList<>();for(long i=0;i<descriptors.used();i++){Row candidate=rowAt(access,descriptors,i);if(candidate.word("value_kind")==code("TYPE_KIND_CODE","capability_handle")&&candidate.word("payload_ref")==payloadId&&candidate.word("state")==code("ENUM_VALUE_STATE","LIVE"))aliases.add(candidate);}
        require(aliases.size()==1&&aliases.get(0).address()==current.address(),"Actual owning file generation has competing live aliases");
        locked(access,()->access.compareAndWrite(Math.addExact(current.address(),24),word(code("ENUM_VALUE_STATE","LIVE")),word(code("ENUM_VALUE_STATE","CLOSED"))));
        Row closed=find(access,table(access,DESCRIPTOR),source.handleDescriptor());require(closed.word("state")==code("ENUM_VALUE_STATE","CLOSED"),"Actual file descriptor retirement readback differs");
        Ref proof=evidence("linux-service-file-capability-retirement","ACTUAL_LINUX_SERVICE_FILE_CAPABILITY_RETIREMENT","actual_source_ref",source.evidence().wire(),"actual_issuance_ref",issued.evidence().wire(),"actual_kernel_terminal_ref",terminal.evidence().wire(),"actual_retired_descriptor_ref",retainBytes("linux-service-closed-capability-descriptor",closed.bytes()).wire(),"actual_payload_slice",Long.toString(payloadId),"actual_handle",source.handle().id().toString(),"actual_generation",source.handle().generation().toString());retiredHandles.put(payloadId,proof);return proof;
    }
    @Override public synchronized Ref verifyPublication(Source source,Invocation call,CallbackAccess access)throws IOException{
        var successor=Objects.requireNonNull(settled.get(source.token()),"Actual settled successor unavailable");Occurrence actual=occurrence(call.sourceSite(),access);
        require(actual.actor()==source.actor()&&actual.generation()==source.actorGeneration()&&actual.scope()==source.scope()&&actual.sequence()==source.semanticSequence()&&actual.ordinal()==source.ordinal()&&actual.reservation()==source.outcomeReservation(),"Actual publication occurrence differs");
        Table table=table(access,DESCRIPTOR);Row prior=find(access,table,source.token()),next=find(access,table,successor.token());
        boolean zeroCounted=originalContinuations.contains(source.token());
        require(prior.word("state")==code("ENUM_VALUE_STATE",zeroCounted?"LIVE":"MOVED")&&prior.word("payload_ref")==source.tokenPayload()
                &&next.word("state")==code("ENUM_VALUE_STATE","LIVE")&&next.word("scope_id")==source.scope()&&next.word("owner_actor_id")==source.actor()
                &&next.word("payload_ref")==successor.tokenPayload()&&(!zeroCounted||successor.token()==source.token()),"Actual publication token custody differs");
        if(zeroCounted){settled.remove(source.token());originalContinuations.remove(source.token());}diagnosticReservations.remove(source.token());
        Ref handleProof=null;
        if(source.open()!=null){var issued=issuedByToken.get(source.token());if(issued==null){handleProof=Objects.requireNonNull(refusedOpen.get(source.token()),"Actual file result capability or known no-issuance proof unavailable");supervisor.verifyControllerNativeProof(handleProof);}else{Row handle=descriptor(access,issued.descriptor(),"capability_handle",issued.type(),actual),value=payload(access,handle,"CAPABILITY_PAYLOAD",CAPABILITY);require(handle.word("payload_ref")==issued.payload()&&value.word("handle")==issued.handle().id().longValueExact()&&value.word("generation")==issued.handle().generation().longValueExact()&&value.word("owner_actor")==source.actor()&&value.word("scope")==issued.scope()&&value.word("lifetime")==issued.lifetime(),"Actual file result capability changed before publication");handleProof=issued.evidence();}}
        else if(source.effect().serviceId().equals("io.handle.close")){Row closed=find(access,table,source.handleDescriptor());handleProof=retiredHandles.get(closed.word("payload_ref"));require(closed.word("state")==code("ENUM_VALUE_STATE","CLOSED")&&handleProof!=null,"Actual closed file capability retirement changed before publication");}
        return evidence("linux-service-publication-custody","ACTUAL_LINUX_SERVICE_PUBLICATION_CUSTODY","actual_source_ref",source.evidence().wire(),"actual_successor_ref",successor.evidence().wire(),"actual_occurrence_ref",actual.proof().wire(),"actual_file_capability_ref",handleProof==null?null:handleProof.wire());
    }

    private Occurrence occurrence(long site,CallbackAccess a)throws IOException{
        String workerKind=R8NativeActorLowering.WORKER,actorKind=R8NativeActorLowering.ACTOR,occKind=R8NativeActorLowering.BINDING,outKind=R8NativeActorLowering.OUTCOME;
        var admission=runtime.admission();var seed=admission.activeWorkers().stream().filter(w->w.worker().equals(root.worker())).findFirst().orElseThrow();
        byte[] worker=a.read(Math.addExact(admission.workers().address().longValueExact(),Math.multiplyExact((long)seed.ordinal(),R8NativeActorLowering.stride(workerKind))),R8NativeActorLowering.stride(workerKind));
        require(actorWord(worker,workerKind,"worker_id")==root.worker().id()&&actorWord(worker,workerKind,"worker_generation")==root.worker().generation()&&actorWord(worker,workerKind,"lifecycle_state")==3&&actorWord(worker,workerKind,"native_thread_identity")==seed.nativeThreadIdentity(),"Actual stopped service worker identity differs");
        long ordinal=actorWord(worker,workerKind,"current_actor_ordinal");var declared=admission.activeActors().stream().filter(x->x.ordinal()==ordinal&&x.owner().equals(root.worker())).findFirst().orElseThrow(()->blocked("Actual active service actor is not registered"));
        byte[] actor=a.read(Math.addExact(admission.actors().address().longValueExact(),Math.multiplyExact(ordinal,R8NativeActorLowering.stride(actorKind))),R8NativeActorLowering.stride(actorKind));
        long actorId=actorWord(actor,actorKind,"actor_id"),generation=actorWord(actor,actorKind,"actor_generation"),scope=actorWord(actor,actorKind,"actor_scope");
        require(actorId==declared.actor()&&generation==declared.generation()&&actorWord(worker,workerKind,"current_actor_id")==actorId&&actorWord(worker,workerKind,"current_actor_generation")==generation&&actorWord(actor,actorKind,"lifecycle_state")==3&&actorWord(actor,actorKind,"owner_worker_id")==root.worker().id()&&actorWord(actor,actorKind,"owner_worker_generation")==root.worker().generation(),"Actual stopped service actor identity differs");
        Row owner=find(a,table(a,OWNER),scope);require(owner.word("actor_id")==actorId&&owner.word("scope_kind")==code("ENUM_SCOPE_KIND","FUNCTION_FRAME"),"Actual service scope is not the current function frame");
        var ledger=target.local().ledger().result().admission();var frame=ledger.frames().stream().filter(x->x.worker().equals(root.worker())).findFirst().orElseThrow();require(actorWord(worker,workerKind,"frame_depth_ordinal")==frame.ordinal(),"Actual service worker frame ordinal differs");
        Row depth=row(a,"FrameDepthRecord",Math.addExact(ledger.depths().backing().address().longValueExact(),Math.multiplyExact((long)frame.ordinal(),48)));long currentDepth=depth.word("current_depth");
        require(depth.word("worker_id")==root.worker().id()&&depth.word("worker_generation")==root.worker().generation()&&currentDepth>0&&currentDepth<=declared.slots().size()&&currentDepth<=depth.word("limit")&&depth.word("unknown_hold")==0&&actorWord(actor,actorKind,"occurrence_base")==declared.occurrences().address().longValueExact(),"Actual active service depth or occurrence backing differs");
        long at=Math.addExact(declared.occurrences().address().longValueExact(),Math.multiplyExact(currentDepth-1,R8NativeActorLowering.stride(occKind)));byte[] raw=a.read(at,R8NativeActorLowering.stride(occKind));RecordImage step=R8NativeSidecars.decode("StepOccurrenceRecord",Arrays.copyOf(raw,96),0);
        long sequence=step.word("semantic_sequence").longValueExact(),admissionOrdinal=step.word("observed_admission_ordinal").longValueExact(),reserved=actorWord(raw,occKind,"reserved_outcome_id"),outSequence=actorWord(raw,occKind,"reserved_outcome_sequence");
        require(step.word("slot_id").longValueExact()==declared.slots().get(Math.toIntExact(currentDepth-1)).id()&&step.word("semantic_site").longValueExact()==site&&step.word("evidence_state").longValueExact()==2&&step.word("owner_actor").longValueExact()==actorId&&step.word("actor_generation").longValueExact()==generation&&step.word("worker_id").longValueExact()==root.worker().id()&&step.word("worker_generation").longValueExact()==root.worker().generation()&&step.word("charge_id").longValueExact()==declared.occurrences().charge()&&actorWord(raw,occKind,"actor_id")==actorId&&actorWord(raw,occKind,"frame_depth")==currentDepth&&sequence>0&&admissionOrdinal>0&&reserved>0&&outSequence>0,"Actual semantic service occurrence is not started and reserved");
        var ring=admission.outcomes();String ringKind=R8NativeActorLowering.OUTCOMES;byte[] ringHeader=a.read(ring.directory().address().longValueExact(),R8NativeActorLowering.stride(ringKind));
        require(actorWord(ringHeader,ringKind,"base")==ring.rows().address().longValueExact()&&actorWord(ringHeader,ringKind,"capacity")==ring.capacity()&&actorWord(ringHeader,ringKind,"charge_id")==ring.rows().charge()&&actorWord(ringHeader,ringKind,"next_sequence")>outSequence&&actorWord(ringHeader,ringKind,"retained_through")<outSequence,"Actual service outcome ring grant or reservation differs");
        long outAt=Math.addExact(ring.rows().address().longValueExact(),Math.multiplyExact((outSequence-1)&(ring.capacity()-1L),R8NativeActorLowering.stride(outKind)));byte[] outcome=a.read(outAt,R8NativeActorLowering.stride(outKind));
        require(actorWord(outcome,outKind,"outcome_id")==reserved&&actorWord(outcome,outKind,"sequence")==outSequence&&actorWord(outcome,outKind,"evidence_state")==1&&actorWord(outcome,outKind,"actor_id")==actorId&&actorWord(outcome,outKind,"actor_generation")==generation&&actorWord(outcome,outKind,"worker_id")==root.worker().id()&&actorWord(outcome,outKind,"worker_generation")==root.worker().generation()&&actorWord(outcome,outKind,"semantic_site")==site&&actorWord(outcome,outKind,"semantic_sequence")==sequence&&actorWord(outcome,outKind,"admission_ordinal")==0&&actorWord(outcome,outKind,"occurrence_slot_id")==step.word("slot_id").longValueExact()&&actorWord(outcome,outKind,"occurrence_charge_id")==declared.occurrences().charge()&&actorWord(outcome,outKind,"ring_charge_id")==ring.rows().charge()&&actorWord(outcome,outKind,"ledger_generation")==target.local().binding().runtime().generation(),"Actual semantic outcome reservation differs");
        Ref proof=evidence("linux-service-active-occurrence","ACTUAL_LINUX_NATIVE_SERVICE_OCCURRENCE","source_site",Long.toString(site),"actual_worker_ref",retainBytes("linux-service-worker",worker).wire(),"actual_actor_ref",retainBytes("linux-service-actor",actor).wire(),"actual_owner_ref",retainBytes("linux-service-owner",owner.bytes()).wire(),"actual_depth_ref",retainBytes("linux-service-depth",depth.bytes()).wire(),"actual_occurrence_ref",retainBytes("linux-service-occurrence",raw).wire(),"actual_outcome_ref",retainBytes("linux-service-outcome",outcome).wire());
        return new Occurrence(actorId,generation,scope,root.worker().id(),root.worker().generation(),sequence,admissionOrdinal,reserved,outSequence,proof);
    }
    private Row descriptor(CallbackAccess a,long id,String kind,long type,Occurrence source)throws IOException{
        Row value=find(a,table(a,DESCRIPTOR),id);require(value.word("value_kind")==code("TYPE_KIND_CODE",kind)&&value.word("type_registry_index")==type&&value.word("state")==code("ENUM_VALUE_STATE","LIVE")&&value.word("owner_actor_id")==source.actor()&&value.word("scope_id")==source.scope(),"Actual service descriptor type/state/custody differs");return value;
    }
    private Row payload(CallbackAccess a,Row descriptor,String element,String kind)throws IOException{
        Row slice=find(a,table(a,SLICE),descriptor.word("payload_ref"));int stride=R8NativeSidecars.stride(kind);
        require(slice.word("element_kind")==code("ENUM_SLICE_KIND",element)&&slice.word("element_stride")==stride&&slice.word("used_count")==1&&slice.word("capacity_count")>=1&&slice.word("state")==code("ENUM_ALLOC_STATE","LIVE"),"Actual service descriptor payload geometry differs");protectedExtent(slice,stride);return row(a,kind,slice.word("base"));
    }
    private void verifyDomain(CallbackAccess a,long id,String domain)throws IOException{
        Row name=find(a,table(a,"IdentityRecord"),id);byte[] expected=domain.getBytes(StandardCharsets.US_ASCII);require(domain.equals(new String(expected,StandardCharsets.US_ASCII))&&name.word("namespace_kind")==code("ENUM_ID_NAMESPACE","EFFECT_DOMAIN")&&name.word("byte_count")==expected.length,"Actual token domain identity differs");
        Row slice=find(a,table(a,SLICE),name.word("exact_ascii_bytes"));require(slice.word("element_kind")==code("ENUM_SLICE_KIND","BYTE")&&slice.word("element_stride")==1&&slice.word("used_count")==expected.length&&slice.word("state")==code("ENUM_ALLOC_STATE","LIVE"),"Actual token domain bytes unavailable");protectedExtent(slice,expected.length);require(Arrays.equals(expected,a.read(slice.word("base"),expected.length)),"Actual token domain differs from the service binding");
    }
    private void protectedExtent(Row slice,long bytes){long at=slice.word("base"),charge=slice.word("charge_id");require(bytes>0&&slice.word("backing_extent")>=bytes&&target.local().runtimeBackings().regions().stream().anyMatch(r->r.charge()==charge&&at>=r.address().longValueExact()&&at-r.address().longValueExact()<=r.bytes()-bytes),"Actual service payload is outside its protected physical allocation");}
    private long tableAddress(R8NativeMemoryBootstrap.Table table){return Math.addExact(root.memoryDirectory().longValueExact(),Math.addExact(80,Math.multiplyExact((long)table.geometry().tableOrdinal(),80)));}
    private Table table(CallbackAccess a,String kind)throws IOException{
        Row directory=row(a,"MemoryDirectoryPrefix",root.memoryDirectory().longValueExact());
        require(directory.word("runtime_instance")==target.local().binding().runtime().runtimeInstance()&&directory.word("domain_generation")==memory.publication().domainGeneration()&&directory.word("process_scope")==memory.publication().processScope()&&directory.word("shared_ledger_ptr")==root.ledger().longValueExact()&&directory.word("directory_charge")==memory.publication().directoryCharge()&&directory.word("table_count")==memory.admission().tables().size(),"Actual native service memory directory identity differs");
        var grant=memory.admission().tables().stream().filter(t->t.geometry().id().equals(kind)).findFirst().orElseThrow();long address=tableAddress(grant);Row actual=row(a,"TableDescriptor",address);
        require(actual.word("table_kind")==grant.geometry().tableOrdinal()+1&&actual.word("generation")==grant.generation()&&actual.word("capacity_count")==grant.capacity()&&actual.word("record_stride")==grant.geometry().stride()&&actual.word("flags")==0&&actual.word("used_count")>=0&&actual.word("used_count")<=grant.capacity()&&grant.backing()!=null&&actual.word("base")==grant.backing().address().longValueExact()&&actual.word("backing_extent")==grant.backing().bytes()&&actual.word("charge_id")==grant.backing().charge(),"Actual service table differs from the protected backing grant: "+kind);return new Table(grant,address,actual.word("used_count"));
    }
    private Row rowAt(CallbackAccess a,Table table,long ordinal)throws IOException{require(ordinal>=0&&ordinal<table.used(),"Actual service row is outside used table");return row(a,table.grant().geometry().id(),Math.addExact(table.grant().backing().address().longValueExact(),Math.multiplyExact(ordinal,table.grant().geometry().stride())));}
    private Row find(CallbackAccess a,Table table,long id)throws IOException{
        require(id>0,"Actual protected identity unavailable");String key=table.grant().geometry().fields().get(0).name();long lo=0,hi=table.used();while(lo<hi){long mid=lo+(hi-lo)/2;Row row=rowAt(a,table,mid);long value=row.word(key);if(value<id)lo=mid+1;else hi=mid;}
        require(lo<table.used(),"Actual protected identity not found");Row value=rowAt(a,table,lo);require(value.word(key)==id&&(lo==0||rowAt(a,table,lo-1).word(key)<id)&&(lo+1==table.used()||rowAt(a,table,lo+1).word(key)>id),"Actual protected identity absent or ambiguous");return value;
    }
    private static Row row(CallbackAccess a,String kind,long address)throws IOException{byte[] bytes=a.read(address,R8NativeSidecars.stride(kind));require(bytes.length==R8NativeSidecars.stride(kind),"Actual protected row read extent differs");return new Row(address,bytes,R8NativeSidecars.decode(kind,bytes,0));}
    private long directoryGate(){return Math.addExact(root.memoryDirectory().longValueExact(),56);}
    @FunctionalInterface private interface Write {void run()throws IOException;}
    private void locked(CallbackAccess access,Write action)throws IOException{byte[] zero=new byte[4],one={1,0,0,0};require(Arrays.equals(access.read(Math.addExact(directoryGate(),4),4),zero),"Actual directory lock upper word differs");access.compareAndWrite(directoryGate(),zero,one);try{action.run();}finally{access.compareAndWrite(directoryGate(),one,zero);}}
    private Ref retainBytes(String role,byte[] bytes){return supervisor.retainNativeWitnessBytes(role,"application/octet-stream",bytes);}
    private Ref evidence(String role,String kind,Object... fields){Map<String,Object> body=new LinkedHashMap<>(Json.obj("kind",kind,"identity",lease.plan.identity(),"lease_id",lease.id));for(int i=0;i<fields.length;i+=2)body.put((String)fields[i],fields[i+1]);return supervisor.retainMetadata(role,body);}
    // MOVE changes descriptor custody while preserving the immutable token payload identity.
    private Map<String,Object> canonicalToken(Occurrence source,String domain,long tokenPayload,long sequence){return Json.obj("run",lease.plan.identity(),"actor_id",Long.toString(source.actor()),"actor_generation",Long.toString(source.generation()),"domain",domain,"token_id","token-"+tokenPayload,"sequence",Long.toString(sequence));}
    private static long actorWord(byte[] data,String kind,String name){return ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN).getLong(Math.toIntExact(R8NativeActorLowering.offset(kind,name)));}
    private static byte[] word(long v){return words(v);}
    private static byte[] words(long... values){ByteBuffer b=ByteBuffer.allocate(Math.multiplyExact(values.length,8)).order(ByteOrder.LITTLE_ENDIAN);for(long value:values)b.putLong(value);return b.array();}
    private static BigInteger n(long v){return BigInteger.valueOf(v);}
    private static long code(String domain,String value){return R8NativeSidecars.enumCode(domain,value);}
    private static AicException blocked(String reason){return new AicException("E_ENFORCEMENT_UNAVAILABLE",reason);}
    private static void require(boolean ok,String reason){if(!ok)throw blocked(reason);}
}
