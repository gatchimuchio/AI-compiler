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
import aic.R8LinuxServiceCallback.FileDelete;
import aic.R8NativeServiceEffectBackend.DeleteRefusal;
import aic.R8LinuxServiceCallback.IdentityClaim;
import aic.R8LinuxServiceCallback.ClaimBytes;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.*;

/** Controller-owned observation of the current native service occurrence and its protected token chain. */
final class R8WindowsServiceSourceAuthority implements R8LinuxServiceCallback.SourceAuthority {
    static final String DESCRIPTOR="DescriptorHeader",SLICE="SliceDescriptor",TOKEN="EffectTokenPayload",CAPABILITY="CapabilityPayload",OWNER="OwnerScopeRecord";
    private record TargetScope(R8ProtectedNativeManagedPlan.Binding binding,String leaseId,R8GuardSupervisor supervisor,
                               R8NativeStartupSources.Retained startupSources,R8NativeLedgerBootstrap.Admission ledger,
                               List<Region> runtimeRegions){
        TargetScope{Objects.requireNonNull(binding);Objects.requireNonNull(leaseId);Objects.requireNonNull(supervisor);Objects.requireNonNull(startupSources);Objects.requireNonNull(ledger);runtimeRegions=List.copyOf(runtimeRegions);}
        static TargetScope fromLinux(R8LinuxStartupCoordinator.Target target){var local=Objects.requireNonNull(target).local();return new TargetScope(local.binding(),local.lease().leaseId(),local.supervisor(),local.startupSources(),local.ledger().result().admission(),local.runtimeBackings().regions());}
        static TargetScope fromDarwin(R8MacStartupCoordinator.Target target){var local=Objects.requireNonNull(target).local();return new TargetScope(local.binding(),local.lease().leaseId(),local.supervisor(),local.startupSources(),local.ledger().result().admission(),local.runtimeBackings().regions());}
        static TargetScope fromWindows(R8WindowsStartupCoordinator.TargetMaterial actual,Pool pool){
            Objects.requireNonNull(actual);var local=actual.scope().local();var pre=local.preallocation();List<Region> regions=new ArrayList<>();
            pre.allocator().additional().forEach((allocation,mapping)->regions.add(new Region(allocation,allocation.base(),allocation.mappedBytes())));
            regions.add(actual.memory().admission().directory());for(var table:actual.memory().admission().tables())if(table.backing()!=null)regions.add(table.backing());
            var ledger=local.ledger().result().admission();regions.add(ledger.ledger());regions.add(ledger.counters().descriptor());if(ledger.counters().backing()!=null)regions.add(ledger.counters().backing());
            regions.add(ledger.depths().descriptor());if(ledger.depths().backing()!=null)regions.add(ledger.depths().backing());regions.add(ledger.denials().descriptor());if(ledger.denials().backing()!=null)regions.add(ledger.denials().backing());
            require(regions.stream().anyMatch(r->r.charge()==pool.backing().charge()&&pool.backing().address().compareTo(r.address())>=0
                    &&pool.backing().bytes()<=r.bytes()&&pool.backing().address().subtract(r.address()).compareTo(BigInteger.valueOf(r.bytes()-pool.backing().bytes()))<=0),
                    "Actual Windows successor pool is outside its charged mapping set");
            return new TargetScope(pre.binding(),pre.lease().leaseId(),pre.supervisor(),pre.startupSources(),ledger,regions);
        }
    }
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
    private final TargetScope target;
    private final R8GuardSupervisor supervisor;
    private final R8EffectBroker.Lease lease;
    private final R8NativeServiceEvidenceRegistry registry;
    private final R8NativeServiceEffectBackend backend;
    private final R8NativeMemoryBootstrap.Result memory;
    private final R8NativeRuntimeTablesBootstrap.Result runtime;
    private final R8NativeRuntimeTablesBootstrap.WorkerRoot root;
    private final Pool pool;
    private final List<R8LinuxEntryIssuance.Issued> issued;
    private final Map<Long,R8WindowsIdentitySourceAuthority.Admission> windowsAdmissions=new LinkedHashMap<>();
    private final long deadline;
    private final Map<Long,Pending> pending=new HashMap<>();
    private final Map<Long,Successor> settled=new HashMap<>();
    private final Set<Long> originalContinuations=new HashSet<>();
    private final Map<Long,PendingOpen> pendingOpen=new HashMap<>();
    private final Map<Long,IssuedFile> issuedFiles=new HashMap<>();
    private final Map<Long,IssuedFile> issuedByToken=new HashMap<>();
    private final Map<R8LinuxServiceEffects.IdentityKey,IdentityClaim> publishedIdentityClaims=new HashMap<>();
    private final Map<Long,Ref> deletedIdentityRetirements=new HashMap<>();
    private final Map<Long,Ref> refusedOpen=new HashMap<>();
    private final Map<Long,Ref> retiredHandles=new HashMap<>();
    private record DiagnosticReservation(long rowOrdinal,Row free,long arena,long arenaBase,long charge,long lower,long upper,Ref evidence){}
    private final Map<Long,DiagnosticReservation> diagnosticReservations=new HashMap<>();
    private record CountedRemainder(long confirmed,String bytesHash,String initHash,String knownHash,String cellsHash,Ref proof){}
    private final Map<Long,CountedRemainder> countedRemainders=new HashMap<>();
    private final Map<Ref,R8LinuxServiceRuntimeRoot.Backing> dynamicBackings=new LinkedHashMap<>();
    private Source activeSource;
    private int nextSlot,nextCapability;

    R8WindowsServiceSourceAuthority(R8WindowsStartupCoordinator.TargetMaterial actual,R8EffectBroker.Lease lease,R8NativeServiceEvidenceRegistry registry,
            R8WindowsServiceEffects backend,R8NativeMemoryBootstrap.Result memory,R8NativeRuntimeTablesBootstrap.Result runtime,
            R8NativeRuntimeTablesBootstrap.WorkerRoot root,Pool pool,long deadline){
        this(TargetScope.fromWindows(actual,pool),lease,registry,backend,memory,runtime,root,pool,issued(actual),deadline);
    }
    private static List<R8LinuxEntryIssuance.Issued> issued(R8WindowsStartupCoordinator.TargetMaterial actual){
        var issuance=actual.scope().local().preallocation().entryIssuance();if(issuance==null)return List.of();
        return issuance.issued().stream().map(value->{var source=value.source();return new R8LinuxEntryIssuance.Issued(
                value.descriptorId(),value.payloadId(),value.actor(),value.actorGeneration(),value.typeIndex(),value.resourceScope(),value.lifetime(),
                value.handle(),value.handleGeneration(),value.kind(),value.parameterId(),value.typeId(),source.root(),source.rootIdentity(),
                source.rootAccess(),source.resourceId(),source.effectDomain(),value.proof());}).toList();
    }
    private R8WindowsServiceSourceAuthority(TargetScope target,R8EffectBroker.Lease lease,R8NativeServiceEvidenceRegistry registry,
            R8NativeServiceEffectBackend backend,R8NativeMemoryBootstrap.Result memory,R8NativeRuntimeTablesBootstrap.Result runtime,
            R8NativeRuntimeTablesBootstrap.WorkerRoot root,Pool pool,List<R8LinuxEntryIssuance.Issued> issued,long deadline){
        this.target=Objects.requireNonNull(target);supervisor=target.supervisor();this.lease=Objects.requireNonNull(lease);this.registry=Objects.requireNonNull(registry);this.backend=Objects.requireNonNull(backend);
        this.memory=Objects.requireNonNull(memory);this.runtime=Objects.requireNonNull(runtime);this.root=Objects.requireNonNull(root);this.pool=Objects.requireNonNull(pool);this.issued=List.copyOf(issued);this.deadline=deadline;
        require(lease.id.equals(target.leaseId())&&runtime.publication().roots().get(root.worker()).equals(root)&&root.memoryDirectory().equals(memory.publication().directoryAddress()),"Actual Windows native service authority differs from held target");
    }
    @FunctionalInterface private interface PoolAllocator { Region allocate(String role,long bytes,int alignment,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure; }
    static Pool preallocate(R8ProtectedNativeManagedPlan.Binding binding,R8GuardSupervisor supervisor,R8LinuxRuntimeBackings physical,R8LinuxRuntimeRegistry registry,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        return preallocate(binding,supervisor,physical::allocate,registry,check);
    }
    static Pool preallocate(R8ProtectedNativeManagedPlan.Binding binding,R8GuardSupervisor supervisor,R8MacRuntimeBackings physical,R8LinuxRuntimeRegistry registry,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        return preallocate(binding,supervisor,physical::allocate,registry,check);
    }
    private static Pool preallocate(R8ProtectedNativeManagedPlan.Binding binding,R8GuardSupervisor supervisor,PoolAllocator physical,R8LinuxRuntimeRegistry registry,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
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

    synchronized void bindWindowsAdmission(R8WindowsIdentitySourceAuthority.Admission admitted){
        Objects.requireNonNull(admitted);require(admitted.callbackSource().identityObservation()!=null&&"file.identity.observe".equals(admitted.effect().serviceId()),"Actual Windows source admission is not a rooted identity observation");
        supervisor.verifyControllerNativeProof(admitted.evidence());require(windowsAdmissions.putIfAbsent(admitted.sourceSite(),admitted)==null,"Actual Windows source admission repeated for a callback site");
    }
    @Override public synchronized Source observe(Invocation call,CallbackAccess access)throws IOException{
        require(System.nanoTime()-deadline<0&&call.phase()==R8LinuxStreamServiceIssuer.RESERVE&&call.ticket().signum()==0,"Actual Windows identity source is outside the stopped reservation phase");
        var serviceSite=target.startupSources().services().get(call.sourceSite());
        if(serviceSite!=null&&"io.file.open".equals(serviceSite.service()))return observeOpen(call,access,serviceSite);
        if(serviceSite!=null&&"io.file.delete".equals(serviceSite.service()))return observeDelete(call,access,serviceSite);
        if(serviceSite!=null&&Set.of("io.stream.read","io.stream.write","io.console.read","io.console.write","io.stream.seek","io.stream.flush","io.handle.close").contains(serviceSite.service()))return observeStream(call,access,serviceSite);
        R8WindowsIdentitySourceAuthority.Admission admitted=windowsAdmissions.remove(call.sourceSite());require(admitted!=null,"Actual Windows stopped callback lacks its independently observed ROOT admission");
        Source source=admitted.callbackSource();supervisor.verifyControllerNativeProof(admitted.evidence());supervisor.verifyControllerNativeProof(admitted.rootedPathAdmission().evidence());
        var site=target.startupSources().services().get(call.sourceSite());require(site!=null&&site.service().equals(admitted.effect().serviceId())
                &&source.effect().equals(admitted.effect())&&source.effect().effectId().equals(admitted.effectId())
                &&source.typedIr().equals(admitted.typedIr())&&source.siteIdentity().equals(admitted.siteIdentity())&&source.identityObservation()!=null
                &&source.identityObservation().root().equals(admitted.rootSource().root())&&Arrays.equals(source.identityObservation().relative(),admitted.pathBytes())
                &&source.handleDescriptor()==call.word("root")&&source.token()==call.word("effect")&&source.actor()==admitted.actor()
                &&source.actorGeneration()==admitted.actorGeneration()&&source.scope()==admitted.scope()&&source.semanticSequence()==admitted.semanticSequence()
                &&source.ordinal()==admitted.admissionOrdinal()&&source.outcomeReservation()==admitted.outcomeReservation()&&source.outcomeSequence()==admitted.outcomeSequence(),
                "Actual Windows typed source admission differs from the stopped callback frame");
        if(backend instanceof R8WindowsServiceEffects windows)windows.bindSource(admitted);
        activeSource=source;
        return source;
    }
    private Source observeDelete(Invocation call,CallbackAccess access,R8NativeStartupSources.ServiceSite site)throws IOException{
        require(System.nanoTime()-deadline<0&&site!=null&&"io.file.delete".equals(site.service()),"Actual Windows delete source is outside the stopped reservation phase");
        var module=target.startupSources().modules().stream().filter(m->m.module().equals(site.module())).findFirst().orElseThrow();
        Ref typed=module.inputs().get("typed_ir_ref"),service=site.plan().pinned().get("service_binding_ref");
        var attributes=supervisor.readNativeAdmissionContent(site.attributes());var authored=Json.object(attributes.get("source"));
        String siteIdentity=R8ServiceDomain.bindingIdentity(site.module().moduleId(),Json.text(Json.array(authored.get("function_scope")).get(0)),Json.text(authored.get("original_id")),site.service());
        Map<String,Object> ir=supervisor.readNativeAdmissionContent(typed);var typedBinding=R8ServiceEvidence.table(ir,"SERVICE_BINDING/"+siteIdentity);
        require(site.service().equals(R8ServiceEvidence.serviceNodes(ir).get(siteIdentity))&&typedBinding.artifactId().equals(service.artifactId())
                &&typedBinding.sha256().equals(service.sha256())&&typedBinding.sizeBytes()==service.sizeBytes()&&typedBinding.location().equals(service.location()),
                "Actual Windows delete source is missing from accepted TypedIR");
        Map<String,Object> binding=supervisor.readNativeAdmissionContent(service);
        Map<String,Object> indices=Json.object(supervisor.readNativeAdmissionContent(module.inputs().get("native_registry_ref")).get("type_indices"));
        Map<String,Map<String,Object>> declarations=new LinkedHashMap<>();
        for(Object raw:Json.array(Json.object(ir.get("module")).get("types"))){var type=Json.object(raw);require(declarations.putIfAbsent(Json.text(type.get("id")),type)==null,"Actual Windows delete type declaration is ambiguous");}
        Map<String,Object> helper=supervisor.readNativeAdmissionContent(site.plan().helper());
        Map<String,Object> layout=supervisor.readNativeAdmissionContent(reference(helper,"args_layout_ref"));
        String rootType=argumentType(layout,declarations,"capability_handle"),tokenType=argumentType(layout,declarations,"effect_token");
        long rootTypeIndex=R8Budget.unsigned(indices.get(rootType)),tokenTypeIndex=R8Budget.unsigned(indices.get(tokenType));
        Map<String,Object> rootDecl=Json.object(declarations.get(rootType).get("definition")),tokenDecl=Json.object(declarations.get(tokenType).get("definition"));
        var rights=R8ServiceRegistry.capabilityClass(Json.text(rootDecl.get("kind_id")),Json.text(rootDecl.get("rights_class")));
        require(rootType.equals(rights.typeId())&&"ROOT".equals(rights.kind())&&rights.kind().equals(binding.get("capability_kind"))
                &&rights.rightsClass().equals(binding.get("rights_class")),"Actual Windows delete ROOT rights class differs");
        require(argumentLayoutContains(layout,R8ResultTypes.helperId("PathTarget",List.of())),"Actual Windows delete PathTarget nominal type differs");
        String domain=Json.text(binding.get("effect_domain"));require(domain.equals(tokenDecl.get("effect_domain")),"Actual Windows delete token domain differs");
        Occurrence occurrence=occurrence(call.sourceSite(),access);
        Row rootDescriptor=descriptor(access,call.word("root"),"capability_handle",rootTypeIndex,occurrence);
        Row tokenDescriptor=descriptor(access,call.word("effect"),"effect_token",tokenTypeIndex,occurrence);
        Row capability=payload(access,rootDescriptor,"CAPABILITY_PAYLOAD","CapabilityPayload");
        Row effectToken=payload(access,tokenDescriptor,"EFFECT_TOKEN_PAYLOAD","EffectTokenPayload");
        require(capability.word("owner_actor")==occurrence.actor()&&capability.word("scope")>0&&capability.word("lifetime")>0,
                "Actual Windows delete ROOT payload custody differs");
        long tokenPayload=tokenDescriptor.word("payload_ref");var root=entry(rootDescriptor.word("payload_ref"),"ROOT",occurrence,rootType,rootTypeIndex);
        require(root.handle()==capability.word("handle")&&root.handleGeneration()==capability.word("generation")&&root.resourceScope()==capability.word("scope")
                &&root.lifetime()==capability.word("lifetime")&&root.root()!=null&&root.rootIdentity().equals(R8Policy.stableDirectoryIdentity(root.root())),
                "Actual Windows delete ROOT issuance differs");
        var initialToken=entry(tokenPayload,"EFFECT_TOKEN",occurrence,tokenType,tokenTypeIndex);
        long sequence=effectToken.word("sequence"),predecessor=effectToken.word("predecessor"),domainId=effectToken.word("domain");
        require(sequence>0&&effectToken.word("predecessor")==predecessor&&domainId==initialToken.resourceScope()&&domain.equals(initialToken.effectDomain()),
                "Actual Windows delete live effect token differs");
        verifyDomain(access,domainId,domain);Map<String,Object> canonical=canonicalToken(occurrence,domain,tokenPayload,sequence);
        Ref predecessorRef=null,entryTokenRef=null;
        if(predecessor==0)entryTokenRef=initialToken.proof();
        else{
            predecessorRef=registry.retainedEvent(BigInteger.valueOf(predecessor));require(predecessorRef!=null,"Actual Windows delete predecessor event is not retained");
            Map<String,Object> before=supervisor.readNativeAdmissionContent(predecessorRef);
            require("KNOWN".equals(Json.object(before.get("token_out")).get("kind"))&&canonical.equals(Json.object(before.get("token_out")).get("value")),
                    "Actual Windows delete predecessor did not issue the selected live token");
        }
        Map<String,Object> attrs=Json.object(Json.object(attributes.get("source_syntax")).get("attrs"));
        Map<String,Object> budget=Json.object(attrs.getOrDefault("declared_limit",attrs.get("budget_ref")));
        String effectId=Json.text(budget.get("effect_permission_ref"));var effect=new R8EffectBroker.EffectKey(effectId,site.service(),root.resourceId());
        DeleteRefusal refusal=null;R8LinuxServiceEffects.OpenAdmission admission=null;R8LinuxServiceEffects.IdentityKey identityKey=null;
        IdentityClaim identityClaim=null;PathRead path=null;byte[] observationBytes=null,rootBytes=null,digestBytes=null;Ref pathReadback=null;
        Map<String,Object> coordinates=new LinkedHashMap<>();for(String field:List.of("path_encoding","path_descriptor","path_length","claim_observation_descriptor","claim_observation_length","claim_root_descriptor","claim_root_length","claim_digest_descriptor","claim_digest_length"))coordinates.put(field,Long.toUnsignedString(call.word(field)));
        Ref argumentProof=evidence("windows-service-delete-argument-readback","ACTUAL_WINDOWS_DELETE_ARGUMENT_READBACK","actual_occurrence_ref",occurrence.proof().wire(),
                "actual_root_issuance_ref",root.proof().wire(),"actual_root_descriptor_ref",retainBytes("windows-delete-root-descriptor-state",rootDescriptor.bytes()).wire(),
                "actual_coordinates",coordinates,"actual_token",Long.toString(call.word("effect")));
        if(!rights.rights().contains("DELETE"))refusal=deleteInputRefusal(effect,R8NativeFileBroker.Failure.PERMISSION,argumentProof,
                "Actual rooted delete source lacks exact DELETE authority",Json.obj("actual_root_rights",rights.rights().stream().sorted().toList()));
        if(refusal==null&&rootDescriptor.word("state")!=code("ENUM_VALUE_STATE","LIVE"))refusal=deleteInputRefusal(effect,R8NativeFileBroker.Failure.IDENTITY_CHANGED,
                argumentProof,"Actual retained ROOT descriptor generation is no longer live",Json.obj("actual_root_descriptor_state",Long.toString(rootDescriptor.word("state"))));
        if(refusal==null&&backend instanceof R8WindowsServiceEffects windows)windows.bindRoot(entrySource(root),root.proof());
        if(refusal==null)refusal=backend.deleteStartPermission(effect,deadline);
        if(refusal==null){
            String actualRoot=R8FileIdentity.identity(root.root());
            if(!root.rootIdentity().equals(actualRoot))refusal=deleteInputRefusal(effect,R8NativeFileBroker.Failure.IDENTITY_CHANGED,argumentProof,
                    "Actual issued Windows ROOT identity changed",Json.obj("actual_expected_root_identity",root.rootIdentity(),"actual_observed_root_identity",actualRoot));
            else if(call.word("path_encoding")!=1||call.word("path_length")==0)refusal=deleteInputRefusal(effect,R8NativeFileBroker.Failure.INVALID_PATH,argumentProof,
                    "Actual Windows PathTarget encoding or empty path is invalid",coordinates);
            else if(Long.compareUnsigned(call.word("path_length"),4095)>0)refusal=deleteInputRefusal(effect,R8NativeFileBroker.Failure.RESOURCE_LIMIT,argumentProof,
                    "Actual Windows PathTarget extent exceeds its admitted bound",coordinates);
            else if(call.word("claim_observation_length")<=0||call.word("claim_observation_length")>128||call.word("claim_root_length")!=64||call.word("claim_digest_length")!=32)
                refusal=deleteInputRefusal(effect,R8NativeFileBroker.Failure.INVALID_IDENTITY,argumentProof,"Actual ExpectedFileIdentity claim extent is invalid",coordinates);
        }
        if(refusal==null){
            path=readPath(access,call,R8Budget.unsigned(indices.get("bytes")),occurrence);
            try{R8WindowsRootedIdentity.components(path.bytes(),target.binding().grant().profile().cap("native_heap"),target.binding().grant().profile().cap("native_heap"));}
            catch(IOException invalid){refusal=deleteInputRefusal(effect,R8NativeFileBroker.Failure.INVALID_PATH,argumentProof,"Actual Windows PathTarget is not a valid rooted relative path",Json.obj("actual_path_sha256",Archive.sha256(path.bytes())));}
            pathReadback=evidence("windows-delete-path-material","ACTUAL_WINDOWS_DELETE_PATH_MATERIAL","actual_arguments_ref",argumentProof.wire(),
                    "actual_descriptor_ref",retainBytes("windows-delete-path-descriptor",path.descriptor().bytes()).wire(),
                    "actual_view_ref",retainBytes("windows-delete-path-view",path.view().bytes()).wire(),
                    "actual_allocation_ref",retainBytes("windows-delete-path-allocation",path.allocation().bytes()).wire(),
                    "actual_path_ref",retainBytes("windows-delete-path-bytes",path.bytes()).wire(),"actual_immutable_constant_registration_ref",
                    path.immutableRegistration()==null?null:path.immutableRegistration().wire());
            if(refusal==null&&!deleteSlotIssued(root,path.bytes()))refusal=deleteInputRefusal(effect,R8NativeFileBroker.Failure.PERMISSION,pathReadback,
                    "Actual Windows delete path is outside the exact approved writable ROOT slot",Json.obj("actual_path_sha256",Archive.sha256(path.bytes())));
        }
        if(refusal==null){
            long stringType=R8Budget.unsigned(indices.get("string")),bytesType=R8Budget.unsigned(indices.get("bytes"));
            observationBytes=readClaimBytes(access,call.word("claim_observation_descriptor"),call.word("claim_observation_length"),"string",stringType,occurrence);
            rootBytes=readClaimBytes(access,call.word("claim_root_descriptor"),call.word("claim_root_length"),"string",stringType,occurrence);
            digestBytes=readClaimBytes(access,call.word("claim_digest_descriptor"),call.word("claim_digest_length"),"bytes",bytesType,occurrence);
            String observationId=utf8(observationBytes),rootId=utf8(rootBytes),digest=HexFormat.of().formatHex(digestBytes);
            Ref claimMaterial=evidence("windows-delete-claim-material","ACTUAL_WINDOWS_DELETE_CLAIM_MATERIAL","actual_arguments_ref",argumentProof.wire(),
                    "actual_observation_sha256",Archive.sha256(observationBytes),"actual_root_sha256",Archive.sha256(rootBytes),"actual_identity_sha256",digest);
            identityKey=backend.identityForClaim(root.root(),path.bytes(),observationId,rootId,digest);
            identityClaim=identityKey==null?null:publishedIdentityClaims.get(identityKey);
            if(identityKey==null||identityClaim==null)refusal=deleteInputRefusal(effect,R8NativeFileBroker.Failure.IDENTITY_CHANGED,claimMaterial,
                    "Actual Windows PathTarget has no live matching owner-scoped identity lease",Json.obj("actual_path_sha256",Archive.sha256(path.bytes())));
            else{
                supervisor.verifyControllerNativeProof(identityClaim.proof());Map<String,Object> claimAuthority=supervisor.readNativeAdmissionContent(identityClaim.proof());
                require(Long.toString(occurrence.actor()).equals(claimAuthority.get("actual_actor"))
                        &&Long.toString(occurrence.generation()).equals(claimAuthority.get("actual_actor_generation"))
                        &&Long.toString(occurrence.scope()).equals(claimAuthority.get("actual_owner_scope")),
                        "Actual Windows ExpectedFileIdentity claim is outside current actor custody");
                require(Arrays.equals(observationBytes,access.read(identityClaim.observation().address(),Math.toIntExact(identityClaim.observation().length())))
                        &&Arrays.equals(rootBytes,access.read(identityClaim.root().address(),Math.toIntExact(identityClaim.root().length())))
                        &&Arrays.equals(digestBytes,access.read(identityClaim.digest().address(),Math.toIntExact(identityClaim.digest().length()))),
                        "Actual Windows ExpectedFileIdentity differs from the retained claim bytes");
            }
        }
        if(refusal==null){
            R8NativeEntryInput.Source rootSource=entrySource(root);
            R8NativeServiceEffectBackend.DeleteInspection inspected=backend.inspectDelete(effect,root.root(),path.bytes(),root.rootAccess(),root.rootIdentity(),deadline);
            refusal=inspected.refusal();admission=inspected.admission();
            if(admission!=null){verifyRootSlot(root,admission,path.bytes());
                if(admission.target()==null){refusal=deleteInputRefusal(effect,R8NativeFileBroker.Failure.NOT_FOUND,admission.evidence(),
                        "Actual Windows guarded target is absent before delete activation",Json.obj("actual_file_slot",admission.fileSlot(),"actual_path_sha256",admission.pathSha256()));admission=null;}
                else if(!admission.target().regular()){refusal=deleteInputRefusal(effect,R8NativeFileBroker.Failure.INVALID_PATH,admission.evidence(),
                        "Actual Windows target is not an admitted regular file",Json.obj("actual_file_slot",admission.fileSlot()));admission=null;}
            }
        }
        FileDelete deletion=new FileDelete(root.root(),path==null?new byte[0]:path.bytes(),admission,root.handle(),root.handleGeneration(),root.resourceScope(),root.lifetime(),
                path==null?0:path.address(),path==null?0:path.extent(),identityKey,identityClaim,refusal);
        Ref handleAdmission=refusal==null?admission.evidence():refusal.evidence();
        Ref pathProof=evidence("windows-service-delete-path-readback","ACTUAL_WINDOWS_SERVICE_DELETE_PATH_READBACK","actual_arguments_ref",argumentProof.wire(),
                "actual_path_material_ref",pathReadback==null?null:pathReadback.wire(),"actual_expected_identity_claim_ref",identityClaim==null?null:identityClaim.proof().wire(),
                "actual_identity_observation_ref",identityKey==null?null:identityKey.observation().wire(),
                "actual_claim_observation_sha256",observationBytes==null?null:Archive.sha256(observationBytes),"actual_claim_root_sha256",rootBytes==null?null:Archive.sha256(rootBytes),
                "actual_claim_identity_sha256",digestBytes==null?null:HexFormat.of().formatHex(digestBytes),"actual_live_identity_claim_matched",identityKey!=null,
                "actual_delete_admission_ref",admission==null?null:admission.evidence().wire(),"actual_delete_prestart_refusal_ref",refusal==null?null:refusal.evidence().wire());
        Map<String,Object> operands=Json.obj("root_descriptor",Long.toString(call.word("root")),"actual_coordinates",coordinates,
                "path_sha256",path==null?null:Archive.sha256(path.bytes()),"actual_path_ref",pathProof.wire(),
                "actual_expected_identity_claim_ref",identityClaim==null?null:identityClaim.proof().wire());
        Ref physical=evidence("windows-service-delete-source-readback","ACTUAL_WINDOWS_SERVICE_DELETE_SOURCE_READBACK","actual_occurrence_ref",occurrence.proof().wire(),
                "actual_root_descriptor_ref",retainBytes("windows-delete-root-descriptor",rootDescriptor.bytes()).wire(),
                "actual_root_payload_ref",retainBytes("windows-delete-root-payload",capability.bytes()).wire(),
                "actual_token_descriptor_ref",retainBytes("windows-delete-token-descriptor",tokenDescriptor.bytes()).wire(),
                "actual_token_payload_ref",retainBytes("windows-delete-token-payload",effectToken.bytes()).wire(),
                "actual_entry_token_ref",entryTokenRef==null?null:entryTokenRef.wire(),"actual_predecessor_event_ref",predecessorRef==null?null:predecessorRef.wire(),
                "actual_root_issuance_ref",root.proof().wire(),"actual_path_ref",pathProof.wire(),"actual_handle_admission_ref",handleAdmission.wire(),
                "actual_source_site",Long.toString(call.sourceSite()));
        Ref values=evidence("windows-service-delete-input-values","ACTUAL_WINDOWS_SERVICE_DELETE_INPUT_VALUES","actual_source_ref",physical.wire(),"actual_operands",operands,"effect_token",canonical);
        Ref authority=evidence("windows-service-delete-input-authority","ACTUAL_WINDOWS_SERVICE_DELETE_INPUT_AUTHORITY","actual_source_ref",physical.wire(),
                "actual_service_binding_ref",service.wire(),"actual_effect_id",effect.effectId(),"actual_effect_resource_id",effect.resourceId(),
                "actual_handle_admission_ref",handleAdmission.wire(),"actual_authorization_ref",lease.plan.authorization().wire());
        Source result=new Source(physical,typed,siteIdentity,effect,null,call.word("root"),occurrence.actor(),occurrence.generation(),occurrence.scope(),
                occurrence.worker(),occurrence.workerGeneration(),occurrence.sequence(),occurrence.ordinal(),occurrence.reservation(),occurrence.outcomeSequence(),
                call.word("effect"),tokenPayload,domainId,sequence,predecessor,canonical,values,authority,predecessorRef,null,null,null,deletion);
        if(deletion.admission()!=null&&backend instanceof R8WindowsServiceEffects windows)windows.bindDeleteSource(result);
        activeSource=result;return result;
    }
    private Source observeStream(Invocation call,CallbackAccess access,R8NativeStartupSources.ServiceSite site)throws IOException{
        require(System.nanoTime()-deadline<0&&site!=null&&Set.of("io.stream.read","io.stream.write","io.console.read","io.console.write","io.stream.seek","io.stream.flush","io.handle.close").contains(site.service()),
                "Actual Windows stream source is outside the stopped reservation phase");
        var module=target.startupSources().modules().stream().filter(m->m.module().equals(site.module())).findFirst().orElseThrow();
        Ref typed=module.inputs().get("typed_ir_ref"),service=site.plan().pinned().get("service_binding_ref");
        var attributes=supervisor.readNativeAdmissionContent(site.attributes());var authored=Json.object(attributes.get("source"));
        String identity=R8ServiceDomain.bindingIdentity(site.module().moduleId(),Json.text(Json.array(authored.get("function_scope")).get(0)),Json.text(authored.get("original_id")),site.service());
        Map<String,Object> ir=supervisor.readNativeAdmissionContent(typed);var typedBinding=R8ServiceEvidence.table(ir,"SERVICE_BINDING/"+identity);
        require(site.service().equals(R8ServiceEvidence.serviceNodes(ir).get(identity))&&typedBinding.artifactId().equals(service.artifactId())
                &&typedBinding.sha256().equals(service.sha256())&&typedBinding.sizeBytes()==service.sizeBytes()&&typedBinding.location().equals(service.location()),
                "Actual Windows stream source is missing from accepted TypedIR");
        Map<String,Object> binding=supervisor.readNativeAdmissionContent(service);
        Map<String,Object> indices=Json.object(supervisor.readNativeAdmissionContent(module.inputs().get("native_registry_ref")).get("type_indices"));
        Map<String,Map<String,Object>> declarations=new LinkedHashMap<>();
        for(Object raw:Json.array(Json.object(ir.get("module")).get("types"))){var type=Json.object(raw);require(declarations.putIfAbsent(Json.text(type.get("id")),type)==null,"Actual Windows stream type declaration is ambiguous");}
        Map<String,Object> helper=supervisor.readNativeAdmissionContent(site.plan().helper());Map<String,Object> layout=supervisor.readNativeAdmissionContent(reference(helper,"args_layout_ref"));
        String handleType=argumentType(layout,declarations,"capability_handle"),tokenType=argumentType(layout,declarations,"effect_token");
        long handleTypeIndex=R8Budget.unsigned(indices.get(handleType)),tokenTypeIndex=R8Budget.unsigned(indices.get(tokenType));
        Map<String,Object> handleDecl=Json.object(declarations.get(handleType).get("definition")),tokenDecl=Json.object(declarations.get(tokenType).get("definition"));
        var rights=R8ServiceRegistry.capabilityClass(Json.text(handleDecl.get("kind_id")),Json.text(handleDecl.get("rights_class")));
        boolean console=Set.of("io.console.read","io.console.write").contains(site.service());
        require(handleType.equals(rights.typeId())&&(console?"CONSOLE":"FILE").equals(rights.kind())&&rights.kind().equals(binding.get("capability_kind"))
                &&rights.rightsClass().equals(binding.get("rights_class")),"Actual Windows stream FILE capability class differs");
        Occurrence occurrence=occurrence(call.sourceSite(),access);long handleId=call.word("handle");
        Row handle=descriptor(access,handleId,"capability_handle",handleTypeIndex,occurrence),token=descriptor(access,call.word("effect"),"effect_token",tokenTypeIndex,occurrence);
        Row capability=payload(access,handle,"CAPABILITY_PAYLOAD","CapabilityPayload"),effectToken=payload(access,token,"EFFECT_TOKEN_PAYLOAD","EffectTokenPayload");
        require(capability.word("owner_actor")==occurrence.actor()&&capability.word("scope")==occurrence.scope()&&capability.word("lifetime")>0
                &&handle.word("state")==code("ENUM_VALUE_STATE","LIVE"),"Actual Windows stream handle custody differs");
        var handleKey=new R8LinuxServiceEffects.HandleKey(BigInteger.valueOf(capability.word("handle")),BigInteger.valueOf(capability.word("generation")));
        Ref handleIssuance;
        if(console){
            var actual=entry(handle.word("payload_ref"),"CONSOLE",occurrence,handleType,handleTypeIndex);
            require(actual.handle()==capability.word("handle")&&actual.handleGeneration()==capability.word("generation")
                    &&actual.resourceScope()==capability.word("scope")&&actual.lifetime()==capability.word("lifetime"),
                    "Actual Windows console entry issuance differs from capability payload");
            handleIssuance=actual.proof();
        }else{
            IssuedFile issuedFile=issuedFiles.get(handle.word("payload_ref"));
            require(issuedFile!=null&&issuedFile.actor()==occurrence.actor()&&issuedFile.type()==handleTypeIndex&&issuedFile.handle().equals(handleKey)
                    &&issuedFile.scope()==capability.word("scope")&&issuedFile.lifetime()==capability.word("lifetime")&&!retiredHandles.containsKey(handle.word("payload_ref")),
                    "Actual Windows stream capability has no live retained file issuance");
            supervisor.verifyControllerNativeProof(issuedFile.evidence());handleIssuance=issuedFile.evidence();
        }
        String domain=Json.text(binding.get("effect_domain"));require(domain.equals(tokenDecl.get("effect_domain")),"Actual Windows stream token domain differs");
        long tokenPayload=token.word("payload_ref"),sequence=effectToken.word("sequence"),predecessor=effectToken.word("predecessor"),domainId=effectToken.word("domain");
        require(sequence>=0&&predecessor>=0&&(sequence==0)==(predecessor==0)&&domain.equals(tokenDecl.get("effect_domain")),"Actual Windows stream live token identity differs");
        verifyDomain(access,domainId,domain);Map<String,Object> canonical=canonicalToken(occurrence,domain,tokenPayload,sequence);Ref predecessorRef=null;
        if(predecessor==0){var initial=entry(tokenPayload,"EFFECT_TOKEN",occurrence,tokenType,tokenTypeIndex);require(initial.resourceScope()==domainId&&domain.equals(initial.effectDomain()),"Actual Windows stream entry token differs");}
        else{predecessorRef=registry.retainedEvent(BigInteger.valueOf(predecessor));require(predecessorRef!=null,"Actual Windows stream predecessor event is not retained");Map<String,Object> prior=supervisor.readNativeAdmissionContent(predecessorRef);require("KNOWN".equals(Json.object(prior.get("token_out")).get("kind"))&&canonical.equals(Json.object(prior.get("token_out")).get("value")),"Actual Windows stream predecessor did not issue the selected live token");}
        Map<String,Object> attrs=Json.object(Json.object(attributes.get("source_syntax")).get("attrs"));Map<String,Object> budget=Json.object(attrs.getOrDefault("declared_limit",attrs.get("budget_ref")));
        String effectId=Json.text(budget.get("effect_permission_ref"));R8EffectBroker.EffectKey effect;CountedBuffer countedBuffer=null;Ref handleAdmission;Map<String,Object> operands;
        if(Set.of("io.stream.read","io.stream.write","io.console.read","io.console.write").contains(site.service())){
            boolean receiving=Set.of("io.stream.read","io.console.read").contains(site.service());
            List<String> bufferTypes=Json.array(layout.get("slots")).stream().map(Json::object).map(slot->Json.text(slot.get("type_id")))
                    .filter(id->declarations.containsKey(id)&&("reference".equals(declarations.get(id).get("kind"))||"bytes".equals(declarations.get(id).get("kind")))).toList();
            require(bufferTypes.size()==1,"Actual Windows counted service buffer type is ambiguous");String bufferType=bufferTypes.get(0);boolean immutableBytes="bytes".equals(declarations.get(bufferType).get("kind"));
            require(!immutableBytes||!receiving&&console,"Actual Windows immutable counted bytes are allowed only for console output");
            if(!immutableBytes)require("ORDINARY".equals(Json.object(declarations.get(bufferType).get("definition")).get("access_mode")),"Actual Windows counted reference is not ordinary mutable memory");
            require(receiving?rights.rights().contains("READ"):rights.rights().contains("WRITE")||rights.rights().contains("APPEND"),"Actual Windows stream capability lacks the selected counted-stream right");
            countedBuffer=countedBuffer(access,call,R8Budget.unsigned(indices.get(bufferType)),occurrence,receiving);
            if(console)backend.registerConsole(handleKey,entry(handle.word("payload_ref"),"CONSOLE",occurrence,handleType,handleTypeIndex).resourceId(),receiving,deadline);
            effect=backend.countedEffect(handleKey,effectId,site.service());
            handleAdmission=backend.inspectCounted(handleKey,effect,receiving,countedBuffer.requested(),deadline).evidence();
            operands=Json.obj("handle_descriptor",Long.toString(handleId),"handle",capability.word("handle"),"handle_generation",capability.word("generation"),
                    "buffer_descriptor",Long.toString(countedBuffer.descriptor()),"buffer_type",bufferType,"requested",Long.toString(countedBuffer.requested()),"actual_buffer_ref",countedBuffer.evidence().wire());
        }else if("io.stream.seek".equals(site.service())){
            require(rights.rights().contains("SEEK"),"Actual Windows FILE capability lacks SEEK right");
            effect=backend.seekEffect(handleKey,effectId);long origin=call.word("origin");require(origin>=0&&origin<R8NativeServiceEffectBackend.Origin.values().length,"Actual Windows seek origin is outside its enum");
            var selected=R8NativeServiceEffectBackend.Origin.values()[Math.toIntExact(origin)];handleAdmission=backend.inspectSeek(handleKey,effect,selected,deadline).evidence();
            operands=Json.obj("handle_descriptor",Long.toString(handleId),"handle",capability.word("handle"),"handle_generation",capability.word("generation"),"offset",Long.toString(call.word("offset")),"origin",selected.name());
        }else if("io.stream.flush".equals(site.service())){
            require(rights.rights().contains("FLUSH"),"Actual Windows FILE capability lacks FLUSH right");effect=backend.flushEffect(handleKey,effectId);
            handleAdmission=backend.inspectFlush(handleKey,effect,deadline).evidence();
            operands=Json.obj("handle_descriptor",Long.toString(handleId),"handle",capability.word("handle"),"handle_generation",capability.word("generation"));
        }else{
            require(rights.rights().contains("CLOSE"),"Actual Windows FILE capability lacks CLOSE right");effect=backend.closeEffect(handleKey,effectId);
            handleAdmission=backend.inspectClose(handleKey,effect,deadline).evidence();
            operands=Json.obj("handle_descriptor",Long.toString(handleId),"handle",capability.word("handle"),"handle_generation",capability.word("generation"));
        }
        target.binding().grant().requireEffect(effect.effectId(),effect.serviceId(),lease.plan.operationId(),effect.resourceId());
        Ref physical=evidence("windows-stream-source-readback","ACTUAL_WINDOWS_STREAM_SOURCE_READBACK","actual_occurrence_ref",occurrence.proof().wire(),
                "actual_handle_descriptor_ref",retainBytes("windows-stream-handle-descriptor",handle.bytes()).wire(),"actual_capability_payload_ref",retainBytes("windows-stream-handle-payload",capability.bytes()).wire(),
                "actual_token_descriptor_ref",retainBytes("windows-stream-token-descriptor",token.bytes()).wire(),"actual_token_payload_ref",retainBytes("windows-stream-token-payload",effectToken.bytes()).wire(),
                "actual_handle_issuance_ref",handleIssuance.wire(),"actual_counted_buffer_ref",countedBuffer==null?null:countedBuffer.evidence().wire(),
                "actual_handle_admission_ref",handleAdmission.wire(),"actual_source_site",Long.toString(call.sourceSite()));
        Ref values=evidence("windows-stream-input-values","ACTUAL_WINDOWS_STREAM_INPUT_VALUES","actual_source_ref",physical.wire(),"actual_operands",operands,"effect_token",canonical);
        Ref authority=evidence("windows-stream-input-authority","ACTUAL_WINDOWS_STREAM_INPUT_AUTHORITY","actual_source_ref",physical.wire(),"actual_service_binding_ref",service.wire(),
                "actual_effect_id",effect.effectId(),"actual_effect_resource_id",effect.resourceId(),"actual_handle_admission_ref",handleAdmission.wire(),"actual_authorization_ref",lease.plan.authorization().wire());
        Source result=new Source(physical,typed,identity,effect,handleKey,handleId,occurrence.actor(),occurrence.generation(),occurrence.scope(),occurrence.worker(),occurrence.workerGeneration(),
                occurrence.sequence(),occurrence.ordinal(),occurrence.reservation(),occurrence.outcomeSequence(),call.word("effect"),tokenPayload,domainId,sequence,predecessor,canonical,values,authority,predecessorRef,
                null,countedBuffer,null,null);
        if(backend instanceof R8WindowsServiceEffects windows)windows.bindStreamSource(result);
        activeSource=result;return result;
    }
    private Source observeOpen(Invocation call,CallbackAccess access,R8NativeStartupSources.ServiceSite site)throws IOException{
        require(System.nanoTime()-deadline<0&&site!=null&&"io.file.open".equals(site.service()),"Actual Windows open source is outside the stopped reservation phase");
        var module=target.startupSources().modules().stream().filter(m->m.module().equals(site.module())).findFirst().orElseThrow();
        Ref typed=module.inputs().get("typed_ir_ref"),service=site.plan().pinned().get("service_binding_ref");
        var attributes=supervisor.readNativeAdmissionContent(site.attributes());var authored=Json.object(attributes.get("source"));
        String identity=R8ServiceDomain.bindingIdentity(site.module().moduleId(),Json.text(Json.array(authored.get("function_scope")).get(0)),Json.text(authored.get("original_id")),site.service());
        Map<String,Object> ir=supervisor.readNativeAdmissionContent(typed);var typedBinding=R8ServiceEvidence.table(ir,"SERVICE_BINDING/"+identity);
        require(site.service().equals(R8ServiceEvidence.serviceNodes(ir).get(identity))&&typedBinding.artifactId().equals(service.artifactId())
                &&typedBinding.sha256().equals(service.sha256())&&typedBinding.sizeBytes()==service.sizeBytes()&&typedBinding.location().equals(service.location()),
                "Actual Windows open source is missing from accepted TypedIR");
        Map<String,Object> binding=supervisor.readNativeAdmissionContent(service);
        Map<String,Object> indices=Json.object(supervisor.readNativeAdmissionContent(module.inputs().get("native_registry_ref")).get("type_indices"));
        Map<String,Map<String,Object>> declarations=new LinkedHashMap<>();
        for(Object raw:Json.array(Json.object(ir.get("module")).get("types"))){var type=Json.object(raw);require(declarations.putIfAbsent(Json.text(type.get("id")),type)==null,"Actual Windows open type declaration is ambiguous");}
        Map<String,Object> helper=supervisor.readNativeAdmissionContent(site.plan().helper());
        Map<String,Object> layout=supervisor.readNativeAdmissionContent(reference(helper,"args_layout_ref"));
        String rootType=argumentType(layout,declarations,"capability_handle"),tokenType=argumentType(layout,declarations,"effect_token");
        long rootTypeIndex=R8Budget.unsigned(indices.get(rootType)),tokenTypeIndex=R8Budget.unsigned(indices.get(tokenType));
        Map<String,Object> rootDecl=Json.object(declarations.get(rootType).get("definition")),tokenDecl=Json.object(declarations.get(tokenType).get("definition"));
        var rights=R8ServiceRegistry.capabilityClass(Json.text(rootDecl.get("kind_id")),Json.text(rootDecl.get("rights_class")));
        require(rootType.equals(rights.typeId())&&"ROOT".equals(rights.kind())&&rights.kind().equals(binding.get("capability_kind"))
                &&rights.rightsClass().equals(binding.get("rights_class")),"Actual Windows open ROOT rights class differs from its selected binding");
        String domain=Json.text(binding.get("effect_domain"));require(domain.equals(tokenDecl.get("effect_domain")),"Actual Windows open token domain differs");
        require(argumentLayoutContains(layout,R8ResultTypes.helperId("PathBytes",List.of()))&&call.word("path_encoding")==1,"Actual Windows open PathBytes encoding or nominal type differs");
        Occurrence occurrence=occurrence(call.sourceSite(),access);
        Row rootDescriptor=descriptor(access,call.word("root"),"capability_handle",rootTypeIndex,occurrence);
        Row tokenDescriptor=descriptor(access,call.word("effect"),"effect_token",tokenTypeIndex,occurrence);
        Row capability=payload(access,rootDescriptor,"CAPABILITY_PAYLOAD","CapabilityPayload");
        Row effectToken=payload(access,tokenDescriptor,"EFFECT_TOKEN_PAYLOAD","EffectTokenPayload");
        require(capability.word("owner_actor")==occurrence.actor()&&capability.word("scope")>0&&capability.word("lifetime")>0,
                "Actual Windows open ROOT payload custody differs");
        long rootPayload=rootDescriptor.word("payload_ref"),tokenPayload=tokenDescriptor.word("payload_ref");
        var root=entry(rootPayload,"ROOT",occurrence,rootType,rootTypeIndex);
        require(root.handle()==capability.word("handle")&&root.handleGeneration()==capability.word("generation")
                &&root.resourceScope()==capability.word("scope")&&root.lifetime()==capability.word("lifetime")&&root.root()!=null
                &&root.rootIdentity().equals(R8Policy.stableDirectoryIdentity(root.root())),"Actual Windows issued ROOT differs from its protected payload");
        var initialToken=entry(tokenPayload,"EFFECT_TOKEN",occurrence,tokenType,tokenTypeIndex);
        require(effectToken.word("sequence")==0&&effectToken.word("predecessor")==0&&effectToken.word("domain")==initialToken.resourceScope()
                &&domain.equals(initialToken.effectDomain()),"Actual Windows initial open token differs from its issued domain");
        verifyDomain(access,effectToken.word("domain"),domain);
        Ref entryToken=initialToken.proof();
        long sequence=effectToken.word("sequence"),predecessor=effectToken.word("predecessor");
        Map<String,Object> canonical=canonicalToken(occurrence,domain,tokenPayload,sequence);
        Map<String,Object> attrs=Json.object(Json.object(attributes.get("source_syntax")).get("attrs"));
        Map<String,Object> budget=Json.object(attrs.getOrDefault("declared_limit",attrs.get("budget_ref")));
        String effectId=Json.text(budget.get("effect_permission_ref"));var effect=new R8EffectBroker.EffectKey(effectId,site.service(),root.resourceId());
        require(call.word("mode")>=0&&call.word("mode")<R8NativeServiceEffectBackend.OpenMode.values().length,"Actual Windows open mode is outside the typed enum");
        R8NativeServiceEffectBackend.OpenMode selected=R8NativeServiceEffectBackend.OpenMode.values()[Math.toIntExact(call.word("mode"))];
        String normal=Json.text(Json.object(binding.get("normal_type")).get("value"));var resultDecl=declarations.get(normal);
        require(resultDecl!=null&&"variant".equals(resultDecl.get("kind")),"Actual Windows OpenedFile result variant is unavailable");
        List<Object> alternatives=Json.array(Json.object(resultDecl.get("definition")).get("alternatives"));require(alternatives.size()==6,"Actual Windows OpenedFile mode population differs");
        Map<String,Object> alternative=Json.object(alternatives.get(selected.ordinal()));
        require(selected.name().equals(alternative.get("id"))&&Integer.toString(selected.ordinal()).equals(alternative.get("tag_value")),"Actual Windows selected open mode differs from its result tag");
        String issuedType=Json.text(Json.object(alternative.get("payload_type")).get("value"));long fileTypeIndex=R8Budget.unsigned(indices.get(issuedType));
        Map<String,Object> fileDecl=Json.object(declarations.get(issuedType).get("definition"));
        var fileRights=R8ServiceRegistry.capabilityClass(Json.text(fileDecl.get("kind_id")),Json.text(fileDecl.get("rights_class")));
        Map<String,Object> modeRow=Json.object(Json.array(R8Product.current().linesAsset("DP10_FinalOpenedFileResult.jsonl").get(0).get("modes")).get(selected.ordinal()));
        require(selected.name().equals(modeRow.get("mode"))&&rights.rights().containsAll(R8ServiceRegistry.strings(modeRow.get("root_required_rights")))
                &&issuedType.equals(fileRights.typeId())&&"FILE".equals(fileRights.kind())
                &&fileRights.rights().containsAll(R8ServiceRegistry.strings(modeRow.get("minimum_file_rights")))
                &&R8ServiceRegistry.strings(modeRow.get("maximum_file_rights")).containsAll(fileRights.rights()),
                "Actual Windows open mode capability rights differ from the adopted mode table");
        PathRead path=readPath(access,call,R8Budget.unsigned(indices.get("bytes")),occurrence);
        List<String> parts=R8WindowsRootedIdentity.components(path.bytes(),target.binding().grant().profile().cap("native_heap"),target.binding().grant().profile().cap("native_heap"));
        R8NativeEntryInput.Source rootSource=entrySource(root);
        List<R8NativeEntryInput.FileNeed> exact=rootSource.files().stream().filter(file->file.relative().getNameCount()==parts.size()
                &&java.util.stream.IntStream.range(0,parts.size()).allMatch(i->file.relative().getName(i).toString().equals(parts.get(i)))).toList();
        require(exact.size()==1,"Actual Windows open path is outside the issued ROOT slot set");
        var allowance=lease.reservation.files().stream().filter(file->file.slotId().equals(exact.get(0).slotId())
                &&file.path().equals(exact.get(0).path(root.root()))&&file.access()==exact.get(0).access()&&file.existing()==exact.get(0).existing()).toList();
        require(allowance.size()==1,"Actual Windows open file allowance differs from its issued ROOT slot");
        if(backend instanceof R8WindowsServiceEffects windows)windows.bindRoot(rootSource,root.proof(),R8NativeServiceEffectBackend.OpenMode.valueOf(selected.name()));
        var admission=backend.inspectOpen(effect,root.root(),path.bytes(),R8LinuxServiceEffects.OpenMode.valueOf(selected.name()),root.rootAccess(),root.rootIdentity(),deadline);
        verifyRootSlot(root,admission,path.bytes());
        var fileOpen=new FileOpen(root.root(),path.bytes(),R8LinuxServiceEffects.OpenMode.valueOf(selected.name()),admission,fileTypeIndex,
                root.handle(),root.handleGeneration(),root.resourceScope(),root.lifetime(),path.address(),path.extent());
        Ref pathProof=evidence("windows-service-open-path-readback","ACTUAL_WINDOWS_SERVICE_PATH_READBACK",
                "actual_descriptor_ref",retainBytes("windows-service-path-descriptor",path.descriptor().bytes()).wire(),
                "actual_view_ref",retainBytes("windows-service-path-view",path.view().bytes()).wire(),
                "actual_allocation_ref",retainBytes("windows-service-path-allocation",path.allocation().bytes()).wire(),
                "actual_path_ref",retainBytes("windows-service-path-bytes",path.bytes()).wire(),"actual_address",Long.toString(path.address()),
                "actual_extent",Long.toString(path.extent()),"actual_open_admission_ref",admission.evidence().wire(),"actual_file_slot",allowance.get(0).slotId());
        Map<String,Object> operands=Json.obj("root_descriptor",Long.toString(call.word("root")),"mode",selected.name(),"path_sha256",Archive.sha256(path.bytes()),"file_type",issuedType,"actual_path_ref",pathProof.wire());
        Ref physical=evidence("windows-service-source-readback","ACTUAL_WINDOWS_SERVICE_SOURCE_READBACK","actual_occurrence_ref",occurrence.proof().wire(),
                "actual_root_descriptor_ref",retainBytes("windows-service-root-descriptor",rootDescriptor.bytes()).wire(),
                "actual_root_payload_ref",retainBytes("windows-service-root-payload",capability.bytes()).wire(),
                "actual_token_descriptor_ref",retainBytes("windows-service-token-descriptor",tokenDescriptor.bytes()).wire(),
                "actual_token_payload_ref",retainBytes("windows-service-token-payload",effectToken.bytes()).wire(),
                "actual_entry_token_ref",entryToken.wire(),"actual_root_issuance_ref",root.proof().wire(),"actual_path_ref",pathProof.wire(),
                "actual_handle_admission_ref",admission.evidence().wire(),"actual_source_site",Long.toString(call.sourceSite()));
        Ref values=evidence("windows-service-input-values","ACTUAL_WINDOWS_SERVICE_INPUT_VALUES","actual_source_ref",physical.wire(),"actual_operands",operands,"effect_token",canonical);
        Ref authority=evidence("windows-service-input-authority","ACTUAL_WINDOWS_SERVICE_INPUT_AUTHORITY","actual_source_ref",physical.wire(),
                "actual_service_binding_ref",service.wire(),"actual_effect_id",effect.effectId(),"actual_effect_resource_id",effect.resourceId(),
                "actual_handle_admission_ref",admission.evidence().wire(),"actual_authorization_ref",lease.plan.authorization().wire());
        Source result=new Source(physical,typed,identity,effect,null,call.word("root"),occurrence.actor(),occurrence.generation(),occurrence.scope(),
                occurrence.worker(),occurrence.workerGeneration(),occurrence.sequence(),occurrence.ordinal(),occurrence.reservation(),occurrence.outcomeSequence(),
                call.word("effect"),tokenPayload,effectToken.word("domain"),sequence,predecessor,canonical,values,authority,null,fileOpen,null,null,null);
        if(backend instanceof R8WindowsServiceEffects windows)windows.bindSource(result);
        activeSource=result;return result;
    }
    void verifyDiagnosticStorageWrite(Ref proof,long address,int bytes)throws IOException{
        require(activeSource!=null&&bytes>0,"Actual Windows diagnostic storage source unavailable");
        DiagnosticReservation reservation=diagnosticReservations.get(activeSource.token());require(reservation!=null&&reservation.evidence().equals(proof),"Actual Windows diagnostic write lacks its exact prior reservation");
        supervisor.verifyControllerNativeProof(proof);Map<String,Object> row=supervisor.readNativeAdmissionContent(proof);
        long base=R8Budget.unsigned(row.get("address")),extent=R8Budget.unsigned(row.get("extent"));
        require(R8Budget.unsigned(row.get("arena_charge"))==reservation.charge()&&base==Math.addExact(reservation.arenaBase(),reservation.lower())
                &&extent<=reservation.upper()-reservation.lower()&&address>=base&&bytes<=extent&&address-base<=extent-bytes,
                "Actual Windows diagnostic write exceeds the reserved arena extent");
    }
    void verifyTerminalStorageWrite(Ref proof,long address,int bytes)throws IOException{
        require(activeSource!=null&&bytes>0,"Actual Windows terminal role source unavailable");
        R8LinuxServiceRuntimeRoot.Backing backing=dynamicBackings.get(proof);require(backing!=null&&backing.dynamicAdmission().equals(proof),"Actual Windows terminal write lacks its exact role allocation proof");
        supervisor.verifyControllerNativeProof(proof);Map<String,Object> row=supervisor.readNativeAdmissionContent(proof);
        require(activeSource.evidence().wire().equals(row.get("actual_source_ref"))&&Long.toString(backing.region().address().longValueExact()).equals(row.get("address"))
                &&Long.toString(backing.region().bytes()).equals(row.get("extent"))&&address>=backing.region().address().longValueExact()
                &&bytes<=backing.region().bytes()&&address-backing.region().address().longValueExact()<=backing.region().bytes()-bytes,
                "Actual Windows terminal write exceeds its source-bound role allocation");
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
    private DeleteRefusal deleteInputRefusal(R8EffectBroker.EffectKey effect,R8NativeFileBroker.Failure failure,Ref source,String reason,Map<String,Object> facts){
        supervisor.verifyControllerNativeProof(source);long tag=R8NativeFileBroker.serviceFailureTag(failure);
        Ref proof=evidence("windows-delete-source-prestart-refusal","ACTUAL_WINDOWS_DELETE_PRESTART_REFUSAL","actual_effect_id",effect.effectId(),"actual_service_id",effect.serviceId(),"actual_resource_id",effect.resourceId(),"actual_failure_tag",Long.toString(tag),"registered_code",R8NativeFileBroker.serviceFailureCode(tag),"actual_source_ref",source.wire(),"reason",reason,"actual_decision",facts,"actual_native_dispatch_started",false,"actual_delete_endpoint_started",false);
        return new DeleteRefusal(failure,proof);
    }
    private static boolean validDeletePath(byte[] bytes){
        int start=0;for(int i=0;i<=bytes.length;i++){
            if(i<bytes.length&&bytes[i]==0)return false;
            if(i==bytes.length||bytes[i]=='/'){int size=i-start;if(size==0||size==1&&bytes[start]=='.'||size==2&&bytes[start]=='.'&&bytes[start+1]=='.')return false;start=i+1;}
        }
        return true;
    }
    private R8NativeEntryInput.Source entrySource(R8LinuxEntryIssuance.Issued initial){
        Map<String,Object> proof=supervisor.readNativeAdmissionContent(initial.proof());
        return R8NativeEntryInput.parseSource(supervisor.readNativeAdmissionContent(reference(proof,"actual_source_ref")));
    }
    private boolean deleteSlotIssued(R8LinuxEntryIssuance.Issued initial,byte[] path){
        if(initial.rootAccess()!=R8Policy.RootAccess.CREATE_PRIVATE)return false;
        List<String> components;try{components=R8WindowsRootedIdentity.components(path,target.binding().grant().profile().cap("native_heap"),target.binding().grant().profile().cap("native_heap"));}
        catch(IOException invalid){return false;}
        R8NativeEntryInput.Source source=entrySource(initial);Map<String,Object> proof=supervisor.readNativeAdmissionContent(initial.proof());
        var issued=Json.array(proof.get("actual_file_slots")).stream().map(Json::object).toList();
        return lease.reservation.files().stream().anyMatch(file->!file.writeSlot()&&file.access()==R8Policy.RootAccess.CREATE_PRIVATE&&file.path().startsWith(initial.root())
                &&source.files().stream().anyMatch(need->need.slotId().equals(file.slotId())&&need.access()==file.access()&&need.existing()==file.existing()
                    &&need.relative().getNameCount()==components.size()&&java.util.stream.IntStream.range(0,components.size()).allMatch(i->need.relative().getName(i).toString().equals(components.get(i)))
                    &&need.path(initial.root()).equals(file.path()))
                &&issued.stream().anyMatch(slot->file.slotId().equals(slot.get("slot_id"))&&file.path().toString().equals(slot.get("path"))
                    &&file.access().name().equals(slot.get("access"))&&Boolean.valueOf(file.existing()).equals(slot.get("existing"))&&initial.rootIdentity().equals(slot.get("root_identity"))));
    }
    private void verifyRootSlot(R8LinuxEntryIssuance.Issued initial,R8LinuxServiceEffects.OpenAdmission admission,byte[] relative){
        Map<String,Object> proof=supervisor.readNativeAdmissionContent(initial.proof());
        require("ACTUAL_WINDOWS_ENTRY_ISSUANCE".equals(proof.get("kind"))&&initial.rootIdentity().equals(admission.rootIdentity()),"Actual root issuance or root identity differs from open admission");
        List<R8EffectBroker.FileAllowance> allowed=lease.reservation.files().stream().filter(slot->slot.slotId().equals(admission.fileSlot())).toList();require(allowed.size()==1,"Actual open file slot not uniquely reserved");var file=allowed.get(0);
        List<String> components;try{components=R8WindowsRootedIdentity.components(relative,target.binding().grant().profile().cap("native_heap"),target.binding().grant().profile().cap("native_heap"));}
        catch(IOException invalid){throw blocked("Actual Windows open path bytes are not a valid root-relative path");}
        R8NativeEntryInput.Source source=entrySource(initial);
        require(file.path().startsWith(initial.root())&&source.files().stream().anyMatch(need->need.slotId().equals(file.slotId())&&need.path(initial.root()).equals(file.path())
                        &&need.access()==file.access()&&need.existing()==file.existing()&&need.relative().getNameCount()==components.size()
                        &&java.util.stream.IntStream.range(0,components.size()).allMatch(i->need.relative().getName(i).toString().equals(components.get(i)))),
                "Actual Windows root-issued relative file slot differs");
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
        require(target.runtimeRegions().stream().anyMatch(r->r.charge()==charge&&address>=r.address().longValueExact()&&address-r.address().longValueExact()<=r.bytes()-length),"Actual pathname storage is outside protected admitted backing");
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
    private byte[] readClaimBytes(CallbackAccess access,long descriptorId,long length,String kind,long type,Occurrence occurrence)throws IOException{
        require(length>0&&length<=4096,"Actual file identity claim extent exceeds its bound");Row descriptor=descriptor(access,descriptorId,kind,type,occurrence);
        Row view=payload(access,descriptor,"IMMUTABLE_VIEW_PAYLOAD","ImmutableViewPayload"),allocation=find(access,table(access,"AllocationHeader"),view.word("allocation_id"));
        long offset=view.word("offset"),size=allocation.word("size_bytes");require(view.word("length")==length&&allocation.word("generation")==view.word("generation")&&allocation.word("state")==code("ENUM_ALLOC_STATE","LIVE")&&offset>=0&&length<=size-offset,"Actual file identity claim storage extent differs");
        long address=Math.addExact(allocation.word("physical_base"),offset),charge=allocation.word("charge_id");require(target.runtimeRegions().stream().anyMatch(r->r.charge()==charge&&address>=r.address().longValueExact()&&address-r.address().longValueExact()<=r.bytes()-length),"Actual file identity claim is outside protected backing");
        Row init=find(access,table(access,"InitMapRecord"),allocation.word("init_bitmap_ref"));require(init.word("byte_size")==size,"Actual file identity claim initialization map extent differs");long first=offset/8,last=(Math.addExact(offset,length)-1)/8;
        byte[] known=null;if(init.word("evidence")==code("ENUM_INIT_EVIDENCE","PARTIAL"))known=pathBits(access,init.word("known_bits"),size,first,last);else require(init.word("evidence")==code("ENUM_INIT_EVIDENCE","KNOWN"),"Actual file identity claim initialization evidence differs");
        byte[] initialized=pathBits(access,init.word("initialized_bits"),size,first,last);for(long bit=offset;bit<offset+length;bit++){int index=Math.toIntExact(bit/8-first),mask=1<<(bit%8);require((initialized[index]&mask)!=0&&(known==null||(known[index]&mask)!=0),"Actual file identity claim contains an uninitialized or unknown byte");}
        byte[] bytes=access.read(address,Math.toIntExact(length));require(bytes.length==length&&Arrays.equals(bytes,access.read(address,bytes.length)),"Actual file identity claim readback changed");return bytes;
    }
    private static String utf8(byte[] bytes){String text=new String(bytes,StandardCharsets.UTF_8);require(Arrays.equals(text.getBytes(StandardCharsets.UTF_8),bytes),"Actual file identity claim is not UTF-8");return text;}
    /** A module's literal is admissible only through the independently retained
     * startup registration and fresh stopped native backing readback. Ordinary
     * handles, tokens and scope-owned paths keep their original custody checks. */
    private Ref verifyImmutablePath(CallbackAccess access,Invocation call,Occurrence occurrence,Row descriptor,Row view,Row allocation,long type,byte[] bytes)throws IOException{
        var site=target.startupSources().services().get(call.sourceSite());require(site!=null,"Actual immutable pathname module is unavailable");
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
        require("ACTUAL_NATIVE_IMMUTABLE_CONSTANT_REGISTRATION".equals(registration.get("kind"))&&target.binding().plan().identity().equals(registration.get("identity")),"Actual immutable pathname startup registration differs");
        List<Map<String,Object>> matches=Json.array(registration.get("constants")).stream().map(Json::object).filter(row->site.module().wire().equals(row.get("module"))&&"bytes".equals(row.get("type_id"))&&Long.toString(type).equals(row.get("type_index"))&&key.equals(row.get("region_identity"))&&Long.toString(contract).equals(row.get("region_contract"))&&Long.toString(descriptor.word("descriptor_id")).equals(row.get("descriptor_id"))&&Long.toString(descriptor.word("payload_ref")).equals(row.get("payload_id"))&&Long.toString(allocation.word("allocation_id")).equals(row.get("allocation_id"))&&Long.toString(allocation.word("generation")).equals(row.get("allocation_generation"))&&Long.toString(scopeId).equals(row.get("module_scope"))&&Long.toString(scope.word("lifetime_id")).equals(row.get("module_lifetime"))&&Long.toString(allocation.word("physical_base")).equals(row.get("physical_address"))&&Long.toString(allocation.word("charge_id")).equals(row.get("backing_charge"))&&Integer.toString(bytes.length).equals(row.get("content_bytes"))&&Archive.sha256(bytes).equals(row.get("content_sha256"))).toList();
        require(matches.size()==1,"Actual immutable pathname has no unique retained startup backing registration");return retained;
    }
    private byte[] pathBits(CallbackAccess access,long id,long size,long first,long last)throws IOException{
        Row slice=find(access,table(access,SLICE),id);long byteSize=Math.addExact(size,7)/8;
        require(slice.word("element_kind")==code("ENUM_SLICE_KIND","INIT_BITMAP")&&slice.word("element_stride")==1&&slice.word("used_count")==byteSize&&slice.word("state")==code("ENUM_ALLOC_STATE","LIVE")&&last<byteSize,"Actual path bitmap extent differs");protectedExtent(slice,byteSize);byte[] bits=access.read(Math.addExact(slice.word("base"),first),Math.toIntExact(last-first+1));require(bits.length==last-first+1,"Actual path bitmap readback differs");return bits;
    }

    private record CountedPin(Row descriptor,Row reference,Row allocation,Row lease,long address,long offset,long extent){}
    private void inBacking(long charge,long address,long extent){
        require(charge>0&&address>0&&extent>0&&target.runtimeRegions().stream()
                .anyMatch(r->r.charge()==charge&&address>=r.address().longValueExact()&&extent<=r.bytes()&&address-r.address().longValueExact()<=r.bytes()-extent),
                "Actual counted storage is outside protected admitted backing");
    }
    private CountedPin countedPin(CallbackAccess access,long descriptorId,long type,long leaseId,long requested,Occurrence occurrence,boolean receiving,boolean released)throws IOException{
        Row raw=find(access,table(access,DESCRIPTOR),descriptorId);boolean immutable=raw.word("value_kind")==code("TYPE_KIND_CODE","bytes");
        require((immutable||raw.word("value_kind")==code("TYPE_KIND_CODE","reference"))&&raw.word("type_registry_index")==type
                &&raw.word("state")==code("ENUM_VALUE_STATE","LIVE")&&raw.word("owner_actor_id")==occurrence.actor()&&raw.word("scope_id")==occurrence.scope(),
                "Actual counted buffer descriptor type/state/custody differs");
        require(!immutable||!receiving,"Actual immutable console bytes cannot be used as a receive destination");
        Row descriptor=raw;
        Row reference=payload(access,descriptor,immutable?"IMMUTABLE_VIEW_PAYLOAD":"REFERENCE_PAYLOAD",immutable?"ImmutableViewPayload":"ReferencePayload");
        Row allocation=find(access,table(access,"AllocationHeader"),reference.word("allocation_id"));
        long offset=reference.word("offset"),size=allocation.word("size_bytes"),end=Math.addExact(offset,requested);
        long rights=receiving?3:1,charge=allocation.word("charge_id");
        require(requested>0&&reference.word("generation")==allocation.word("generation")
                &&allocation.word("state")==code("ENUM_ALLOC_STATE","LIVE")
                &&allocation.word("shared_mode")==code("ENUM_SHARED_MODE","EXCLUSIVE")
                &&allocation.word("owner_actor_id")==occurrence.actor()
                &&(immutable||reference.word("owner_actor_id")==occurrence.actor()&&reference.word("lifetime_id")==allocation.word("lifetime_id")&&(reference.word("rights_mask")&rights)==rights)
                &&(allocation.word("rights_mask")&rights)==rights&&offset>=0
                &&(immutable?reference.word("length")==requested:reference.word("lower_bound")<=offset&&end<=reference.word("upper_bound")&&reference.word("upper_bound")<=size),
                "Actual counted reference or immutable byte identity, range or authority differs");
        long base=allocation.word("physical_base"),charged=allocation.word("charged_extent_bytes");
        require(charged>=size,"Actual counted allocation charge extent differs");inBacking(charge,base,charged);
        Row pin=find(access,table(access,"LeaseRecord"),leaseId);
        long expectedState=code("ENUM_LEASE_STATE",released?"RELEASED":"ACTIVE"),expectedPins=released?0:1;
        require(pin.word("state")==expectedState&&pin.word("pin_count")==expectedPins&&allocation.word("pin_count")==expectedPins
                &&pin.word("allocation_id")==reference.word("allocation_id")&&pin.word("generation")==reference.word("generation")
                &&pin.word("holder_scope")==occurrence.scope()&&pin.word("lower")==offset&&pin.word("upper")==end
                &&pin.word("access")==code("ENUM_LEASE_ACCESS",receiving?"WRITE":"READ")&&pin.word("parent_lease")== (immutable?0:reference.word("lease_id"))
                &&pin.word("shared_scope")==0,"Actual counted ordinary pin custody differs");
        require(containsId(access,allocation.word("lease_table_ref"),leaseId),"Actual counted pin is absent from the allocation lease index");
        return new CountedPin(descriptor,reference,allocation,pin,Math.addExact(base,offset),offset,requested);
    }
    private List<Long> ids(CallbackAccess access,long sliceId)throws IOException{
        Row slice=find(access,table(access,SLICE),sliceId);
        long used=slice.word("used_count");
        require(slice.word("element_kind")==code("ENUM_SLICE_KIND","ID_WORD")&&slice.word("element_stride")==8
                &&used>=0&&used<=slice.word("capacity_count")&&used<=target.binding().grant().profile().cap("record_count")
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
                &&eventWord(prefix,8)==4&&eventWord(prefix,24)==target.binding().runtime().runtimeInstance()
                &&eventWord(prefix,32)==target.binding().runtime().ledgerId()
                &&eventWord(prefix,40)==target.binding().runtime().generation()
                &&eventWord(prefix,48)==target.binding().runtime().authorityId(),"Actual counted memory event root differs");
        inBacking(eventWord(prefix,72),guard,176);
        long base=eventWord(prefix,104),capacity=eventWord(prefix,112),charge=eventWord(prefix,120),used=eventWord(prefix,160);
        int stride=R8NativeOperationGuardRoot.MEMORY_EVENT_BYTES;
        require(used>0&&used<=capacity&&capacity<=target.binding().grant().profile().cap("record_count"),"Actual counted memory event capacity differs");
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
        require(requested>=0&&requested<=target.binding().grant().profile().cap("per_file_bytes")&&requested<=Integer.MAX_VALUE-8L,"Actual counted request exceeds admitted byte extent");
        if(requested==0){
            require(leaseId==0&&observation==0,"Zero counted request must not pin or touch bytes");
            Ref proof=evidence("windows-counted-zero-buffer","ACTUAL_WINDOWS_COUNTED_BUFFER_ADMISSION","actual_occurrence_ref",current.proof().wire(),"source_site",Long.toString(call.sourceSite()),
                    "actor",Long.toString(current.actor()),"scope",Long.toString(current.scope()),"descriptor",Long.toString(descriptorId),"requested","0","pin","0","receiving",receiving);
            return new CountedBuffer(descriptorId,type,0,0,0,0,0,0,0,0,0,current.scope(),current.actor(),call.sourceSite(),receiving,proof);
        }
        require(observation>0,"Actual counted pin observation unavailable");
        var actual=countedPin(access,descriptorId,type,leaseId,requested,current,receiving,false);
        byte[] pinEvent=countedPinEvent(access,current,call.sourceSite(),actual,observation,false);
        if(receiving)verifyCountedCells(access,actual,requested,false);else verifyCountedInit(access,actual,requested);
        Ref proof=evidence("windows-counted-buffer-admission","ACTUAL_WINDOWS_COUNTED_BUFFER_ADMISSION","actual_occurrence_ref",current.proof().wire(),
                "source_site",Long.toString(call.sourceSite()),"actor",Long.toString(current.actor()),"scope",Long.toString(current.scope()),"descriptor",Long.toString(descriptorId),
                "type_index",Long.toString(type),"allocation",Long.toString(actual.reference().word("allocation_id")),"generation",Long.toString(actual.reference().word("generation")),
                "offset",Long.toString(actual.offset()),"address",Long.toString(actual.address()),"extent",Long.toString(requested),"requested",Long.toString(requested),
                "pin",Long.toString(leaseId),"pin_observation",Long.toString(observation),"backing_charge",Long.toString(actual.allocation().word("charge_id")),"receiving",receiving,
                "actual_descriptor_ref",retainBytes("windows-counted-reference-descriptor",actual.descriptor().bytes()).wire(),
                "actual_reference_ref",retainBytes("windows-counted-reference-payload",actual.reference().bytes()).wire(),
                "actual_allocation_ref",retainBytes("windows-counted-allocation",actual.allocation().bytes()).wire(),
                "actual_pin_ref",retainBytes("windows-counted-pin",actual.lease().bytes()).wire(),"actual_pin_event_ref",retainBytes("windows-counted-pin-event",pinEvent).wire());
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
    private static java.security.MessageDigest countedDigest(){try{return java.security.MessageDigest.getInstance("SHA-256");}catch(java.security.NoSuchAlgorithmException impossible){throw new IllegalStateException(impossible);}}
    private CountedRemainder countedRemainder(Source source,CallbackAccess a,CountedPin pin,long count,Ref prior)throws IOException{
        var buffer=source.counted();long remaining=buffer.requested()-count,start=pin.offset()+count,size=pin.allocation().word("size_bytes");
        require(count>=0&&remaining>=0&&start>=0&&remaining<=size-start,"Actual receive remainder outside admitted extent");
        java.security.MessageDigest raw=countedDigest(),initHash=countedDigest(),knownHash=countedDigest(),cellsHash=countedDigest();
        long at=pin.address()+count;
        for(long read=0;read<remaining;){int chunk=Math.toIntExact(Math.min(65536,remaining-read));byte[] bytes=a.read(Math.addExact(at,read),chunk);require(bytes.length==chunk,"Actual untouched receive suffix read extent differs");raw.update(bytes);read+=chunk;}
        Row map=find(a,table(a,"InitMapRecord"),pin.allocation().word("init_bitmap_ref"));require(map.word("byte_size")==size,"Actual receive suffix initialization map differs");
        long initState=map.word("evidence");require(Set.of(code("ENUM_INIT_EVIDENCE","KNOWN"),code("ENUM_INIT_EVIDENCE","PARTIAL")).contains(initState),"Actual untouched receive suffix initialization evidence unresolved");
        for(long index=start;index<start+remaining;){long end=Math.min(start+remaining,index+65536);long first=index/8,last=(end-1)/8;
            byte[] initialized=pathBits(a,map.word("initialized_bits"),size,first,last),known=initState==code("ENUM_INIT_EVIDENCE","PARTIAL")?pathBits(a,map.word("known_bits"),size,first,last):null;
            for(long bit=index;bit<end;bit++){int i=Math.toIntExact(bit/8-first),mask=1<<(bit%8);initHash.update((byte)((initialized[i]&mask)==0?0:1));knownHash.update((byte)(known==null||(known[i]&mask)!=0?1:0));}index=end;
        }
        Table cells=table(a,"TypedCellRecord");long confirmedEnd=pin.offset()+count;
        // A cell intersecting the written prefix can legitimately be invalidated
        // as a whole. Every disjoint cell retains its exact protected row.
        for(long id:ids(a,pin.allocation().word("cell_table_ref"))){Row cell=find(a,cells,id);
            require(cell.word("allocation_id")==buffer.allocation()&&cell.word("generation")==buffer.generation()&&cell.word("lower")<=cell.word("upper")&&cell.word("upper")<=size,"Actual receive cell identity or bounds differs");
            if(count==0||cell.word("lower")>=confirmedEnd||cell.word("upper")<=pin.offset())cellsHash.update(cell.bytes());
        }
        String rawDigest=HexFormat.of().formatHex(raw.digest()),initDigest=HexFormat.of().formatHex(initHash.digest()),knownDigest=HexFormat.of().formatHex(knownHash.digest()),cellDigest=HexFormat.of().formatHex(cellsHash.digest());
        Ref proof=evidence("windows-counted-receive-remainder","ACTUAL_WINDOWS_COUNTED_RECEIVE_REMAINDER_READBACK","actual_source_ref",source.evidence().wire(),"actual_buffer_ref",buffer.evidence().wire(),"actual_prior_remainder_ref",prior==null?null:prior.wire(),"actual_confirmed_prefix_boundary",Long.toString(count),"actual_remainder_length",Long.toString(remaining),"actual_remainder_bytes_sha256",rawDigest,"actual_remainder_init_sha256",initDigest,"actual_remainder_known_sha256",knownDigest,"actual_disjoint_cells_sha256",cellDigest);
        return new CountedRemainder(count,rawDigest,initDigest,knownDigest,cellDigest,proof);
    }
    @Override public synchronized Ref captureCountedRemainder(Source source,CallbackAccess a,long count)throws IOException{
        require(source.counted()!=null&&source.counted().receiving()&&!countedRemainders.containsKey(source.token()),"Actual receive remainder baseline already exists or is inapplicable");
        Occurrence current=countedOccurrence(source,a);var pin=reobserveCounted(source,a,current,false);var actual=countedRemainder(source,a,pin,count,null);
        countedRemainders.put(source.token(),actual);return actual.proof();
    }
    @Override public synchronized Ref holdUnknownCounted(Source source,CallbackAccess a,Ref observation,Ref backendHold,boolean holdHandle)throws IOException{
        require(source.counted()!=null,"Actual counted UNKNOWN source differs");supervisor.verifyControllerNativeProof(observation);supervisor.verifyControllerNativeProof(backendHold);Occurrence current=countedOccurrence(source,a);
        Table descriptors=table(a,DESCRIPTOR);Row token=find(a,descriptors,source.token());
        require(token.word("payload_ref")==source.tokenPayload()&&token.word("owner_actor_id")==source.actor()&&token.word("scope_id")==source.scope(),"Actual counted original token differs during unknown custody");
        var reserved=pending.get(source.token());var closed=settled.get(source.token());Map<String,Object> tokenFacts=new LinkedHashMap<>();
        if(reserved!=null){require(closed==null&&token.word("state")==code("ENUM_VALUE_STATE","UNKNOWN")&&Arrays.equals(a.read(reserved.slot().address(),24),new byte[24]),"Actual unresolved counted successor was published");
            for(long i=0;i<descriptors.used();i++)require(rowAt(a,descriptors,i).word("descriptor_id")!=reserved.replacement(),"Actual counted unknown successor descriptor already exists");
            tokenFacts.put("actual_held_successor_payload_ref",retainBytes("windows-counted-unknown-successor-payload",a.read(reserved.slot().address(),24)).wire());
        }else{
            Row live=closed==null?token:find(a,descriptors,closed.token());long expectedPayload=closed==null?source.tokenPayload():closed.tokenPayload();
            require(live.word("payload_ref")==expectedPayload&&live.word("owner_actor_id")==source.actor()&&live.word("scope_id")==source.scope(),"Actual counted token quarantine coordinates differ");
            long state=live.word("state");require(state==code("ENUM_VALUE_STATE","LIVE")||state==code("ENUM_VALUE_STATE","UNKNOWN"),"Actual executable token disposition is unresolved");
            if(state==code("ENUM_VALUE_STATE","LIVE"))locked(a,()->a.compareAndWrite(live.address()+24,word(state),word(code("ENUM_VALUE_STATE","UNKNOWN"))));
            tokenFacts.put("actual_quarantined_token_ref",retainBytes("windows-counted-unknown-quarantined-token",a.read(live.address(),live.bytes().length)).wire());
            if(closed!=null)tokenFacts.put("actual_prior_token_settlement_ref",closed.evidence().wire());
        }
        Row handle=find(a,descriptors,source.handleDescriptor()),cap=payload(a,handle,"CAPABILITY_PAYLOAD",CAPABILITY);require(cap.word("handle")==source.handle().id().longValueExact()&&cap.word("generation")==source.handle().generation().longValueExact()&&cap.word("owner_actor")==source.actor(),"Actual counted unknown handle identity differs");
        List<Object> handleRows=new ArrayList<>();for(long i=0;i<descriptors.used();i++){Row candidate=rowAt(a,descriptors,i);if(candidate.word("value_kind")!=code("TYPE_KIND_CODE","capability_handle")||candidate.word("payload_ref")!=handle.word("payload_ref"))continue;
            long state=candidate.word("state");if(holdHandle&&state==code("ENUM_VALUE_STATE","LIVE"))locked(a,()->a.compareAndWrite(candidate.address()+24,word(state),word(code("ENUM_VALUE_STATE","UNKNOWN"))));
            handleRows.add(retainBytes("windows-counted-unknown-handle-row",a.read(candidate.address(),candidate.bytes().length)).wire());
        }
        var buffer=source.counted();Map<String,Object> pinFacts=new LinkedHashMap<>();
        if(buffer.requested()>0){
            Row allocation=find(a,table(a,"AllocationHeader"),buffer.allocation()),pin=find(a,table(a,"LeaseRecord"),buffer.pinLease());
            require(allocation.word("generation")==buffer.generation()&&allocation.word("charge_id")==buffer.backingCharge()&&pin.word("allocation_id")==buffer.allocation()&&pin.word("generation")==buffer.generation()&&pin.word("holder_scope")==source.scope()&&pin.word("lower")==buffer.offset()&&pin.word("upper")==buffer.offset()+buffer.requested(),"Actual unknown counted pin coordinates differ");
            pinFacts.put("actual_pin_row_ref",retainBytes("windows-counted-unknown-pin-row",pin.bytes()).wire());pinFacts.put("actual_allocation_row_ref",retainBytes("windows-counted-unknown-allocation-row",allocation.bytes()).wire());pinFacts.put("actual_pin_state",Long.toString(pin.word("state")));pinFacts.put("actual_pin_count",Long.toString(pin.word("pin_count")));pinFacts.put("actual_allocation_state",Long.toString(allocation.word("state")));pinFacts.put("actual_controller_released_pin",false);
        }
        token=find(a,table(a,DESCRIPTOR),source.token());tokenFacts.put("actual_original_token_ref",retainBytes("windows-counted-unknown-original-token",token.bytes()).wire());
        return evidence("windows-counted-unknown-custody","ACTUAL_WINDOWS_COUNTED_UNKNOWN_CUSTODY","actual_source_ref",source.evidence().wire(),"actual_occurrence_ref",current.proof().wire(),"actual_controller_observation_ref",observation.wire(),"actual_backend_hold_ref",backendHold.wire(),"actual_token_custody",tokenFacts,"actual_handle_descriptors",handleRows,"actual_handle_quarantined",holdHandle,"actual_pin_custody",pinFacts,"actual_executable_continuation_published",false);
    }
    @Override public synchronized Ref verifyCountedPrefix(Source source,CallbackAccess access,byte[] expected,long count)throws IOException{
        CountedBuffer buffer=Objects.requireNonNull(source.counted());Occurrence current=countedOccurrence(source,access);
        require(buffer.requested()>0&&count>=0&&count<=buffer.requested()&&expected.length==count,"Actual counted prefix differs from admitted bound");
        var actual=reobserveCounted(source,access,current,false);countedPinEvent(access,current,buffer.sourceSite(),actual,buffer.pinObservation(),false);
        verifyCountedInit(access,actual,buffer.receiving()?count:buffer.requested());if(buffer.receiving())verifyCountedCells(access,actual,count,true);
        if(count>0)require(Arrays.equals(access.read(actual.address(),expected.length),expected),"Actual counted buffer prefix differs from confirmed OS bytes");
        CountedRemainder prior=countedRemainders.get(source.token()),remainder=null;
        if(buffer.receiving()&&prior!=null){remainder=countedRemainder(source,access,actual,count,prior.proof());require(prior.confirmed()==count&&prior.bytesHash().equals(remainder.bytesHash())&&prior.initHash().equals(remainder.initHash())&&prior.knownHash().equals(remainder.knownHash())&&prior.cellsHash().equals(remainder.cellsHash()),"Actual receive untouched remainder or disjoint typed cells changed");}
        return evidence("windows-counted-prefix-verification","ACTUAL_WINDOWS_COUNTED_PREFIX_VERIFICATION","actual_buffer_ref",buffer.evidence().wire(),
                "actual_occurrence_ref",current.proof().wire(),"confirmed_count",Long.toString(count),"actual_prefix_sha256",Archive.sha256(expected),"actual_init_prefix_confirmed",true,"actual_cells_invalidated",buffer.receiving(),"actual_untouched_remainder_ref",remainder==null?null:remainder.proof().wire());
    }
    @Override public synchronized Ref verifyCountedRelease(Source source,CallbackAccess access)throws IOException{
        CountedBuffer buffer=Objects.requireNonNull(source.counted());Occurrence current=countedOccurrence(source,access);
        if(buffer.requested()==0)return evidence("windows-counted-zero-pin-settlement","ACTUAL_WINDOWS_COUNTED_PIN_SETTLEMENT","actual_buffer_ref",buffer.evidence().wire(),"actual_occurrence_ref",current.proof().wire(),"no_pin",true);
        var actual=reobserveCounted(source,access,current,true);
        byte[] release=countedPinEvent(access,current,buffer.sourceSite(),actual,0,true);countedRemainders.remove(source.token());
        return evidence("windows-counted-pin-settlement","ACTUAL_WINDOWS_COUNTED_PIN_SETTLEMENT","actual_buffer_ref",buffer.evidence().wire(),
                "actual_occurrence_ref",current.proof().wire(),"actual_released_lease_ref",retainBytes("windows-counted-released-lease",actual.lease().bytes()).wire(),
                "actual_release_event_ref",retainBytes("windows-counted-release-event",release).wire(),"release_observation",Long.toString(eventWord(release,0)));
    }
    @Override public synchronized Successor zeroCounted(Source source,CallbackAccess access)throws IOException{
        require(source.counted()!=null&&source.counted().requested()==0&&!pending.containsKey(source.token())&&!settled.containsKey(source.token()),"Actual zero-count token custody differs");
        return transferOriginal(source,null,access);
    }
    @Override public synchronized Successor rejectCounted(Source source,R8LinuxServiceEffects.Result refusal,CallbackAccess access)throws IOException{
        supervisor.verifyControllerNativeProof(refusal.evidence());require(source.counted()!=null&&refusal.start()==R8EffectRuntime.Start.NOT_STARTED&&refusal.kind()==R8EffectRuntime.Kind.NOT_STARTED&&refusal.nativeError()==0&&"RESOURCE.LIMIT".equals(refusal.facts().get("registered_code"))&&Boolean.FALSE.equals(refusal.facts().get("actual_dispatch_started")),"Actual prestart refusal reason unavailable");return transferOriginal(source,refusal.evidence(),access);
    }
    @Override public synchronized Successor rejectUnstarted(Source source,R8LinuxServiceEffects.Result refusal,CallbackAccess access)throws IOException{
        supervisor.verifyControllerNativeProof(refusal.evidence());String service=source.effect().serviceId(),registered=String.valueOf(refusal.facts().get("registered_code"));
        boolean rootedFile=source.open()!=null&&"io.file.open".equals(service)||source.delete()!=null&&"io.file.delete".equals(service)||source.identityObservation()!=null&&"file.identity.observe".equals(service);
        require(rootedFile&&refusal.start()==R8EffectRuntime.Start.NOT_STARTED&&refusal.kind()==R8EffectRuntime.Kind.NOT_STARTED&&(refusal.nativeError()==0||nativeDeleteRefusal(source,refusal))&&Boolean.FALSE.equals(refusal.facts().get("actual_dispatch_started"))&&Boolean.TRUE.equals(refusal.facts().get("actual_semantic_rejection"))&&R8Product.current().linesAsset("DP10_FinalServiceErrorRegistry.jsonl").stream().anyMatch(row->registered.equals(row.get("code"))&&Json.array(row.get("permitted_service_ids")).contains(service)),"Actual unstarted rooted-file rejection evidence differs");
        return transferOriginal(source,refusal.evidence(),access);
    }
    private boolean nativeDeleteRefusal(Source source,R8LinuxServiceEffects.Result terminal){
        if(source.delete()==null||source.delete().refusal()==null||terminal.nativeError()<=0)return false;
        DeleteRefusal refusal=source.delete().refusal();if(refusal.nativeErrno()!=terminal.nativeError()||!refusal.evidence().wire().equals(terminal.facts().get("actual_delete_refusal_ref")))return false;
        supervisor.verifyControllerNativeProof(refusal.evidence());var observed=supervisor.readNativeAdmissionContent(refusal.evidence());var actual=Json.object(observed.get("actual_decision"));
        return "ACTUAL_WINDOWS_DELETE_PRESTART_REFUSAL".equals(observed.get("kind"))&&Boolean.FALSE.equals(observed.get("actual_delete_endpoint_started"))&&Boolean.TRUE.equals(actual.get("actual_guard_cleanup_known"))&&Integer.toString(terminal.nativeError()).equals(actual.get("actual_prestart_native_errno"))&&Set.of("open","openat2").contains(actual.get("actual_prestart_native_endpoint"));
    }
    private Successor transferOriginal(Source source,Ref refusal,CallbackAccess access)throws IOException{
        require(!pending.containsKey(source.token())&&!settled.containsKey(source.token()),"Actual unstarted token custody differs");
        Occurrence current=occurrence(sourceSite(source),access);require(current.actor()==source.actor()&&current.generation()==source.actorGeneration()&&current.scope()==source.scope()&&current.sequence()==source.semanticSequence()&&current.ordinal()==source.ordinal()&&current.reservation()==source.outcomeReservation(),"Actual unstarted service source occurrence changed");Table descriptors=table(access,DESCRIPTOR);Row original=find(access,descriptors,source.token());
        require(original.word("state")==code("ENUM_VALUE_STATE","LIVE")&&original.word("payload_ref")==source.tokenPayload()&&original.word("owner_actor_id")==source.actor()&&original.word("scope_id")==source.scope(),"Actual zero-count original token differs");
        Row token=payload(access,original,"EFFECT_TOKEN_PAYLOAD",TOKEN);
        require(token.word("sequence")==source.sequence()&&token.word("domain")==source.domain()&&token.word("predecessor")==source.predecessor(),"Actual zero-count token chain changed");
        Ref proof=evidence("windows-unstarted-token","ACTUAL_WINDOWS_UNSTARTED_TOKEN_TRANSFER","actual_source_ref",source.evidence().wire(),"actual_original_descriptor_ref",retainBytes("windows-unstarted-token-descriptor",original.bytes()).wire(),"actual_original_payload_ref",retainBytes("windows-unstarted-token-payload",token.bytes()).wire(),"actual_external_dispatch",false,"actual_refusal_ref",refusal==null?null:refusal.wire());
        var successor=new Successor(source.token(),source.tokenPayload(),code("ENUM_VALUE_STATE","LIVE"),proof,source.canonicalToken());settled.put(source.token(),successor);originalContinuations.add(source.token());return successor;
    }

    @Override public synchronized long identity(CallbackAccess access)throws IOException{
        long ledger=root.ledger().longValueExact();Row actual=row(access,"LedgerDirectoryPrefix",ledger);
        require(actual.word("runtime_instance")==target.binding().runtime().runtimeInstance()&&actual.word("run_ledger_identity")==target.binding().runtime().ledgerId()&&actual.word("ledger_generation")==target.binding().runtime().generation()&&actual.word("authority_id")==target.binding().runtime().authorityId()&&actual.word("ledger_lock")==0,"Actual protected identity ledger differs or is locked");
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
        return evidence("windows-service-token-start","ACTUAL_WINDOWS_SERVICE_TOKEN_START_RESERVATION","actual_source_ref",source.evidence().wire(),"original_token",Long.toString(source.token()),"reserved_successor",Long.toString(successor),"actual_payload_slice",Long.toString(slot.id()),"actual_original_state","UNKNOWN");
    }
    @Override public synchronized DeleteRefusal deleteStartCapacity(Source source,CallbackAccess a)throws IOException{
        require(source.delete()!=null&&!pending.containsKey(source.token())&&!settled.containsKey(source.token()),"Actual delete capacity cannot be assessed after token start");
        Map<String,Object> shortages=new LinkedHashMap<>();
        if(nextSlot>=pool.slots().size())shortages.put("successor_slots",Json.obj("actual_used",Integer.toString(nextSlot),"actual_capacity",Integer.toString(pool.slots().size())));
        for(var demand:Map.of(DESCRIPTOR,3L,"AllocationHeader",2L,"InitMapRecord",2L,SLICE,8L,"FreeIntervalRecord",2L).entrySet()){Table t=table(a,demand.getKey());long remaining=t.grant().capacity()-t.used();if(remaining<demand.getValue())shortages.put(demand.getKey(),Json.obj("actual_used",Long.toString(t.used()),"actual_capacity",Long.toString(t.grant().capacity()),"actual_required",Long.toString(demand.getValue())));}
        ServiceArena arena=serviceArena(source,a);Table free=table(a,"FreeIntervalRecord");long maximum=0;
        for(long i=0;i<free.used();i++){Row row=rowAt(a,free,i);if(row.word("arena_id")==arena.id()&&row.word("state")==code("ENUM_ALLOC_STATE","LIVE")){long lower=row.word("lower"),upper=row.word("upper"),aligned=Math.addExact(lower,(-Math.addExact(arena.base(),lower))&7);require(lower>=0&&upper>lower&&upper<=arena.extent(),"Actual delete capacity free interval differs");maximum=Math.max(maximum,upper-aligned);}}
        if(maximum<192)shortages.put("diagnostic_heap",Json.obj("actual_largest_aligned_extent",Long.toString(maximum),"actual_required","192"));
        return shortages.isEmpty()?null:deleteInputRefusal(source.effect(),R8NativeFileBroker.Failure.RESOURCE_LIMIT,source.evidence(),"Actual successor or terminal-diagnostic backing unavailable before activation",shortages);
    }
    @Override public synchronized Ref reserveDeleteRefusalDiagnostic(Source source,DeleteRefusal refusal,CallbackAccess a)throws IOException{return reserveDiagnostic(source,a,Objects.requireNonNull(refusal));}
    @Override public synchronized Ref reserveDiagnostic(Source source,CallbackAccess access)throws IOException{return reserveDiagnostic(source,access,null);}
    private Ref reserveDiagnostic(Source source,CallbackAccess access,DeleteRefusal refusal)throws IOException{
        require(!diagnosticReservations.containsKey(source.token()),"Actual diagnostic reservation already exists");
        boolean identity=source.identityObservation()!=null,refusedDelete=refusal!=null;long reserveBytes=identity?512:192;
        int errorStrings=refusedDelete&&refusal.nativeErrno()==0?1:2;
        if(refusedDelete){String code=R8NativeFileBroker.serviceFailureCode(R8NativeFileBroker.serviceFailureTag(refusal.failure()));reserveBytes=immutableTextExtent(code.getBytes(StandardCharsets.UTF_8).length);if(errorStrings==2)reserveBytes=Math.addExact(reserveBytes,immutableTextExtent(Integer.toUnsignedString(refusal.nativeErrno()).length()));}
        for(var demand:Map.of(DESCRIPTOR,refusedDelete?errorStrings:identity?4:source.open()==null?3:4,"AllocationHeader",refusedDelete?errorStrings:identity?3:2,"InitMapRecord",refusedDelete?errorStrings:identity?3:2,SLICE,refusedDelete?4*errorStrings:identity?12:8,"FreeIntervalRecord",refusedDelete?errorStrings:2).entrySet()){
            var t=table(access,demand.getKey());require(t.grant().capacity()-t.used()>=demand.getValue(),"Actual terminal diagnostic metadata capacity unavailable: "+demand.getKey());
        }
        ServiceArena selected=serviceArena(source,access);long id=selected.id(),base=selected.base(),extent=selected.extent(),charge=selected.charge();byte[] arena=selected.image();
        Table free=table(access,"FreeIntervalRecord");for(long i=0;i<free.used();i++){
            Row row=rowAt(access,free,i);if(row.word("arena_id")!=id||row.word("state")!=code("ENUM_ALLOC_STATE","LIVE"))continue;
            long lower=row.word("lower"),upper=row.word("upper"),start=Math.addExact(lower,(-Math.addExact(base,lower))&7);
            require(lower>=0&&upper>lower&&upper<=extent,"Actual diagnostic free interval differs");if(upper-start<reserveBytes)continue;
            Ref proof=evidence("windows-service-diagnostic-backing","ACTUAL_WINDOWS_SERVICE_DIAGNOSTIC_BACKING","actual_source_ref",source.evidence().wire(),"actual_arena_ref",retainBytes("windows-service-diagnostic-arena",arena).wire(),"actual_free_interval_ref",retainBytes("windows-service-diagnostic-free",row.bytes()).wire(),"address",Long.toString(Math.addExact(base,start)),"extent",Long.toString(reserveBytes),"arena_charge",Long.toString(charge));
            diagnosticReservations.put(source.token(),new DiagnosticReservation(i,row,id,base,charge,start,upper,proof));return proof;
        }
        throw blocked("Actual terminal diagnostic heap capacity unavailable before dispatch");
    }
    private record ServiceArena(long id,long base,long extent,long charge,byte[] image,Region physical){}
    private ServiceArena serviceArena(Source source,CallbackAccess access)throws IOException{
        byte[] guard=access.read(root.guard().longValueExact(),176);var run=target.binding().runtime();
        require(eventWord(guard,0)==ByteBuffer.wrap("AICGOP1\0".getBytes(StandardCharsets.US_ASCII)).order(ByteOrder.LITTLE_ENDIAN).getLong()&&eventWord(guard,8)==4&&eventWord(guard,24)==run.runtimeInstance()&&eventWord(guard,32)==run.ledgerId()&&eventWord(guard,40)==run.generation()&&eventWord(guard,48)==run.authorityId(),"Actual service operation guard differs");inBacking(eventWord(guard,72),root.guard().longValueExact(),176);
        long directory=eventWord(guard,56),directoryCharge=eventWord(guard,64);inBacking(directoryCharge,directory,112);
        byte[] header=access.read(directory,112);long used=eventWord(header,64),capacity=eventWord(header,72),arenaBase=eventWord(header,56);
        require(eventWord(header,0)==ByteBuffer.wrap("AICARN1\0".getBytes(StandardCharsets.US_ASCII)).order(ByteOrder.LITTLE_ENDIAN).getLong()&&eventWord(header,8)==1&&eventWord(header,16)==112&&eventWord(header,24)==run.runtimeInstance()&&eventWord(header,32)==run.ledgerId()&&eventWord(header,40)==run.generation()&&eventWord(header,48)==run.authorityId()&&used>0&&used<=capacity&&capacity<=target.binding().grant().profile().cap("record_count")&&eventWord(header,80)==Math.multiplyExact(capacity,80),"Actual service arena directory differs");
        inBacking(eventWord(header,96),arenaBase,Math.multiplyExact(capacity,80));ServiceArena selected=null;long previous=0;
        for(long i=0;i<used;i++){
            byte[] row=access.read(Math.addExact(arenaBase,Math.multiplyExact(i,80)),80);long id=eventWord(row,0);require(id>previous,"Actual arena identity order differs");previous=id;
            if(eventWord(row,16)!=code("ENUM_ALLOCATION_KIND","HEAP")||eventWord(row,24)!=code("ENUM_ALLOC_STATE","LIVE")||eventWord(row,64)!=3||(eventWord(row,72)!=0&&eventWord(row,72)!=source.scope()))continue;
            long base=eventWord(row,32),extent=eventWord(row,40),charge=eventWord(row,48);inBacking(charge,base,extent);
            Region physical=target.runtimeRegions().stream().filter(r->r.charge()==charge&&r.address().longValueExact()==base&&r.bytes()==extent).findFirst().orElseThrow(()->blocked("Actual whole service heap arena backing unavailable"));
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
            Ref proof=evidence("windows-service-terminal-role-allocation","ACTUAL_WINDOWS_SERVICE_TERMINAL_ROLE_ALLOCATION","actual_source_ref",source.evidence().wire(),"actual_free_interval_ref",retainBytes("windows-service-terminal-prior-free",chosen.bytes()).wire(),"actual_arena_ref",retainBytes("windows-service-terminal-arena",arena.image()).wire(),"actual_allocation_row_ref",retainBytes("windows-service-terminal-allocation-row",actual.bytes()).wire(),"role",entry.getKey().name(),"address",Long.toString(at),"extent",Long.toString(backing.region().bytes()),"charged_extent",Long.toString(actual.word("charged_extent_bytes")),"allocation_id",Long.toString(backing.allocation()),"allocation_generation",Long.toString(backing.generation()),"exclusive_reservation",Long.toString(backing.exclusiveReservation()),"backing_receipt",Long.toString(backing.receipt()));
            R8LinuxServiceRuntimeRoot.Backing admitted=new R8LinuxServiceRuntimeRoot.Backing(backing.region(),backing.registeredBase(),backing.receipt(),backing.owner(),backing.scope(),backing.scopeIdentity(),backing.lifetime(),backing.contract(),backing.allocation(),backing.generation(),backing.exclusiveReservation(),proof);
            require(dynamicBackings.putIfAbsent(proof,admitted)==null,"Actual Windows dynamic terminal backing proof repeated");entry.setValue(admitted);
            int bytes=Math.toIntExact(backing.region().bytes());byte[] current=a.read(at,bytes),zero=new byte[bytes];if(!Arrays.equals(current,zero))a.writeTerminalStorage(proof,at,current,zero);require(Arrays.equals(a.read(at,bytes),zero),"Actual service role initialization unresolved");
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
        require(released!=null,"Actual native service role release event missing");return evidence("windows-service-terminal-role-released","ACTUAL_WINDOWS_SERVICE_TERMINAL_ROLE_RELEASE_OBSERVATION","actual_source_ref",source.evidence().wire(),"actual_admission_ref",backing.dynamicAdmission().wire(),"actual_retired_allocation_ref",retainBytes("windows-service-terminal-role-retired-row",row.bytes()).wire(),"actual_returned_interval_ref",retainBytes("windows-service-terminal-returned-interval",returned.bytes()).wire(),"actual_release_event_ref",retainBytes("windows-service-terminal-role-release-event",released).wire(),"actual_returned_charge_bytes",Long.toString(extent),"actual_arena_charge",Long.toString(arena.charge()),"actual_parent_arena_charge_still_reserved",true);
    }
    private long sourceSite(Source source){var proof=supervisor.readNativeAdmissionContent(source.evidence());var actual=supervisor.readNativeAdmissionContent(Ref.read(proof.get("actual_occurrence_ref")));return R8Budget.unsigned(actual.get("source_site"));}
    private static String nativeErrorCode(String service,int win32Error){
        String selected=switch(win32Error){
            case 2,3->"IO.NOT_FOUND";                         // ERROR_FILE_NOT_FOUND / ERROR_PATH_NOT_FOUND
            case 5->"IO.ACCESS_DENIED";                       // ERROR_ACCESS_DENIED
            case 6->"INVALIDATED.HANDLE_OR_GENERATION";       // ERROR_INVALID_HANDLE
            case 29,30,109,112->"IO.FAILURE";                  // WRITE_FAULT / READ_FAULT / BROKEN_PIPE / DISK_FULL
            case 50,1->"IO.UNSUPPORTED_MODE";                  // NOT_SUPPORTED / INVALID_FUNCTION
            case 80,183->"IO.ALREADY_EXISTS";                  // FILE_EXISTS / ALREADY_EXISTS
            case 120->"UNSUPPORTED.PROFILE";                   // ERROR_CALL_NOT_IMPLEMENTED
            case 123->"IO.INVALID_PATH";                       // ERROR_INVALID_NAME
            case 170,232->"IO.TEMPORARY_UNAVAILABLE";          // ERROR_BUSY / ERROR_NO_DATA
            default->"NATIVE.UNCLASSIFIED";
        };
        return R8Product.current().linesAsset("DP10_FinalServiceErrorRegistry.jsonl").stream().anyMatch(row->selected.equals(row.get("code"))&&Json.array(row.get("permitted_service_ids")).contains(service))?selected:"NATIVE.UNCLASSIFIED";
    }
    private record DiagnosticText(long descriptor,long allocation,long payload,long bitmap,long cells,long leases,long init,long lower,long upper,byte[] bytes){}
    private static long immutableTextExtent(long bytes){return Math.addExact(Math.addExact(Math.addExact((bytes+7)&~7L,32),Math.addExact(bytes,7)/8),7)&~7L;}
    private DiagnosticText diagnosticText(CallbackAccess a,long lower,byte[] bytes)throws IOException{
        long total=immutableTextExtent(bytes.length);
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
        long life=find(a,table(a,OWNER),source.scope()).word("lifetime_id");var module=target.startupSources().modules().stream().filter(m->source.typedIr().equals(m.inputs().get("typed_ir_ref"))).findFirst().orElseThrow();var indices=Json.object(supervisor.readNativeAdmissionContent(module.inputs().get("native_registry_ref")).get("type_indices"));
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
        Ref proof=evidence("windows-service-file-identity-claim","ACTUAL_WINDOWS_FILE_IDENTITY_CLAIM","actual_source_ref",source.evidence().wire(),"actual_terminal_ref",terminal.evidence().wire(),"actual_reservation_ref",reservation.evidence().wire(),"actual_lease",held.lease().id().toString(),"actual_generation",held.lease().generation().toString(),"actual_lease_registry_entry",Long.toString(row),"actual_expiry_evidence",Long.toString(expiry),"actual_grant_expiry",target.binding().grant().expiry().toString(),"actual_identity_evidence",Long.toString(evidenceId),"actual_actor",Long.toString(source.actor()),"actual_actor_generation",Long.toString(source.actorGeneration()),"actual_owner_scope",Long.toString(source.scope()),"actual_root_id",held.rootIdentity(),"actual_observation_id",held.observation().artifactId(),"actual_digest",held.identitySha256(),"actual_claim_descriptors",List.of(Long.toString(observation.descriptor()),Long.toString(root.descriptor()),Long.toString(hash.descriptor())));
        diagnosticReservations.remove(source.token());IdentityClaim claim=new IdentityClaim(observation,root,hash,held.lease().id().longValueExact(),held.lease().generation().longValueExact(),row,expiry,reservation.charge(),evidenceId,proof);
        require(publishedIdentityClaims.putIfAbsent(held,claim)==null,"Actual file identity claim was published twice");return claim;
    }
    @Override public synchronized Ref retireDeletedIdentity(Source source,R8LinuxServiceEffects.Result terminal,long retirementId,CallbackAccess a)throws IOException{
        require(source.delete()!=null&&retirementId>0&&Set.of(R8EffectRuntime.Kind.COMPLETED,R8EffectRuntime.Kind.PARTIAL).contains(terminal.kind())&&Boolean.TRUE.equals(terminal.facts().get("removed"))&&Boolean.TRUE.equals(terminal.facts().get("actual_identity_fd_retired"))&&Boolean.TRUE.equals(terminal.facts().get("actual_name_absence_observed")),"Actual deleted file retirement source differs");
        FileDelete deleted=source.delete();IdentityClaim claim=deleted.identityClaim();supervisor.verifyControllerNativeProof(claim.proof());Map<String,Object> actualLease=Json.object(terminal.facts().get("actual_identity_lease"));
        require(deleted.identityKey().lease().id().toString().equals(actualLease.get("id"))&&deleted.identityKey().lease().generation().toString().equals(actualLease.get("generation"))&&publishedIdentityClaims.get(deleted.identityKey())==claim,"Actual delete terminal identity lease differs from published claim");backend.verifyIdentityRetired(deleted.identityKey());
        Ref proof=evidence("windows-service-file-identity-retirement","ACTUAL_WINDOWS_FILE_IDENTITY_RETIREMENT","actual_source_ref",source.evidence().wire(),"actual_terminal_ref",terminal.evidence().wire(),"actual_expected_identity_claim_ref",claim.proof().wire(),"actual_identity_lease",actualLease,"actual_retirement_id",Long.toString(retirementId),"actual_path_sha256",Archive.sha256(deleted.relative()));
        require(publishedIdentityClaims.remove(deleted.identityKey())==claim&&deletedIdentityRetirements.putIfAbsent(source.token(),proof)==null,"Actual deleted identity claim retirement changed");return proof;
    }
    private ClaimBytes claimBytes(CallbackAccess a,DiagnosticReservation r,DiagnosticText text)throws IOException{
        long at=Math.addExact(r.arenaBase(),text.lower());require(Arrays.equals(a.read(at,text.bytes().length),text.bytes()),"Actual identity claim immutable bytes changed");
        Row descriptor=find(a,table(a,DESCRIPTOR),text.descriptor()),allocation=find(a,table(a,"AllocationHeader"),text.allocation());
        require(descriptor.word("payload_ref")==text.payload()&&allocation.word("physical_base")==at&&allocation.word("size_bytes")==text.bytes().length&&allocation.word("charge_id")==r.charge(),"Actual identity claim physical registry differs");
        return new ClaimBytes(text.descriptor(),at,text.bytes().length,text.bytes().length,r.charge(),identity(a));
    }
    @Override public synchronized R8LinuxServiceCallback.Diagnostic diagnostic(Source source,R8LinuxServiceEffects.Result terminal,CallbackAccess a)throws IOException{
        supervisor.verifyControllerNativeProof(terminal.evidence());String service=source.effect().serviceId(),registered=terminal.facts().get("registered_code") instanceof String value?value:null;
        boolean registeredNoDispatch=terminal.nativeError()==0&&registered!=null&&Boolean.FALSE.equals(terminal.facts().get("actual_dispatch_started"))&&R8Product.current().linesAsset("DP10_FinalServiceErrorRegistry.jsonl").stream().anyMatch(row->registered.equals(row.get("code"))&&Json.array(row.get("permitted_service_ids")).contains(service));
        boolean unstartedNative=terminal.start()==R8EffectRuntime.Start.NOT_STARTED&&terminal.kind()==R8EffectRuntime.Kind.NOT_STARTED&&nativeDeleteRefusal(source,terminal);
        boolean unstarted=terminal.start()==R8EffectRuntime.Start.NOT_STARTED&&terminal.kind()==R8EffectRuntime.Kind.NOT_STARTED&&(registeredNoDispatch||unstartedNative);
        boolean startedSemantic=terminal.start()==R8EffectRuntime.Start.STARTED&&terminal.kind()==R8EffectRuntime.Kind.KNOWN_ERROR&&registeredNoDispatch;
        boolean partialCountedFailure=source.counted()!=null&&terminal.start()==R8EffectRuntime.Start.STARTED&&terminal.kind()==R8EffectRuntime.Kind.PARTIAL&&terminal.nativeError()>0&&Boolean.TRUE.equals(terminal.facts().get("actual_count_known"))&&Boolean.TRUE.equals(terminal.facts().get("actual_cursor_confirmed"))&&Boolean.TRUE.equals(terminal.facts().get("actual_prefix_counter_observed"))&&R8Budget.unsigned(terminal.facts().get("count"))>0;
        boolean partialDeleteFailure=source.delete()!=null&&terminal.start()==R8EffectRuntime.Start.STARTED&&terminal.kind()==R8EffectRuntime.Kind.PARTIAL&&terminal.nativeError()>0&&Boolean.TRUE.equals(terminal.facts().get("removed"))&&Boolean.TRUE.equals(terminal.facts().get("actual_identity_fd_retired"))&&Boolean.TRUE.equals(terminal.facts().get("actual_name_absence_observed"));
        boolean changedDelete=source.delete()!=null&&terminal.start()==R8EffectRuntime.Start.STARTED&&terminal.kind()==R8EffectRuntime.Kind.KNOWN_ERROR&&terminal.nativeError()==0&&"INVALIDATED.HANDLE_OR_GENERATION".equals(registered)&&Boolean.FALSE.equals(terminal.facts().get("actual_delete_endpoint_started"))&&Boolean.TRUE.equals(terminal.facts().get("actual_delete_identity_changed"))&&Boolean.TRUE.equals(terminal.facts().get("actual_identity_lease_still_held"));
        boolean partialOpenFailure=source.open()!=null&&terminal.start()==R8EffectRuntime.Start.STARTED&&terminal.kind()==R8EffectRuntime.Kind.PARTIAL&&terminal.nativeError()>0&&(Boolean.TRUE.equals(terminal.facts().get("created"))||Boolean.TRUE.equals(terminal.facts().get("truncated")))&&Boolean.FALSE.equals(terminal.facts().get("handle_issued"))&&Boolean.TRUE.equals(terminal.facts().get("actual_mutation_confirmed"))&&Boolean.TRUE.equals(terminal.facts().get("actual_name_identity_confirmed"))&&Boolean.TRUE.equals(terminal.facts().get("actual_opened_fd_retired"))&&terminal.facts().get("actual_file_identity") instanceof Map<?,?>;
        boolean nativeKnown=unstartedNative||terminal.start()==R8EffectRuntime.Start.STARTED&&(terminal.kind()==R8EffectRuntime.Kind.KNOWN_ERROR||partialOpenFailure||partialDeleteFailure||partialCountedFailure)&&terminal.nativeError()>0;
        require((unstarted||startedSemantic||nativeKnown||changedDelete)&&settled.containsKey(source.token()),"Actual known diagnostic source or token settlement differs");
        var reservation=Objects.requireNonNull(diagnosticReservations.get(source.token()),"Actual diagnostic reservation unavailable");String codeValue=nativeKnown&&!unstartedNative?nativeErrorCode(service,terminal.nativeError()):registered,nativeCode=nativeKnown?Integer.toUnsignedString(terminal.nativeError()):"";
        var error=R8Product.current().linesAsset("DP10_FinalServiceErrorRegistry.jsonl").stream().filter(row->codeValue.equals(row.get("code"))&&Json.array(row.get("permitted_service_ids")).contains(service)).findFirst().orElseThrow();String category=Json.text(error.get("category"));
        var categoryType=R8Product.current().linesAsset("DP07_ResultTypeRegistry.jsonl").stream().filter(row->"FailureCategory".equals(row.get("id"))).findFirst().orElseThrow();long tag=R8Budget.unsigned(Json.array(Json.object(categoryType.get("definition_template")).get("alternatives")).stream().map(Json::object).filter(row->category.equals(row.get("id"))).findFirst().orElseThrow().get("tag_value"));
        var module=target.startupSources().modules().stream().filter(m->source.typedIr().equals(m.inputs().get("typed_ir_ref"))).findFirst().orElseThrow();long type=R8Budget.unsigned(Json.object(supervisor.readNativeAdmissionContent(module.inputs().get("native_registry_ref")).get("type_indices")).get("string"));
        long life=find(a,table(a,OWNER),source.scope()).word("lifetime_id");var first=diagnosticText(a,reservation.lower(),codeValue.getBytes(StandardCharsets.UTF_8));long secondLower=first.upper()+((-Math.addExact(reservation.arenaBase(),first.upper()))&7);var second=nativeKnown?diagnosticText(a,secondLower,nativeCode.getBytes(StandardCharsets.UTF_8)):null;long end=second==null?first.upper():second.upper();
        require(end-reservation.lower()<=192&&end<=reservation.upper(),"Actual diagnostic exceeds pre-dispatch reserved extent");
        Table free=table(a,"FreeIntervalRecord");Row current=rowAt(a,free,reservation.rowOrdinal());require(Arrays.equals(current.bytes(),reservation.free().bytes()),"Actual reserved diagnostic free interval changed before settlement");
        List<byte[]> replacements=new ArrayList<>();long priorId=current.word("interval_id");for(long[] range:List.of(new long[]{current.word("lower"),first.lower()},new long[]{first.upper(),second==null?first.upper():second.lower()},new long[]{end,current.word("upper")}))if(range[0]<range[1]){long id=replacements.isEmpty()?priorId:identity(a);replacements.add(words(id,reservation.arena(),range[0],range[1],current.word("charge_id"),code("ENUM_ALLOC_STATE","LIVE")));}
        long nextUsed=free.used()-1+replacements.size();require(nextUsed<=free.grant().capacity(),"Actual diagnostic free interval split exceeds reserved capacity");List<byte[]> tail=new ArrayList<>(replacements);for(long i=reservation.rowOrdinal()+1;i<free.used();i++)tail.add(rowAt(a,free,i).bytes());
        locked(a,()->{long cursor=reservation.rowOrdinal();for(byte[] bytes:tail){long at=free.grant().backing().address().longValueExact()+cursor*bytes.length;a.compareAndWrite(at,a.read(at,bytes.length),bytes);cursor++;}a.compareAndWrite(free.header()+24,word(free.used()),word(nextUsed));publishDiagnosticText(a,source,reservation,first,type,life);if(second!=null)publishDiagnosticText(a,source,reservation,second,type,life);});
        var observed=evidence("windows-service-diagnostic","ACTUAL_WINDOWS_SERVICE_TYPED_DIAGNOSTIC","actual_kernel_terminal_ref",terminal.evidence().wire(),"actual_reservation_ref",reservation.evidence().wire(),"code",codeValue,"category",category,"native_code",nativeCode,"actual_code_descriptor",Long.toString(first.descriptor()),"actual_native_descriptor",second==null?"0":Long.toString(second.descriptor()),"actual_code_bytes_ref",retainBytes("windows-diagnostic-code",a.read(reservation.arenaBase()+first.lower(),first.bytes().length)).wire(),"actual_native_code_bytes_ref",second==null?null:retainBytes("windows-diagnostic-native-code",a.read(reservation.arenaBase()+second.lower(),second.bytes().length)).wire());diagnosticReservations.remove(source.token());
        if(source.open()!=null){
            if(unstarted){
                require(!pendingOpen.containsKey(source.token())&&!refusedOpen.containsKey(source.token())&&Boolean.TRUE.equals(terminal.facts().get("actual_semantic_rejection"))&&Boolean.FALSE.equals(terminal.facts().get("handle_issued")),"Actual unstarted open issued or reserved a result handle");
                Ref proof=evidence("windows-service-open-unissued-capability","ACTUAL_WINDOWS_OPEN_UNISSUED_CAPABILITY","actual_source_ref",source.evidence().wire(),"actual_terminal_ref",terminal.evidence().wire(),"actual_diagnostic_ref",observed.wire(),"actual_start_observed",false,"actual_handle_reservation_created",false,"actual_handle_issued",false);supervisor.verifyControllerNativeProof(proof);refusedOpen.put(source.token(),proof);
            }else if(partialOpenFailure){
                var pendingHandle=Objects.requireNonNull(pendingOpen.get(source.token()),"Actual partial open lacks its retained capability reservation");boolean created=Boolean.TRUE.equals(terminal.facts().get("created")),truncated=Boolean.TRUE.equals(terminal.facts().get("truncated"));
                require((created||truncated)&&!(created&&truncated)&&(!created||source.open().mode()==R8LinuxServiceEffects.OpenMode.CREATE_NEW_RW)&&(!truncated||source.open().mode()==R8LinuxServiceEffects.OpenMode.TRUNCATE_EXISTING_W)&&Arrays.equals(a.read(pendingHandle.payload().address(),R8NativeSidecars.stride(CAPABILITY)),new byte[R8NativeSidecars.stride(CAPABILITY)]),"Actual partial open capability reservation or changed-state evidence differs");
                Ref proof=evidence("windows-service-open-unissued-capability","ACTUAL_WINDOWS_OPEN_UNISSUED_CAPABILITY","actual_reservation_ref",pendingHandle.proof().wire(),"actual_terminal_ref",terminal.evidence().wire(),"actual_diagnostic_ref",observed.wire(),"actual_descriptor_id",Long.toString(pendingHandle.descriptor()),"actual_created",created,"actual_truncated",truncated,"actual_handle_issued",false,"actual_partial_identity_observed",true);pendingOpen.remove(source.token());refusedOpen.put(source.token(),proof);
            }else{
                var pendingHandle=Objects.requireNonNull(pendingOpen.get(source.token()),"Actual failed open lacks its retained capability reservation");boolean finalNativeFailure=Boolean.TRUE.equals(terminal.facts().get("actual_final_openat2_failure"))||Boolean.TRUE.equals(terminal.facts().get("actual_opened_fd_retired"))&&Boolean.TRUE.equals(terminal.facts().get("actual_name_identity_confirmed"));boolean semanticNoDispatch=Boolean.TRUE.equals(terminal.facts().get("actual_semantic_rejection"))&&Boolean.FALSE.equals(terminal.facts().get("actual_dispatch_started"));
                require((finalNativeFailure||semanticNoDispatch)&&Boolean.TRUE.equals(terminal.facts().get("actual_name_unchanged"))&&Boolean.FALSE.equals(terminal.facts().get("handle_issued"))&&Arrays.equals(a.read(pendingHandle.payload().address(),R8NativeSidecars.stride(CAPABILITY)),new byte[R8NativeSidecars.stride(CAPABILITY)]),"Actual failed open result capability reservation changed");
                Ref proof=evidence("windows-service-open-unissued-capability","ACTUAL_WINDOWS_OPEN_UNISSUED_CAPABILITY","actual_reservation_ref",pendingHandle.proof().wire(),"actual_terminal_ref",terminal.evidence().wire(),"actual_diagnostic_ref",observed.wire(),"actual_descriptor_id",Long.toString(pendingHandle.descriptor()),"actual_payload_slot_unused",true);pendingOpen.remove(source.token());refusedOpen.put(source.token(),proof);
            }
        }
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
        Ref reservation=evidence("windows-service-file-capability-reservation","ACTUAL_WINDOWS_SERVICE_FILE_CAPABILITY_RESERVATION","actual_source_ref",source.evidence().wire(),"actual_open_admission_ref",source.open().admission().evidence().wire(),"actual_descriptor_id",Long.toString(descriptor),"actual_payload_slice_id",Long.toString(slot.id()),"actual_type_index",Long.toString(source.open().handleTypeIndex()),"actual_resource_scope",Long.toString(resourceScope),"actual_lifetime",Long.toString(lifetime),"actual_pre_dispatch_slot_ref",retainBytes("windows-service-file-capability-slot",payload.bytes()).wire());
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
        long evidenceId=identity(access);Ref proof=evidence("windows-service-file-capability-issuance","ACTUAL_WINDOWS_SERVICE_FILE_CAPABILITY_ISSUANCE","actual_source_ref",source.evidence().wire(),"actual_kernel_terminal_ref",terminal.evidence().wire(),"actual_open_admission_ref",source.open().admission().evidence().wire(),"actual_capability_reservation_ref",reserved.proof().wire(),"actual_registration_id",Long.toString(evidenceId),"actual_descriptor_ref",retainBytes("windows-service-file-capability-descriptor",actual.bytes()).wire(),"actual_payload_ref",retainBytes("windows-service-file-capability-payload",value.bytes()).wire(),"actual_handle",handle.id().toString(),"actual_handle_generation",handle.generation().toString(),"actual_payload_slice",Long.toString(reserved.payload().id()));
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
        Ref proof=evidence("windows-service-token-settlement","ACTUAL_WINDOWS_SERVICE_TOKEN_SETTLEMENT","actual_source_ref",source.evidence().wire(),"actual_kernel_terminal_ref",terminal.evidence().wire(),"actual_event",Long.toString(event),"actual_original_descriptor_ref",retainBytes("windows-service-original-retired",access.read(prior.address(),64)).wire(),"actual_successor_descriptor_ref",retainBytes("windows-service-successor-live",access.read(successorAddress,64)).wire(),"actual_successor_payload_ref",retainBytes("windows-service-successor-payload",access.read(reserved.slot().address(),24)).wire());
        Successor successor=new Successor(reserved.replacement(),reserved.slot().id(),code("ENUM_VALUE_STATE","MOVED"),proof,canonical);pending.remove(source.token());settled.put(source.token(),successor);return successor;
    }
    @Override public synchronized Ref retireClosedHandle(Source source,R8LinuxServiceEffects.Result terminal,CallbackAccess access)throws IOException{
        supervisor.verifyControllerNativeProof(terminal.evidence());require("io.handle.close".equals(source.effect().serviceId())&&Set.of(R8EffectRuntime.Kind.COMPLETED,R8EffectRuntime.Kind.KNOWN_ERROR,R8EffectRuntime.Kind.PARTIAL).contains(terminal.kind())&&Boolean.TRUE.equals(terminal.facts().get("actual_close_state_known"))&&Boolean.TRUE.equals(terminal.facts().get("actual_handle_closed")),"Actual file close was not confirmed");
        backend.verifyClosed(source.handle(),source.effect(),terminal);var key=Json.object(terminal.facts().get("owned_handle"));require(source.handle().id().toString().equals(key.get("id"))&&source.handle().generation().toString().equals(key.get("generation")),"Actual closed handle differs from source generation");
        Table descriptors=table(access,DESCRIPTOR);Row current=find(access,descriptors,source.handleDescriptor());long payloadId=current.word("payload_ref");
        var issued=issuedFiles.get(payloadId);require(issued!=null&&issued.handle().equals(source.handle())&&current.word("state")==code("ENUM_VALUE_STATE","LIVE")&&!retiredHandles.containsKey(payloadId),"Actual close descriptor custody differs");
        List<Row> aliases=new ArrayList<>();for(long i=0;i<descriptors.used();i++){Row candidate=rowAt(access,descriptors,i);if(candidate.word("value_kind")==code("TYPE_KIND_CODE","capability_handle")&&candidate.word("payload_ref")==payloadId&&candidate.word("state")==code("ENUM_VALUE_STATE","LIVE")){require(candidate.word("owner_actor_id")==source.actor()&&candidate.word("type_registry_index")==issued.type(),"Actual live file alias owner or type differs");aliases.add(candidate);}}
        require(aliases.stream().anyMatch(row->row.address()==current.address()),"Actual owning file generation absent from retirement population");
        locked(access,()->{for(Row alias:aliases)access.compareAndWrite(alias.address()+24,word(code("ENUM_VALUE_STATE","LIVE")),word(code("ENUM_VALUE_STATE",alias.address()==current.address()?"CLOSED":"INVALIDATED")));});
        List<Object> retired=new ArrayList<>();for(Row alias:aliases){Row actual=find(access,table(access,DESCRIPTOR),alias.word("descriptor_id"));require(actual.word("state")==code("ENUM_VALUE_STATE",alias.address()==current.address()?"CLOSED":"INVALIDATED"),"Actual file alias retirement readback differs");retired.add(retainBytes("windows-service-closed-capability-descriptor",actual.bytes()).wire());}
        Ref proof=evidence("windows-service-file-capability-retirement","ACTUAL_WINDOWS_SERVICE_FILE_CAPABILITY_RETIREMENT","actual_source_ref",source.evidence().wire(),"actual_issuance_ref",issued.evidence().wire(),"actual_kernel_terminal_ref",terminal.evidence().wire(),"actual_retired_descriptor_refs",retired,"actual_payload_slice",Long.toString(payloadId),"actual_handle",source.handle().id().toString(),"actual_generation",source.handle().generation().toString());retiredHandles.put(payloadId,proof);return proof;
    }
    @Override public synchronized Ref holdUnknownClose(Source source,long sourceSite,Ref observation,Ref backendHold,CallbackAccess a)throws IOException{
        require("io.handle.close".equals(source.effect().serviceId()),"Actual UNKNOWN close source differs");supervisor.verifyControllerNativeProof(observation);supervisor.verifyControllerNativeProof(backendHold);
        Occurrence now=occurrence(sourceSite,a);require(now.actor()==source.actor()&&now.generation()==source.actorGeneration()&&now.scope()==source.scope()&&now.sequence()==source.semanticSequence()&&now.ordinal()==source.ordinal()&&now.reservation()==source.outcomeReservation(),"Actual UNKNOWN close occurrence changed");
        Table descriptors=table(a,DESCRIPTOR);Row token=find(a,descriptors,source.token()),handle=find(a,descriptors,source.handleDescriptor()),value=payload(a,handle,"CAPABILITY_PAYLOAD",CAPABILITY);long payloadId=handle.word("payload_ref");
        require(token.word("payload_ref")==source.tokenPayload()&&token.word("owner_actor_id")==source.actor()&&token.word("scope_id")==source.scope()&&value.word("handle")==source.handle().id().longValueExact()&&value.word("generation")==source.handle().generation().longValueExact()&&value.word("owner_actor")==source.actor(),"Actual UNKNOWN close token or handle coordinates differ");
        var reserved=pending.get(source.token());var completed=settled.get(source.token());long successor=reserved!=null?reserved.replacement():completed==null?0:completed.token(),successorPayload=reserved!=null?reserved.slot().id():completed==null?0:completed.tokenPayload();
        List<Object> held=new ArrayList<>();for(long i=0;i<descriptors.used();i++){
            Row row=rowAt(a,descriptors,i);long id=row.word("descriptor_id"),payload=row.word("payload_ref");boolean tokenRow=id==source.token()||id==successor,alias=row.word("value_kind")==code("TYPE_KIND_CODE","capability_handle")&&payload==payloadId;if(!tokenRow&&!alias)continue;
            require(row.word("owner_actor_id")==source.actor()&&(!tokenRow||row.word("scope_id")==source.scope())&&(id!=successor||payload==successorPayload),"Actual UNKNOWN close affected descriptor identity differs");
            long state=row.word("state");if(state==code("ENUM_VALUE_STATE","LIVE"))locked(a,()->a.compareAndWrite(row.address()+24,word(state),word(code("ENUM_VALUE_STATE","UNKNOWN"))));
            held.add(Json.obj("descriptor_id",Long.toString(id),"actual_prior_state",Long.toString(state),"actual_held_descriptor_ref",retainBytes("windows-close-unknown-descriptor",a.read(row.address(),row.bytes().length)).wire()));
        }
        Ref retirement=retiredHandles.get(payloadId);return evidence("windows-close-unknown-custody","ACTUAL_WINDOWS_CLOSE_UNKNOWN_CUSTODY","actual_source_ref",source.evidence().wire(),"actual_occurrence_ref",now.proof().wire(),"actual_controller_observation_ref",observation.wire(),"actual_backend_hold_ref",backendHold.wire(),"actual_held_descriptors",held,"actual_held_successor_payload_ref",reserved==null?null:retainBytes("windows-close-unknown-successor",a.read(reserved.slot().address(),24)).wire(),"actual_prior_token_settlement_ref",completed==null?null:completed.evidence().wire(),"actual_prior_handle_retirement_ref",retirement==null?null:retirement.wire(),"actual_normal_result_publication",false);
    }
    @Override public synchronized Ref holdUnknownOpen(Source source,long sourceSite,Ref observation,Ref backendHold,CallbackAccess a)throws IOException{
        require(source.open()!=null,"Actual UNKNOWN open source differs");supervisor.verifyControllerNativeProof(observation);supervisor.verifyControllerNativeProof(backendHold);
        Occurrence now=occurrence(sourceSite,a);require(now.actor()==source.actor()&&now.generation()==source.actorGeneration()&&now.scope()==source.scope()&&now.sequence()==source.semanticSequence()&&now.ordinal()==source.ordinal()&&now.reservation()==source.outcomeReservation(),"Actual UNKNOWN open occurrence changed");
        Table descriptors=table(a,DESCRIPTOR);Row token=find(a,descriptors,source.token());require(token.word("payload_ref")==source.tokenPayload()&&token.word("owner_actor_id")==source.actor()&&token.word("scope_id")==source.scope(),"Actual UNKNOWN open token coordinates differ");
        var reserved=pending.get(source.token());var completed=settled.get(source.token());var handle=pendingOpen.get(source.token());var issued=issuedByToken.get(source.token());
        long successorId=reserved!=null?reserved.replacement():completed==null?0:completed.token(),successorPayload=reserved!=null?reserved.slot().id():completed==null?0:completed.tokenPayload();
        long resultId=handle!=null?handle.descriptor():issued==null?0:issued.descriptor(),resultPayload=handle!=null?handle.payload().id():issued==null?0:issued.payload();
        var root=source.open();Row rootRow=find(a,descriptors,source.handleDescriptor()),rootValue=payload(a,rootRow,"CAPABILITY_PAYLOAD",CAPABILITY);require(rootValue.word("handle")==root.rootHandle()&&rootValue.word("generation")==root.rootGeneration()&&rootValue.word("scope")==root.rootScope(),"Actual UNKNOWN open rooted scope custody differs");
        List<Object> rows=new ArrayList<>();for(long i=0;i<descriptors.used();i++){
            Row row=rowAt(a,descriptors,i);long id=row.word("descriptor_id"),payloadId=row.word("payload_ref");boolean affected=id==source.token()||id==successorId||id==resultId||row.word("value_kind")==code("TYPE_KIND_CODE","capability_handle")&&(payloadId==rootRow.word("payload_ref")||resultPayload>0&&payloadId==resultPayload);
            if(!affected)continue;
            require(row.word("owner_actor_id")==source.actor()&&row.word("scope_id")==source.scope(),"Actual UNKNOWN open affected descriptor scope differs");
            if(id==successorId)require(payloadId==successorPayload,"Actual UNKNOWN successor payload changed");if(id==resultId)require(payloadId==resultPayload,"Actual UNKNOWN opened handle payload changed");
            long state=row.word("state");if(state==code("ENUM_VALUE_STATE","LIVE"))locked(a,()->a.compareAndWrite(row.address()+24,word(state),word(code("ENUM_VALUE_STATE","UNKNOWN"))));
            rows.add(Json.obj("descriptor_id",Long.toString(id),"actual_prior_state",Long.toString(state),"actual_held_descriptor_ref",retainBytes("windows-open-unknown-descriptor",a.read(row.address(),row.bytes().length)).wire()));
        }
        return evidence("windows-open-unknown-custody","ACTUAL_WINDOWS_OPEN_UNKNOWN_CUSTODY","actual_source_ref",source.evidence().wire(),"actual_occurrence_ref",now.proof().wire(),"actual_controller_observation_ref",observation.wire(),"actual_backend_hold_ref",backendHold.wire(),"actual_held_descriptors",rows,"actual_held_successor_payload_ref",reserved==null?null:retainBytes("windows-open-unknown-token-slot",a.read(reserved.slot().address(),24)).wire(),"actual_held_capability_payload_ref",handle==null?null:retainBytes("windows-open-unknown-capability-slot",a.read(handle.payload().address(),R8NativeSidecars.stride(CAPABILITY))).wire(),"actual_capability_reservation_ref",handle==null?null:handle.proof().wire(),"actual_prior_token_settlement_ref",completed==null?null:completed.evidence().wire(),"actual_prior_handle_issuance_ref",issued==null?null:issued.evidence().wire(),"actual_normal_result_publication",false);
    }
    @Override public synchronized Ref holdUnknownDelete(Source source,R8LinuxServiceEffects.Result terminal,CallbackAccess a)throws IOException{
        require(source.delete()!=null&&terminal.kind()==R8EffectRuntime.Kind.UNKNOWN&&!settled.containsKey(source.token()),"Actual UNKNOWN rooted delete cannot produce a successor");
        supervisor.verifyControllerNativeProof(terminal.evidence());var reserved=Objects.requireNonNull(pending.get(source.token()),"Actual UNKNOWN delete token reservation missing");Table descriptorTable=table(a,DESCRIPTOR);
        Row original=find(a,descriptorTable,source.token());require(original.word("state")==code("ENUM_VALUE_STATE","UNKNOWN")&&original.word("payload_ref")==source.tokenPayload()&&Arrays.equals(a.read(reserved.slot().address(),24),new byte[24]),"Actual UNKNOWN delete token or successor reservation changed");
        for(long i=0;i<descriptorTable.used();i++)require(rowAt(a,descriptorTable,i).word("descriptor_id")!=reserved.replacement(),"Actual UNKNOWN delete already published a successor");
        var claim=source.delete().identityClaim();require(claim!=null,"Actual external delete started without a live identity claim");
        return evidence("windows-delete-unknown-custody","ACTUAL_WINDOWS_DELETE_UNKNOWN_CUSTODY","actual_source_ref",source.evidence().wire(),"actual_kernel_terminal_ref",terminal.evidence().wire(),"actual_original_token_ref",retainBytes("windows-delete-unknown-original-token",original.bytes()).wire(),"actual_unpublished_successor",Long.toString(reserved.replacement()),"actual_held_successor_payload_ref",retainBytes("windows-delete-unknown-successor-slot",a.read(reserved.slot().address(),24)).wire(),"actual_identity_claim_ref",claim.proof().wire(),"actual_original_token_unknown",true,"actual_successor_published",false);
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
        else if(source.delete()!=null){
            var deleted=source.delete();Ref retirement=deletedIdentityRetirements.get(source.token());
            if(retirement!=null){
                require(deleted.identityKey()!=null&&!publishedIdentityClaims.containsKey(deleted.identityKey()),"Actual deleted identity claim remains active at publication");
                backend.verifyIdentityRetired(deleted.identityKey());supervisor.verifyControllerNativeProof(retirement);handleProof=retirement;
            }else if(deleted.identityKey()!=null){
                require(publishedIdentityClaims.get(deleted.identityKey())==deleted.identityClaim(),"Actual known delete failure changed identity claim custody");backend.verifyIdentityHeld(deleted.identityKey());handleProof=deleted.identityClaim().proof();
            }else handleProof=source.evidence();
        }
        else if(source.effect().serviceId().equals("io.handle.close")){Row closed=find(access,table,source.handleDescriptor());handleProof=retiredHandles.get(closed.word("payload_ref"));require(closed.word("state")==code("ENUM_VALUE_STATE","CLOSED")&&handleProof!=null,"Actual closed file capability retirement changed before publication");for(long i=0;i<table.used();i++){Row alias=rowAt(access,table,i);require(alias.word("payload_ref")!=closed.word("payload_ref")||alias.word("value_kind")!=code("TYPE_KIND_CODE","capability_handle")||alias.word("state")!=code("ENUM_VALUE_STATE","LIVE"),"Actual closed handle alias remains live at publication");}}
        return evidence("windows-service-publication-custody","ACTUAL_WINDOWS_SERVICE_PUBLICATION_CUSTODY","actual_source_ref",source.evidence().wire(),"actual_successor_ref",successor.evidence().wire(),"actual_occurrence_ref",actual.proof().wire(),"actual_file_capability_ref",handleProof==null?null:handleProof.wire());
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
        var ledger=target.ledger();var frame=ledger.frames().stream().filter(x->x.worker().equals(root.worker())).findFirst().orElseThrow();require(actorWord(worker,workerKind,"frame_depth_ordinal")==frame.ordinal(),"Actual service worker frame ordinal differs");
        Row depth=row(a,"FrameDepthRecord",Math.addExact(ledger.depths().backing().address().longValueExact(),Math.multiplyExact((long)frame.ordinal(),48)));long currentDepth=depth.word("current_depth");
        require(depth.word("worker_id")==root.worker().id()&&depth.word("worker_generation")==root.worker().generation()&&currentDepth>0&&currentDepth<=declared.slots().size()&&currentDepth<=depth.word("limit")&&depth.word("unknown_hold")==0&&actorWord(actor,actorKind,"occurrence_base")==declared.occurrences().address().longValueExact(),"Actual active service depth or occurrence backing differs");
        long at=Math.addExact(declared.occurrences().address().longValueExact(),Math.multiplyExact(currentDepth-1,R8NativeActorLowering.stride(occKind)));byte[] raw=a.read(at,R8NativeActorLowering.stride(occKind));RecordImage step=R8NativeSidecars.decode("StepOccurrenceRecord",Arrays.copyOf(raw,96),0);
        long sequence=step.word("semantic_sequence").longValueExact(),admissionOrdinal=step.word("observed_admission_ordinal").longValueExact(),reserved=actorWord(raw,occKind,"reserved_outcome_id"),outSequence=actorWord(raw,occKind,"reserved_outcome_sequence");
        require(step.word("slot_id").longValueExact()==declared.slots().get(Math.toIntExact(currentDepth-1)).id()&&step.word("semantic_site").longValueExact()==site&&step.word("evidence_state").longValueExact()==2&&step.word("owner_actor").longValueExact()==actorId&&step.word("actor_generation").longValueExact()==generation&&step.word("worker_id").longValueExact()==root.worker().id()&&step.word("worker_generation").longValueExact()==root.worker().generation()&&step.word("charge_id").longValueExact()==declared.occurrences().charge()&&actorWord(raw,occKind,"actor_id")==actorId&&actorWord(raw,occKind,"frame_depth")==currentDepth&&sequence>0&&admissionOrdinal>0&&reserved>0&&outSequence>0,"Actual semantic service occurrence is not started and reserved");
        var ring=admission.outcomes();String ringKind=R8NativeActorLowering.OUTCOMES;byte[] ringHeader=a.read(ring.directory().address().longValueExact(),R8NativeActorLowering.stride(ringKind));
        require(actorWord(ringHeader,ringKind,"base")==ring.rows().address().longValueExact()&&actorWord(ringHeader,ringKind,"capacity")==ring.capacity()&&actorWord(ringHeader,ringKind,"charge_id")==ring.rows().charge()&&actorWord(ringHeader,ringKind,"next_sequence")>outSequence&&actorWord(ringHeader,ringKind,"retained_through")<outSequence,"Actual service outcome ring grant or reservation differs");
        long outAt=Math.addExact(ring.rows().address().longValueExact(),Math.multiplyExact((outSequence-1)&(ring.capacity()-1L),R8NativeActorLowering.stride(outKind)));byte[] outcome=a.read(outAt,R8NativeActorLowering.stride(outKind));
        require(actorWord(outcome,outKind,"outcome_id")==reserved&&actorWord(outcome,outKind,"sequence")==outSequence&&actorWord(outcome,outKind,"evidence_state")==1&&actorWord(outcome,outKind,"actor_id")==actorId&&actorWord(outcome,outKind,"actor_generation")==generation&&actorWord(outcome,outKind,"worker_id")==root.worker().id()&&actorWord(outcome,outKind,"worker_generation")==root.worker().generation()&&actorWord(outcome,outKind,"semantic_site")==site&&actorWord(outcome,outKind,"semantic_sequence")==sequence&&actorWord(outcome,outKind,"admission_ordinal")==0&&actorWord(outcome,outKind,"occurrence_slot_id")==step.word("slot_id").longValueExact()&&actorWord(outcome,outKind,"occurrence_charge_id")==declared.occurrences().charge()&&actorWord(outcome,outKind,"ring_charge_id")==ring.rows().charge()&&actorWord(outcome,outKind,"ledger_generation")==target.binding().runtime().generation(),"Actual semantic outcome reservation differs");
        Ref proof=evidence("windows-service-active-occurrence","ACTUAL_WINDOWS_NATIVE_SERVICE_OCCURRENCE","source_site",Long.toString(site),"actual_worker_ref",retainBytes("windows-service-worker",worker).wire(),"actual_actor_ref",retainBytes("windows-service-actor",actor).wire(),"actual_owner_ref",retainBytes("windows-service-owner",owner.bytes()).wire(),"actual_depth_ref",retainBytes("windows-service-depth",depth.bytes()).wire(),"actual_occurrence_ref",retainBytes("windows-service-occurrence",raw).wire(),"actual_outcome_ref",retainBytes("windows-service-outcome",outcome).wire());
        return new Occurrence(actorId,generation,scope,root.worker().id(),root.worker().generation(),sequence,admissionOrdinal,reserved,outSequence,proof);
    }
    private Row deleteRootDescriptor(CallbackAccess a,long id,long type,Occurrence source)throws IOException{
        Row actual=find(a,table(a,DESCRIPTOR),id);long state=actual.word("state");
        require(actual.word("value_kind")==code("TYPE_KIND_CODE","capability_handle")&&actual.word("type_registry_index")==type&&actual.word("owner_actor_id")==source.actor()&&actual.word("scope_id")==source.scope(),"Actual delete ROOT descriptor type or owner custody differs");
        require(state==code("ENUM_VALUE_STATE","LIVE")||state==code("ENUM_VALUE_STATE","MOVED")||state==code("ENUM_VALUE_STATE","CLOSED")||state==code("ENUM_VALUE_STATE","INVALIDATED"),"Actual delete ROOT descriptor state unresolved");
        return actual;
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
    private void protectedExtent(Row slice,long bytes){long at=slice.word("base"),charge=slice.word("charge_id");require(bytes>0&&slice.word("backing_extent")>=bytes&&target.runtimeRegions().stream().anyMatch(r->r.charge()==charge&&at>=r.address().longValueExact()&&at-r.address().longValueExact()<=r.bytes()-bytes),"Actual service payload is outside its protected physical allocation");}
    private long tableAddress(R8NativeMemoryBootstrap.Table table){return Math.addExact(root.memoryDirectory().longValueExact(),Math.addExact(80,Math.multiplyExact((long)table.geometry().tableOrdinal(),80)));}
    private Table table(CallbackAccess a,String kind)throws IOException{
        Row directory=row(a,"MemoryDirectoryPrefix",root.memoryDirectory().longValueExact());
        require(directory.word("runtime_instance")==target.binding().runtime().runtimeInstance()&&directory.word("domain_generation")==memory.publication().domainGeneration()&&directory.word("process_scope")==memory.publication().processScope()&&directory.word("shared_ledger_ptr")==root.ledger().longValueExact()&&directory.word("directory_charge")==memory.publication().directoryCharge()&&directory.word("table_count")==memory.admission().tables().size(),"Actual native service memory directory identity differs");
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
