package aic;

import aic.R8GuardChannel.Ref;
import aic.R8NativeLedgerBootstrap.Region;
import aic.R8NativeSidecars.RecordImage;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.*;

/** Independent readback of the actual stopped Windows identity service operands. */
final class R8WindowsIdentitySourceAuthority {
    record Observed(byte[] bytes,Ref evidence){}
    /** Values needed by the D15 reservation are returned with their source proof so
     * the caller cannot reconstruct service identity from callback-supplied words. */
    record Admission(Ref evidence,long sourceSite,Ref typedIr,Ref serviceBinding,String siteIdentity,String effectId,String resourceId,
                     long actor,long actorGeneration,long scope,long worker,long workerGeneration,long semanticSequence,
                     long admissionOrdinal,long outcomeReservation,long outcomeSequence,long rootDescriptor,long effectToken,
                     R8NativeEntryInput.Source rootSource,R8EffectBroker.EffectKey effect,R8EffectBroker.FileAllowance fileAllowance,
                     R8LinuxServiceEffects.OpenAdmission rootedPathAdmission,Ref rootedIdentityInstallation,byte[] pathBytes,
                     R8LinuxServiceCallback.Source callbackSource){
        Admission{Objects.requireNonNull(evidence);require(sourceSite>0,"Actual Windows source site identity unavailable");Objects.requireNonNull(typedIr);Objects.requireNonNull(serviceBinding);
            Objects.requireNonNull(siteIdentity);Objects.requireNonNull(effectId);Objects.requireNonNull(resourceId);
            Objects.requireNonNull(rootSource);Objects.requireNonNull(effect);Objects.requireNonNull(fileAllowance);
            Objects.requireNonNull(rootedPathAdmission);Objects.requireNonNull(rootedIdentityInstallation);Objects.requireNonNull(callbackSource);pathBytes=pathBytes.clone();
            for(long value:new long[]{actor,actorGeneration,scope,worker,workerGeneration,semanticSequence,admissionOrdinal,
                    outcomeReservation,outcomeSequence,rootDescriptor,effectToken})require(value>0,"Actual Windows service admission identity unavailable");}
        @Override public byte[] pathBytes(){return pathBytes.clone();}
    }
    record PathInput(byte[] bytes,long address,long extent){
        PathInput{bytes=bytes.clone();require(address>0&&extent==bytes.length,"Actual Windows rooted path backing differs");}
        @Override public byte[] bytes(){return bytes.clone();}
    }
    interface Reader { Observed read(long charge,long address,int bytes)throws R8ExecutionGuard.GuardFailure; }
    private final R8WindowsStartupCoordinator.TargetMaterial material;
    private final R8WindowsStartupCoordinator.Preallocation pre;
    private final R8GuardSupervisor supervisor;
    private final Reader reader;
    private final R8SymbolJson.Checkpoint check;
    private final List<Ref> reads=new ArrayList<>();
    private final R8NativeRuntimeTablesBootstrap.WorkerRoot root;
    private record Row(RecordImage record,byte[] raw){long word(String field){return record.word(field).longValueExact();}}
    private record Table(R8NativeMemoryBootstrap.Table grant,long used){}
    private record Occurrence(long actor,long generation,long scope,long worker,long workerGeneration,long semanticSequence,
                              long admissionOrdinal,long outcomeReservation,long outcomeSequence,Ref proof){}
    private record Entry(R8NativeEntryInput.Source source,Ref proof,Map<String,Object> retained){}

    R8WindowsIdentitySourceAuthority(R8WindowsStartupCoordinator.TargetMaterial material,Reader reader,R8SymbolJson.Checkpoint check){
        this.material=material;this.pre=material.scope().local().preallocation();this.supervisor=pre.supervisor();this.reader=reader;this.check=Objects.requireNonNull(check);
        root=Objects.requireNonNull(material.runtime().publication().roots().get(material.receipts().worker()));
    }

    Admission observe(R8LinuxServiceCallback.Invocation call,R8EffectBroker.Lease lease,Ref capture)throws IOException,R8ExecutionGuard.GuardFailure{
        require(call.phase()==R8LinuxStreamServiceIssuer.RESERVE&&call.ticket().signum()==0,"Actual identity source must precede ticket reservation");
        var site=pre.startupSources().services().get(call.sourceSite());require(site!=null&&"file.identity.observe".equals(site.service()),"Actual identity source site unavailable");
        Objects.requireNonNull(material.rootedIdentity(),"Actual installed Windows identity endpoint unavailable");
        Ref endpointInstallation=Objects.requireNonNull(material.rootedIdentityInstallation(),"Actual Windows identity endpoint installation proof unavailable");
        supervisor.verifyControllerNativeProof(endpointInstallation);
        Map<String,Object> endpointProof=supervisor.readNativeAdmissionContent(endpointInstallation);
        require("ACTUAL_WINDOWS_ROOTED_IDENTITY_ENDPOINT_INSTALLATION".equals(endpointProof.get("kind"))
                &&pre.binding().plan().identity().equals(endpointProof.get("identity"))
                &&pre.lease().leaseId().equals(endpointProof.get("lease_id"))
                &&pre.startupSources().catalog().wire().equals(endpointProof.get("actual_retained_catalog_ref"))
                &&"OBSERVED".equals(endpointProof.get("actual_native_endpoint_resolution"))
                &&Boolean.FALSE.equals(endpointProof.get("actual_effect_started")),
                "Actual Windows identity endpoint installation does not belong to this protected run");
        List<Map<String,Object>> endpointSites=Json.array(endpointProof.get("actual_identity_sites")).stream().map(Json::object)
                .filter(row->Long.toString(call.sourceSite()).equals(row.get("source_site"))).toList();
        require(endpointSites.size()==1&&site.plan().plan().wire().equals(endpointSites.get(0).get("plan_ref"))
                &&site.plan().provider().wire().equals(endpointSites.get(0).get("provider_ref"))
                &&site.plan().guard().wire().equals(endpointSites.get(0).get("guard_ref")),
                "Actual Windows identity endpoint does not cover the selected callback site");
        require(lease.id.equals(pre.lease().leaseId())&&lease.plan.equals(pre.binding().plan()),"Actual identity source lease differs");
        var module=pre.startupSources().modules().stream().filter(m->m.module().equals(site.module())).findFirst().orElseThrow();
        Ref typed=module.inputs().get("typed_ir_ref"),service=site.plan().pinned().get("service_binding_ref");
        var attributes=supervisor.readNativeAdmissionContent(site.attributes());var source=Json.object(attributes.get("source"));
        String identity=R8ServiceDomain.bindingIdentity(site.module().moduleId(),Json.text(Json.array(source.get("function_scope")).get(0)),Json.text(source.get("original_id")),site.service());
        var ir=supervisor.readNativeAdmissionContent(typed);var typedBinding=R8ServiceEvidence.table(ir,"SERVICE_BINDING/"+identity);
        require(site.service().equals(R8ServiceEvidence.serviceNodes(ir).get(identity))&&typedBinding.artifactId().equals(service.artifactId())&&typedBinding.sha256().equals(service.sha256())&&typedBinding.sizeBytes()==service.sizeBytes()&&typedBinding.location().equals(service.location()),"Actual identity source differs from accepted TypedIR");
        var binding=supervisor.readNativeAdmissionContent(service);var indices=Json.object(supervisor.readNativeAdmissionContent(module.inputs().get("native_registry_ref")).get("type_indices"));
        Map<String,Map<String,Object>> types=new LinkedHashMap<>();for(Object raw:Json.array(Json.object(ir.get("module")).get("types"))){var type=Json.object(raw);require(types.putIfAbsent(Json.text(type.get("id")),type)==null,"Actual identity type declaration ambiguous");}
        var helper=supervisor.readNativeAdmissionContent(site.plan().helper());var content=R8EvidenceStore.ContentRef.read(helper.get("args_layout_ref"));require(content.present(),"Actual identity argument layout unavailable");var layout=supervisor.readNativeAdmissionContent(new Ref(content.artifactId(),content.sha256(),content.sizeBytes(),content.mediaType(),content.location()));
        String rootType=argumentType(layout,types,"capability_handle"),tokenType=argumentType(layout,types,"effect_token");
        var rootTypeDeclaration=Json.object(types.get(rootType).get("definition"));var rights=R8ServiceRegistry.capabilityClass(Json.text(rootTypeDeclaration.get("kind_id")),Json.text(rootTypeDeclaration.get("rights_class")));
        require(rights.typeId().equals(rootType)&&"ROOT".equals(rights.kind())&&rights.kind().equals(binding.get("capability_kind"))&&rights.rightsClass().equals(binding.get("rights_class"))&&rights.rights().contains("IDENTIFY"),"Actual ROOT nominal identify rights differ");
        String domain=Json.text(binding.get("effect_domain"));require(domain.equals(Json.object(types.get(tokenType).get("definition")).get("effect_domain")),"Actual token nominal domain differs");
        require(Json.array(layout.get("slots")).stream().map(Json::object).anyMatch(slot->R8ResultTypes.helperId("PathBytes",List.of()).equals(slot.get("type_id")))&&call.word("path_encoding")==1,"Actual Windows PathBytes nominal type or encoding differs");
        Occurrence occurrence=occurrence(call.sourceSite());
        Row handle=descriptor(call.word("root"),"capability_handle",R8Budget.unsigned(indices.get(rootType)),occurrence),token=descriptor(call.word("effect"),"effect_token",R8Budget.unsigned(indices.get(tokenType)),occurrence);
        Row capability=payload(handle,"CAPABILITY_PAYLOAD","CapabilityPayload"),effectToken=payload(token,"EFFECT_TOKEN_PAYLOAD","EffectTokenPayload");
        Entry rootEntry=entry(handle.word("payload_ref"),"ROOT",rootType,occurrence,capability),tokenEntry=entry(token.word("payload_ref"),"EFFECT_TOKEN",tokenType,occurrence,effectToken);
        require(capability.word("owner_actor")==occurrence.actor()&&capability.word("scope")==number(rootEntry.retained(),"resource_scope")&&capability.word("lifetime")==number(rootEntry.retained(),"lifetime")&&capability.word("handle")>0&&capability.word("generation")>0,"Actual initial ROOT payload custody differs");
        require(effectToken.word("sequence")==0&&effectToken.word("predecessor")==0&&effectToken.word("domain")==number(tokenEntry.retained(),"resource_scope")&&domain.equals(tokenEntry.source().effectDomain()),"Actual initial effect chain differs or predecessor producer unavailable");
        Ref rootScope=Ref.read(rootEntry.retained().get("actual_root_scope_ref"));supervisor.verifyControllerNativeProof(rootScope);var scope=supervisor.readNativeAdmissionContent(rootScope);var initial=rootEntry.source();
        require("ACTUAL_WINDOWS_ENTRY_ROOT_SCOPE_SELECTED".equals(scope.get("kind"))&&pre.binding().plan().identity().equals(scope.get("identity"))&&lease.id.equals(scope.get("lease_id"))&&material.scope().gate().proof().evidence().wire().equals(scope.get("actual_root_gate_ref"))&&pre.binding().actualControllerAdmission().wire().equals(scope.get("actual_controller_admission_ref"))&&Boolean.TRUE.equals(scope.get("actual_armed_effect_scope"))&&initial.root().toString().equals(scope.get("root_path"))&&initial.rootIdentity().equals(scope.get("root_identity"))&&initial.rootAccess().name().equals(scope.get("root_access"))&&initial.resourceId().equals(scope.get("resource_id")),"Actual dedicated ROOT scope proof differs");
        PathInput pathInput=path(call,R8Budget.unsigned(indices.get("bytes")),occurrence);byte[] path=pathInput.bytes();
        List<String> components=R8WindowsRootedIdentity.components(path,pre.binding().grant().profile().cap("native_heap"),path.length/2L);
        var needs=initial.files().stream().filter(f->f.relative().getNameCount()==components.size()&&java.util.stream.IntStream.range(0,components.size()).allMatch(i->f.relative().getName(i).toString().equals(components.get(i)))).toList();
        require(needs.size()==1,"Actual Windows identity path is outside retained ROOT file slots");var need=needs.get(0);
        var slots=lease.reservation.files().stream().filter(f->f.slotId().equals(need.slotId())&&f.path().equals(need.path(initial.root()))&&f.access()==need.access()&&f.existing()==need.existing()).toList();require(slots.size()==1,"Actual identity file allowance differs");
        var attrs=Json.object(Json.object(attributes.get("source_syntax")).get("attrs"));var budget=Json.object(attrs.getOrDefault("declared_limit",attrs.get("budget_ref")));
        String effectId=Json.text(budget.get("effect_permission_ref"));var effect=new R8EffectBroker.EffectKey(effectId,site.service(),initial.resourceId());
        R8LinuxServiceEffects.OpenAdmission rootedPathAdmission=R8WindowsServiceEffects.inspectIdentityEndpoint(
                material.rootedIdentity(),supervisor,pre.binding(),lease,effect,initial,slots.get(0),path,check);
        var selectedSlot=Json.obj("slot_id",need.slotId(),"path",need.path(initial.root()).toString(),"access",need.access().name(),"existing",need.existing());
        require(Json.array(scope.get("actual_file_slots")).contains(selectedSlot),"Actual identity file slot absent from retained ROOT scope");
        var bound=lease.reservation.effects().get(effect);var permit=pre.binding().grant().requireEffect(effectId,site.service(),pre.binding().plan().operationId(),initial.resourceId());require(bound!=null&&bound.uses()>0&&bound.uses()<=permit.maxUses()&&bound.bytes()<=permit.maxBytes(),"Actual selected identity effect reservation unavailable");
        Ref pathRef=retain("windows-identity-source-path",path);
        Ref evidence=supervisor.retainMetadata("windows-native-identity-source-readback",Json.obj("kind","ACTUAL_WINDOWS_NATIVE_IDENTITY_SOURCE_READBACK","identity",pre.binding().plan().identity(),"lease_id",lease.id,"actual_callback_capture_ref",capture.wire(),"actual_rooted_identity_installation_ref",endpointInstallation.wire(),"actual_occurrence_ref",occurrence.proof().wire(),"actual_typed_ir_ref",typed.wire(),"actual_service_binding_ref",service.wire(),"source_site",Long.toString(call.sourceSite()),"actual_service_site_identity",identity,"actual_root_issuance_ref",rootEntry.proof().wire(),"actual_root_descriptor_ref",retain("windows-identity-root-descriptor",handle.raw()).wire(),"actual_root_payload_ref",retain("windows-identity-root-payload",capability.raw()).wire(),"actual_root_scope_ref",rootScope.wire(),"actual_token_issuance_ref",tokenEntry.proof().wire(),"actual_token_descriptor_ref",retain("windows-identity-token-descriptor",token.raw()).wire(),"actual_token_payload_ref",retain("windows-identity-token-payload",effectToken.raw()).wire(),"actual_path_ref",pathRef.wire(),"actual_source_region_readbacks",reads.stream().map(Ref::wire).toList(),"actual_file_slot",selectedSlot,"effect_id",effectId,"resource_id",initial.resourceId(),"actual_effect_started",false));
        long tokenPayload=token.word("payload_ref"),sequence=effectToken.word("sequence"),predecessor=effectToken.word("predecessor"),domainId=effectToken.word("domain");
        Map<String,Object> canonicalToken=Json.obj("run",pre.binding().plan().identity(),"actor_id",Long.toString(occurrence.actor()),
                "actor_generation",Long.toString(occurrence.generation()),"domain",domain,"token_id","token-"+tokenPayload,"sequence",Long.toString(sequence));
        var identityObservation=new R8LinuxServiceCallback.FileIdentityObservation(initial.root(),path,rootedPathAdmission,
                capability.word("handle"),capability.word("generation"),capability.word("scope"),capability.word("lifetime"),pathInput.address(),pathInput.extent());
        Ref inputValues=supervisor.retainMetadata("windows-native-identity-input-values",Json.obj("kind","ACTUAL_WINDOWS_NATIVE_IDENTITY_INPUT_VALUES",
                "actual_source_ref",evidence.wire(),"actual_operands",Json.obj("root_descriptor",Long.toString(call.word("root")),
                        "path_sha256",Archive.sha256(path),"actual_path_ref",pathRef.wire(),"actual_file_slot",need.slotId()),"effect_token",canonicalToken));
        Ref authority=supervisor.retainMetadata("windows-native-identity-input-authority",Json.obj("kind","ACTUAL_WINDOWS_NATIVE_IDENTITY_INPUT_AUTHORITY",
                "actual_source_ref",evidence.wire(),"actual_service_binding_ref",service.wire(),"actual_root_issuance_ref",rootEntry.proof().wire(),
                "actual_rooted_path_admission_ref",rootedPathAdmission.evidence().wire(),"actual_effect_id",effect.effectId(),"actual_effect_resource_id",effect.resourceId(),
                "actual_authorization_ref",pre.lease().authorization().wire()));
        var callbackSource=new R8LinuxServiceCallback.Source(evidence,typed,identity,effect,null,call.word("root"),occurrence.actor(),occurrence.generation(),occurrence.scope(),
                occurrence.worker(),occurrence.workerGeneration(),occurrence.semanticSequence(),occurrence.admissionOrdinal(),occurrence.outcomeReservation(),occurrence.outcomeSequence(),
                call.word("effect"),tokenPayload,domainId,sequence,predecessor,canonicalToken,inputValues,authority,null,null,null,identityObservation,null);
        return new Admission(evidence,call.sourceSite(),typed,service,identity,effectId,initial.resourceId(),occurrence.actor(),occurrence.generation(),occurrence.scope(),
                occurrence.worker(),occurrence.workerGeneration(),occurrence.semanticSequence(),occurrence.admissionOrdinal(),
                occurrence.outcomeReservation(),occurrence.outcomeSequence(),call.word("root"),call.word("effect"),initial,effect,slots.get(0),rootedPathAdmission,endpointInstallation,path,callbackSource);
    }

    private Occurrence occurrence(long site)throws R8ExecutionGuard.GuardFailure{
        String wk=R8NativeActorLowering.WORKER,ak=R8NativeActorLowering.ACTOR,sk=R8NativeActorLowering.BINDING,ok=R8NativeActorLowering.OUTCOME;
        var admission=material.runtime().admission();var seed=admission.activeWorkers().stream().filter(w->w.worker().equals(root.worker())).findFirst().orElseThrow();
        byte[] worker=read(admission.workers(),Math.multiplyExact((long)seed.ordinal(),R8NativeActorLowering.stride(wk)),R8NativeActorLowering.stride(wk));
        require(word(worker,wk,"worker_id")==root.worker().id()&&word(worker,wk,"worker_generation")==root.worker().generation()&&word(worker,wk,"lifecycle_state")==3&&word(worker,wk,"native_thread_identity")==seed.nativeThreadIdentity(),"Actual stopped identity worker differs");
        long ordinal=word(worker,wk,"current_actor_ordinal");var declared=admission.activeActors().stream().filter(a->a.ordinal()==ordinal&&a.owner().equals(root.worker())).findFirst().orElseThrow();
        byte[] actor=read(admission.actors(),Math.multiplyExact(ordinal,R8NativeActorLowering.stride(ak)),R8NativeActorLowering.stride(ak));long id=word(actor,ak,"actor_id"),generation=word(actor,ak,"actor_generation"),scope=word(actor,ak,"actor_scope");
        require(id==declared.actor()&&generation==declared.generation()&&word(worker,wk,"current_actor_id")==id&&word(worker,wk,"current_actor_generation")==generation&&word(actor,ak,"lifecycle_state")==3&&word(actor,ak,"owner_worker_id")==root.worker().id()&&word(actor,ak,"owner_worker_generation")==root.worker().generation(),"Actual stopped identity actor differs");
        Row owner=find("OwnerScopeRecord",scope);require(owner.word("actor_id")==id&&owner.word("scope_kind")==code("ENUM_SCOPE_KIND","FUNCTION_FRAME"),"Actual identity scope is not current function frame");
        var ledger=material.scope().local().ledger().result().admission();var frame=ledger.frames().stream().filter(f->f.worker().equals(root.worker())).findFirst().orElseThrow();require(word(worker,wk,"frame_depth_ordinal")==frame.ordinal(),"Actual identity worker depth ordinal differs");
        Row depth=row("FrameDepthRecord",ledger.depths().backing(),Math.multiplyExact((long)frame.ordinal(),48));long current=depth.word("current_depth");
        require(depth.word("worker_id")==root.worker().id()&&depth.word("worker_generation")==root.worker().generation()&&current>0&&current<=declared.slots().size()&&current<=depth.word("limit")&&depth.word("unknown_hold")==0&&word(actor,ak,"occurrence_base")==declared.occurrences().address().longValueExact(),"Actual current identity occurrence depth differs");
        byte[] raw=read(declared.occurrences(),Math.multiplyExact(current-1,R8NativeActorLowering.stride(sk)),R8NativeActorLowering.stride(sk));var step=R8NativeSidecars.decode("StepOccurrenceRecord",Arrays.copyOf(raw,96),0);
        long sequence=step.word("semantic_sequence").longValueExact(),slot=step.word("slot_id").longValueExact(),reserved=word(raw,sk,"reserved_outcome_id"),outSequence=word(raw,sk,"reserved_outcome_sequence");
        require(slot==declared.slots().get(Math.toIntExact(current-1)).id()&&step.word("semantic_site").longValueExact()==site&&step.word("evidence_state").longValueExact()==2&&step.word("owner_actor").longValueExact()==id&&step.word("actor_generation").longValueExact()==generation&&step.word("worker_id").longValueExact()==root.worker().id()&&step.word("worker_generation").longValueExact()==root.worker().generation()&&step.word("charge_id").longValueExact()==declared.occurrences().charge()&&word(raw,sk,"actor_id")==id&&word(raw,sk,"frame_depth")==current&&sequence>0&&step.word("observed_admission_ordinal").signum()>0&&reserved>0&&outSequence>0,"Actual identity semantic occurrence is not reserved and started");
        var ring=admission.outcomes();String rk=R8NativeActorLowering.OUTCOMES;byte[] header=read(ring.directory(),0,R8NativeActorLowering.stride(rk));
        require(word(header,rk,"base")==ring.rows().address().longValueExact()&&word(header,rk,"capacity")==ring.capacity()&&word(header,rk,"charge_id")==ring.rows().charge()&&word(header,rk,"next_sequence")>outSequence&&word(header,rk,"retained_through")<outSequence,"Actual identity outcome ring reservation differs");
        byte[] outcome=read(ring.rows(),Math.multiplyExact((outSequence-1)&(ring.capacity()-1L),R8NativeActorLowering.stride(ok)),R8NativeActorLowering.stride(ok));
        require(word(outcome,ok,"outcome_id")==reserved&&word(outcome,ok,"sequence")==outSequence&&word(outcome,ok,"evidence_state")==1&&word(outcome,ok,"actor_id")==id&&word(outcome,ok,"actor_generation")==generation&&word(outcome,ok,"worker_id")==root.worker().id()&&word(outcome,ok,"worker_generation")==root.worker().generation()&&word(outcome,ok,"semantic_site")==site&&word(outcome,ok,"semantic_sequence")==sequence&&word(outcome,ok,"admission_ordinal")==0&&word(outcome,ok,"occurrence_slot_id")==slot&&word(outcome,ok,"occurrence_charge_id")==declared.occurrences().charge()&&word(outcome,ok,"ring_charge_id")==ring.rows().charge()&&word(outcome,ok,"ledger_generation")==pre.binding().runtime().generation(),"Actual identity outcome reservation differs");
        long admissionOrdinal=step.word("observed_admission_ordinal").longValueExact();
        Ref proof=supervisor.retainMetadata("windows-native-identity-occurrence",Json.obj("kind","ACTUAL_WINDOWS_NATIVE_IDENTITY_OCCURRENCE","identity",pre.binding().plan().identity(),"lease_id",pre.lease().leaseId(),"source_site",Long.toString(site),"actual_worker_ref",retain("windows-identity-worker",worker).wire(),"actual_actor_ref",retain("windows-identity-actor",actor).wire(),"actual_owner_ref",retain("windows-identity-owner",owner.raw()).wire(),"actual_depth_ref",retain("windows-identity-depth",depth.raw()).wire(),"actual_step_occurrence_ref",retain("windows-identity-occurrence",raw).wire(),"actual_outcome_ref",retain("windows-identity-outcome",outcome).wire(),"actual_worker_id",Long.toString(root.worker().id()),"actual_worker_generation",Long.toString(root.worker().generation()),"actual_semantic_sequence",Long.toString(sequence),"actual_admission_ordinal",Long.toString(admissionOrdinal),"actual_outcome_reservation_id",Long.toString(reserved),"actual_outcome_sequence",Long.toString(outSequence)));return new Occurrence(id,generation,scope,root.worker().id(),root.worker().generation(),sequence,admissionOrdinal,reserved,outSequence,proof);
    }

    private Entry entry(long payload,String kind,String type,Occurrence occurrence,Row actual){
        require(pre.entryIssuance()!=null,"Actual Windows initial protected issuance absent");var choices=pre.entryIssuance().issued().stream().filter(i->i.payloadId()==payload&&kind.equals(i.kind())).toList();require(choices.size()==1,"Actual Windows initial protected payload not retained");var issued=choices.get(0);
        require(issued.typeId().equals(type)&&issued.actor()==occurrence.actor()&&issued.actorGeneration()==occurrence.generation(),"Actual initial issuance type or actor differs");supervisor.verifyControllerNativeProof(issued.proof());var proof=supervisor.readNativeAdmissionContent(issued.proof());
        require("ACTUAL_WINDOWS_ENTRY_ISSUANCE".equals(proof.get("kind"))&&pre.binding().plan().identity().equals(proof.get("identity"))&&pre.lease().leaseId().equals(proof.get("lease_id"))&&material.scope().gate().proof().evidence().wire().equals(proof.get("actual_root_gate_ref"))&&root.actualObservation().wire().equals(proof.get("actual_runtime_root_ref"))&&material.memory().publication().observed().wire().equals(proof.get("actual_memory_publication_ref"))&&pre.lease().authorization().wire().equals(proof.get("actual_authorization_ref"))&&number(proof,"actual_payload_id")==payload&&Arrays.equals(actual.raw(),supervisor.readNativeAdmissionBytes(Ref.read(proof.get("actual_payload_bytes_ref")))),"Actual issued protected payload bytes or lineage differ");
        var source=R8NativeEntryInput.parseSource(supervisor.readNativeAdmissionContent(Ref.read(proof.get("actual_source_ref"))));require(source.kind().equals(kind)&&source.typeId().equals(type)&&source.parameterId().equals(issued.parameterId()),"Actual independent entry source differs");return new Entry(source,issued.proof(),proof);
    }
    private PathInput path(R8LinuxServiceCallback.Invocation call,long type,Occurrence occurrence)throws R8ExecutionGuard.GuardFailure{
        long length=call.word("path_length");require(length>0&&length<=pre.binding().grant().profile().cap("native_heap")&&length<=Integer.MAX_VALUE,"Actual path extent exceeds admitted heap");
        Row descriptor=descriptor(call.word("path_descriptor"),"bytes",type,occurrence),view=payload(descriptor,"IMMUTABLE_VIEW_PAYLOAD","ImmutableViewPayload"),allocation=find("AllocationHeader",view.word("allocation_id"));long offset=view.word("offset"),size=allocation.word("size_bytes");
        require(view.word("length")==length&&allocation.word("generation")==view.word("generation")&&allocation.word("state")==code("ENUM_ALLOC_STATE","LIVE")&&allocation.word("rights_mask")==1&&offset>=0&&offset<=size&&length<=size-offset&&allocation.word("physical_base")>0,"Actual immutable identity path backing differs");
        Row init=find("InitMapRecord",allocation.word("init_bitmap_ref"));require(init.word("byte_size")==size,"Actual path initialization map extent differs");long first=offset/8,last=(Math.addExact(offset,length)-1)/8;
        byte[] known=null;if(init.word("evidence")==code("ENUM_INIT_EVIDENCE","PARTIAL"))known=bits(init.word("known_bits"),size,first,last);else require(init.word("evidence")==code("ENUM_INIT_EVIDENCE","KNOWN"),"Actual path initialization unresolved");
        byte[] initialized=bits(init.word("initialized_bits"),size,first,last);for(long bit=offset;bit<offset+length;bit++){int index=Math.toIntExact(bit/8-first),mask=1<<(bit%8);require((initialized[index]&mask)!=0&&(known==null||(known[index]&mask)!=0),"Actual identity path byte uninitialized or unknown");}
        return new PathInput(read(allocation.word("charge_id"),Math.addExact(allocation.word("physical_base"),offset),Math.toIntExact(length)),
                Math.addExact(allocation.word("physical_base"),offset),length);
    }
    private byte[] bits(long id,long size,long first,long last)throws R8ExecutionGuard.GuardFailure{
        Row slice=find("SliceDescriptor",id);long sizeBytes=Math.addExact(size,7)/8;require(slice.word("element_kind")==code("ENUM_SLICE_KIND","INIT_BITMAP")&&slice.word("element_stride")==1&&slice.word("used_count")==sizeBytes&&slice.word("state")==code("ENUM_ALLOC_STATE","LIVE")&&slice.word("backing_extent")>=sizeBytes&&last<sizeBytes,"Actual path bitmap geometry differs");return read(slice.word("charge_id"),Math.addExact(slice.word("base"),first),Math.toIntExact(last-first+1));
    }
    private Row descriptor(long id,String kind,long type,Occurrence occurrence)throws R8ExecutionGuard.GuardFailure{Row row=find("DescriptorHeader",id);require(row.word("value_kind")==code("TYPE_KIND_CODE",kind)&&row.word("type_registry_index")==type&&row.word("state")==code("ENUM_VALUE_STATE","LIVE")&&row.word("owner_actor_id")==occurrence.actor()&&row.word("scope_id")==occurrence.scope(),"Actual identity descriptor type or ownership differs");return row;}
    private Row payload(Row descriptor,String element,String kind)throws R8ExecutionGuard.GuardFailure{Row slice=find("SliceDescriptor",descriptor.word("payload_ref"));int stride=R8NativeSidecars.stride(kind);require(slice.word("element_kind")==code("ENUM_SLICE_KIND",element)&&slice.word("element_stride")==stride&&slice.word("used_count")==1&&slice.word("capacity_count")>=1&&slice.word("state")==code("ENUM_ALLOC_STATE","LIVE")&&slice.word("backing_extent")>=stride,"Actual identity payload geometry differs");byte[] raw=read(slice.word("charge_id"),slice.word("base"),stride);return new Row(R8NativeSidecars.decode(kind,raw,0),raw);}
    private Table table(String kind)throws R8ExecutionGuard.GuardFailure{
        var directory=material.memory().admission().directory();Row header=row("MemoryDirectoryPrefix",directory,0);var publication=material.memory().publication();
        require(header.word("runtime_instance")==pre.binding().runtime().runtimeInstance()&&header.word("domain_generation")==publication.domainGeneration()&&header.word("process_scope")==publication.processScope()&&header.word("shared_ledger_ptr")==root.ledger().longValueExact()&&header.word("directory_charge")==publication.directoryCharge()&&header.word("table_count")==material.memory().admission().tables().size(),"Actual identity memory directory differs");
        var grant=material.memory().admission().tables().stream().filter(t->kind.equals(t.geometry().id())).findFirst().orElseThrow();Row actual=row("TableDescriptor",directory,Math.addExact(80,Math.multiplyExact((long)grant.geometry().tableOrdinal(),80)));
        require(grant.backing()!=null&&actual.word("table_kind")==grant.geometry().tableOrdinal()+1&&actual.word("generation")==grant.generation()&&actual.word("capacity_count")==grant.capacity()&&actual.word("record_stride")==grant.geometry().stride()&&actual.word("flags")==0&&actual.word("used_count")>=0&&actual.word("used_count")<=grant.capacity()&&actual.word("base")==grant.backing().address().longValueExact()&&actual.word("backing_extent")==grant.backing().bytes()&&actual.word("charge_id")==grant.backing().charge(),"Actual identity memory table differs: "+kind);return new Table(grant,actual.word("used_count"));
    }
    private Row find(String kind,long id)throws R8ExecutionGuard.GuardFailure{require(id>0,"Actual identity row id unavailable");Table table=table(kind);String key=table.grant().geometry().fields().get(0).name();long lo=0,hi=table.used();while(lo<hi){long mid=lo+(hi-lo)/2;if(rowAt(table,mid).word(key)<id)lo=mid+1;else hi=mid;}require(lo<table.used(),"Actual identity row missing");Row row=rowAt(table,lo);require(row.word(key)==id&&(lo==0||rowAt(table,lo-1).word(key)<id)&&(lo+1==table.used()||rowAt(table,lo+1).word(key)>id),"Actual identity row absent or duplicated");return row;}
    private Row rowAt(Table table,long ordinal)throws R8ExecutionGuard.GuardFailure{return row(table.grant().geometry().id(),table.grant().backing(),Math.multiplyExact(ordinal,table.grant().geometry().stride()));}
    private Row row(String kind,Region region,long offset)throws R8ExecutionGuard.GuardFailure{byte[] raw=read(region,offset,R8NativeSidecars.stride(kind));return new Row(R8NativeSidecars.decode(kind,raw,0),raw);}
    private byte[] read(Region region,long offset,int bytes)throws R8ExecutionGuard.GuardFailure{require(offset>=0&&bytes>0&&offset<=region.bytes()-bytes,"Actual identity read exceeds admitted region");return read(region.charge(),Math.addExact(region.address().longValueExact(),offset),bytes);}
    private byte[] read(long charge,long address,int bytes)throws R8ExecutionGuard.GuardFailure{Observed observed=reader.read(charge,address,bytes);require(observed.bytes().length==bytes,"Actual identity source read extent differs");reads.add(observed.evidence());return observed.bytes();}
    private Ref retain(String id,byte[] data){return supervisor.retainNativeWitnessBytes(id,"application/octet-stream",data);}
    private static long word(byte[] raw,String kind,String name){return ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN).getLong(Math.toIntExact(R8NativeActorLowering.offset(kind,name)));}
    private static long number(Map<String,Object> row,String key){return R8Budget.unsigned(row.get(key));}
    private static long code(String kind,String member){return R8NativeSidecars.enumCode(kind,member);}
    private static String argumentType(Map<String,Object> layout,Map<String,Map<String,Object>> types,String kind){var choices=Json.array(layout.get("slots")).stream().map(Json::object).map(s->Json.text(s.get("type_id"))).filter(t->types.containsKey(t)&&kind.equals(types.get(t).get("kind"))).toList();require(choices.size()==1,"Actual identity operand type unavailable");return choices.get(0);}
    private static void require(boolean valid,String reason){if(!valid)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",reason);}
}
