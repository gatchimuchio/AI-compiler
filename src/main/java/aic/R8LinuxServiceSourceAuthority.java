package aic;

import aic.R8GuardChannel.Ref;
import aic.R8NativeLedgerBootstrap.Region;
import aic.R8NativeSidecars.RecordImage;
import aic.R8LinuxLinkMeter.CallbackAccess;
import aic.R8LinuxLinkMeter.CallbackRegion;
import aic.R8LinuxServiceCallback.Invocation;
import aic.R8LinuxServiceCallback.Source;
import aic.R8LinuxServiceCallback.Successor;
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
    record Pool(Region backing,List<Slot> slots){Pool{slots=List.copyOf(slots);}}
    private record Row(long address,byte[] bytes,RecordImage image){long word(String name){return image.word(name).longValueExact();}}
    private record Table(R8NativeMemoryBootstrap.Table grant,long header,long used){}
    private record Occurrence(long actor,long generation,long scope,long worker,long workerGeneration,long sequence,long ordinal,long reservation,long outcomeSequence,Ref proof){}
    private record Pending(long replacement,Slot slot,Row original,long type,long scope){}
    private final R8LinuxStartupCoordinator.Target target;
    private final R8GuardSupervisor supervisor;
    private final R8EffectBroker.Lease lease;
    private final R8NativeServiceEvidenceRegistry registry;
    private final R8LinuxServiceEffects backend;
    private final R8NativeMemoryBootstrap.Result memory;
    private final R8NativeRuntimeTablesBootstrap.Result runtime;
    private final R8NativeRuntimeTablesBootstrap.WorkerRoot root;
    private final Pool pool;
    private final long deadline;
    private final Map<Long,Pending> pending=new HashMap<>();
    private final Map<Long,Successor> settled=new HashMap<>();
    private int nextSlot;

    R8LinuxServiceSourceAuthority(R8LinuxStartupCoordinator.Target target,R8EffectBroker.Lease lease,R8NativeServiceEvidenceRegistry registry,R8LinuxServiceEffects backend,
                                 R8NativeMemoryBootstrap.Result memory,R8NativeRuntimeTablesBootstrap.Result runtime,R8NativeRuntimeTablesBootstrap.WorkerRoot root,Pool pool,long deadline){
        this.target=Objects.requireNonNull(target);supervisor=target.local().supervisor();this.lease=Objects.requireNonNull(lease);this.registry=Objects.requireNonNull(registry);this.backend=Objects.requireNonNull(backend);
        this.memory=Objects.requireNonNull(memory);this.runtime=Objects.requireNonNull(runtime);this.root=Objects.requireNonNull(root);this.pool=Objects.requireNonNull(pool);this.deadline=deadline;
        require(lease.id.equals(target.local().lease().leaseId())&&runtime.publication().roots().get(root.worker()).equals(root)&&root.memoryDirectory().equals(memory.publication().directoryAddress()),"Actual native service authority differs from held target");
    }

    static Pool preallocate(R8ProtectedNativeManagedPlan.Binding binding,R8GuardSupervisor supervisor,R8LinuxRuntimeBackings physical,R8LinuxRuntimeRegistry registry,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        Map<String,Object> selected=supervisor.readNativeAdmissionContent(binding.actualControllerAdmission());Ref containment=Ref.read(selected.get("actual_containment_ref"));supervisor.verifyControllerNativeProof(containment);
        long maximum=Math.min(binding.stepAllowance(),binding.grant().profile().cap("record_count")),count=0;
        for(Object raw:Json.array(supervisor.readNativeAdmissionContent(containment).get("actual_effect_bounds"))){long uses=R8Budget.unsigned(Json.object(raw).get("uses"));count=Math.addExact(count,Math.min(uses,maximum-count));}
        require(count>0,"Actual service token continuation reservation unavailable");
        int stride=R8NativeSidecars.stride(TOKEN),capacity=Math.toIntExact(count);Region backing=physical.allocate("NATIVE_SERVICE_TOKEN_SUCCESSORS",Math.multiplyExact(count,stride),8,check);
        List<Slot> slots=new ArrayList<>(capacity);for(int i=0;i<capacity;i++){
            check.check();long id=registry.id(),generation=registry.id(),at=Math.addExact(backing.address().longValueExact(),Math.multiplyExact((long)i,stride));
            registry.add(SLICE,id,generation,code("ENUM_SLICE_KIND","EFFECT_TOKEN_PAYLOAD"),stride,1,1,at,stride,backing.charge(),code("ENUM_ALLOC_STATE","LIVE"));slots.add(new Slot(id,generation,at));
        }
        return new Pool(backing,slots);
    }

    @Override public List<CallbackRegion> writable(){
        var descriptor=memory.admission().tables().stream().filter(t->DESCRIPTOR.equals(t.geometry().id())).findFirst().orElseThrow();
        return List.of(new CallbackRegion(directoryGate(),4),new CallbackRegion(Math.addExact(tableAddress(descriptor),24),8),new CallbackRegion(descriptor.backing().address().longValueExact(),descriptor.backing().bytes()),new CallbackRegion(pool.backing().address().longValueExact(),pool.backing().bytes()),new CallbackRegion(Math.addExact(root.ledger().longValueExact(),128),8));
    }

    @Override public synchronized Source observe(Invocation call,CallbackAccess access)throws IOException{
        require(System.nanoTime()-deadline<0,"Actual service authority deadline reached");
        var site=target.local().startupSources().services().get(call.sourceSite());require(site!=null&&"io.stream.seek".equals(site.service()),"Actual retained service site is unavailable");
        var module=target.local().startupSources().modules().stream().filter(m->m.module().equals(site.module())).findFirst().orElseThrow();
        Ref typed=module.inputs().get("typed_ir_ref"),service=site.plan().pinned().get("service_binding_ref");
        var attributes=supervisor.readNativeAdmissionContent(site.attributes());var source=Json.object(attributes.get("source"));
        String identity=R8ServiceDomain.bindingIdentity(site.module().moduleId(),Json.text(Json.array(source.get("function_scope")).get(0)),Json.text(source.get("original_id")),site.service());
        Map<String,Object> ir=supervisor.readNativeAdmissionContent(typed);var typedBinding=R8ServiceEvidence.table(ir,"SERVICE_BINDING/"+identity);
        require(site.service().equals(R8ServiceEvidence.serviceNodes(ir).get(identity))&&typedBinding.artifactId().equals(service.artifactId())&&typedBinding.sha256().equals(service.sha256())&&typedBinding.sizeBytes()==service.sizeBytes()&&typedBinding.location().equals(service.location()),"Actual service source is missing from the accepted TypedIR");
        Map<String,Object> binding=supervisor.readNativeAdmissionContent(service);var types=Json.array(binding.get("argument_type_ids"));require(types.size()==4,"Actual seek signature population differs");
        var indices=Json.object(supervisor.readNativeAdmissionContent(module.inputs().get("native_registry_ref")).get("type_indices"));
        Occurrence occurrence=occurrence(call.sourceSite(),access);Row handle=descriptor(access,call.word("handle"),"capability_handle",R8Budget.unsigned(indices.get(Json.text(types.get(0)))),occurrence);
        Row token=descriptor(access,call.word("effect"),"effect_token",R8Budget.unsigned(indices.get(Json.text(types.get(3)))),occurrence);
        Row capability=payload(access,handle,"CAPABILITY_PAYLOAD",CAPABILITY),effectToken=payload(access,token,"EFFECT_TOKEN_PAYLOAD",TOKEN);
        require(capability.word("owner_actor")==occurrence.actor()&&capability.word("lifetime")>0&&capability.word("scope")>0,"Actual capability payload custody differs");
        var handleKey=new R8LinuxServiceEffects.HandleKey(n(capability.word("handle")),n(capability.word("generation")));
        String domain=Json.text(binding.get("effect_domain"));long domainId=effectToken.word("domain");verifyDomain(access,domainId,domain);
        long sequence=effectToken.word("sequence"),predecessor=effectToken.word("predecessor");require(sequence>=0&&predecessor>=0&&(sequence==0)==(predecessor==0),"Actual token chain predecessor differs");
        // Initial chains require an independently retained entry issuance, not an address or a sequence-zero literal.
        require(predecessor!=0,"Actual trusted initial token issuance has not been retained");
        Ref predecessorRef=registry.retainedEvent(n(predecessor));require(predecessorRef!=null,"Actual predecessor effect observation is not durably retained");
        var before=supervisor.readNativeAdmissionContent(predecessorRef);Map<String,Object> continuation=Json.object(before.get("token_out"));
        long tokenPayload=token.word("payload_ref");Map<String,Object> canonical=canonicalToken(occurrence,domain,tokenPayload,sequence);
        require("KNOWN".equals(continuation.get("kind"))&&canonical.equals(continuation.get("value")),"Actual predecessor did not issue the selected live token");
        Map<String,Object> attrs=Json.object(Json.object(attributes.get("source_syntax")).get("attrs"));Map<String,Object> budget=Json.object(attrs.getOrDefault("declared_limit",attrs.get("budget_ref")));
        var effect=backend.seekEffect(handleKey,Json.text(budget.get("effect_permission_ref")));var origin=R8LinuxServiceEffects.Origin.values()[Math.toIntExact(call.word("origin"))];
        var actualHandle=backend.inspectSeek(handleKey,effect,origin,deadline);target.local().binding().grant().requireEffect(effect.effectId(),effect.serviceId(),lease.plan.operationId(),effect.resourceId());
        Ref physical=evidence("linux-service-source-readback","ACTUAL_LINUX_SERVICE_SOURCE_READBACK","actual_occurrence_ref",occurrence.proof().wire(),"actual_handle_descriptor_ref",retainBytes("linux-service-handle-descriptor",handle.bytes()).wire(),"actual_capability_payload_ref",retainBytes("linux-service-handle-payload",capability.bytes()).wire(),"actual_token_descriptor_ref",retainBytes("linux-service-token-descriptor",token.bytes()).wire(),"actual_token_payload_ref",retainBytes("linux-service-token-payload",effectToken.bytes()).wire(),"actual_predecessor_ref",predecessorRef.wire(),"actual_handle_admission_ref",actualHandle.evidence().wire());
        Ref values=evidence("linux-service-input-values","ACTUAL_LINUX_SERVICE_INPUT_VALUES","actual_source_ref",physical.wire(),"handle_descriptor",Long.toString(call.word("handle")),"handle",capability.word("handle"),"handle_generation",capability.word("generation"),"offset",Long.toString(call.word("offset")),"origin",origin.name(),"effect_token",canonical);
        Ref authority=evidence("linux-service-input-authority","ACTUAL_LINUX_SERVICE_INPUT_AUTHORITY","actual_source_ref",physical.wire(),"actual_service_binding_ref",service.wire(),"actual_effect_id",effect.effectId(),"actual_effect_resource_id",effect.resourceId(),"actual_handle_admission_ref",actualHandle.evidence().wire(),"actual_authorization_ref",lease.plan.authorization().wire());
        return new Source(physical,typed,identity,effect,handleKey,call.word("handle"),occurrence.actor(),occurrence.generation(),occurrence.scope(),occurrence.worker(),occurrence.workerGeneration(),occurrence.sequence(),occurrence.ordinal(),occurrence.reservation(),occurrence.outcomeSequence(),call.word("effect"),tokenPayload,domainId,sequence,predecessor,canonical,values,authority,predecessorRef);
    }

    @Override public synchronized long identity(CallbackAccess access)throws IOException{
        long ledger=root.ledger().longValueExact();Row actual=row(access,"LedgerDirectoryPrefix",ledger);
        require(actual.word("runtime_instance")==target.local().binding().runtime().runtimeInstance()&&actual.word("run_ledger_identity")==target.local().binding().runtime().ledgerId()&&actual.word("ledger_generation")==target.local().binding().runtime().generation()&&actual.word("authority_id")==target.local().binding().runtime().authorityId()&&actual.word("ledger_lock")==0,"Actual protected identity ledger differs or is locked");
        long id=actual.word("next_identity");require(id>0&&id<Long.MAX_VALUE,"Actual protected identity space exhausted");access.compareAndWrite(Math.addExact(ledger,128),word(id),word(id+1));return id;
    }
    @Override public synchronized Ref begin(Source source,CallbackAccess access)throws IOException{
        require(!pending.containsKey(source.token())&&!settled.containsKey(source.token())&&nextSlot<pool.slots().size(),"Actual successor backing or token already reserved");
        Table table=table(access,DESCRIPTOR);require(table.used()<table.grant().capacity(),"Actual protected continuation descriptor table exhausted");
        Row prior=find(access,table,source.token());require(prior.word("state")==code("ENUM_VALUE_STATE","LIVE")&&prior.word("owner_actor_id")==source.actor()&&prior.word("scope_id")==source.scope()&&prior.word("payload_ref")==source.tokenPayload(),"Actual pre-start token custody changed");
        long successor=identity(access);if(table.used()>0)require(rowAt(access,table,table.used()-1).word("descriptor_id")<successor,"Actual successor descriptor identity is not monotone");
        Slot slot=pool.slots().get(nextSlot);Row payload=find(access,table(access,SLICE),slot.id());require(payload.word("generation")==slot.generation()&&payload.word("base")==slot.address()&&payload.word("charge_id")==pool.backing().charge()&&Arrays.equals(access.read(slot.address(),24),new byte[24]),"Actual successor payload reservation differs");
        long address=Math.addExact(table.grant().backing().address().longValueExact(),Math.multiplyExact(table.used(),64));require(Arrays.equals(access.read(address,64),new byte[64]),"Actual successor descriptor slot is not virgin");
        locked(access,()->access.compareAndWrite(Math.addExact(prior.address(),24),word(code("ENUM_VALUE_STATE","LIVE")),word(code("ENUM_VALUE_STATE","UNKNOWN"))));
        pending.put(source.token(),new Pending(successor,slot,prior,prior.word("type_registry_index"),prior.word("scope_id")));nextSlot++;
        return evidence("linux-service-token-start","ACTUAL_LINUX_SERVICE_TOKEN_START_RESERVATION","actual_source_ref",source.evidence().wire(),"original_token",Long.toString(source.token()),"reserved_successor",Long.toString(successor),"actual_payload_slice",Long.toString(slot.id()),"actual_original_state","UNKNOWN");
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
    @Override public synchronized Ref verifyPublication(Source source,Invocation call,CallbackAccess access)throws IOException{
        var successor=Objects.requireNonNull(settled.get(source.token()),"Actual settled successor unavailable");Occurrence actual=occurrence(call.sourceSite(),access);
        require(actual.actor()==source.actor()&&actual.generation()==source.actorGeneration()&&actual.scope()==source.scope()&&actual.sequence()==source.semanticSequence()&&actual.ordinal()==source.ordinal()&&actual.reservation()==source.outcomeReservation(),"Actual publication occurrence differs");
        Table table=table(access,DESCRIPTOR);Row prior=find(access,table,source.token()),next=find(access,table,successor.token());
        require(prior.word("state")==code("ENUM_VALUE_STATE","MOVED")&&prior.word("payload_ref")==source.tokenPayload()&&next.word("state")==code("ENUM_VALUE_STATE","LIVE")&&next.word("scope_id")==source.scope()&&next.word("owner_actor_id")==source.actor()&&next.word("payload_ref")==successor.tokenPayload(),"Actual publication token custody differs");
        return evidence("linux-service-publication-custody","ACTUAL_LINUX_SERVICE_PUBLICATION_CUSTODY","actual_source_ref",source.evidence().wire(),"actual_successor_ref",successor.evidence().wire(),"actual_occurrence_ref",actual.proof().wire());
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
