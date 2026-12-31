package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8GuardChannel.Ref;
import java.math.BigDecimal;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/** Ordinary guarded worker's counted remote model consumer. No direct HTTP fallback. */
final class R8InstalledModelClient {
    private static final String PROTOCOL="DP20_RevisedProviderProtocol.schema.json";
    private final R8GuardWorker.Session worker;private final R8EvidenceStore store;
    R8InstalledModelClient(R8GuardWorker.Session worker,R8EvidenceStore store){this.worker=Objects.requireNonNull(worker);this.store=Objects.requireNonNull(store);}
    private static AicException blocked(String detail){return new AicException("E_ENFORCEMENT_UNAVAILABLE",detail);}
    private static void require(boolean ok,String detail){if(!ok)throw blocked(detail);}
    private static String text(Map<String,Object> m,String k){return Json.text(m.get(k));}
    private ContentRef register(Ref ref,boolean metadata){
        for(var prior:store.references())if(prior.present()&&prior.artifactId().equals(ref.artifactId())){require(store.guardRef(prior).equals(ref),"Actual model source occurrence differs");store.verifyPresent(prior);return prior;}
        return store.registerGuarded(ref,metadata,null);
    }
    private ContentRef register(Object ref){return register(Ref.read(ref),true);}
    private ContentRef registerContent(Object wire,boolean metadata){ContentRef ref=ContentRef.read(wire);if(!ref.present())return ref;return register(new Ref(ref.artifactId(),ref.sha256(),ref.sizeBytes(),ref.mediaType(),ref.location()),metadata);}
    private Map<String,Object> guard(ContentRef ref){store.verifyPresent(ref);return store.guardRef(ref).wire();}
    private R8InstalledModelSources.Source source(ContentRef profile,R8Policy.Grant grant){
        Map<String,Object> actual=store.readJson(profile),selection=R8ModuleResolver.profileRef(Json.text(actual.get("id")),Json.text(actual.get("version")),profile);
        Map<String,Object> provider=store.readJson(register(worker.scope().providerProfile(),true));
        return R8InstalledModelSources.select(provider,selection,grant,new R8InstalledModelSources.Registration(){public ContentRef register(Ref r){return R8InstalledModelClient.this.register(r,r.sizeBytes()<=grant.profile().cap("per_file_bytes")&&!r.mediaType().equals("application/octet-stream"));}public Map<String,Object> read(ContentRef r){return store.readJson(r);}});
    }
    R8RequestScope.ModelScope modelScope(ContentRef actualSelectedModelProfile,R8Policy.Grant grant){var selected=source(actualSelectedModelProfile,grant);return new R8RequestScope.ModelScope(selected.adapter(),selected.settings());}
    R8ModelTransport.SecretAccess secretAccess(R8RequestScope.Matched matched){matched.requireCurrent(store);return source(matched.profiles().model(),matched.grant()).credential();}
    private ContentRef control(String id,Map<String,Object> fields){Map<String,Object> row=new LinkedHashMap<>(fields);row.put("identity",worker.scope().identity());row.put("binding_ref",worker.scope().workerBinding().wire());return store.putModelControl(id,row);}
    private ContentRef observe(String operation,ContentRef query,long deadline){var response=worker.request(R8GuardChannel.Command.OBSERVE,Json.obj("binding_ref",worker.scope().workerBinding().wire(),"operation_id",operation,"observation_scope_ref",guard(query)),deadline);return register(response.body().get("observation_ref"));}
    ContentRef repairCapacity(R8RequestScope.Matched matched,String prefix){
        matched.requireCurrent(store);matched.grant().require(R8Policy.Action.MODEL_REPAIR);
        String operation=matched.operationId();long deadline=worker.deadline();
        ContentRef observation=observe(operation,control(prefix+"-query",Json.obj("schema","AIC.ModelCapacityScope/1",
                "operation_id",operation,"purpose","REPAIR_ADMISSION")),deadline);
        Map<String,Object> capacity=store.readJson(observation);
        require("AIC.ModelCapacity/1".equals(capacity.get("schema"))&&"REPAIR_ADMISSION".equals(capacity.get("purpose"))&&
                worker.scope().identity().equals(capacity.get("identity"))&&worker.scope().workerBinding().wire().equals(capacity.get("binding_ref"))&&
                operation.equals(capacity.get("operation_id")),"Actual repair capacity source differs");
        return observation;
    }
    private record Reserved(ContentRef action,ContentRef lease,ContentRef reservation,String operation){}
    private record Started(ContentRef lease,ContentRef observed,R8GuardChannel.Effect effect){}
    private Reserved reserve(R8StageJournal.Operation stage,String actionOperation,R8EffectBroker.Operation kind,ContentRef payload,ContentRef endpoint,ContentRef proposal,List<String> controls,Instant expiry,String prefix,long deadline){
        var scope=worker.scope();Map<String,Object> action=Json.obj("schema","AIC.GuardedActionPlan/1","identity",scope.identity(),"attempt_id",R8GuardChannel.known(stage.attemptId()),"operation_id",actionOperation,"actor_id",worker.physicalActorId(),"binding_ref",scope.workerBinding().wire(),"operation_kind",kind.name(),"authorization_ref",scope.authorization().wire(),"effect_permission_ref",R8GuardChannel.na("Actual endpoint authorization governs this dispatch"),"resource_profile_ref",scope.resourceProfile().wire(),"typed_payload_ref",guard(payload),"target_or_service_ref",guard(endpoint),"resource_reservation_plan_ref",guard(proposal),"root_scope_refs",List.of(),"required_control_ids",controls,"expires_at",expiry.toString());
        ContentRef actionRef=store.putJson(prefix+"-action",PROTOCOL,"ActionPlan",action);var response=worker.requestEffect(R8GuardChannel.Command.RESERVE_ACTION,Json.obj("action_plan_ref",guard(actionRef)),deadline);
        require(response.outcome()==R8GuardChannel.Outcome.ACKNOWLEDGED,"Actual model reservation unavailable");
        ContentRef lease=register(response.body().get("lease_ref")),reservation=register(response.body().get("reservation_ref"));
        Map<String,Object> observed=store.readJson(lease);require(actionOperation.equals(observed.get("operation_id"))&&guard(actionRef).equals(observed.get("action_plan_ref"))&&guard(reservation).equals(observed.get("reservation_ref")),"Actual model lease differs");
        return new Reserved(actionRef,lease,reservation,actionOperation);
    }
    private Started start(Reserved reserved,long deadline){
        var response=worker.requestEffect(R8GuardChannel.Command.START_ACTION,Json.obj("lease_ref",guard(reserved.lease()),"action_plan_ref",guard(reserved.action())),deadline);
        if(response.outcome()==R8GuardChannel.Outcome.ACKNOWLEDGED){ContentRef lease=register(response.body().get("lease_ref")),start=register(response.body().get("start_or_intent_observation_ref"));Map<String,Object> event=store.readJson(start);
            require(reserved.operation().equals(event.get("operation_id"))&&reserved.action().artifactId().equals(event.get("action_id")),"Actual model start identity differs");return new Started(lease,start,R8GuardChannel.Effect.valueOf(text(event,"effect")));}
        List<Object> evidence=Json.array(response.body().get("evidence_refs")),held=Json.array(response.body().get("retained_lease_refs"));
        require("NO_EFFECT".equals(response.body().get("effects_state"))&&evidence.size()==1&&held.size()==1,"Actual model start unresolved");return new Started(register(held.get(0)),register(evidence.get(0)),R8GuardChannel.Effect.PROVED_UNSTARTED);
    }
    private ContentRef terminal(Reserved reserved,Started started,String prefix,long deadline){return observe(reserved.operation(),control(prefix+"-observe",Json.obj("schema","AIC.ModelObservationScope/1","operation_id",reserved.operation(),"lease_ref",guard(started.lease()))),deadline);}
    private ContentRef settle(Started started,ContentRef terminal,R8GuardChannel.Effect effect,long deadline){
        if(started.effect()==R8GuardChannel.Effect.START_OBSERVED){var report=worker.requestEffect(R8GuardChannel.Command.REPORT_EFFECT,Json.obj("lease_ref",guard(started.lease()),"effect_event_ref",guard(terminal),"observed_kind",effect.name()),deadline);require(report.outcome()==R8GuardChannel.Outcome.ACKNOWLEDGED,"Actual model terminal acknowledgment unavailable");}
        if(effect==R8GuardChannel.Effect.UNKNOWN)return ContentRef.notCreated("Actual unknown physical model effect remains held");
        var response=worker.requestEffect(R8GuardChannel.Command.SETTLE_ACTION,Json.obj("lease_ref",guard(started.lease()),"settlement_evidence_ref",guard(terminal)),deadline);
        require(response.outcome()==R8GuardChannel.Outcome.ACKNOWLEDGED,"Actual model settlement unavailable");ContentRef result=register(response.body().get("settlement_ref"));Map<String,Object> observed=store.readJson(result);
        require("SETTLED".equals(observed.get("state"))&&!Boolean.TRUE.equals(observed.get("unknown")),"Actual model operation settlement remains unknown");return result;
    }
    private record Physical(R8ModelBrokerProvider.Terminal terminal,ContentRef settlement){}
    private Physical physical(R8StageJournal.Operation stage,Started logical,R8ModelBrokerProvider.LogicalSpec spec,R8ModelTransport.Purpose purpose,ContentRef logicalProposal,List<String> controls,Instant expiry,String prefix,long deadline,R8ModelTransport.CountResult count,R8ModelTransport.SecretAccess secret){
        var allowance=purpose==R8ModelTransport.Purpose.COUNT_INPUT_TOKENS?spec.count():spec.generation();
        ContentRef proposal=control(prefix+"-proposal",Json.obj("schema","AIC.ModelDispatchProposal/1","parent_lease_ref",guard(logical.lease()),"logical_proposal_ref",guard(logicalProposal),"parent_stage_operation_id",stage.id(),"purpose",purpose.name(),"dispatch_id",allowance.dispatchId()));
        Reserved reserved=reserve(stage,allowance.dispatchId(),R8EffectBroker.Operation.MODEL_DISPATCH,spec.request().bodyRef(purpose),allowance.endpointRef(),proposal,controls,expiry,prefix,deadline);
        Started start;ContentRef observed;
        try(R8LinuxModelWorker transport=R8LinuxModelWorker.begin(worker.metadataRoot(),spec,purpose,secret)){
            start=start(reserved,deadline);observed=terminal(reserved,start,prefix,deadline);
        }
        Map<String,Object> event=store.readJson(observed);
        R8GuardChannel.Effect effect=R8GuardChannel.Effect.valueOf(text(event,"effect"));Map<String,Object> actual=Json.object(event.get("terminal"));require(purpose.name().equals(actual.get("purpose"))&&allowance.dispatchId().equals(actual.get("dispatch_id")),"Actual physical model terminal identity differs");
        ContentRef raw=registerContent(actual.get("raw_ref"),false),adapter=registerContent(actual.get("adapter_content_ref"),false);
        R8ModelTransport.NetworkObservation network=null;if(actual.get("network")!=null){Map<String,Object> n=Json.object(actual.get("network"));network=new R8ModelTransport.NetworkObservation(text(n,"run_id"),text(n,"operation_id"),text(n,"actor_id"),text(n,"dispatch_id"),amountNullable(n.get("physical_starts")),amountNullable(n.get("out_bytes")),amountNullable(n.get("in_bytes")),Boolean.TRUE.equals(n.get("complete")),Boolean.TRUE.equals(n.get("quiescent")),Boolean.TRUE.equals(n.get("violation")),registerContent(n.get("evidence_ref"),true));}
        var transport=new R8ModelTransport.DispatchResult(purpose,allowance.dispatchId(),R8ModelTransport.TransportState.valueOf(text(actual,"transport_state")),time(actual.get("actual_start")),time(actual.get("actual_completed")),actual.get("http_status")==null?null:Math.toIntExact(R8Budget.unsigned(actual.get("http_status"))),nullable(actual.get("provider_request_id")),R8Budget.unsigned(actual.get("body_bytes_handed")),R8Budget.unsigned(actual.get("body_bytes_received")),raw.present()?store.readVerified(raw):null,Boolean.TRUE.equals(actual.get("full_body")),Boolean.TRUE.equals(actual.get("secret_detected")),Boolean.TRUE.equals(actual.get("known_limit")),network,nullable(actual.get("diagnostic")));
        var counted=purpose==R8ModelTransport.Purpose.COUNT_INPUT_TOKENS?R8ModelTransport.inputCount(transport,spec.request().inputAllowance(),store::checkpointGuarded):null;
        var generated=purpose==R8ModelTransport.Purpose.INVOKE_MODEL?R8ModelTransport.generation(transport,spec.request(),count,spec.price(),store::checkpointGuarded):null;
        if(generated!=null&&generated.adapterContent()!=null)require(adapter.present()&&java.util.Arrays.equals(store.readVerified(adapter),generated.adapterContent()),"Actual adapter content differs from retained response");
        ContentRef settled=settle(start,observed,effect,deadline);
        return new Physical(new R8ModelBrokerProvider.Terminal(purpose,allowance.dispatchId(),transport,counted,generated,raw,adapter,store.guardRef(observed),effect),settled);
    }
    private static Long amountNullable(Object v){return v==null?null:R8Budget.unsigned(v);}
    private static String nullable(Object v){return v==null?null:Json.text(v);}
    private static Instant time(Object v){return v==null?null:Instant.parse(Json.text(v));}

    R8ModelEvidence.Published invoke(R8StageJournal journal,R8StageJournal.Operation operation,R8RequestScope.Matched matched,R8ModelPreparation.Prepared prepared,List<ContentRef> profiles,String prefix,R8SymbolJson.Checkpoint check){
        ContentRef resource=matched.profiles().resource();boolean began=false;
        try{
            matched.requireCurrent(store);check.check();require(operation.stage()==R8Product.Stage.MODEL_INVOKE&&journal.view(operation).status()==R8StageJournal.Status.READY,"Actual ready model invoke occurrence required");
            var source=source(matched.profiles().model(),matched.grant());require(source.settings().equals(matched.modelScope().settings())&&source.adapter().equals(matched.modelScope().adapter()),"Actual installed model selection differs");
            long deadline=worker.deadline();ContentRef cap=observe(operation.id(),control(prefix+"-capacity-query",Json.obj("schema","AIC.ModelCapacityScope/1","operation_id",operation.id())),deadline);Map<String,Object> capacity=store.readJson(cap),remaining=Json.object(capacity.get("remaining"));
            require("AIC.ModelCapacity/1".equals(capacity.get("schema"))&&worker.scope().workerBinding().wire().equals(capacity.get("binding_ref"))&&operation.id().equals(capacity.get("operation_id")),"Actual model capacity source differs");
            require(R8Budget.unsigned(remaining.get("model_logical_attempts"))>=1&&R8Budget.unsigned(remaining.get("model_physical_requests"))>=2&&R8Budget.unsigned(remaining.get("network_request_count"))>=2,"Actual whole counted attempt reservation exhausted");
            long input=R8Budget.unsigned(remaining.get("model_input_tokens")),output=R8Budget.unsigned(remaining.get("model_output_tokens")),out=R8Budget.unsigned(remaining.get("network_out_bytes")),in=R8Budget.unsigned(remaining.get("network_in_bytes"));
            var request=R8ModelTransport.prepare(store,prepared.prepared(),source.settings(),source.qualification(),input,output,Math.min(out,R8ModelTransport.MAX_REMOTE_BODY),source.credential(),check);
            String phaseOperation=text(request.identity(),"operation_id");require(matched.operationId().equals(phaseOperation)&&operation.attemptId().equals(request.identity().get("attempt_id")),"Actual model invocation operation differs from prepared prompt");
            long countBytes=request.bodyBytes(R8ModelTransport.Purpose.COUNT_INPUT_TOKENS),generationBytes=request.bodyBytes(R8ModelTransport.Purpose.INVOKE_MODEL),spare=out-countBytes-generationBytes;
            require(spare>=0&&in>=2,"Actual paired network capacity exhausted");long countOut=countBytes+spare/2,genOut=out-countOut,countIn=Math.min(1_048_576L,in/2),genIn=in-countIn;
            var counted=new R8ModelBrokerProvider.NetworkAllowance(prefix+"-count",countOut,countIn,Math.toIntExact(Math.min(countIn,R8ModelTransport.MAX_REMOTE_BODY)),source.countEndpoint());
            var generated=new R8ModelBrokerProvider.NetworkAllowance(prefix+"-generate",genOut,genIn,Math.toIntExact(Math.min(genIn,R8ModelTransport.MAX_REMOTE_BODY)),source.generationEndpoint());
            var price=R8ModelTransport.price(store,source.price(),request,Instant.now());var logicalSpec=new R8ModelBrokerProvider.LogicalSpec(prefix+"-invocation",request,price,text(capacity,"guard_identity"),counted,generated,List.of());
            ContentRef proposal=control(prefix+"-logical-proposal",Json.obj("schema","AIC.ModelLogicalProposal/1","operation_id",phaseOperation,"parent_stage_operation_id",operation.id(),"capacity_ref",guard(cap),"descriptor_ref",guard(source.descriptor()),"invocation_id",logicalSpec.invocationId(),"prepared_ref",guard(request.prepared()),"settings_ref",guard(request.settings()),"projection_ref",guard(request.projectionRef()),"count_body_ref",guard(request.bodyRef(R8ModelTransport.Purpose.COUNT_INPUT_TOKENS)),"generation_body_ref",guard(request.bodyRef(R8ModelTransport.Purpose.INVOKE_MODEL)),"input_allowance",Long.toString(input),"output_allowance",Long.toString(output),"count",allowance(counted),"generation",allowance(generated)));
            List<String> controls=R8ControlInventory.from(matched.grant()).definitions().stream().filter(d->Set.of("model_logical_attempts","model_physical_requests","network_request_count","model_input_tokens","model_output_tokens","model_cost","model_wall_time","network_out_bytes","network_in_bytes").contains(d.field())).map(R8ControlInventory.Definition::id).toList();
            Instant expires=matched.grant().expiry();var kind=R8EffectBroker.Operation.valueOf("MODEL_"+text(request.identity(),"phase"));
            var logical=reserve(operation,phaseOperation,kind,request.prepared(),source.generationEndpoint(),proposal,controls,expires,prefix+"-logical",deadline);
            var preflight=R8ModelEvidence.readyFromGuard(store,logicalSpec,new R8ModelEvidence.Admission(matched.guardRef(),logical.reservation(),Instant.now(),new BigDecimal(text(capacity,"remaining_cost_usd")),null),logical.lease());
            Started started=start(logical,deadline);require(started.effect()==R8GuardChannel.Effect.START_OBSERVED,"Actual logical model attempt failed to start");Instant logicalStart=Instant.now();journal.startExternal(operation,started.observed(),resource);began=true;
            var count=physical(operation,started,logicalSpec,R8ModelTransport.Purpose.COUNT_INPUT_TOKENS,proposal,controls,expires,prefix+"-count",deadline,null,source.credential());Physical generation=null;
            if(count.terminal().count()!=null&&count.terminal().count().state()==R8ModelTransport.CountState.OBSERVED_VALID&&count.terminal().effect()==R8GuardChannel.Effect.COMPLETED)
                generation=physical(operation,started,logicalSpec,R8ModelTransport.Purpose.INVOKE_MODEL,proposal,controls,expires,prefix+"-generate",deadline,count.terminal().count(),source.credential());
            ContentRef observed=terminal(logical,started,prefix+"-logical",deadline);Map<String,Object> actual=store.readJson(observed);R8GuardChannel.Effect effect=R8GuardChannel.Effect.valueOf(text(actual,"effect"));
            var detail=Json.object(actual.get("terminal"));boolean released=Boolean.TRUE.equals(detail.get("generation_released_unsent"));ContentRef settlement=settle(started,observed,effect,deadline);
            var attempt=new R8ModelBrokerProvider.Attempt(logicalSpec.invocationId(),logicalSpec,count.terminal(),generation==null?null:generation.terminal(),released);
            var billing=effect==R8GuardChannel.Effect.UNKNOWN?new R8ModelEvidence.Billing(null,ContentRef.notCreated("Actual bill unknown"),true):R8ModelEvidence.Billing.unsettled();
            var ledger=settlement.present()?settlement:observed;var published=R8ModelEvidence.publish(store,preflight,attempt,ledger,billing,logicalStart,Instant.now(),List.of());
            var status=R8StageJournal.Status.valueOf(published.invocationState());R8ModelEvidence.bind(journal,operation,preflight,published,ledger,profiles);
            List<R8StageJournal.Diagnostic> diagnostics=status==R8StageJournal.Status.PASS?List.of():List.of(R8StageJournal.Diagnostic.simple(operation.stage(),"E_MODEL_RESPONSE","MODEL",R8StageJournal.Severity.ERROR,"Actual counted model invocation did not complete successfully",observed,status==R8StageJournal.Status.UNKNOWN?R8StageJournal.Effects.UNKNOWN:R8StageJournal.Effects.OBSERVED));
            journal.finishWithBindings(operation,status,List.of(),diagnostics,resource);return published;
        }catch(RuntimeException failure){
            var current=journal.view(operation);if(current.status()==R8StageJournal.Status.READY||current.status()==R8StageJournal.Status.RUNNING){
                boolean started=began||current.status()==R8StageJournal.Status.RUNNING;var diagnostic=R8StageJournal.Diagnostic.simple(operation.stage(),failure instanceof AicException e?e.code():"E_ENFORCEMENT_UNAVAILABLE","MODEL",R8StageJournal.Severity.ERROR,"Actual guarded model invocation could not establish required authority or evidence",current.latestStageRef(),started?R8StageJournal.Effects.UNKNOWN:R8StageJournal.Effects.NO_EFFECT);
                if(started)journal.finishWithBindings(operation,R8StageJournal.Status.UNKNOWN,List.of(),List.of(diagnostic),resource);else journal.refuse(operation,R8StageJournal.Status.BLOCKED,List.of(diagnostic),resource);
            }throw failure;
        }
    }
    private Map<String,Object> allowance(R8ModelBrokerProvider.NetworkAllowance a){return Json.obj("dispatch_id",a.dispatchId(),"out",Long.toString(a.out()),"in",Long.toString(a.in()),"body_cap",Integer.toString(a.bodyCap()),"endpoint_ref",guard(a.endpointRef()));}
}
