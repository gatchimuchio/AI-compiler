package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8GuardChannel.Ref;
import java.math.BigDecimal;
import java.time.Instant;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.Supplier;

/** Independent guard-side authority for the normal worker's counted model action plans. */
final class R8InstalledModelAuthority implements R8ModelBrokerProvider.Authority {
    /** The host integration must establish an actual measured compiler-domain model actor,
     * independently metered endpoint scope and protective stop. No HTTP is attempted in its absence. */
    interface MeasuredActor {
        void preflight(R8ModelBrokerProvider.LogicalSpec actual,Ref actorProof,long deadline);
        R8ModelTransport.NetworkSession dispatch(R8EffectBroker.Plan plan,R8ModelBrokerProvider.LogicalSpec logical,R8ModelTransport.Purpose purpose,Ref actorProof,long deadline);
        R8ModelBrokerProvider.StartedDispatch start(R8EffectBroker.Lease lease,R8ModelBrokerProvider.LogicalSpec logical,R8ModelBrokerProvider.DispatchSpec dispatch,R8ModelTransport.SecretAccess secret,long deadline);
        void stop(String reason);
    }
    private record Selected(R8ModelBrokerProvider.LogicalSpec spec,R8InstalledModelSources.Source installed,Ref actor,Ref proposal,Ref capacity){}
    private final Supplier<R8GuardSupervisor> supervisor;private final R8Policy.Grant grant;private final MeasuredActor network;
    private final Map<Ref,Selected> logicalPlans=new HashMap<>();private final Map<Ref,Selected> proposals=new HashMap<>();private final Map<Ref,R8EffectBroker.Observation> observations=new HashMap<>();
    private volatile boolean closed;
    R8InstalledModelAuthority(Supplier<R8GuardSupervisor> supervisor,R8Policy.Grant grant,MeasuredActor network){this.supervisor=Objects.requireNonNull(supervisor);this.grant=Objects.requireNonNull(grant);this.network=network;}
    private static AicException blocked(String why){return new AicException("E_ENFORCEMENT_UNAVAILABLE",why);}
    private static void require(boolean ok,String why){if(!ok)throw blocked(why);}
    private static String text(Map<String,Object> row,String key){return Json.text(row.get(key));}
    private static Ref ref(Map<String,Object> row,String key){return Ref.read(row.get(key));}
    private static ContentRef content(Ref ref){return R8EvidenceManifest.guardRef(ref.wire());}
    private static Ref ref(ContentRef ref){if(!ref.present())throw blocked("Actual content unavailable");return new Ref(ref.artifactId(),ref.sha256(),ref.sizeBytes(),ref.mediaType(),ref.location());}
    private R8GuardSupervisor guard(){return Objects.requireNonNull(supervisor.get());}
    private void current(R8EffectBroker.Plan plan,R8Policy.Grant actual,long deadline){
        require(!closed&&System.nanoTime()-deadline<0&&actual==grant,"Actual model guard closed or scope changed");var scope=guard().nativeAdmissionScope();
        require(scope.identity().equals(plan.identity())&&scope.authorization().equals(plan.authorization())&&scope.resourceProfile().equals(plan.resourceProfile())&&scope.workerBinding().equals(plan.binding()),"Actual model effect plan guard or authority differs");
    }
    private R8ModelTransport.ActualContent actual(){return new R8ModelTransport.ActualContent(){public byte[] bytes(ContentRef r){return guard().readNativeArtifactBytes(ref(r));}public Map<String,Object> json(ContentRef r){return Json.object(Json.parse(bytes(r)));}};}
    private R8InstalledModelSources.Source select(Map<String,Object> profile){
        var scope=guard().nativeAdmissionScope();Map<String,Object> provider=guard().readNativeAdmissionMetadata(scope.providerProfile(),PROTOCOL(),"ProviderProfile");
        return R8InstalledModelSources.select(provider,profile,grant,new R8InstalledModelSources.Registration(){public ContentRef register(Ref r){guard().verifyNativeAdmissionReference(r);return content(r);}public Map<String,Object> read(ContentRef r){return actual().json(r);}});
    }
    private static String PROTOCOL(){return "DP20_RevisedProviderProtocol.schema.json";}
    @Override public synchronized R8ModelBrokerProvider.LogicalSpec resolveLogical(R8EffectBroker.Plan plan,R8Policy.Grant actual,long deadline){
        current(plan,actual,deadline);var g=guard();Map<String,Object> proposal=g.readNativeAdmissionContent(plan.reservationPlan());
        require("AIC.ModelLogicalProposal/1".equals(proposal.get("schema"))&&plan.identity().equals(proposal.get("identity"))&&plan.binding().wire().equals(proposal.get("binding_ref"))&&plan.operationId().equals(proposal.get("operation_id"))&&plan.payload().equals(ref(proposal,"prepared_ref")),"Actual logical model proposal differs");
        Ref capacity=ref(proposal,"capacity_ref");g.verifyControllerNativeProof(capacity);Map<String,Object> cap=g.readNativeAdmissionContent(capacity);
        String parentStage=text(proposal,"parent_stage_operation_id");
        require("AIC.ModelCapacity/1".equals(cap.get("schema"))&&plan.identity().equals(cap.get("identity"))&&plan.binding().wire().equals(cap.get("binding_ref"))&&parentStage.equals(cap.get("operation_id"))," Actual model capacity scope differs");
        Ref actor=ref(cap,"actor_ref");g.verifyControllerNativeProof(actor);Map<String,Object> actorDoc=g.readNativeAdmissionContent(actor);require(plan.actorId().equals(actorDoc.get("actor_id"))&&parentStage.equals(actorDoc.get("operation_id"))&&plan.binding().wire().equals(actorDoc.get("binding_ref")),"Actual requesting model actor differs");
        ContentRef prepared=content(plan.payload()),settings=content(ref(proposal,"settings_ref"));Map<String,Object> settingsDoc=actual().json(settings);var installed=select(Json.object(settingsDoc.get("profile")));
        require(settings.equals(installed.settings())&&content(ref(proposal,"descriptor_ref")).equals(installed.descriptor())&&plan.targetOrService().equals(ref(installed.generationEndpoint())),"Actual installed model source selection differs");
        Map<String,Object> remaining=Json.object(cap.get("remaining"));long input=R8Budget.unsigned(proposal.get("input_allowance")),output=R8Budget.unsigned(proposal.get("output_allowance"));
        require(input==R8Budget.unsigned(remaining.get("model_input_tokens"))&&output==R8Budget.unsigned(remaining.get("model_output_tokens"))&&R8Budget.unsigned(remaining.get("model_logical_attempts"))>=1&&R8Budget.unsigned(remaining.get("model_physical_requests"))>=2&&R8Budget.unsigned(remaining.get("network_request_count"))>=2,"Actual counted attempt resource capacity differs");
        long maximumOut=R8Budget.unsigned(remaining.get("network_out_bytes")),maximumIn=R8Budget.unsigned(remaining.get("network_in_bytes"));
        var request=R8ModelTransport.restore(actual(),prepared,settings,installed.qualification(),content(ref(proposal,"projection_ref")),content(ref(proposal,"count_body_ref")),content(ref(proposal,"generation_body_ref")),input,output,Math.min(maximumOut,R8ModelTransport.MAX_REMOTE_BODY),installed.credential());
        require(plan.identity().equals(request.identity().get("identity"))&&plan.operationId().equals(request.identity().get("operation_id"))&&plan.attemptId().equals(request.identity().get("attempt_id"))&&plan.operation().name().equals("MODEL_"+request.identity().get("phase"))&&plan.authorization().equals(ref(request.authorizationRef()))&&plan.resourceProfile().equals(ref(request.resourceProfileRef())),"Actual model request authority/occurrence differs");
        Map<String,Object> bound=g.readNativeAdmissionContent(ref(request.scopeRef()));R8Schema.ofAsset(R8RequestScope.REQUEST_SCHEMA).validate("ScopeBindingRecord",bound);
        require("MATCHED".equals(bound.get("state"))&&request.authorizationRef().wire().equals(bound.get("authorization_ref"))
                &&plan.binding().wire().equals(ref(ContentRef.read(Json.object(bound.get("guard_binding_ref")).get("value"))).wire())
                &&plan.identity().get("task_id").equals(bound.get("task_id"))&&plan.identity().get("request_revision").equals(bound.get("request_revision"))
                &&installed.qualification().modelProfile().equals(Json.object(bound.get("model_profile")).get("value")),"Actual request-scope match missing");
        var count=allowance(Json.object(proposal.get("count")),installed.countEndpoint());var generation=allowance(Json.object(proposal.get("generation")),installed.generationEndpoint());
        require(Math.addExact(count.out(),generation.out())<=maximumOut&&Math.addExact(count.in(),generation.in())<=maximumIn,"Actual paired network reservation exceeds held capacity");
        var price=R8ModelTransport.price(actual(),installed.price(),request,Instant.now());
        var logical=new R8ModelBrokerProvider.LogicalSpec(text(proposal,"invocation_id"),request,price,text(cap,"guard_identity"),count,generation,List.of());
        Set<String> controls=R8ControlInventory.from(grant).definitions().stream().filter(d->Set.of("model_logical_attempts","model_physical_requests","network_request_count","model_input_tokens","model_output_tokens","model_cost","model_wall_time","network_out_bytes","network_in_bytes").contains(d.field())).map(R8ControlInventory.Definition::id).collect(java.util.stream.Collectors.toUnmodifiableSet());g.requireNativeControlIds(controls,plan.requiredControls());
        Selected selected=new Selected(logical,installed,actor,plan.reservationPlan(),capacity);require(logicalPlans.putIfAbsent(plan.ref(),selected)==null&&proposals.putIfAbsent(plan.reservationPlan(),selected)==null,"Actual repeated logical model proposal");return logical;
    }
    private static R8ModelBrokerProvider.NetworkAllowance allowance(Map<String,Object> actual,ContentRef endpoint){
        require(ref(actual,"endpoint_ref").equals(ref(endpoint)),"Actual dispatch endpoint differs from approved source");return new R8ModelBrokerProvider.NetworkAllowance(text(actual,"dispatch_id"),R8Budget.unsigned(actual.get("out")),R8Budget.unsigned(actual.get("in")),Math.toIntExact(R8Budget.unsigned(actual.get("body_cap"))),endpoint);
    }
    @Override public synchronized void checkPreflight(R8EffectBroker.Plan plan,R8ModelBrokerProvider.LogicalSpec spec,long deadline){
        current(plan,grant,deadline);Selected selected=Objects.requireNonNull(logicalPlans.get(plan.ref()));require(selected.spec()==spec&&network!=null,"Actual installed measured model egress controller unavailable");
        selected.installed().credential().requireCurrent();network.preflight(spec,selected.actor(),deadline);
    }
    @Override public synchronized R8ModelBrokerProvider.DispatchSpec resolveDispatch(R8EffectBroker.Plan plan,R8Policy.Grant actual,long deadline){
        current(plan,actual,deadline);require(network!=null,"Actual installed measured model egress unavailable");var g=guard();var proposal=g.readNativeAdmissionContent(plan.reservationPlan());
        require("AIC.ModelDispatchProposal/1".equals(proposal.get("schema"))&&plan.identity().equals(proposal.get("identity"))&&plan.binding().wire().equals(proposal.get("binding_ref"))&&plan.operationId().equals(proposal.get("dispatch_id")),"Actual physical model dispatch proposal differs");
        Selected selected=Objects.requireNonNull(proposals.get(ref(proposal,"logical_proposal_ref")));var logical=selected.spec();
        var lease=g.readNativeAdmissionMetadata(ref(proposal,"parent_lease_ref"),PROTOCOL(),"EffectLease");
        require(logical.request().identity().get("operation_id").equals(lease.get("operation_id"))&&plan.actorId().equals(lease.get("actor_id"))&&plan.binding().wire().equals(lease.get("binding_ref"))&&"ACTIVE".equals(lease.get("state")),"Actual logical parent lease differs");
        var purpose=R8ModelTransport.Purpose.valueOf(text(proposal,"purpose"));var allowed=purpose==R8ModelTransport.Purpose.COUNT_INPUT_TOKENS?logical.count():logical.generation();
        require(allowed.dispatchId().equals(plan.operationId())&&plan.targetOrService().equals(ref(allowed.endpointRef()))&&plan.payload().equals(ref(logical.request().bodyRef(purpose))),"Physical request bytes or endpoint differ from approved counted attempt");
        var session=network.dispatch(plan,logical,purpose,selected.actor(),deadline);g.verifyControllerNativeProof(ref(session.scope().controlProof()));
        return new R8ModelBrokerProvider.DispatchSpec(text(lease,"lease_id"),purpose,allowed.dispatchId(),session,List.of());
    }
    @Override public synchronized R8ModelBrokerProvider.StartedDispatch startMeasured(R8EffectBroker.Lease lease,R8ModelBrokerProvider.LogicalSpec logical,R8ModelBrokerProvider.DispatchSpec dispatch,long deadline){
        current(lease.plan,grant,deadline);Selected selected=logicalPlans.values().stream().filter(s->s.spec()==logical).findFirst().orElseThrow(()->blocked("Actual admitted model attempt unavailable"));
        require(network!=null,"Actual measured model actor unavailable");return network.start(lease,logical,dispatch,selected.installed().credential(),deadline);
    }
    @Override public ContentRef retainRaw(String id,byte[] bytes){return content(guard().retainModelBytes("model-wire-response","application/json",bytes));}
    @Override public ContentRef retainAdapterContent(String id,byte[] bytes){return content(guard().retainModelBytes("model-adapter-content","text/plain; charset=utf-8",bytes));}
    @Override public synchronized Ref retainActualObservation(R8EffectBroker.Observation observation,Map<String,Object> terminal){
        Ref result=guard().retainMetadata("actual-model-terminal",Json.obj("schema","AIC.GuardModelTerminal/1","observation_id",observation.observationId(),"run_id",observation.runId(),"operation_id",observation.operationId(),"actor_id",observation.actorId(),"lease_id",observation.leaseId(),"action_id",observation.actionId(),"guard_identity",observation.guardIdentity(),"effect",observation.effect().name(),"actual_counters",observation.actualCounters(),"terminal",terminal));
        require(observations.putIfAbsent(result,observation)==null,"Repeated actual model observation");return result;
    }
    @Override public synchronized void verifyActualObservation(Ref ref,R8EffectBroker.Observation observation){guard().verifyControllerNativeProof(ref);require(observation.equals(observations.get(ref)),"Actual model observation differs");}
    @Override public BigDecimal settledCharge(R8EffectBroker.Lease lease,Ref settlementRef,R8ModelTransport.DispatchResult transport,R8ModelTransport.Price price){return null; /* Actual provider billing remains independently unsettled. The proved ceiling is held by the broker. */}
    @Override public synchronized void verifySettlementRef(R8EffectBroker.Lease lease,Ref settlementRef){guard().verifyControllerNativeProof(settlementRef);var actual=observations.get(settlementRef);require(actual!=null&&lease.id.equals(actual.leaseId())&&lease.plan.ref().artifactId().equals(actual.actionId()),"Actual model settlement occurrence differs");}
    @Override public void closeAdmissions(String reason){closed=true;if(network!=null)network.stop(reason);}
}
