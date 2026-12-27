package aic;

import aic.R8EvidenceStore.ContentRef;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/** D03 trusted prompt composition from the admitted source and complete scoped meaning. */
final class R8ModelPreparation {
    private static final String MODEL="DP03_FinalModelContracts.schema.json";
    private static final String TEMPLATE_VERSION="AIC.ScopedPrompt.1";
    private static final String TEMPLATE="AICompiler authoring. Follow the delivered exact response contract and selected source meaning. Return precisely one JSON response. Respect the admitted operation, scope, representation and original base. Never claim authority or independent requirement verification.";
    record Prepared(ContentRef modelRequest,ContentRef template,ContentRef prompt,ContentRef prepared,
                    ContentRef projection,R8SemanticDemand.Published demand,R8PromptCatalog.Catalog catalog,
                    R8ScopedMeaning.Published meaning,R8PromptCatalog.Projected projected){}
    private final R8EvidenceStore store;
    private final R8StageJournal journal;
    R8ModelPreparation(R8EvidenceStore store,R8StageJournal journal){this.store=Objects.requireNonNull(store);this.journal=Objects.requireNonNull(journal);}

    Prepared prepare(R8StageJournal.Operation occurrence,R8RequestScope.Matched matched,R8SemanticDemand.Attempt attempt,
                     R8RequestIntake.Acquired acquired,R8IntentPlanner.Plan actualPlan,ContentRef untrustedCandidate,
                     ContentRef repairPlan,R8RequestOracle.Report oracle,R8Budget budget,ContentRef sourceResponse,
                     ContentRef sourceProvenance,String prefix){
        return prepare(occurrence,matched,attempt,acquired,actualPlan,untrustedCandidate,repairPlan,oracle,budget,sourceResponse,sourceProvenance,null,null,prefix);
    }
    Prepared prepare(R8StageJournal.Operation occurrence,R8RequestScope.Matched matched,R8SemanticDemand.Attempt attempt,
                     R8RequestIntake.Acquired acquired,R8IntentPlanner.Plan actualPlan,ContentRef untrustedCandidate,
                     ContentRef repairPlan,R8RequestOracle.Report oracle,R8Budget budget,ContentRef sourceResponse,
                     ContentRef sourceProvenance,R8ModelRepresentation.FullSymbolPermission fullSymbol,R8ModelTransport.SecretAccess secretAccess,String prefix){
        if(occurrence.stage()!=R8Product.Stage.MODEL_PREPARE||journal.view(occurrence).status()!=R8StageJournal.Status.RUNNING)
            throw invalid("Actual running MODEL_PREPARE occurrence required");
        matched.requireCurrent(store);same(store.identity(),attempt.run());same(occurrence.attemptId(),attempt.attemptId());same(matched.operationId(),attempt.operationId());
        Map<String,Object> adapter=store.readJson(matched.modelScope().adapter());
        boolean remote="REAL_REMOTE".equals(adapter.get("origin_kind"));
        if(remote&&secretAccess==null)throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual approved credential access unavailable for protected prompt preparation");
        java.util.function.Consumer<byte[]> secretScan=remote?bytes->R8ModelTransport.verifySecretFree(secretAccess,bytes):bytes->{};
        boolean intake=attempt.phase()==R8SemanticDemand.Phase.INTAKE;
        same(intake?R8RequestScope.Phase.RAW_INTAKE:R8RequestScope.Phase.CONFIRMED_OPERATION,matched.phase());
        if(!intake&&actualPlan==null)throw invalid("Actual independently admitted IntentPlan is required");
        R8Policy.Grant grant=matched.grant();R8Budget.Profile profile=grant.profile();
        if(budget.profile()!=profile)throw invalid("Actual model resource profile differs");
        long cap=profile.cap("per_file_bytes");int depth=Math.toIntExact(profile.cap("parse_depth"));
        Map<String,Object> scope=store.readJson(matched.recordRef());
        Map<String,Object> targetKnown=Json.object(scope.get("target_profile"));
        Map<String,Object> targetProfile="KNOWN".equals(targetKnown.get("state"))?Json.object(targetKnown.get("value")):null;
        R8Product.Target target=targetProfile==null?null:R8Product.Target.from(Json.text(targetProfile.get("id")));
        same(grant.target(),target);
        ContentRef formatRef=matched.profiles().format();
        // With unresolved raw intake, the canonical card is solely a presentation of the complete registries.
        R8Product.Format presentation=formatRef==null?R8Product.Format.CANONICAL:
                R8Product.Format.from(Json.text(store.readJson(formatRef).get("id")));
        R8PromptCatalog.Catalog catalog=R8PromptCatalog.retain(store,prefix,presentation,target,targetProfile,cap,store::checkpointGuarded);
        R8SemanticDemand resolver=new R8SemanticDemand(store);
        R8SemanticDemand.Demand actual=resolver.derive(matched,attempt,catalog.indexRef(),untrustedCandidate,repairPlan,budget,actualPlan);
        R8SemanticDemand.Published demand=resolver.persist(actual,prefix+"-demand");
        List<ContentRef> profiles=matched.profiles().admitted();
        bind(occurrence,R8StageJournal.Role.FORMAT_CARD,"PROMPT_CAPABILITY_INDEX",catalog.indexRef(),
                refs(catalog.fullCardRef(),catalog.schemaRef(),catalog.opcodeRef(),catalog.typeRef()),profiles);
        int ordinal=0;for(ContentRef fact:demand.branchFacts())bind(occurrence,R8StageJournal.Role.FORMAT_CARD,"SEMANTIC_BRANCH_FACT/"+ordinal++,fact,
                refs(matched.recordRef(),matched.rawRef(),matched.planRef(),catalog.indexRef()),profiles);
        List<ContentRef> rootParents=new ArrayList<>(refs(matched.recordRef(),matched.rawRef(),matched.planRef(),catalog.indexRef(),actual.base(),actual.edit(),actual.repair()));
        rootParents.addAll(demand.branchFacts());
        bind(occurrence,R8StageJournal.Role.FORMAT_CARD,"SEMANTIC_ROOT_PROOF",demand.rootProof(),rootParents,profiles);
        if(actual.status()!=R8SemanticDemand.Status.READY)throw new AicException(actual.status()==R8SemanticDemand.Status.REJECTED?"E_SCHEMA":"E_REQUIRED_UNRESOLVED",
                "Actual semantic scope is not ready: "+String.join("; ",actual.diagnostics()));
        R8ScopedMeaning.Published meaning=R8ScopedMeaning.retain(store,prefix,demand,catalog,cap,store::checkpointGuarded);
        bind(occurrence,R8StageJournal.Role.FORMAT_CARD,"SEMANTIC_CLOSURE_PROOF",meaning.closureProof(),refs(demand.rootProof(),catalog.indexRef()),profiles);
        bind(occurrence,R8StageJournal.Role.FORMAT_CARD,"SCOPED_MEANING_RENDER",meaning.renderRef(),refs(demand.rootProof(),meaning.closureProof(),meaning.renderBytesRef(),catalog.indexRef()),profiles);
        R8ModelRepresentation.Selection representations=R8ModelRepresentation.select(store,matched,attempt,repairPlan,fullSymbol);
        R8PromptCatalog.Projected projected=R8PromptCatalog.project(store,prefix,matched,acquired,actual,catalog,meaning,oracle,actualPlan,representations,secretScan,store::checkpointGuarded);
        return publish(occurrence,matched,attempt,sourceResponse,sourceProvenance,prefix,cap,depth,profiles,demand,catalog,meaning,projected,secretScan);
    }
    private Prepared publish(R8StageJournal.Operation op,R8RequestScope.Matched matched,R8SemanticDemand.Attempt attempt,
            ContentRef sourceResponse,ContentRef sourceProvenance,String prefix,long cap,int depth,List<ContentRef> profiles,
            R8SemanticDemand.Published demand,R8PromptCatalog.Catalog catalog,R8ScopedMeaning.Published meaning,R8PromptCatalog.Projected projected,java.util.function.Consumer<byte[]> secretScan){
        Map<String,Object> scope=store.readJson(matched.recordRef());R8SemanticDemand.Demand actual=demand.demand();
        Map<String,Object> model=identity(matched,sourceResponse,sourceProvenance);
        String extraction=attempt.phase()==R8SemanticDemand.Phase.INTAKE?"INTAKE_CANDIDATE/2":"MODEL_RESPONSE/1";
        Map<String,Object> modelProfile=Json.object(Json.object(scope.get("model_profile")).get("value"));
        Map<String,Object> request=Json.obj("schema","AIC.ModelRequest/2","identity",attempt.wire(),"model",model,
                "request_envelope_ref",wire(matched.requestRef()),"original_request_ref",matched.rawRef().wire(),
                "context_ref",wire(matched.contextRef()),"intent_plan_ref",wire(matched.planRef()),
                "capability_list_ref",catalog.indexRef().wire(),"schema_card_ref",catalog.schemaRef().wire(),"meaning_card_ref",catalog.fullCardRef().wire(),
                "base_symbol_ref",actual.base().wire(),"edit_contract_ref",actual.edit().wire(),"repair_cause_ref",actual.repair().wire(),
                "oracle_requirement_ref",projected.oracleScopeRef().wire(),"authorization_ref",matched.authorizationRef().wire(),
                "resource_profile_ref",matched.profiles().resource().wire(),"format_profile",projected.formatProfile(),"semantic_profile",projected.semanticProfile(),
                "target_profile",projected.targetProfile(),"extraction_rule",extraction,"model_profile",modelProfile,"scope_binding_ref",matched.recordRef().wire());
        ContentRef modelRequest=store.putJson(prefix+"-model-request",MODEL,"ModelRequest",request);
        bind(op,R8StageJournal.Role.PROMPT,"MODEL_REQUEST",modelRequest,refs(matched.recordRef(),matched.rawRef(),matched.contextRef(),matched.requestRef(),
                matched.planRef(),catalog.indexRef(),catalog.fullCardRef(),meaning.renderRef(),actual.base(),actual.edit(),actual.repair(),projected.oracleScopeRef()),profiles);
        ContentRef projection=R8PromptCatalog.retainProjection(store,prefix,projected,modelRequest,matched,catalog,meaning);
        bind(op,R8StageJournal.Role.FORMAT_CARD,"PROMPT_PROJECTION",projection,refs(modelRequest,catalog.indexRef(),meaning.renderRef(),projected.requestContentRef()),profiles);
        ContentRef template=store.putBytes(prefix+"-template","text/plain; charset=utf-8",TEMPLATE.getBytes(StandardCharsets.UTF_8));
        bind(op,R8StageJournal.Role.PROMPT,"MODEL_TEMPLATE",template,List.of(projection),profiles);
        Map<String,Object> promptWire=Json.obj("messages",List.of(Json.obj("role","system","content",TEMPLATE),Json.obj("role","user","content",projected.text())));
        byte[] exact=Json.canonicalBytes(promptWire,cap,depth,store::checkpointGuarded);
        secretScan.accept(exact);
        ContentRef prompt=store.putBytes(prefix+"-prompt-bytes","application/json",exact);
        bind(op,R8StageJournal.Role.PROMPT,"PROMPT_BYTES",prompt,List.of(modelRequest,projection,template,meaning.renderBytesRef(),projected.requestContentRef()),profiles);
        Map<String,Object> prepared=Json.obj("schema","AIC.PreparedPrompt/3","identity",attempt.wire(),"model",model,
                "request_ref",modelRequest.wire(),"template_ref",template.wire(),"prompt_ref",prompt.wire(),"request_content_ref",projected.requestContentRef().wire(),
                "schema_card_ref",catalog.schemaRef().wire(),"meaning_card_ref",catalog.fullCardRef().wire(),"capability_list_ref",catalog.indexRef().wire(),
                "redaction_policy_ref",projected.disclosurePolicyRef().wire(),"template_version",TEMPLATE_VERSION,"extraction_rule",extraction,
                "declared_input_tokens",R8StageJournal.unknown("Actual provider count not yet observed"),"created_at",R8StageJournal.known(Instant.now().toString()),
                "prompt_projection_ref",projection.wire(),"scope_binding_ref",matched.recordRef().wire(),"scoped_meaning_render_ref",meaning.renderRef().wire());
        ContentRef preparedRef=store.putJson(prefix+"-prepared",MODEL,"PreparedPrompt",prepared);
        bind(op,R8StageJournal.Role.PROMPT,"PREPARED_PROMPT",preparedRef,refs(modelRequest,template,prompt,projection,meaning.renderRef(),matched.recordRef()),profiles);
        matched.requireCurrent(store);return new Prepared(modelRequest,template,prompt,preparedRef,projection,demand,catalog,meaning,projected);
    }
    private Map<String,Object> identity(R8RequestScope.Matched matched,ContentRef response,ContentRef provenance){
        R8RequestScope.ModelScope selected=matched.modelScope();Map<String,Object> adapter=store.readJson(selected.adapter());
        R8Schema.ofAsset(MODEL).validate("AdapterDescriptor",adapter);
        String origin=Json.text(adapter.get("origin_kind"));ContentRef settings=selected.settings();
        Object modelId=R8StageJournal.unknown("Actual local or saved model identity unavailable in configuration"),revision=R8StageJournal.unknown("Actual immutable model revision unavailable");
        if("REAL_REMOTE".equals(origin)){
            if(response!=null&&response.present()||provenance!=null&&provenance.present())throw invalid("Remote invocation cannot use saved response provenance");
            Map<String,Object> actual=store.readJson(settings);R8Schema.ofAsset(MODEL).validate("ProviderSettings",actual);
            modelId=R8StageJournal.known(Json.text(actual.get("model_id")));revision=actual.get("model_revision");
        }else if("REPLAY".equals(origin)||"FIXTURE".equals(origin)){
            store.verifyPresent(response);store.verifyPresent(provenance);
        }else if(!"REAL_LOCAL".equals(origin))throw invalid("Unregistered model origin");
        Map<String,Object> result=Json.obj("origin_kind",origin,"adapter_id",adapter.get("adapter_id"),"adapter_version",adapter.get("adapter_version"),
                "provider_id",adapter.get("provider_id"),"model_id",modelId,"model_revision",revision,"configuration_ref",wire(settings),
                "source_response_ref",wire(response),"source_provenance_ref",wire(provenance));
        R8Schema.ofAsset(MODEL).validate("ModelIdentity",result);return result;
    }
    private static Map<String,Object> wire(ContentRef ref){return (ref==null?ContentRef.notCreated("Not applicable to the actual model phase"):ref).wire();}
    private static AicException invalid(String detail){return new AicException("E_ARTIFACT_CONFLICT",detail);}
    private static void same(Object expected,Object actual){if(!Objects.equals(expected,actual))throw invalid("Admitted model occurrence identity differs");}
    private static List<ContentRef> refs(ContentRef... values){LinkedHashSet<ContentRef> result=new LinkedHashSet<>();for(ContentRef ref:values)if(ref!=null&&ref.present())result.add(ref);return List.copyOf(result);}
    private void bind(R8StageJournal.Operation op,R8StageJournal.Role role,String slot,ContentRef content,List<ContentRef> parents,List<ContentRef> profiles){journal.bind(op,role,slot,content,parents,profiles);}
}
