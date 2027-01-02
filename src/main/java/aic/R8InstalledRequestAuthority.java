package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8EvidenceStore.RunIdentity;
import aic.R8GuardChannel.Ref;
import aic.R8RequestOracle.*;
import aic.R8StageJournal.Operation;
import java.nio.file.Path;
import java.time.Instant;
import java.util.*;

/** Installed D02 source custody, request confirmation and typed/oracle admission.
 * External declarations are retained intact. Guarded copies and derived documents
 * have their own content refs; the original projection is used for scope approval. */
final class R8InstalledRequestAuthority implements R8RequestIntake.SourceAuthority,
        R8RequestIntake.ConfirmationAuthority,R8IntentPlanner.ScopeAuthority,
        R8RequestOracle.TypedInputResolver,R8RequestOracle.IndependentSourceResolver {
    private static final String MANIFEST="installed-request-approvals";
    private static final String D02=R8RequestIntake.SCHEMA;
    private static final String D16="DP16_VerdictContract.candidate.schema.json";
    private static final Set<String> NORMALIZED=Set.of("AIC.Request/2","AIC.RequestContext/2","AIC.ClauseMap/2",
            "AIC.ConfirmedMeaningPair/1","AIC.InputBank/2","AIC.InputPartition/2","AIC.OracleExpectation/2","AIC.OracleOrigin/1",
            "AIC.OracleSet/2","AIC.SymbolReferencePlan/2","AIC.SourceAcquisition/1","AIC.EditContract/2");
    private record Approval(R8Policy.ApprovalKey key,String role,ContentRef ref,String sourceIdentity){}
    private record Domain(ContentRef ref,Map<String,R8TypedCore.Type> types,Map<String,R8TypedCore.Signature> signatures,
                          Map<String,R8TypedCore.Signature> entries){}
    private record OracleAdmission(String originKind,String actor,Map<String,Object> author,ContentRef raw,ContentRef expected,
            ContentRef partition,ContentRef validity,List<ContentRef> sources,List<ContentRef> evidence,Set<String> exclusions,
            List<String> conditions,String precision,Map<String,Object> comparison,ContentRef originalOrigin){}
    private final R8EvidenceStore store;private final R8StageJournal journal;private final R8GuardWorker.Session worker;
    private final R8Policy.Grant grant;private final ContentRef authorization,providerProfile;
    private final Map<String,ContentRef> inputs,proofs;private final Map<String,Approval> approvals=new LinkedHashMap<>();
    private final Map<ContentRef,ContentRef> originalByActual=new LinkedHashMap<>(),normalizedByInput=new LinkedHashMap<>(),inputByNormalized=new LinkedHashMap<>();
    private final Map<ContentRef,ContentRef> projectionProofs=new LinkedHashMap<>();
    private final Map<ContentRef,Domain> domains=new HashMap<>();private final List<ContentRef> providerSources=new ArrayList<>();
    private final Map<String,OracleAdmission> oracleAdmissions=new LinkedHashMap<>();
    private final Map<ContentRef,ContentRef> advancedAcquisitions=new HashMap<>();private final Set<ContentRef> visiting=new HashSet<>();
    private final String requester;private final ContentRef owner;private int next;

    static List<Map<String,Object>> publish(R8LocalApprovalLedger ledger,byte[] authorization,R8HostProviders.ProviderEvidence retained){
        List<Map<String,Object>> sources=new ArrayList<>(),rows=new ArrayList<>();
        for(var entry:ledger.requestApprovals(authorization)){
            var approval=entry.approval().evidence();Map<String,Object> occurrence=retained.approval("installed-request-approval-"+rows.size(),approval.bytes());
            sources.add(occurrence);var key=entry.key();
            rows.add(Json.obj("record_id",key.recordId(),"sha256",key.digest(),"authority",key.authority(),"approval_purpose",key.purpose(),
                    "scope_role",entry.role(),"source_identity",approval.sourceIdentity(),"approval_ref",occurrence));
        }
        sources.add(retained.metadata(MANIFEST,Json.obj("kind","ACTUAL_INSTALLED_REQUEST_APPROVALS","authorization_sha256",Archive.sha256(authorization),"approvals",rows)));
        return List.copyOf(sources);
    }

    R8InstalledRequestAuthority(R8EvidenceStore store,R8StageJournal journal,R8GuardWorker.Session worker,R8Policy.Grant grant,
            ContentRef authorization,ContentRef providerProfile,Map<String,ContentRef> inputs,Map<String,ContentRef> acquisitionProofs){
        this.store=Objects.requireNonNull(store);this.journal=Objects.requireNonNull(journal);this.worker=Objects.requireNonNull(worker);
        this.grant=Objects.requireNonNull(grant);this.authorization=Objects.requireNonNull(authorization);this.providerProfile=Objects.requireNonNull(providerProfile);
        this.inputs=Map.copyOf(inputs);this.proofs=Map.copyOf(acquisitionProofs);
        grant.require(R8Policy.Action.READ_INPUT);store.requireGuardProviderProfile(providerProfile);store.verifyPresent(authorization);
        require(grant.operation()==R8Product.Operation.RUN&&store.identity().equals(journal.snapshot().identity())&&grant.authorizationDigest().equals(authorization.sha256()),"E_PERMISSION","Actual installed RUN source scope differs");
        Map<String,Object> provider=store.readJson(providerProfile);Map<String,Ref> sources=new LinkedHashMap<>();
        for(Object value:Json.array(provider.get("source_evidence_refs"))){Ref ref=Ref.read(value);Ref prior=sources.putIfAbsent(ref.artifactId(),ref);require(prior==null||prior.equals(ref),"E_ARTIFACT_CONFLICT","Conflicting provider source identity");}
        Ref manifest=sources.get(MANIFEST);require(manifest!=null,"E_ENFORCEMENT_UNAVAILABLE","Installed independent request approval registry unavailable");
        Map<String,Object> body=store.readJson(register(manifest,true));
        require("ACTUAL_INSTALLED_REQUEST_APPROVALS".equals(body.get("kind"))&&grant.authorizationDigest().equals(body.get("authorization_sha256")),"E_PERMISSION","Installed request registry authorization differs");
        for(Object value:Json.array(body.get("approvals"))){Map<String,Object> row=Json.object(value);String role=text(row,"scope_role");Ref ref=Ref.read(row.get("approval_ref"));
            require(ref.equals(sources.get(ref.artifactId())),"E_PERMISSION","Independent approval bytes are outside protected provider sources");
            ContentRef actual=register(ref,false);var key=new R8Policy.ApprovalKey(text(row,"record_id"),text(row,"sha256"),text(row,"authority"),text(row,"approval_purpose"));
            require(actual.sha256().equals(key.digest()),"E_ARTIFACT_CONFLICT","Independent approval digest differs");
            require(approvals.putIfAbsent(role,new Approval(key,role,actual,text(row,"source_identity")))==null,"E_PERMISSION","Ambiguous installed request scope role");
        }
        Map<String,Object> approval=Json.object(store.readJson(authorization).get("approval_ref"));requester=text(approval,"authority");
        String expected=text(approval,"sha256");owner=approvals.values().stream().filter(a->a.role().startsWith("REQUEST_SCOPE:")&&a.key().digest().equals(expected)&&a.key().authority().equals(requester)&&a.key().recordId().equals(approval.get("record_id"))&&a.key().purpose().equals(approval.get("purpose"))).map(Approval::ref).findFirst()
                .orElseThrow(()->new AicException("E_ENFORCEMENT_UNAVAILABLE","Current request has no installed independent scope approval"));
        for(Ref ref:sources.values())if(ref.artifactId().endsWith("-profile")||ref.artifactId().contains("registry"))providerSources.add(register(ref,true));
    }

    private ContentRef register(Ref ref,boolean metadata){for(ContentRef actual:store.references())if(actual.artifactId().equals(ref.artifactId())){
        require(store.guardRef(actual).equals(ref),"E_ARTIFACT_CONFLICT","Actual request provider source differs");return actual;}return store.registerGuarded(ref,metadata,null);}
    ContentRef ownerApproval(){return owner;}
    @Override public List<ContentRef> admittedSources(){
        LinkedHashSet<ContentRef> all=new LinkedHashSet<>(inputs.values());all.addAll(proofs.values());all.addAll(providerSources);approvals.values().forEach(a->all.add(a.ref()));return List.copyOf(all);
    }
    @Override public List<ContentRef> referenceProjection(ContentRef actual){
        if(!actual.present())return List.of();LinkedHashSet<ContentRef> refs=new LinkedHashSet<>(projectionProofs.values());
        // Includes every actual original occurrence needed to reconstruct the
        // proof mapping separately from its normalized bytes.
        refs.addAll(inputByNormalized.values());refs.remove(actual);return List.copyOf(refs);
    }
    R8Policy.ApprovalResolver approvalResolver(){return (expected,auth,role)->{
        Approval actual=approvals.get(role);require(actual!=null,"E_ENFORCEMENT_UNAVAILABLE","Actual independently installed scope approval unavailable");
        require(expected.equals(actual.key())&&grant.authorizationDigest().equals(Archive.sha256(auth)),"E_PERMISSION","Independent approval key or authorization differs");
        return new R8Policy.ApprovalEvidence(store.readVerified(actual.ref()),grant.authorizationDigest(),role,actual.sourceIdentity());
    };}

    /** Check a supervisor-owned source receipt, not a caller's path or digest claim. */
    ContentRef proof(ContentRef source){
        ContentRef imported=inputByNormalized.getOrDefault(source,source),receipt=proofs.get(imported.artifactId());
        require(receipt!=null&&imported.equals(inputs.get(imported.artifactId())),"E_ENFORCEMENT_UNAVAILABLE","Actual original source acquisition unavailable: "+source.artifactId());
        Map<String,Object> p=store.readJson(receipt);store.verifyPresent(imported);
        require("ACTUAL_GUARDED_SOURCE_ACQUISITION".equals(p.get("kind"))&&"OBSERVED".equals(p.get("state"))
                &&store.identity().wire().equals(p.get("identity"))&&worker.scope().authorization().wire().equals(p.get("authorization_ref"))
                &&worker.scope().workerBinding().wire().equals(p.get("binding_ref"))&&store.guardRef(imported).wire().equals(p.get("source_ref"))
                &&imported.sha256().equals(p.get("sha256"))&&imported.sizeBytes()==R8Budget.unsigned(p.get("size_bytes")),"E_PERMISSION","Registered protected source receipt differs");
        require(!text(p,"file_identity").isBlank()&&!text(p,"root_identity").isBlank(),"E_PERMISSION","Actual source identity unavailable");
        return receipt;
    }

    /** Bind an external descriptor to a current observed input slot. Never
     * accept the descriptor itself as evidence or rewrite its retained bytes. */
    ContentRef declare(ContentRef declared){
        if(!declared.present())return declared;
        ContentRef actual=inputs.get(declared.artifactId());if(actual==null)actual=store.references().stream().filter(r->r.artifactId().equals(declared.artifactId())).findFirst().orElse(null);
        require(actual!=null,"E_ARTIFACT_MISSING","Declared request source unavailable: "+declared.artifactId());
        require(actual.sha256().equals(declared.sha256())&&actual.sizeBytes()==declared.sizeBytes(),"E_ARTIFACT_CONFLICT","Declared request source bytes differ: "+declared.artifactId());
        store.verifyPresent(actual);
        if(proofs.containsKey(actual.artifactId())){
            Map<String,Object> p=store.readJson(proof(actual));Path acquired=Path.of(text(p,"absolute_path"));
            if(!actual.equals(declared)){Path external=R8EvidenceStore.relative(declared.location());
                require(acquired.endsWith(external),"E_PERMISSION","Actual imported source path differs from declared source location");}
        }else require(actual.equals(declared)||actual.equals(authorization)||providerSources.contains(actual),"E_PERMISSION","Nonimported declaration is outside trusted provider sources");
        if(!actual.equals(declared)){ContentRef before=originalByActual.putIfAbsent(actual,declared);require(before==null||before.equals(declared),"E_ARTIFACT_CONFLICT","Conflicting external source descriptor for the same occurrence");}
        return actual;
    }

    private ContentRef normalized(ContentRef supplied){
        ContentRef actual=declare(supplied);if(!actual.present())return actual;
        ContentRef prior=normalizedByInput.get(actual);if(prior!=null)return prior;
        if(!proofs.containsKey(actual.artifactId()))return actual;
        Map<String,Object> body;try{body=store.readJson(actual);}catch(AicException invalid){return actual;}
        if(!NORMALIZED.contains(body.get("schema")))return actual;
        require(visiting.add(actual),"E_INPUT","Circular external request reference");
        try{
            Map<String,Object> mapped=map(rewrite(body,false));
            if(mapped.equals(body))return actual;
            return derived(actual,mapped,"request-normalized");
        }finally{visiting.remove(actual);}
    }
    private Object rewrite(Object value,boolean reverse){
        store.checkpointGuarded();
        if(value instanceof Map<?,?> raw){Map<String,Object> m=map(raw);
            if("PRESENT".equals(m.get("availability"))&&m.containsKey("artifact_id")&&m.containsKey("sha256")&&m.containsKey("location")){
                ContentRef ref=ContentRef.read(m);return (reverse?original(ref):normalized(ref)).wire();
            }
            Map<String,Object> result=new LinkedHashMap<>();m.forEach((key,member)->{
                // Prior fixation receipts belong to a prior or external source;
                // the current reference is generated from actual journal order.
                if(!reverse&&Set.of("fixed_evidence_ref","fixed_before_observation_evidence_ref").contains(key))result.put(key,member);
                else result.put(key,rewrite(member,reverse));});return result;
        }
        if(value instanceof List<?> list)return list.stream().map(v->rewrite(v,reverse)).toList();return value;
    }
    private ContentRef original(ContentRef actual){return originalByActual.getOrDefault(actual,actual);}
    private ContentRef derived(ContentRef source,Map<String,Object> mapped,String kind){
        ContentRef actual=store.putBytes(id(kind),"application/json",Json.canonicalBytes(mapped,grant.profile().cap("per_file_bytes"),Math.toIntExact(grant.profile().cap("parse_depth")),store::checkpointGuarded));
        ContentRef imported=inputByNormalized.getOrDefault(source,source);originalByActual.put(actual,original(source));inputByNormalized.put(actual,imported);normalizedByInput.put(imported,actual);
        recordProjection(actual,source,imported,kind);
        return actual;
    }
    private void recordProjection(ContentRef actual,ContentRef source,ContentRef imported,String kind){
        ContentRef receipt=proof(imported);
        Set<ContentRef> changed=new LinkedHashSet<>(List.of(actual));collectMapped(store.readJson(actual),changed);
        List<Map<String,Object>> mappings=new ArrayList<>();for(ContentRef ref:changed){ContentRef declared=originalByActual.get(ref);if(declared!=null)mappings.add(Json.obj("declared_ref",declared.wire(),"actual_ref",ref.wire()));}
        ContentRef retained=store.putBytes(id("reference-projection"),"application/json",Json.canonicalBytes(Json.obj("kind","ACTUAL_REQUEST_REFERENCE_PROJECTION","identity",store.identity().wire(),
                "projection",kind,"source_ref",source.wire(),"actual_import_ref",imported.wire(),"source_acquisition_ref",receipt.wire(),"normalized_ref",actual.wire(),"mappings",mappings),grant.profile().cap("per_file_bytes"),Math.toIntExact(grant.profile().cap("parse_depth")),store::checkpointGuarded));
        projectionProofs.put(actual,retained);
    }
    private void collectMapped(Object value,Set<ContentRef> changed){
        store.checkpointGuarded();if(value instanceof Map<?,?> raw){Map<String,Object> fields=map(raw);
            if("PRESENT".equals(fields.get("availability"))&&fields.containsKey("artifact_id")&&fields.containsKey("sha256")&&fields.containsKey("location")){ContentRef ref=ContentRef.read(fields);if(originalByActual.containsKey(ref))changed.add(ref);}
            else fields.values().forEach(member->collectMapped(member,changed));
        }else if(value instanceof List<?> list)list.forEach(member->collectMapped(member,changed));
    }

    ContentRef normalizeContext(ContentRef original){ContentRef context=normalized(original);R8RequestIntake.validate("RawContext",store.readJson(context));proof(context);return context;}
    ContentRef normalizeEnvelope(ContentRef original){ContentRef envelope=normalized(original);R8RequestIntake.validate("RequestEnvelope",store.readJson(envelope));proof(envelope);return envelope;}
    @Override public ContentRef prepareRawContext(Operation operation,ContentRef raw,ContentRef context){
        ContentRef bound=normalizeContext(context);Map<String,Object> body=store.readJson(bound);Map<String,Object> verification=map(body.get("verification"));
        Object mode=known(verification.get("mode"));if(mode==null||"COMPILE_ONLY".equals(mode))return bound;
        Map<String,Object> copy=new LinkedHashMap<>(body);copy.put("verification",fixVerification(operation,raw,verification));
        return copy.equals(body)?bound:derived(bound,copy,"fixed-raw-context");
    }
    @Override public R8RequestIntake.SourceObservation observe(RunIdentity identity,ContentRef source,ContentRef identityEvidence){
        require(store.identity().equals(identity)&&proof(source).equals(identityEvidence),"E_PERMISSION","Actual request source occurrence differs");
        return new R8RequestIntake.SourceObservation(source,identityEvidence,R8EvidenceStore.known(requester),Instant.now());
    }
    @Override public ContentRef prepareAdvanced(Operation operation,ContentRef envelope){
        ContentRef normalized=normalizeEnvelope(envelope);Map<String,Object> body=store.readJson(normalized);ContentRef raw=ContentRef.read(body.get("original_request"));ContentRef acquisitionProof=proof(raw);
        Map<String,Object> origin=map(body.get("origin"));ContentRef previous=ContentRef.read(origin.get("acquisition_ref"));proof(previous);
        Map<String,Object> originalReceipt=store.readJson(previous);R8RequestIntake.validate("SourceAcquisition",originalReceipt);
        ContentRef previousSource=ContentRef.read(originalReceipt.get("source_ref"));proof(previousSource);
        require(raw.wire().equals(originalReceipt.get("stored_original_ref"))&&raw.sha256().equals(previousSource.sha256())&&raw.sizeBytes()==previousSource.sizeBytes()
                &&store.identity().taskId().equals(body.get("task_id"))&&Long.toString(store.identity().revision()).equals(body.get("request_revision"))
                &&body.get("task_id").equals(originalReceipt.get("task_id"))&&body.get("request_revision").equals(originalReceipt.get("request_revision"))
                &&origin.get("acquired_at").equals(originalReceipt.get("acquired_at"))&&origin.get("intake_kind").equals(originalReceipt.get("acquisition_kind"))&&origin.get("requester_ref").equals(originalReceipt.get("origin_actor_ref")),"E_INPUT","Prepared source acquisition or request identity differs");
        journal.bind(operation,R8StageJournal.Role.RAW_REQUEST,"STORED_ORIGINAL",raw,List.of(normalized,acquisitionProof,previous),List.of());
        ContentRef event=journal.snapshot().eventRefs().get(journal.snapshot().eventRefs().size()-1);Map<String,Object> e=store.readJson(event);
        String acquired=text(map(e.get("observed_at")),"value");
        ContentRef acquisition=store.putJson(id("advanced-source-acquisition"),D02,"SourceAcquisition",Json.obj("schema","AIC.SourceAcquisition/1","task_id",store.identity().taskId(),"request_revision",Long.toString(store.identity().revision()),"acquisition_kind","ADVANCED_ENVELOPE","source_ref",raw.wire(),"stored_original_ref",raw.wire(),"source_identity_evidence_ref",acquisitionProof.wire(),"acquired_at",acquired,"acquisition_event_seq",e.get("event_seq"),"origin_actor_ref",R8EvidenceStore.known(requester)));
        Map<String,Object> actual=new LinkedHashMap<>(body),actualOrigin=new LinkedHashMap<>(origin);actualOrigin.put("requester_ref",R8EvidenceStore.known(requester));actualOrigin.put("intake_kind","ADVANCED_ENVELOPE");actualOrigin.put("acquired_at",acquired);actualOrigin.put("acquisition_ref",acquisition.wire());actual.put("origin",actualOrigin);
        actual.put("verification",fixVerification(operation,raw,map(actual.get("verification"))));
        ContentRef made=derived(normalized,actual,"advanced-request");advancedAcquisitions.put(made,acquisition);return made;
    }
    @Override public void verifyAdvanced(RunIdentity identity,ContentRef envelope,ContentRef acquisition,ContentRef original){
        require(store.identity().equals(identity)&&acquisition.equals(advancedAcquisitions.get(envelope))&&proof(original).wire().equals(store.readJson(acquisition).get("source_identity_evidence_ref")),"E_PERMISSION","Prepared request not bound to this actual guarded acquisition");proof(envelope);
    }

    R8RequestScope.Profiles profiles(Map<String,Object> context,boolean raw){
        ContentRef[] selected=new ContentRef[6];int i=0;
        for(R8RequestScope.ProfileKind kind:R8RequestScope.ProfileKind.values()){
            String field=kind.name().toLowerCase(Locale.ROOT)+"_profile";Object value=context.get(field);if(raw)value=known(value);
            if(value==null){
                if(raw&&kind==R8RequestScope.ProfileKind.RESOURCE){ContentRef actual=register(worker.scope().resourceProfile(),true);Map<String,Object> body=store.readJson(actual);Map<String,Object> identity=Json.obj("id",body.get("id"),"version",body.get("version"),"sha256",actual.sha256());R8RequestScope.validateProfile(store,identity,kind,actual,grant);selected[i++]=actual;}
                else if(raw&&kind==R8RequestScope.ProfileKind.MODEL&&inputs.containsKey("run-model-profile")){
                    ContentRef actual=inputs.get("run-model-profile");Map<String,Object> body=store.readJson(actual),identity=Json.obj("id",body.get("id"),"version",body.get("version"),"sha256",actual.sha256());
                    require(grant.modelEndpoints().stream().filter(e->e.actions().contains(R8Policy.Action.MODEL_INTAKE)).map(R8Policy.Endpoint::modelProfile).distinct().toList().equals(List.of(identity)),"E_PERMISSION","Actual raw model selection is not uniquely admitted by independent grant");
                    R8RequestScope.validateProfile(store,identity,kind,actual,grant);selected[i++]=actual;
                }else selected[i++]=null;
                continue;
            }
            Map<String,Object> identity=map(value);ContentRef profile=profileByHash(identity);
            R8RequestScope.validateProfile(store,identity,kind,profile,grant);selected[i++]=profile;
        }
        return new R8RequestScope.Profiles(selected[0],selected[1],selected[2],selected[3],selected[4],selected[5]);
    }
    private ContentRef profileByHash(Map<String,Object> identity){
        R8RequestIntake.validate("ProfileRef",identity);String digest=text(identity,"sha256");
        return store.references().stream().filter(ref->ref.sha256()!=null&&digest.equals(ref.sha256())).findFirst()
                .orElseThrow(()->new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual adopted/approved profile unavailable: "+identity.get("id")));
    }
    R8RequestScope.AuthorizationAttempt authorizeRunning(Operation operation,R8RequestScope.Input input,ContentRef admission,ContentRef resource){
        return R8RequestScope.authorizeRunning(store,journal,operation,boundInput(input),grant,approvalResolver(),admission,resource);
    }
    R8RequestScope.Matched match(R8RequestScope.Input input){
        return R8RequestScope.match(store,boundInput(input),grant,approvalResolver());
    }
    private R8RequestScope.Input boundInput(R8RequestScope.Input input){
        var projection=new R8RequestScope.SourceProjection(){
            @Override public ContentRef original(ContentRef actual){return R8InstalledRequestAuthority.this.original(actual);}
            @Override public Map<String,Object> original(Map<String,Object> actual){return map(rewrite(actual,true));}
        };
        return new R8RequestScope.Input(input.phase(),input.raw(),input.acquisition(),input.context(),input.request(),input.plan(),input.authorization(),owner,input.guard(),input.profiles(),input.model(),input.operationId(),input.directEdit(),projection);
    }

    @Override public R8RequestIntake.Confirmation observe(RunIdentity identity,R8RequestIntake.Acquired acquired,ContentRef candidateRef,Map<String,Object> candidate){
        require(store.identity().equals(identity)&&acquired.status()==R8StageJournal.Status.PASS,"E_PERMISSION","Actual acquired request required");
        Object explicit=known(acquired.context().get("explicit_context_ref"));if(explicit==null)return null;
        ContentRef statement=ContentRef.read(explicit);ContentRef sourceProof=proof(statement);Map<String,Object> supplied=store.readJson(statement);
        if(!Set.of("AIC.Request/2","AIC.ClauseMap/2").contains(supplied.get("schema")))return null;
        R8RequestIntake.validate("AIC.Request/2".equals(supplied.get("schema"))?"RequestEnvelope":"ClauseMap",supplied);
        require(acquired.rawRef().wire().equals(supplied.get("original_request"))&&identity.taskId().equals(supplied.get("task_id"))&&Long.toString(identity.revision()).equals(supplied.get("request_revision")),"E_REQUEST_CONFLICT","Explicit confirmation is for another source or revision");
        // The owner-authored statement remains independent of the model. The
        // actual scope approval still must match the confirmed projection.
        List<Map<String,Object>> clauses=new ArrayList<>(rows(supplied.get("clauses")));Set<String> ids=new HashSet<>();clauses.forEach(c->ids.add(text(c,"clause_id")));
        for(Map<String,Object> c:rows(candidate.get("clauses")))if(ids.add(text(c,"clause_id"))){Map<String,Object> copy=new LinkedHashMap<>(c),meaning=new LinkedHashMap<>(map(c.get("meaning")));meaning.put("resolution","UNRESOLVED");copy.put("meaning",meaning);clauses.add(copy);}
        Set<String> resolved=new LinkedHashSet<>(),unresolved=new LinkedHashSet<>(),conflicting=new LinkedHashSet<>();for(Map<String,Object> c:clauses){String clause=text(c,"clause_id");switch(text(map(c.get("meaning")),"resolution")){case "RESOLVED"->resolved.add(clause);case "CONFLICTING"->conflicting.add(clause);default->unresolved.add(clause);}}
        Map<String,Object> fields=new LinkedHashMap<>();Set<String> direct=Set.of("base_symbol","edit_contract","required_effects_ref");
        for(String field:List.of("operation","base_symbol","edit_contract","target_profile","format_profile","semantic_profile","execution_profile","model_profile","resource_profile","required_effects_ref")){
            Object value=supplied.get(field);if(value==null)value=direct.contains(field)?acquired.context().get(field):known(acquired.context().get(field));if(value==null)return null;fields.put(field,value);}
        fields.put("authorization",authorization.wire());Map<String,Object> verification=new LinkedHashMap<>(map(acquired.context().get("verification")));Object mode=known(verification.get("mode"));if(mode==null)return null;verification.put("mode",mode);fields.put("verification",verification);
        Object capabilities=supplied.get("capability_claims");if(capabilities==null){if(!rows(acquired.context().get("explicit_capability_claims")).isEmpty())return null;capabilities=List.of();}fields.put("capability_claims",capabilities);
        return new R8RequestIntake.Confirmation(conflicting.isEmpty()?R8RequestIntake.ConfirmationState.CONFIRMED_WITH_SCOPE:R8RequestIntake.ConfirmationState.CONFLICTING,
                "EXPLICIT_CONTEXT",R8EvidenceStore.known(requester),List.of(statement,sourceProof,acquired.contextRef(),acquired.rawRef()),acquired.acquisitionEvent(),eventTime(acquired.acquisitionEvent()),
                map(supplied.get("subject")),map(supplied.get("goal")),clauses,resolved,unresolved,conflicting,fields,false,List.of());
    }
    private Instant eventTime(ContentRef event){return Instant.parse(text(map(store.readJson(event).get("observed_at")),"value"));}

    @Override public R8IntentPlanner.Emission actualEmission(R8RequestIntake.Fixed request){
        ContentRef profile=profileByHash(map(request.envelope().get("execution_profile")));Map<String,Object> execution=store.readJson(profile);
        Object emit=execution.get("emit_kind");if(emit==null)return null;String selection=Json.text(emit);R8Product.ArtifactKind kind;
        try{kind=R8Product.ArtifactKind.valueOf(selection);}catch(IllegalArgumentException lower){kind=R8Product.ArtifactKind.from(selection);}
        Object link=execution.get("link_requested");if(link!=null&&!(link instanceof Boolean))throw new AicException("E_INPUT","Explicit execution link selection must be boolean");
        return new R8IntentPlanner.Emission(kind,link==null?kind!=R8Product.ArtifactKind.OBJECT:Boolean.TRUE.equals(link),profile);
    }
    @Override public Optional<R8IntentPlanner.IndependentScope> independentScope(R8RequestIntake.Fixed source,R8IntentPlanner.Kind kind,String operationId){return Optional.empty();}
    @Override public R8IntentPlanner.EffectProof actualEffects(R8RequestIntake.Fixed source,String operationId,ContentRef scope){
        proof(scope);Map<String,Object> body=store.readJson(scope);Object raw=body.get("effect_ids");if(raw==null)return null;
        Set<String> ids=new LinkedHashSet<>();for(Object entry:Json.array(raw))require(ids.add(Json.text(entry)),"E_INPUT","Duplicate declared effect identity");
        // The actual grant validates each operation's scope again in IntentPlanner.
        return new R8IntentPlanner.EffectProof(scope,ids,proof(scope));
    }

    Report oracle(R8RequestIntake.Fixed source,R8IntentPlanner.OperationIds ids){
        Set<String> required=new LinkedHashSet<>(),optional=new LinkedHashSet<>();for(Map<String,Object> c:source.clauses())(Boolean.TRUE.equals(c.get("required"))?required:optional).add(text(c,"clause_id"));
        Context context=new Context(source.acquired().rawRef(),required,optional,Set.of(),map(source.envelope().get("semantic_profile")),!source.advanced());
        return R8RequestOracle.validate(store,journal.snapshot(),context,map(source.envelope().get("verification")),this,this);
    }

    private Map<String,Object> fixVerification(Operation operation,ContentRef raw,Map<String,Object> verification){
        Object mv=verification.get("mode");String mode=mv instanceof Map<?,?>?String.valueOf(known(mv)):String.valueOf(mv);
        if(!"VERIFY_WITHIN_SCOPE".equals(mode))return verification;
        ContentRef bank=ContentRef.read(verification.get("input_bank_ref")),reference=ContentRef.read(verification.get("symbol_reference_plan_ref"));
        Object setValue=known(verification.get("oracle_set_ref"));if(!bank.present()||!reference.present()||setValue==null)return verification;
        ContentRef set=ContentRef.read(setValue);Map<String,Object> setBody=store.readJson(set);Map<String,Object> referenceBody=store.readJson(reference);
        Context context=new Context(raw,Set.of(),Set.of(),Set.of(),map(referenceBody.get("semantic_profile")),false);
        LinkedHashSet<ContentRef> parents=new LinkedHashSet<>(List.of(reference,proof(bank),proof(reference),proof(set)));LinkedHashSet<ContentRef> policies=new LinkedHashSet<>(List.of(profileByHash(map(referenceBody.get("comparison_policy")))));
        List<Map<String,Object>> rows=rows(setBody.get("oracles"));
        for(Map<String,Object> row:rows){
            ContentRef expected=ContentRef.read(row.get("expected")),partition=ContentRef.read(row.get("input_partition")),origin=ContentRef.read(row.get("origin_record_ref"));Map<String,Object> o=store.readJson(origin);
            parents.addAll(List.of(expected,partition,origin,ContentRef.read(o.get("validity_scope_ref"))));
            for(String key:List.of("actual_source_refs","independence_evidence_refs"))for(Object item:Json.array(o.get(key)))parents.add(ContentRef.read(item));
            policies.add(profileByHash(map(row.get("comparison_policy"))));
            OracleAdmission admission=independentOrigin(raw,row,origin,o);
            if(admission!=null){require(oracleAdmissions.putIfAbsent(text(row,"oracle_id"),admission)==null,"E_INPUT","Duplicate actual oracle admission");parents.addAll(admission.evidence());}
        }
        R8RequestOracle.Fixation fixed=R8RequestOracle.fixInputAndExpectations(store,journal,operation,context,bank,List.copyOf(parents),List.copyOf(policies));
        List<Map<String,Object>> current=new ArrayList<>();
        for(Map<String,Object> row:rows){ContentRef old=ContentRef.read(row.get("origin_record_ref"));Map<String,Object> origin=store.readJson(old);Map<String,Object> actual=new LinkedHashMap<>(origin);
            OracleAdmission admitted=oracleAdmissions.get(text(row,"oracle_id"));ContentRef candidateOrigin;
            if(admitted!=null){
                OriginClaim claim=new OriginClaim(text(row,"oracle_id"),admitted.originKind(),admitted.author(),raw,admitted.sources(),admitted.evidence(),
                        admitted.exclusions().stream().sorted().toList(),admitted.expected(),admitted.partition(),admitted.validity(),fixed.receipt());
                Map<String,Object> policy=map(row.get("comparison_policy"));
                candidateOrigin=R8RequestOracle.putOrigin(store,journal.snapshot(),context,id("current-oracle-origin"),text(origin,"origin_id"),claim,policy,profileByHash(policy),bank,this);
                originalByActual.put(candidateOrigin,original(old));inputByNormalized.put(candidateOrigin,inputByNormalized.getOrDefault(old,old));recordProjection(candidateOrigin,old,inputByNormalized.get(candidateOrigin),"current-oracle-origin");
            }else{
                actual.put("fixed_at",fixed.observedAt().toString());actual.put("independence_event_seq",Long.toString(fixed.eventSequence()));actual.put("fixed_before_observation_evidence_ref",fixed.receipt().wire());actual.put("independence_state","UNKNOWN");
                candidateOrigin=derived(old,actual,"current-oracle-origin");
            }
            Map<String,Object> o=new LinkedHashMap<>(row);o.put("origin_record_ref",candidateOrigin.wire());current.add(o);
        }
        ContentRef fixedSet=R8RequestOracle.putOracleSet(store,journal,operation,context,id("current-oracle-set"),bank,fixed.receipt(),current,List.copyOf(policies));
        originalByActual.put(fixedSet,original(set));inputByNormalized.put(fixedSet,inputByNormalized.getOrDefault(set,set));recordProjection(fixedSet,set,inputByNormalized.get(fixedSet),"current-oracle-set");
        Map<String,Object> result=new LinkedHashMap<>(verification);result.put("oracle_set_ref",R8EvidenceStore.known(fixedSet.wire()));return result;
    }

    /** The installed owner ledger independently adopts the immutable origin
     * document by its exact original hash. This proof is separate from the
     * request-scope approval and cannot be created by a model response. */
    private OracleAdmission independentOrigin(ContentRef raw,Map<String,Object> row,ContentRef originRef,Map<String,Object> origin){
        ContentRef imported=inputByNormalized.getOrDefault(originRef,originRef);proof(originRef);
        Approval approval=approvals.get("ORACLE_SOURCE:"+imported.sha256());if(approval==null)return null;
        require(approval.key().digest().equals(imported.sha256())&&Arrays.equals(store.readVerified(imported),store.readVerified(approval.ref())),"E_PERMISSION","Independent oracle approval does not bind exact original author document");
        Object claimed=known(origin.get("source_author"));require(claimed!=null&&approval.key().authority().equals(claimed),"E_PERMISSION","Actual independent oracle author differs from declared source author");
        require(raw.wire().equals(origin.get("source_request_ref"))&&row.get("oracle_id").equals(origin.get("oracle_id"))&&row.get("expected").equals(origin.get("expected_ref"))&&row.get("input_partition").equals(origin.get("input_partition_ref"))&&row.get("comparison_policy").equals(origin.get("comparison_policy")),"E_INPUT","Independent approved oracle source changed request, expectation, partition or policy");
        List<ContentRef> sources=Json.array(origin.get("actual_source_refs")).stream().map(ContentRef::read).toList();
        List<String> exclusions=Json.array(origin.get("independent_of_ids")).stream().map(Json::text).toList();
        require(!sources.isEmpty()&&new HashSet<>(exclusions).size()==exclusions.size()&&!exclusions.isEmpty()&&new HashSet<>(exclusions).equals(new HashSet<>(Json.array(row.get("independent_of")).stream().map(Json::text).toList())),"E_INPUT","Actual independent source or producer exclusion population differs");
        require(sources.contains(ContentRef.read(row.get("source_ref"))),"E_INPUT","Independent oracle source is not in adopted source population");
        LinkedHashSet<ContentRef> evidence=new LinkedHashSet<>(List.of(approval.ref(),proof(originRef)));
        for(Object item:Json.array(origin.get("independence_evidence_refs"))){ContentRef ref=ContentRef.read(item);proof(ref);evidence.add(ref);evidence.add(proof(ref));}
        for(ContentRef source:sources)evidence.add(proof(source));
        ContentRef expected=ContentRef.read(origin.get("expected_ref")),partition=ContentRef.read(origin.get("input_partition_ref")),validity=ContentRef.read(origin.get("validity_scope_ref"));
        for(ContentRef ref:List.of(expected,partition,validity))evidence.add(proof(ref));
        return new OracleAdmission(text(origin,"origin_kind"),approval.key().authority(),R8EvidenceStore.known(approval.key().authority()),raw,expected,partition,validity,
                sources,List.copyOf(evidence),Set.copyOf(exclusions),Json.array(row.get("validity_conditions")).stream().map(Json::text).toList(),text(row,"precision_scope"),map(row.get("comparison_policy")),originRef);
    }

    private Domain domain(ContentRef ref){return domains.computeIfAbsent(ref,key->{
        proof(key);byte[] bytes=store.readVerified(key);var limits=R8SymbolCodec.Limits.from(grant.profile());
        Map<String,Object> declared=null;try{declared=map(Json.parse(bytes));}catch(AicException invalid){/* compact/other exact typed representation follows */}
        if(declared!=null&&declared.get("types") instanceof List<?> supplied){
            require(supplied.size()<=limits.types(),"E_LIMIT","Independent typed domain exceeds the declared type budget");List<R8SymbolCodec.RecordValue> definitions=new ArrayList<>();
            for(Object syntax:supplied){store.checkpointGuarded();definitions.add(decodeDefinition("TypeDecl",syntax));}
            var types=R8CoreTypes.build(definitions,store::checkpointGuarded);Map<String,R8TypedCore.Signature> signatures=new LinkedHashMap<>();
            if(declared.get("signatures") instanceof List<?> population){require(population.size()<=limits.functions(),"E_LIMIT","Independent signature population exceeds budget");for(Object syntax:population){var signature=R8TypedCore.signature(decodeDefinition("Signature",syntax),types,grant.target(),false);require(signatures.putIfAbsent(signature.id(),signature)==null,"E_TYPE","Duplicate independently supplied signature ID");}}
            return new Domain(key,types,Map.copyOf(signatures),Map.of());
        }
        var node=R8SymbolJson.parse(bytes,limits.perFileBytes(),limits.parseDepth(),store::checkpointGuarded);
        R8TypedCore.Graph graph;
        try{graph=R8TypedCore.build(R8SymbolCodec.decode(node,R8Product.Format.CANONICAL,R8Product.SEMANTIC_VERSION,limits,store::checkpointGuarded),grant.target(),store::checkpointGuarded);}
        catch(R8SymbolJson.Fault canonical){graph=R8TypedCore.build(R8SymbolCodec.decode(node,R8Product.Format.COMPACT,R8Product.SEMANTIC_VERSION,limits,store::checkpointGuarded),grant.target(),store::checkpointGuarded);}
        Map<String,R8TypedCore.Signature> entries=new LinkedHashMap<>();graph.functions().forEach((id,function)->entries.put(id,function.signature()));return new Domain(key,graph.types(),graph.signatures(),Map.copyOf(entries));
    });}
    private R8SymbolCodec.RecordValue decodeDefinition(String definition,Object canonical){
        var limits=R8SymbolCodec.Limits.from(grant.profile());byte[] bytes=Json.canonicalBytes(canonical,limits.perFileBytes(),limits.parseDepth(),store::checkpointGuarded);
        return R8TypedCore.record(R8SymbolCodec.decodeCanonicalDefinition(definition,R8SymbolJson.parse(bytes,limits.perFileBytes(),limits.parseDepth(),store::checkpointGuarded),R8Product.SEMANTIC_VERSION,limits,store::checkpointGuarded));
    }
    @Override public Check inputDomain(ContentRef ref,Context context){try{domain(ref);return ready("Independently supplied exact typed input domain",ref,proof(ref));}catch(R8SymbolJson.Fault e){return unknown("Actual input type domain does not use a recognized typed representation");}catch(R8TypedCore.Fault e){throw new AicException(e.code(),e.getMessage());}}
    @Override public SignatureProof signature(ContentRef signature,String entryId,ContentRef ref,Map<String,Object> semantic){
        return signature(signature,entryId,ref,semantic,List.of());
    }
    @Override public SignatureProof signature(ContentRef signature,String entryId,ContentRef ref,Map<String,Object> semantic,List<Map<String,Object>> arguments){
        Domain domain=domain(ref);Map<String,Object> canonical=store.readJson(signature);
        R8Schema.ofAsset("AIC_1_0.strict.candidate.schema.json").validate("Signature",canonical);
        R8TypedCore.Signature fixed=R8TypedCore.signature(decodeDefinition("Signature",canonical),domain.types(),grant.target(),false);
        if(!domain.entries().isEmpty()){
            R8TypedCore.Signature entry=domain.entries().get(entryId);require(entry!=null&&canonical.equals(R8ForeignBinding.wire(entry.syntax())),"E_TYPE","Input signature differs from independently fixed entry signature");
        }
        R8TypedCore.Signature existing=domain.signatures().get(fixed.id());require(existing==null||canonical.equals(R8ForeignBinding.wire(existing.syntax())),"E_TYPE","Independent signature ID denotes another declaration");
        List<Parameter> parameters=new ArrayList<>(fixed.parameters().stream().map(p->new Parameter(p.id(),p.type().id())).toList());
        Map<String,Object> variadic=map(canonical.get("variadic_policy"));
        if(!"FIXED".equals(variadic.get("kind")))for(int i=parameters.size();i<arguments.size();i++){
            Map<String,Object> extra=arguments.get(i);String type=text(extra,"type_id");require(domain.types().containsKey(type),"E_TYPE","Variadic argument type is absent from independent domain");parameters.add(new Parameter(text(extra,"parameter_id"),type));}
        Map<String,Map<String,Object>> declarations=new LinkedHashMap<>(),nested=new LinkedHashMap<>();Deque<String> pending=new ArrayDeque<>();
        parameters.forEach(p->pending.add(p.typeId()));if(fixed.resultType()!=null)pending.add(fixed.resultType().id());
        while(!pending.isEmpty()){
            store.checkpointGuarded();String id=pending.removeFirst();if(declarations.containsKey(id))continue;
            R8TypedCore.Type type=domain.types().get(id);require(type!=null,"E_TYPE","Independent signature dependency TypeId absent");
            declarations.put(id,R8ForeignBinding.wire(type.syntax()));for(var component:type.components())if(component.typeId()!=null)pending.add(component.typeId());
            switch(type.kind()){
                case VARIANT->pending.add(type.field("tag_type"));case REFERENCE,RAW_PTR->pending.add(type.field("referent_type"));case TASK,THREAD->pending.add(type.field("result_type"));
                case FUNCTION_REF->{String sig=type.field("signature");var nestedSignature=sig.equals(fixed.id())?fixed:domain.signatures().get(sig);require(nestedSignature!=null,"E_TYPE","Independent nested signature unavailable");if(nested.putIfAbsent(sig,R8ForeignBinding.wire(nestedSignature.syntax()))==null){nestedSignature.parameters().forEach(p->pending.add(p.type().id()));if(nestedSignature.resultType()!=null)pending.add(nestedSignature.resultType().id());}}
                default->{ }
            }
        }
        return new SignatureProof(signature,signature,entryId,canonical,parameters,ready("Exact independently supplied entry and transitive type declarations",signature,proof(signature),ref,proof(ref)),declarations,nested);
    }
    @Override public Check typedValue(ContentRef value,String typeId,ValueUse use,SignatureProof signature,ContentRef ref){
        Domain domain=domain(ref);R8TypedCore.Type type=domain.types().get(typeId);require(type!=null,"E_TYPE","Input/expected TypeId outside independently fixed domain");
        if(use==ValueUse.INDEPENDENT_EXPECTED){var actual=R8TypedCore.signature(decodeDefinition("Signature",signature.canonicalSignature()),domain.types(),grant.target(),false);var result=actual.resultType();require(result!=null&&result.id().equals(typeId),"E_TYPE","Expected value TypeId differs from independent entry result");}
        else require(signature.actualArguments().stream().anyMatch(p->p.typeId().equals(typeId)),"E_TYPE","Input TypeId outside independently fixed argument signature");
        if(use==ValueUse.INPUT&&R8NativeEntryInput.supports(type)){
            var source=R8NativeEntryInput.parseSource(store.readJson(value));
            R8NativeEntryInput.validateType(source,type);R8NativeEntryInput.validateRoot(source,grant,type);
            require(signature.actualArguments().stream().anyMatch(p->p.id().equals(source.parameterId())&&p.typeId().equals(typeId)),"E_TYPE","Protected source parameter differs from independent signature");
            return ready("Exact independently acquired protected entry request",value,proof(value),ref,signature.signatureRef());
        }
        byte[] bytes=store.readVerified(value);var limits=R8SymbolCodec.Limits.from(grant.profile());try{
            var decoded=R8SymbolCodec.decodeLiteral(R8SymbolJson.parse(bytes,limits.perFileBytes(),limits.parseDepth(),store::checkpointGuarded),R8Product.SEMANTIC_VERSION,limits,store::checkpointGuarded);
            R8CoreTypes.validateLiteral(type,R8TypedCore.record(decoded),domain.types(),store::checkpointGuarded);
        }catch(R8SymbolJson.Fault e){throw new AicException(e.code(),e.getMessage());}catch(R8TypedCore.Fault e){throw new AicException(e.code(),e.getMessage());}
        return ready("Exact independently acquired typed literal",value,proof(value),ref,signature.signatureRef());
    }
    @Override public Check initialState(Map<String,Object> declared,SignatureProof signature,ContentRef ref){
        return initialState(declared,signature,ref,List.of());
    }
    @Override public Check initialState(Map<String,Object> declared,SignatureProof signature,ContentRef ref,List<Map<String,Object>> arguments){
        Domain domain=domain(ref);
        var fixed=R8TypedCore.signature(decodeDefinition("Signature",signature.canonicalSignature()),domain.types(),grant.target(),false);
        List<R8NativeEntryInput.Binding> bindings=new ArrayList<>();
        List<ContentRef> evidence=new ArrayList<>(List.of(signature.signatureRef(),ref));
        Set<String> tokenDomains=new HashSet<>();
        for(int i=0;i<signature.actualArguments().size();i++){
            Parameter parameter=signature.actualArguments().get(i);
            var type=domain.types().get(parameter.typeId());
            if(!R8NativeEntryInput.supports(type))continue;
            require(i<fixed.parameters().size()&&"MOVE".equals(fixed.parameters().get(i).passMode())&&i<arguments.size(),"E_INPUT","Protected entry requires direct fixed MOVE parameter");
            var argument=arguments.get(i);
            ContentRef sourceRef=ContentRef.read(argument.get("typed_value_ref"));
            var source=R8NativeEntryInput.parseSource(store.readJson(sourceRef));
            require(parameter.id().equals(source.parameterId())&&parameter.typeId().equals(source.typeId()),"E_INPUT","Protected entry source does not bind exact parameter");
            R8NativeEntryInput.validateType(source,type);R8NativeEntryInput.validateRoot(source,grant,type);
            if("EFFECT_TOKEN".equals(source.kind()))require(tokenDomains.add(source.effectDomain()),"E_INPUT","Duplicate initial effect token domain");
            bindings.add(new R8NativeEntryInput.Binding(parameter.id(),parameter.typeId(),sourceRef.sha256()));
            evidence.add(sourceRef);evidence.add(proof(sourceRef));
        }
        if(bindings.isEmpty()){
            return "NOT_APPLICABLE".equals(declared.get("state"))?ready("Explicit no initial-state input",signature.signatureRef(),ref):unknown("Managed initial-state admission requires actual typed runtime-state provider");
        }
        if(!R8NativeEntryInput.isPlan(declared))return unknown("Exact independently acquired protected initial-state input unavailable");
        ContentRef planRef=ContentRef.read(declared.get("value"));
        var plan=R8NativeEntryInput.parsePlan(store.readJson(planRef));
        R8NativeEntryInput.verifyPlan(plan,signature.entryId(),signature.signatureRef(),bindings);
        evidence.add(planRef);evidence.add(proof(planRef));
        return ready("Exact protected runtime-entry source and independent input binding",evidence.toArray(ContentRef[]::new));
    }
    @Override public Check inputOrigin(String kind,ContentRef origin,ContentRef raw,String inputId,boolean ordinaryRaw){
        if(ordinaryRaw&&(kind.equals("FIXTURE")||kind.equals("REPLAY")))throw new AicException("E_INPUT","Ordinary raw user input cannot be replaced with fixture/replay");
        if(!Set.of("USER_INPUT","INDEPENDENT_ADOPTED_INPUT").contains(kind)){
            ContentRef imported=inputByNormalized.getOrDefault(origin,origin);Approval adopted=approvals.get("REQUEST_SOURCE:"+imported.sha256());
            if(adopted==null||!adopted.key().digest().equals(imported.sha256())||!Arrays.equals(store.readVerified(imported),store.readVerified(adopted.ref())))return unknown("Actual independently adopted replay/fixture source unavailable");
            return ready("Explicit independently adopted exact replay/fixture source",origin,proof(origin),adopted.ref(),raw,proof(raw));
        }
        return ready("Actual guarded independent input source",origin,proof(origin),raw,proof(raw));
    }
    @Override public ProfileProof profile(Map<String,Object> identity,ProfileUse use){
        ContentRef actual;try{actual=profileByHash(identity);}catch(AicException missing){if(!"E_ENFORCEMENT_UNAVAILABLE".equals(missing.code()))throw missing;
            return new ProfileProof(identity,ContentRef.notCreated("Exact requested profile unavailable"),unknown("Actual profile unavailable"));}
        Map<String,Object> profile=store.readJson(actual);
        // ComparisonPolicy's adopted schema has no ID/version in the policy
        // body. The exact ProfileRef and immutable source hash identify it.
        if(use!=ProfileUse.COMPARISON)require(identity.get("id").equals(profile.get("id"))&&identity.get("version").equals(profile.get("version")),"E_PROFILE_UNKNOWN","Exact independently selected profile identity differs");
        if(use==ProfileUse.SEMANTIC)R8RequestScope.validateProfile(store,identity,R8RequestScope.ProfileKind.SEMANTIC,actual,grant);
        else if(use==ProfileUse.RESOURCE)R8RequestScope.validateProfile(store,identity,R8RequestScope.ProfileKind.RESOURCE,actual,grant);
        else if(use==ProfileUse.COMPARISON)R8Schema.ofAsset(D16).validate("ComparisonPolicy",profile);
        else return new ProfileProof(identity,actual,unknown("Actual independent evaluator/property registry provider unavailable"));
        return new ProfileProof(identity,actual,ready("Exact selected profile",actual));
    }
    @Override public Map<String,Object> actualComparison(Map<String,Object> original){return map(rewrite(original,false));}
    @Override public Check referenceContract(ContentRef interpreter,Map<String,Object> semantic,Map<String,Object> effectModel){
        byte[] actual=store.readVerified(interpreter);R8Product product=R8Product.current();
        boolean adopted=Arrays.equals(actual,product.asset("DP16_FinalVerdictContract.jsonl"))
                ||Arrays.equals(actual,product.exactRowAsset("DP16_FinalVerdictContract.jsonl","id","DP16-FINAL-OBSERVATION"));
        if(!adopted)return unknown("Actual reference interpreter contract differs from adopted exact observation contract");
        ContentRef exact=profileByHash(semantic);R8RequestScope.validateProfile(store,semantic,R8RequestScope.ProfileKind.SEMANTIC,exact,grant);
        if(!"NOT_APPLICABLE".equals(effectModel.get("state")))return unknown("Actual fixed effect model requires the separate admitted reference effect provider");
        return ready("Exact adopted independent reference observation contract; actual reference evaluation follows later",interpreter,exact);
    }
    @Override public Check stateProjection(ContentRef schema,ContentRef expected,SignatureProof signature,ContentRef domain){return unknown("Actual typed runtime-state projection provider unavailable");}
    @Override public Check oracleScope(ContentRef validity,Partition partition,List<String> conditions,String precision,Map<String,Object> comparison){
        for(OracleAdmission admitted:oracleAdmissions.values())if(admitted.validity().equals(validity)&&admitted.partition().equals(partition.ref())&&admitted.conditions().equals(conditions)&&admitted.precision().equals(precision)
                &&actualComparison(store.readJson(profileByHash(admitted.comparison()))).equals(comparison))return ready("Actual independently fixed validity, partition, comparison and precision scope",validity,partition.ref(),admitted.originalOrigin(),admitted.evidence().get(0));
        return unknown("Actual independent validity and precision provider unavailable");
    }
    @Override public Check property(ContentRef contract,ContentRef registry,ContentRef domain,Map<String,Object> policy){return unknown("Actual independent property evaluator unavailable");}
    @Override public Check independentAlgorithm(ContentRef algorithm,Map<String,Object> execution,Map<String,Object> observation){return unknown("Actual independent evaluator unavailable");}
    @Override public Check failureContract(R8Product.Stage stage,Set<String> diagnostics,ContentRef effectContract){return unknown("Actual expected-failure effect comparator unavailable");}
    @Override public OriginProof resolve(OriginClaim claim){
        for(ContentRef ref:claim.sourceRefs())proof(ref);OracleAdmission a=oracleAdmissions.get(claim.oracleId());
        if(a!=null){require(a.raw().equals(claim.rawRequest())&&a.expected().equals(claim.expectation())&&a.partition().equals(claim.partition())&&a.validity().equals(claim.validityScope())&&a.originKind().equals(claim.originKind())
                &&a.author().equals(claim.claimedAuthor())&&new HashSet<>(a.sources()).equals(new HashSet<>(claim.sourceRefs()))&&new HashSet<>(a.evidence()).equals(new HashSet<>(claim.independenceRefs()))&&a.exclusions().equals(new HashSet<>(claim.independentOf())),"E_PERMISSION","Actual independent approved source identity or scope differs");
            return new OriginProof(a.originKind(),a.actor(),a.author(),a.sources(),a.evidence(),a.exclusions(),Independence.SUPPORTED,"Actual independently installed owner adoption of exact pre-observation source author and exclusion record");}
        return new OriginProof(claim.originKind(),requester,R8EvidenceStore.known(requester),claim.sourceRefs(),List.of(),Set.of(),Independence.UNKNOWN,"Independent actual author/exclusion proof unavailable");
    }

    private static Check ready(String reason,ContentRef... refs){return new Check(Readiness.READY,List.of(refs),reason);}
    private static Check unknown(String reason){return new Check(Readiness.UNKNOWN,List.of(),reason);}
    private String id(String prefix){return prefix+"-"+(++next);}
    private static void require(boolean condition,String code,String message){if(!condition)throw new AicException(code,message);}
    private static String text(Map<String,Object> row,String key){return Json.text(row.get(key));}
    private static Map<String,Object> map(Object value){return Json.object(value);}
    private static List<Map<String,Object>> rows(Object raw){return Json.array(raw).stream().map(Json::object).toList();}
    private static Object known(Object value){Map<String,Object> row=map(value);return "KNOWN".equals(row.get("state"))?row.get("value"):null;}
}
