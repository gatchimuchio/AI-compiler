package aic;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

import aic.R8EvidenceStore.ContentRef;

/** Exact request meaning and independently approved effect scope. */
final class R8RequestScope {
    static final String REQUEST_SCHEMA="DP02_FinalRequestEnvelope.schema.json";
    private static final String PUBLIC_SCHEMA="DP18_PublicContracts.candidate.schema.json";
    private static final String POLICY_SCHEMA="DP20_AuthorizationResource.draft.schema.json";
    private static final String MODEL_SCHEMA="DP03_FinalModelContracts.schema.json";
    private static final List<String> MEANING_FIELDS=List.of(
            "subject","goal","clauses","operation","base_symbol","edit_contract",
            "target_profile","format_profile","semantic_profile","execution_profile","model_profile",
            "verification","resource_profile","required_effects_ref","capability_claims");

    enum Phase { RAW_INTAKE, CONFIRMED_OPERATION }
    enum ProfileKind { TARGET, FORMAT, SEMANTIC, EXECUTION, MODEL, RESOURCE }
    record Profiles(ContentRef target,ContentRef format,ContentRef semantic,ContentRef execution,
                    ContentRef model,ContentRef resource) {
        ContentRef forKind(ProfileKind kind){
            return switch(kind){
                case TARGET->target;case FORMAT->format;case SEMANTIC->semantic;
                case EXECUTION->execution;case MODEL->model;case RESOURCE->resource;
            };
        }
        List<ContentRef> admitted(){
            List<ContentRef> refs=new ArrayList<>();
            for(ProfileKind kind:ProfileKind.values())if(forKind(kind)!=null)refs.add(forKind(kind));
            return List.copyOf(new LinkedHashSet<>(refs));
        }
    }

    /** Actual adapter descriptor and configuration, selected by the trusted
     * runtime. A local or saved origin does not acquire remote authority. */
    record ModelScope(ContentRef adapter,ContentRef settings) {
        ModelScope{Objects.requireNonNull(adapter);}
    }

    enum DirectRepresentation { EDIT_PATCH,SYMBOL }
    /** Explicit direct editor input, acquired by the guarded consumer. Its exact representation and bytes enter the approval fingerprint. */
    record DirectEditInput(DirectRepresentation representation,ContentRef payload,ContentRef causalDiagnostic){
        DirectEditInput{
            Objects.requireNonNull(representation);Objects.requireNonNull(payload);Objects.requireNonNull(causalDiagnostic);
            if(!payload.present()||causalDiagnostic.availability()!=R8EvidenceStore.Availability.NOT_CREATED&&!causalDiagnostic.present())
                throw invalid("E_INPUT","Actual direct input and explicit causal diagnostic state required");
        }
        void verify(R8EvidenceStore store,Map<String,Object> envelope){
            store.verifyPresent(payload);
            String operation=Json.text(envelope.get("operation"));
            if(!Set.of("EDIT","REPAIR").contains(operation))throw invalid("E_SCHEMA","Direct editor requires an explicit EDIT or REPAIR request");
            if("REPAIR".equals(operation)!=causalDiagnostic.present())throw invalid("E_PERMISSION","Direct repair requires its exact causal diagnostic; ordinary EDIT has no repair cause");
            if(causalDiagnostic.present()){
                Map<String,Object> diagnostic=read(store,causalDiagnostic,"DP19_Evidence.draft.schema.json","Diagnostic");
                if(!Set.of("PARSE_VALIDATE","EDIT_CHECK").contains(diagnostic.get("stage"))||!"NO_EFFECT".equals(diagnostic.get("effects_state"))
                        ||Set.of("E_PERMISSION","E_RESOURCE_LIMIT","E_LIMIT","E_DEADLINE","E_ENFORCEMENT_UNAVAILABLE","E_ARTIFACT_CONFLICT").contains(diagnostic.get("code")))
                    throw invalid("E_PERMISSION","Direct repair requires a known original-base diagnostic with no external effect");
            }
        }
        Map<String,Object> wire(){return Json.obj("representation_kind",representation.name(),"payload_ref",payload.wire(),"causal_diagnostic_ref",causalDiagnostic.wire());}
    }

    interface SourceProjection {
        ContentRef original(ContentRef actual);
        Map<String,Object> original(Map<String,Object> actual);
    }

    record Input(Phase phase,ContentRef raw,ContentRef acquisition,ContentRef context,ContentRef request,ContentRef plan,
                 ContentRef authorization,ContentRef approval,ContentRef guard,Profiles profiles,
                 ModelScope model,String operationId,DirectEditInput directEdit,SourceProjection sourceProjection) {
        Input(Phase phase,ContentRef raw,ContentRef acquisition,ContentRef context,ContentRef request,ContentRef plan,
              ContentRef authorization,ContentRef approval,ContentRef guard,Profiles profiles,ModelScope model,String operationId){
            this(phase,raw,acquisition,context,request,plan,authorization,approval,guard,profiles,model,operationId,null,null);
        }
        Input(Phase phase,ContentRef raw,ContentRef acquisition,ContentRef context,ContentRef request,ContentRef plan,
              ContentRef authorization,ContentRef approval,ContentRef guard,Profiles profiles,ModelScope model,String operationId,DirectEditInput directEdit){
            this(phase,raw,acquisition,context,request,plan,authorization,approval,guard,profiles,model,operationId,directEdit,null);
        }
        Input{
            Objects.requireNonNull(phase);Objects.requireNonNull(raw);Objects.requireNonNull(acquisition);
            Objects.requireNonNull(authorization);Objects.requireNonNull(approval);Objects.requireNonNull(guard);
            Objects.requireNonNull(profiles);
            if((model==null)==(directEdit==null)||directEdit!=null&&phase!=Phase.CONFIRMED_OPERATION)
                throw invalid("E_SCHEMA","Exact model or confirmed direct-editor input mode required");
            if(operationId==null||operationId.isBlank())throw invalid("E_SCHEMA","Exact scope operation identity required");
            if(phase==Phase.RAW_INTAKE&&(context==null||request!=null||plan!=null)
                    ||phase==Phase.CONFIRMED_OPERATION&&(request==null||plan==null))
                throw invalid("E_SCHEMA","Scope phase and immutable inputs differ");
        }
    }

    record AuthorizationAttempt(Matched matched,R8StageJournal.Status status,ContentRef stageRef,
                                ContentRef scopeRef,R8StageJournal.Diagnostic diagnostic){}

    /** Only match() can issue this in-memory result. Persistent reference
     * remains evidence and does not independently grant future actions. */
    static final class Matched {
        private final Input input;
        private final R8Policy.Grant grant;
        private final ContentRef record;
        private final String fingerprint;
        private final R8EvidenceStore.RunIdentity identity;

        private Matched(Input input,R8Policy.Grant grant,ContentRef record,String fingerprint,
                        R8EvidenceStore.RunIdentity identity){
            this.input=input;this.grant=grant;this.record=record;this.fingerprint=fingerprint;this.identity=identity;
        }
        Phase phase(){return input.phase();}
        ContentRef recordRef(){return record;}
        ContentRef rawRef(){return input.raw();}
        ContentRef acquisitionRef(){return input.acquisition();}
        ContentRef contextRef(){return input.context();}
        ContentRef requestRef(){return input.request();}
        ContentRef planRef(){return input.plan();}
        ContentRef authorizationRef(){return input.authorization();}
        ContentRef guardRef(){return input.guard();}
        Profiles profiles(){return input.profiles();}
        ModelScope modelScope(){if(input.model()==null)throw invalid("E_PERMISSION","Direct editor authority has no model adapter or dispatch");return input.model();}
        DirectEditInput directEdit(){return input.directEdit();}
        String operationId(){return input.operationId();}
        R8Policy.Grant grant(){return grant;}
        String fingerprint(){return fingerprint;}

        void requireCurrent(R8EvidenceStore store){
            same(identity,store.identity(),"Actual scope run");
            grant.require(R8Policy.Action.READ_INPUT);
            store.requireGuardedAdmission(input.guard(),input.authorization(),input.profiles().resource());
            for(ContentRef ref:inputRefs(input))store.verifyPresent(ref);
            if(input.profiles().target()!=null){
                ContentRef target=R8EvidenceManifest.guardRef(store.readJson(input.guard()).get("target_profile_ref"));
                store.verifyPresent(target);
            }
            Map<String,Object> actual=read(store,record,REQUEST_SCHEMA,"ScopeBindingRecord");
            same("MATCHED",actual.get("state"),"Scope result");
            same(fingerprint,actual.get("scope_fingerprint"),"Scope fingerprint");
            same(input.phase().name(),actual.get("phase"),"Scope phase");
            same(input.authorization().wire(),actual.get("authorization_ref"),"Scope grant occurrence");
        }
    }

    private R8RequestScope(){}

    static ContentRef selectAuthorization(Map<String,Object> binding,Map<String,Object> contextOrEnvelope){
        R8Schema.ofAsset(PUBLIC_SCHEMA).validate("RunAuthorizationBinding",binding);
        String schema=Json.text(contextOrEnvelope.get("schema"));
        ContentRef supplied;
        if("AIC.RequestContext/2".equals(schema)){
            R8Schema.ofAsset(REQUEST_SCHEMA).validate("RawContext",contextOrEnvelope);
            supplied=knownContent(contextOrEnvelope.get("authorization_ref"));
        }else if("AIC.Request/2".equals(schema)){
            R8Schema.ofAsset(REQUEST_SCHEMA).validate("RequestEnvelope",contextOrEnvelope);
            supplied=ContentRef.read(contextOrEnvelope.get("authorization"));
        }else throw invalid("E_SCHEMA","Unregistered authorization selection source");
        String kind=Json.text(binding.get("kind"));
        if("UNRESOLVED".equals(kind))throw invalid("E_ENFORCEMENT_UNAVAILABLE","Actual requested authority unresolved");
        if("INPUT_BOUND".equals(kind)){
            if(supplied==null)throw invalid("E_ENFORCEMENT_UNAVAILABLE","Input has no actual bound authorization");
            return supplied;
        }
        ContentRef selected=ContentRef.read(binding.get("authorization_ref"));
        if(supplied!=null&&!supplied.equals(selected))throw invalid("E_PERMISSION","Explicit authorization conflicts with immutable input");
        return selected;
    }

    static void checkEnvelopeProfiles(R8EvidenceStore store,Map<String,Object> envelope,Profiles profiles,R8Policy.Grant grant){
        R8Schema.ofAsset(REQUEST_SCHEMA).validate("RequestEnvelope",envelope);
        same(store.identity().taskId(),envelope.get("task_id"),"Request task");
        same(Long.toString(store.identity().revision()),envelope.get("request_revision"),"Request revision");
        for(ProfileKind kind:ProfileKind.values()){
            ContentRef actual=profiles.forKind(kind);
            if(actual==null)throw invalid("E_PROFILE_UNKNOWN","Required actual profile unavailable: "+kind);
            validateProfile(store,Json.object(envelope.get(field(kind))),kind,actual,grant);
        }
        ContentRef grantRef=ContentRef.read(envelope.get("authorization"));
        store.verifyPresent(grantRef);
        same(grant.authorizationDigest(),grantRef.sha256(),"Exact admitted authorization");
    }

    static void validateProfile(R8EvidenceStore store,Map<String,Object> declared,ProfileKind kind,
                                ContentRef actual,R8Policy.Grant grant){
        R8Schema.ofAsset(REQUEST_SCHEMA).validate("ProfileRef",declared);
        Objects.requireNonNull(actual);
        store.verifyPresent(actual);
        profileSame(declared.get("sha256"),actual.sha256(),"Actual "+kind+" profile digest");
        String id=Json.text(declared.get("id")),version=Json.text(declared.get("version"));
        R8Product product=R8Product.current();
        Map<String,Object> record;
        if(kind==ProfileKind.FORMAT||kind==ProfileKind.SEMANTIC){
            byte[] exact=kind==ProfileKind.FORMAT
                    ?product.exactRowAsset("DP24_FinalFormatRegistry.jsonl","id",id)
                    :product.asset("DP05_FinalSemanticProfile.json");
            profileSame(Archive.sha256(exact),actual.sha256(),"Exact frozen "+kind+" profile bytes");
            if(!java.util.Arrays.equals(exact,store.readVerified(actual)))
                throw invalid("E_PROFILE_UNKNOWN","Actual frozen "+kind+" profile bytes differ");
            record=Json.object(Json.parse(exact));
        }else record=profileRecord(store,actual,kind,id);
        switch(kind){
            case TARGET->{
                R8Product.Target target=R8Product.Target.from(id);
                R8Product.TargetProfile expected=product.target(target);
                profileSame(expected.version(),version,"Frozen target profile version");
                same(grant.target(),target,"Actual authorized target");
                Map<String,Object> resolved=Json.obj("target_id",id,"version",version,
                        "definition",expected.definition(),"design_binding",expected.designBinding());
                if(!record.equals(resolved)&&!record.equals(expected.designBinding()))
                    throw invalid("E_PROFILE_UNKNOWN","Target profile differs from adopted complete definition");
            }
            case FORMAT->{
                R8Product.Format.from(id);
                Map<String,Object> expected=product.linesAsset("DP24_FinalFormatRegistry.jsonl").stream()
                        .filter(row->id.equals(row.get("id"))).findFirst()
                        .orElseThrow(()->invalid("E_PROFILE_UNKNOWN","Adopted format profile unavailable"));
                profileSame(expected.get("version"),version,"Frozen format version");
                profileSame(expected,record,"Frozen format profile");
            }
            case SEMANTIC->{
                Map<String,Object> expected=product.objectAsset("DP05_FinalSemanticProfile.json");
                profileSame(expected.get("id"),id,"Frozen semantic profile ID");
                profileSame(expected.get("version"),version,"Frozen semantic version");
                profileSame(expected,record,"Frozen semantic profile");
            }
            case EXECUTION,MODEL->{
                // User/runtime-selected immutable configuration identity.
                // Actual adapter/guard and required action are checked separately.
                profileSame(id,record.get("id"),kind+" profile ID");
                profileSame(version,record.get("version"),kind+" profile version");
            }
            case RESOURCE->{
                R8Schema.ofAsset(POLICY_SCHEMA).validate("ResourceProfile",record);
                R8Budget.Profile.from(record);
                profileSame(id,record.get("id"),"Actual resource profile ID");
                profileSame(version,record.get("version"),"Actual resource profile version");
            }
        }
    }

    private static Map<String,Object> profileRecord(R8EvidenceStore store,ContentRef actual,ProfileKind kind,String id){
        String registry=switch(kind){
            case TARGET->"DP24_FinalTargetRegistry.jsonl";
            case FORMAT->null;
            default->null;
        };
        if(registry!=null){
            R8Product product=R8Product.current();
            byte[] authoritative=product.asset(registry);
            if(actual.sha256().equals(Archive.sha256(authoritative))){
                if(!java.util.Arrays.equals(store.readVerified(actual),authoritative))
                    throw invalid("E_PROFILE_UNKNOWN","Actual frozen registry bytes differ");
                return product.linesAsset(registry).stream().filter(row->id.equals(row.get("id"))).findFirst()
                        .orElseThrow(()->invalid("E_PROFILE_UNKNOWN","Selected profile is absent from frozen registry"));
            }
        }
        return store.readJson(actual);
    }

    private static Map<String,Object> profileFromActual(R8EvidenceStore store,ProfileKind kind,ContentRef actual,R8Policy.Grant grant){
        Map<String,Object> record=store.readJson(actual);
        Object id=kind==ProfileKind.TARGET&&record.containsKey("target_id")?record.get("target_id"):record.get("id");
        Map<String,Object> ref=Json.obj("id",Json.text(id),"version",Json.text(record.get("version")),"sha256",actual.sha256());
        validateProfile(store,ref,kind,actual,grant);
        return ref;
    }

    /** Exact canonical fingerprint is also the independently approved ledger
     * role. It has no dependency on authority receipt or envelope hash. */
    static String fingerprint(R8EvidenceStore store,Input input,R8Policy.Grant grant){
        Prepared prepared=prepare(store,input,grant);
        return prepared.fingerprint();
    }

    static String approvalRole(Phase phase,String fingerprint){
        if(fingerprint==null||!fingerprint.matches("[0-9a-f]{64}"))throw invalid("E_SCHEMA","Invalid request scope fingerprint");
        return "REQUEST_SCOPE:"+phase.name()+":"+fingerprint;
    }

    private record Prepared(Map<String,Object> auth,Map<String,Object> profileValues,String fingerprint){}

    private static Prepared prepare(R8EvidenceStore store,Input input,R8Policy.Grant grant){
        R8EvidenceStore.RunIdentity id=store.identity();
        same(id.taskId(),grant.taskId(),"Grant task");same(id.revision(),grant.revision(),"Grant revision");
        if(id.revision()<=0)throw invalid("E_SCHEMA","Request revision must be positive");
        if(grant.operation()!=R8Product.Operation.RUN)throw invalid("E_PERMISSION","Request intake requires actual RUN scope");
        grant.require(R8Policy.Action.READ_INPUT);grant.require(R8Policy.Action.WRITE_STAGING);
        if(input.profiles().resource()==null||input.profiles().model()==null)
            throw invalid("E_ENFORCEMENT_UNAVAILABLE","Actual declared resource/model profile identities required");
        store.requireGuardedAdmission(input.guard(),input.authorization(),input.profiles().resource());
        for(ContentRef ref:inputRefs(input))store.verifyPresent(ref);
        Map<String,Object> auth=read(store,input.authorization(),POLICY_SCHEMA,"Authorization");
        same(grant.authorizationDigest(),input.authorization().sha256(),"Accepted authorization bytes");
        same(grant.authorizationId(),auth.get("authorization_id"),"Accepted authorization ID");
        same(id.taskId(),auth.get("task_id"),"Authorization task");
        same(Long.toString(id.revision()),auth.get("request_revision"),"Authorization revision");
        Map<String,Object> resource=profileFromActual(store,ProfileKind.RESOURCE,input.profiles().resource(),grant);
        same(resource,auth.get("resource_profile_ref"),"Authorized resource profile");
        Map<String,Object> guard=read(store,input.guard(),"DP20_RevisedGuardProtocol.schema.json","GuardBinding");
        same(id.taskId(),guard.get("task_id"),"Guard scope task");
        same(id.runId(),guard.get("run_id"),"Guard scope run");
        same(Long.toString(id.revision()),guard.get("request_revision"),"Guard scope revision");
        same(store.guardRef(input.authorization()).wire(),guard.get("authorization_ref"),"Guard scope authorization");
        same(store.guardRef(input.profiles().resource()).wire(),guard.get("resource_profile_ref"),"Guard resource scope");
        if(!Instant.now().isBefore(Instant.parse(Json.text(guard.get("expires_at")))))
            throw invalid("E_DEADLINE","Guard scope expired");

        Map<String,Object> context=input.context()==null?null:read(store,input.context(),REQUEST_SCHEMA,"RawContext");
        Map<String,Object> envelope=input.request()==null?null:read(store,input.request(),REQUEST_SCHEMA,"RequestEnvelope");
        Map<String,Object> acquisition=read(store,input.acquisition(),REQUEST_SCHEMA,"SourceAcquisition");
        same(id.taskId(),acquisition.get("task_id"),"Original acquisition task");
        same(Long.toString(id.revision()),acquisition.get("request_revision"),"Original acquisition revision");
        same(input.raw().wire(),acquisition.get("stored_original_ref"),"Actual archived original source");
        ContentRef originalSource=ContentRef.read(acquisition.get("source_ref"));
        store.verifyPresent(originalSource);store.verifyPresent(ContentRef.read(acquisition.get("source_identity_evidence_ref")));
        same(input.raw().sha256(),originalSource.sha256(),"Original source digest");
        same(input.raw().sizeBytes(),originalSource.sizeBytes(),"Original source extent");
        same(input.raw().mediaType(),originalSource.mediaType(),"Original source media");
        if(context!=null)verifyRequestRefs(store,context);
        if(envelope!=null)verifyRequestRefs(store,envelope);
        Map<String,Object> profileValues=new LinkedHashMap<>();
        Map<String,Object> conditions;
        R8Policy.Action action;
        if(input.phase()==Phase.RAW_INTAKE){
            ContentRef bound=knownContent(context.get("authorization_ref"));
            if(bound!=null)same(input.authorization(),bound,"Raw context requested grant");
            for(ProfileKind kind:ProfileKind.values()){
                Object value=context.get(field(kind));Object known=knownValue(value);
                ContentRef profile=input.profiles().forKind(kind);
                if(known!=null){
                    if(profile==null)throw invalid("E_ENFORCEMENT_UNAVAILABLE","Actual raw profile unavailable: "+kind);
                    validateProfile(store,Json.object(known),kind,profile,grant);
                    profileValues.put(field(kind),R8EvidenceStore.known(known));
                }else if(kind==ProfileKind.RESOURCE||kind==ProfileKind.MODEL){
                    profileValues.put(field(kind),R8EvidenceStore.known(profileFromActual(store,kind,profile,grant)));
                }else {
                    if(profile!=null)throw invalid("E_PERMISSION","Unknown raw condition cannot be implicitly selected: "+kind);
                    profileValues.put(field(kind),value);
                }
            }
            conditions=project(context,List.of("operation","base_symbol","edit_contract","verification","required_effects_ref","explicit_capability_claims"));
            action=R8Policy.Action.MODEL_INTAKE;
        }else{
            checkEnvelopeProfiles(store,envelope,input.profiles(),grant);
            same(input.raw().wire(),envelope.get("original_request"),"Confirmed original source");
            same(input.authorization().wire(),envelope.get("authorization"),"Confirmed authorization occurrence");
            Map<String,Object> origin=Json.object(envelope.get("origin"));
            same(input.acquisition().wire(),origin.get("acquisition_ref"),"Confirmed original acquisition");
            same(acquisition.get("acquired_at"),origin.get("acquired_at"),"Confirmed original acquisition time");
            ContentRef actualContext=knownContent(origin.get("context_ref"));
            same(actualContext,input.context(),"Confirmed actual context");
            if(actualContext==null&&!"NOT_APPLICABLE".equals(Json.object(origin.get("context_ref")).get("state")))
                throw invalid("E_ENFORCEMENT_UNAVAILABLE","Confirmed context identity unresolved");
            Map<String,Object> plan=read(store,input.plan(),REQUEST_SCHEMA,"IntentPlan");
            verifyRequestRefs(store,plan);
            same(id.taskId(),plan.get("task_id"),"Plan task");same(Long.toString(id.revision()),plan.get("request_revision"),"Plan revision");
            same(input.request().wire(),plan.get("request_ref"),"Confirmed plan request");
            same(input.authorization().wire(),plan.get("authorization_ref"),"Confirmed plan authorization");
            for(String key:List.of("operation","target_profile","format_profile","semantic_profile","verification","resource_profile","capability_claims","required_effects_ref"))
                same(envelope.get(key),plan.get(key),"Confirmed plan "+key);
            for(ProfileKind kind:ProfileKind.values())profileValues.put(field(kind),R8EvidenceStore.known(envelope.get(field(kind))));
            conditions=project(envelope,List.of("operation","base_symbol","edit_contract","verification","required_effects_ref","capability_claims"));
            if(input.directEdit()!=null){
                input.directEdit().verify(store,envelope);action=R8Policy.Action.WRITE_STAGING;
                checkDirectOperation(store,input,plan);
                conditions.put("actual_direct_editor_input",input.directEdit().wire());
            }else{
                action=switch(Json.text(envelope.get("operation"))){
                    case "GENERATE"->R8Policy.Action.MODEL_GENERATE;
                    case "EDIT"->R8Policy.Action.MODEL_EDIT;
                    case "REPAIR"->R8Policy.Action.MODEL_REPAIR;
                    default->throw invalid("E_SCHEMA","Unsupported exact operation");
                };
                checkSelectedOperation(store,input,plan,action);
            }
        }
        if(input.profiles().target()!=null){
            ContentRef guardedTarget=R8EvidenceManifest.guardRef(guard.get("target_profile_ref"));
            Map<String,Object> declared=Json.object(knownValue(profileValues.get("target_profile")));
            Map<String,Object> guardedIdentity=Json.obj("id",declared.get("id"),"version",declared.get("version"),"sha256",guardedTarget.sha256());
            validateProfile(store,guardedIdentity,ProfileKind.TARGET,guardedTarget,grant);
        }
        grant.require(action);
        Map<String,Object> modelSelection=input.directEdit()!=null?R8EvidenceStore.na("Explicit direct editor input; model dispatch not applicable"):
                checkModel(store,input.model(),action,Json.object(knownValue(profileValues.get("model_profile"))),
                        knownValue(profileValues.get("format_profile")),grant);
        Map<String,Object> authScope=project(auth,List.of("subject","purpose","allowed_ops","allowed_host_ids",
                "allowed_target_ids","allowed_effects","allowed_model_endpoints"));
        authScope.put("roots",Json.array(auth.get("roots")).stream().map(Json::object)
                .map(root->project(root,List.of("id","canonical_path","identity","access"))).toList());
        for(String registry:List.of("target_registry_ref","host_registry_ref"))
            authScope.put(registry,contentIdentity(ContentRef.read(auth.get(registry))));
        authScope.put("actual_actions",grant.permittedActions().stream().map(Enum::name).sorted().toList());
        conditions.put("authorization_scope",authScope);conditions.put("actual_model_selection",modelSelection);
        long cap=grant.profile().cap("per_file_bytes");
        // The independently approved digest of external source conditions is
        // stable across runs. A trusted acquisition projection recovers the
        // original declarations only for this digest, while every actual
        // authority, profile, plan and operation check above uses retained refs.
        SourceProjection projection=input.sourceProjection();
        if(projection!=null){
            if(context!=null)context=projection.original(context);
            if(envelope!=null)envelope=projection.original(envelope);
            conditions=projection.original(conditions);
            originalSource=projection.original(originalSource);
        }
        Object contextDigest=context==null?R8EvidenceStore.na("No context in fixed advanced request"):
                Archive.sha256(Json.canonicalBytes(withoutAuthorization(context),cap));
        Object confirmedDigest=envelope==null?R8EvidenceStore.na("Raw interpretation not confirmed"):
                Archive.sha256(Json.canonicalBytes(project(envelope,MEANING_FIELDS),cap));
        Map<String,Object> rawIdentity=contentIdentity(originalSource);
        String fingerprint=Archive.sha256(Json.canonicalBytes(List.of("AIC.RequestScopeBinding/1",input.phase().name(),
                id.taskId(),Long.toString(id.revision()),rawIdentity,contextDigest,confirmedDigest,profileValues,conditions),cap));
        return new Prepared(auth,profileValues,fingerprint);
    }

    static Matched match(R8EvidenceStore store,Input input,R8Policy.Grant grant,R8Policy.ApprovalResolver independent){
        Prepared prepared=prepare(store,input,grant);
        return matchPrepared(store,input,grant,independent,prepared);
    }

    private static Matched matchPrepared(R8EvidenceStore store,Input input,R8Policy.Grant grant,
                                         R8Policy.ApprovalResolver independent,Prepared prepared){
        if(independent==null)throw invalid("E_ENFORCEMENT_UNAVAILABLE","Actual independent approval source unavailable");
        Map<String,Object> expected=Json.object(prepared.auth().get("approval_ref"));
        R8Policy.ApprovalKey key=new R8Policy.ApprovalKey(Json.text(expected.get("record_id")),Json.text(expected.get("sha256")),
                Json.text(expected.get("authority")),Json.text(expected.get("purpose")));
        String role=approvalRole(input.phase(),prepared.fingerprint());
        byte[] authorization=store.readVerified(input.authorization());
        R8Policy.ApprovalEvidence approval=independent.resolve(key,authorization,role);
        if(approval==null||approval.sourceIdentity()==null||approval.sourceIdentity().isBlank())
            throw invalid("E_ENFORCEMENT_UNAVAILABLE","Actual independent request-scope approval unavailable");
        same(grant.authorizationDigest(),approval.authorizationDigest(),"Independent approval authorization");
        same(role,approval.scopeRole(),"Independent exact semantic approval");
        same(key.digest(),Archive.sha256(approval.bytes()),"Independent approval source bytes");
        same(key.digest(),input.approval().sha256(),"Retained actual approval digest");
        if(!java.util.Arrays.equals(approval.bytes(),store.readVerified(input.approval())))
            throw invalid("E_PERMISSION","Retained approval bytes differ from independent authority");
        store.requireGuardedAdmission(input.guard(),input.authorization(),input.profiles().resource());
        grant.require(R8Policy.Action.READ_INPUT);
        ContentRef retained=persistScope(store,input,prepared,"MATCHED");
        Matched result=new Matched(input,grant,retained,prepared.fingerprint(),store.identity());
        result.requireCurrent(store);
        return result;
    }

    private static ContentRef persistScope(R8EvidenceStore store,Input input,Prepared prepared,String state){
        R8EvidenceStore.RunIdentity id=store.identity();
        Map<String,Object> record=Json.obj("schema","AIC.RequestScopeBinding/1","task_id",id.taskId(),
                "request_revision",Long.toString(id.revision()),"phase",input.phase().name(),"raw_ref",input.raw().wire(),
                "context_ref",optional(input.context(),"No context in fixed advanced request"),
                "request_ref",optional(input.request(),"Raw interpretation not confirmed"),"authority_approval_ref",input.approval().wire(),
                "authorization_ref",input.authorization().wire(),"scope_fingerprint",prepared.fingerprint(),
                "resource_profile",knownValue(prepared.profileValues().get("resource_profile")),
                "target_profile",prepared.profileValues().get("target_profile"),"model_profile",input.directEdit()!=null?R8EvidenceStore.na("No direct-editor model profile use"):prepared.profileValues().get("model_profile"),
                "guard_binding_ref",R8EvidenceStore.known(input.guard().wire()),"state",state,"observed_at",Instant.now().toString());
        return store.putJson("request-scope-"+input.operationId(),REQUEST_SCHEMA,"ScopeBindingRecord",record);
    }

    /** Complete a real local authorization occurrence before any model effect.
     * Missing approval and contradictory approval have distinct diagnostics. */
    static AuthorizationAttempt authorizeRunning(R8EvidenceStore store,R8StageJournal journal,
                                                   R8StageJournal.Operation operation,Input input,R8Policy.Grant grant,
                                                   R8Policy.ApprovalResolver independent,ContentRef admission,ContentRef resource){
        if(operation.stage()!=R8Product.Stage.AUTHORIZATION||!operation.id().equals(input.operationId()))
            throw invalid("E_SCHEMA","Actual authorization occurrence identity differs");
        Prepared prepared=null;
        Matched matched;
        try{
            prepared=prepare(store,input,grant);
            matched=matchPrepared(store,input,grant,independent,prepared);
        }catch(AicException failure){
            R8StageJournal.Status state;
            String code=failure.code(),category;
            switch(code){
                case "E_ENFORCEMENT_UNAVAILABLE","E_ARTIFACT_MISSING"->{state=R8StageJournal.Status.BLOCKED;code="E_PERMISSION";category="AUTHORITY_UNAVAILABLE";}
                case "E_DEADLINE"->{state=R8StageJournal.Status.TIMEOUT;category="PRESTART_DEADLINE";}
                case "E_LIMIT"->{state=R8StageJournal.Status.BLOCKED;category="RESOURCE_LIMIT";}
                case "E_CAPABILITY_UNSUPPORTED"->{state=R8StageJournal.Status.UNSUPPORTED;category="CAPABILITY_UNAVAILABLE";}
                default->{state=R8StageJournal.Status.REJECTED;category="SCOPE_CONFLICT";}
            }
            ContentRef denied=ContentRef.notCreated("Actual complete denied-scope record unavailable");
            if(prepared!=null&&(state==R8StageJournal.Status.BLOCKED||state==R8StageJournal.Status.REJECTED)){
                try{denied=persistScope(store,input,prepared,state.name());}
                catch(AicException unavailable){/* Actual denial remains; no fabricated record. */}
            }
            ContentRef cause=denied;
            if(!cause.present()){
                try{store.verifyPresent(input.authorization());cause=input.authorization();}
                catch(AicException unavailable){/* Actual required provenance unavailable. */}
            }
            R8StageJournal.Diagnostic diagnostic=R8StageJournal.Diagnostic.simple(operation.stage(),code,category,
                    R8StageJournal.Severity.ERROR,failure.getMessage(),cause,R8StageJournal.Effects.NO_EFFECT);
            ContentRef terminal=journal.finish(operation,state,List.of(),List.of(diagnostic),resource);
            return new AuthorizationAttempt(null,state,terminal,denied,diagnostic);
        }
        finishAuthorization(store,journal,operation,matched,admission,resource);
        return new AuthorizationAttempt(matched,R8StageJournal.Status.PASS,journal.view(operation).latestStageRef(),matched.recordRef(),null);
    }

    /** Actual authorization stage output. ScopeBindingRecord is a prior
     * immutable parent of the exact accepted-grant occurrence. */
    static void finishAuthorization(R8EvidenceStore store,R8StageJournal journal,
                                    R8StageJournal.Operation operation,Matched match,ContentRef admission,ContentRef resource){
        if(operation.stage()!=R8Product.Stage.AUTHORIZATION)
            throw invalid("E_SCHEMA","Scope receipt belongs to AUTHORIZATION");
        same(match.input.operationId(),operation.id(),"Actual authorization operation");
        match.requireCurrent(store);store.verifyPresent(admission);
        List<ContentRef> parents=new ArrayList<>(inputRefs(match.input));
        parents.remove(match.input.authorization());
        parents.add(match.recordRef());
        List<ContentRef> profiles=match.input.profiles().admitted();
        List<R8StageJournal.ArtifactOutput> outputs=List.of(
                new R8StageJournal.ArtifactOutput(R8StageJournal.Role.AUTHORIZATION,"ACCEPTED_GRANT",match.input.authorization(),
                        parents,profiles),
                new R8StageJournal.ArtifactOutput(R8StageJournal.Role.RESOURCE_LEDGER,"ADMISSION_SNAPSHOT",admission,
                        List.of(match.recordRef(),match.input.authorization(),match.input.guard()),profiles),
                new R8StageJournal.ArtifactOutput(R8StageJournal.Role.RESOURCE_LEDGER,"GUARD_BINDING_AND_MEASUREMENT_PLAN",match.input.guard(),
                        List.of(match.input.authorization(),match.recordRef()),profiles));
        journal.recordConfirmedScope(operation,match);
        journal.finishWithBindings(operation,R8StageJournal.Status.PASS,outputs,List.of(),resource);
    }

    /** Readable direct input declaration from the immutable existing D02 operation graph. */
    record DirectSelection(ContentRef graph,ContentRef evidence,DirectEditInput input){}
    static DirectSelection directSelection(Map<String,Object> plan,java.util.function.Function<ContentRef,Map<String,Object>> reader){
        ContentRef graphRef=ContentRef.read(plan.get("operation_graph_ref"));Map<String,Object> graph=reader.apply(graphRef);
        R8Schema.ofAsset(REQUEST_SCHEMA).validate("IntentOperationGraph",graph);
        same(plan.get("task_id"),graph.get("task_id"),"Direct graph task");same(plan.get("request_revision"),graph.get("request_revision"),"Direct graph revision");
        same(plan.get("request_ref"),graph.get("request_ref"),"Direct graph request");same(plan.get("clause_map_ref"),graph.get("clause_map_ref"),"Direct graph clauses");
        Map<String,Map<String,Object>> nodes=new LinkedHashMap<>();
        for(Object raw:Json.array(graph.get("operations"))){Map<String,Object> node=Json.object(raw);String kind=Json.text(node.get("operation_kind"));
            if(nodes.putIfAbsent(kind,node)!=null)throw invalid("E_SCHEMA","Repeated direct graph operation kind");
            if(kind.startsWith("MODEL_")&&!"NOT_APPLICABLE".equals(node.get("disposition")))throw invalid("E_PERMISSION","Direct editor graph cannot admit a model operation");
        }
        Map<String,Object> parse=nodes.get("PARSE_VALIDATE"),edit=nodes.get("EDIT_CHECK");
        if(parse==null||edit==null)throw invalid("E_SCHEMA","Direct edit requires explicit parse and preservation operations");
        for(Map<String,Object> node:List.of(parse,edit)){
            if(!"READY_FOR_AUTHORIZATION".equals(node.get("disposition")))throw invalid("E_ENFORCEMENT_UNAVAILABLE","Direct parse/preservation scope was not admitted by intent graph");
            same(ContentRef.read(plan.get("authorization_ref")),knownContent(node.get("authorization_ref")),"Direct operation grant");
            same(plan.get("resource_profile"),knownValue(node.get("resource_profile")),"Direct operation resource");
        }
        same(List.of(),parse.get("dependencies"),"Direct parse has no model predecessor");
        same(List.of(parse.get("operation_id")),edit.get("dependencies"),"Direct preservation parse predecessor");
        ContentRef evidence=ContentRef.read(parse.get("scope_evidence_ref"));Map<String,Object> source=reader.apply(evidence);
        Map<String,Object> direct=Json.object(source.get("direct_editor_input"));
        if(!direct.keySet().equals(Set.of("representation_kind","payload_ref","causal_diagnostic_ref")))throw invalid("E_SCHEMA","Exact direct input declaration required");
        String representation=Json.text(direct.get("representation_kind"));
        if(!Set.of("EDIT_PATCH","SYMBOL").contains(representation))throw invalid("E_SCHEMA","Unknown direct input representation");
        DirectEditInput input=new DirectEditInput(DirectRepresentation.valueOf(representation),ContentRef.read(direct.get("payload_ref")),ContentRef.read(direct.get("causal_diagnostic_ref")));
        same(input.payload(),knownContent(parse.get("condition_ref")),"Exact direct editor payload");
        same(plan.get("request_ref"),source.get("request_ref"),"Direct editor original request");
        same(plan.get("authorization_ref"),source.get("authorization_ref"),"Direct editor original authority");
        same(parse.get("operation_id"),source.get("operation_id"),"Direct input operation scope");
        return new DirectSelection(graphRef,evidence,input);
    }
    static DirectSelection directRevisionSelection(Map<String,Object> plan,Map<String,Object> revision,Map<String,Object> preservation,
                                                   java.util.function.Function<ContentRef,Map<String,Object>> reader){
        DirectSelection selected=directSelection(plan,reader);DirectEditInput input=selected.input();
        if(input.representation()==DirectRepresentation.EDIT_PATCH){
            same(input.payload(),ContentRef.read(revision.get("patch_ref")),"Selected direct Patch bytes");
            same(input.payload(),ContentRef.read(preservation.get("patch_ref")),"Selected direct preservation Patch bytes");
        }else{
            same(input.payload(),ContentRef.read(revision.get("candidate_raw_ref")),"Selected direct Symbol bytes");
            if(ContentRef.read(revision.get("patch_ref")).availability()!=R8EvidenceStore.Availability.NOT_CREATED||ContentRef.read(preservation.get("patch_ref")).availability()!=R8EvidenceStore.Availability.NOT_CREATED)
                throw invalid("E_ARTIFACT_CONFLICT","Direct full Symbol cannot claim an inapplicable Patch");
        }
        ContentRef cause=ContentRef.read(revision.get("repair_cause_ref"));
        if(input.causalDiagnostic().present())same(input.causalDiagnostic(),cause,"Selected direct original repair diagnostic");
        else if(cause.availability()!=R8EvidenceStore.Availability.NOT_CREATED)throw invalid("E_ARTIFACT_CONFLICT","Ordinary direct EDIT cannot fabricate a repair cause");
        same("REPAIR".equals(plan.get("operation")),input.causalDiagnostic().present(),"Selected direct repair cause applicability");
        return selected;
    }
    static void verifyDirectScopeRecord(Map<String,Object> scope,Map<String,Object> plan,Map<String,Object> revision){
        R8Schema.ofAsset(REQUEST_SCHEMA).validate("ScopeBindingRecord",scope);
        same("MATCHED",scope.get("state"),"Direct authorization scope state");same("CONFIRMED_OPERATION",scope.get("phase"),"Direct authorization phase");
        same(plan.get("task_id"),scope.get("task_id"),"Direct authorization task");same(plan.get("request_revision"),scope.get("request_revision"),"Direct authorization request revision");
        same(revision.get("original_request_ref"),scope.get("raw_ref"),"Direct authorization original source");same(ContentRef.read(plan.get("request_ref")),knownContent(scope.get("request_ref")),"Direct authorization confirmed request");
        same(plan.get("authorization_ref"),scope.get("authorization_ref"),"Direct authorization original grant");same(plan.get("resource_profile"),scope.get("resource_profile"),"Direct authorization resource profile");
        same(plan.get("target_profile"),knownValue(scope.get("target_profile")),"Direct authorization target profile");
        same("NOT_APPLICABLE",Json.object(scope.get("model_profile")).get("state"),"Direct authorization has no model profile use");
    }
    private static void checkDirectOperation(R8EvidenceStore store,Input input,Map<String,Object> plan){
        DirectSelection selected=directSelection(plan,ref->{store.verifyPresent(ref);Map<String,Object> data=store.readJson(ref);verifyContentRefs(store,data);return data;});
        same(input.directEdit().wire(),selected.input().wire(),"Actual approved direct input representation and causal bytes");
    }

    private static void checkSelectedOperation(R8EvidenceStore store,Input input,Map<String,Object> plan,R8Policy.Action action){
        ContentRef graphRef=ContentRef.read(plan.get("operation_graph_ref"));
        Map<String,Object> graph=read(store,graphRef,REQUEST_SCHEMA,"IntentOperationGraph");
        same(plan.get("task_id"),graph.get("task_id"),"Operation graph task");
        same(plan.get("request_revision"),graph.get("request_revision"),"Operation graph revision");
        same(input.request().wire(),graph.get("request_ref"),"Operation graph request");
        same(plan.get("clause_map_ref"),graph.get("clause_map_ref"),"Operation graph clause map");
        store.verifyPresent(ContentRef.read(graph.get("clause_map_ref")));
        List<Map<String,Object>> candidates=Json.array(graph.get("operations")).stream().map(Json::object)
                .filter(node->action.name().equals(node.get("operation_kind"))).toList();
        if(candidates.size()!=1)throw invalid("E_SCHEMA","Exact confirmed model operation missing or ambiguous");
        Map<String,Object> node=candidates.get(0);
        verifyContentRefs(store,node);
        if(!"READY_FOR_AUTHORIZATION".equals(node.get("disposition")))
            throw invalid("E_ENFORCEMENT_UNAVAILABLE","Confirmed model operation is not admitted by intent graph");
        same(input.authorization(),knownContent(node.get("authorization_ref")),"Selected model operation grant");
        same(plan.get("resource_profile"),knownValue(node.get("resource_profile")),"Selected model resource profile");
    }

    private static Map<String,Object> checkModel(R8EvidenceStore store,ModelScope scope,R8Policy.Action action,
                                                 Map<String,Object> profile,Object format,R8Policy.Grant grant){
        Map<String,Object> adapter=read(store,scope.adapter(),MODEL_SCHEMA,"AdapterDescriptor");
        same("REGISTERED",adapter.get("availability"),"Actual registered model adapter");
        String phase=action.name().substring("MODEL_".length());
        if(!Json.array(adapter.get("supported_phases")).contains(phase))
            throw invalid("E_CAPABILITY_UNSUPPORTED","Actual adapter cannot serve requested model phase");
        if(format!=null&&!Json.array(adapter.get("supported_format_profiles")).contains(format))
            throw invalid("E_CAPABILITY_UNSUPPORTED","Actual adapter cannot serve requested format profile");
        ContentRef implementation=ContentRef.read(adapter.get("implementation_ref"));
        ContentRef configuration=ContentRef.read(adapter.get("configuration_schema_ref"));
        store.verifyPresent(implementation);store.verifyPresent(configuration);
        String origin=Json.text(adapter.get("origin_kind"));
        if("REAL_REMOTE".equals(origin)){
            same("HTTP",adapter.get("transport_kind"),"Remote adapter transport");
            same("COUNTED_TWO_HTTP",adapter.get("count_policy"),"Remote model count policy");
            if(scope.settings()==null)throw invalid("E_ENFORCEMENT_UNAVAILABLE","Actual remote model settings unavailable");
            Map<String,Object> settings=read(store,scope.settings(),MODEL_SCHEMA,"ProviderSettings");
            same(adapter.get("adapter_id"),settings.get("adapter_id"),"Actual remote adapter");
            same(knownValue(adapter.get("provider_id")),settings.get("provider_id"),"Actual remote provider");
            same(profile,settings.get("profile"),"Actual selected model configuration");
            for(String key:List.of("decoder_policy_ref","sampler_policy_ref","request_api_version_ref","request_schema_ref"))
                store.verifyPresent(ContentRef.read(settings.get(key)));
            String provider=Json.text(settings.get("provider_id"));
            String count=Json.text(settings.get("input_count_endpoint")),generation=Json.text(settings.get("generation_endpoint"));
            grant.requireEndpoint(action,provider,count,profile);
            grant.requireEndpoint(action,provider,generation,profile);
            Map<String,Object> selection=project(settings,List.of("provider_id","adapter_id","model_id","model_revision",
                    "service_tier","reasoning_effort","store_response","output_limit_max","input_count_endpoint","generation_endpoint"));
            selection.put("origin_kind",origin);selection.put("adapter_version",adapter.get("adapter_version"));
            for(String key:List.of("decoder_policy_ref","sampler_policy_ref","request_api_version_ref","request_schema_ref"))
                selection.put(key,contentIdentity(ContentRef.read(settings.get(key))));
            return selection;
        }
        String transport=Json.text(adapter.get("transport_kind"));
        if("REAL_LOCAL".equals(origin)){
            if(!Set.of("LOCAL_CALL","IPC").contains(transport))throw invalid("E_PERMISSION","Local adapter transport differs");
            same("LOCAL_BOUNDED",adapter.get("count_policy"),"Local adapter count policy");
        }else if("REPLAY".equals(origin)){
            same("REPLAY_READ",transport,"Replay transport");
            same("NO_EXTERNAL_MODEL",adapter.get("count_policy"),"Replay count policy");
        }else if("FIXTURE".equals(origin)){
            same("FIXTURE_READ",transport,"Fixture transport");
            same("NO_EXTERNAL_MODEL",adapter.get("count_policy"),"Fixture count policy");
        }else throw invalid("E_SCHEMA","Unknown actual model origin");
        if(scope.settings()!=null)store.verifyPresent(scope.settings());
        return Json.obj("origin_kind",origin,"adapter_id",adapter.get("adapter_id"),"adapter_version",adapter.get("adapter_version"),
                "settings_ref",scope.settings()==null?R8EvidenceStore.na("No separate local settings"):R8EvidenceStore.known(contentIdentity(scope.settings())),
                "external_endpoint",R8EvidenceStore.na("No remote HTTP dispatch"));
    }

    private static List<ContentRef> inputRefs(Input input){
        LinkedHashSet<ContentRef> refs=new LinkedHashSet<>(List.of(input.raw(),input.acquisition(),input.authorization(),input.approval(),input.guard()));
        for(ContentRef ref:new ContentRef[]{input.context(),input.request(),input.plan()})if(ref!=null)refs.add(ref);
        if(input.model()!=null){refs.add(input.model().adapter());if(input.model().settings()!=null)refs.add(input.model().settings());}
        if(input.directEdit()!=null){refs.add(input.directEdit().payload());if(input.directEdit().causalDiagnostic().present())refs.add(input.directEdit().causalDiagnostic());}
        refs.addAll(input.profiles().admitted());
        return List.copyOf(refs);
    }
    private static void verifyContentRefs(R8EvidenceStore store,Object value){
        if(value instanceof Map<?,?> map){
            if(map.containsKey("availability")){
                ContentRef ref=ContentRef.read(value);
                if(ref.present())store.verifyPresent(ref);
                return;
            }
            for(Object child:map.values())verifyContentRefs(store,child);
        }else if(value instanceof List<?> values){
            for(Object child:values)verifyContentRefs(store,child);
        }
    }
    private static void verifyRequestRefs(R8EvidenceStore store,Map<String,Object> record){
        // The immutable verification projection and declared references are
        // part of the fingerprint. Actual availability of independent
        // expectations belongs to the D02 oracle report and D16 observer;
        // it cannot block a separately proved, ready model operation.
        for(var entry:record.entrySet())if(!entry.getKey().equals("verification"))verifyContentRefs(store,entry.getValue());
    }
    private static Map<String,Object> withoutAuthorization(Map<String,Object> original){
        Map<String,Object> projection=new LinkedHashMap<>(original);
        if(projection.remove("authorization_ref")==null)throw invalid("E_SCHEMA","Raw context lacks explicit authorization field");
        return projection;
    }
    private static Map<String,Object> project(Map<String,Object> source,List<String> fields){
        Map<String,Object> result=new LinkedHashMap<>();
        for(String field:fields){
            if(!source.containsKey(field)||source.get(field)==null)throw invalid("E_SCHEMA","Required exact projection field absent: "+field);
            result.put(field,source.get(field));
        }
        return result;
    }
    private static Map<String,Object> contentIdentity(ContentRef ref){
        return project(ref.wire(),List.of("artifact_id","media_type","size_bytes","sha256"));
    }
    private static String field(ProfileKind kind){return kind.name().toLowerCase(java.util.Locale.ROOT)+"_profile";}
    private static Object knownValue(Object wire){
        Map<String,Object> value=Json.object(wire);return "KNOWN".equals(value.get("state"))?value.get("value"):null;
    }
    private static ContentRef knownContent(Object wire){Object value=knownValue(wire);return value==null?null:ContentRef.read(value);}
    private static Map<String,Object> optional(ContentRef ref,String reason){
        return ref==null?R8EvidenceStore.na(reason):R8EvidenceStore.known(ref.wire());
    }
    private static Map<String,Object> read(R8EvidenceStore store,ContentRef ref,String asset,String definition){
        store.verifyPresent(ref);
        Map<String,Object> map;
        try{map=store.readJson(ref);}
        catch(AicException failure){if("E_JSON".equals(failure.code()))throw invalid("E_SCHEMA","Malformed actual "+definition);throw failure;}
        R8Schema.ofAsset(asset).validate(definition,map);
        return map;
    }
    private static void same(Object expected,Object actual,String label){
        if(!Objects.equals(expected,actual))throw invalid("E_PERMISSION",label+" differs");
    }
    private static void profileSame(Object expected,Object actual,String label){
        if(!Objects.equals(expected,actual))throw invalid("E_PROFILE_UNKNOWN",label+" differs");
    }
    private static AicException invalid(String code,String reason){return new AicException(code,reason);}
}
