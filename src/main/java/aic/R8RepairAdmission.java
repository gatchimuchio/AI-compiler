package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8EvidenceStore.RunIdentity;
import aic.R8ModelAttemptRecord.GenerationStatus;
import aic.R8StageJournal.Diagnostic;
import aic.R8StageJournal.Role;
import aic.R8StageJournal.StageView;
import aic.R8StageJournal.Status;
import aic.R8SemanticDemand.Attempt;
import aic.R8SemanticDemand.Phase;
import java.math.BigDecimal;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

/** Trusted actual repair admission. A retained plan does not dispatch or reserve a new model attempt. */
final class R8RepairAdmission {
    private static final String MODEL=R8ModelAttemptRecord.MODEL,EVIDENCE=R8ModelAttemptRecord.EVIDENCE,
            REQUEST="DP02_FinalRequestEnvelope.schema.json",EDIT="DP17_EditContract.candidate.schema.json",
            REVISION="DP17_FinalRevisionArtifacts.schema.json";
    enum Mode { EXPLICIT_USER_ACTION,AUTHORIZED_AUTOMATIC_FOLLOWUP }
    enum BaseClass { NO_ORIGINAL_BASE,VALID_BASE,STRUCTURAL_INVALID_REFERENCE,DECLARED_MISSING_FIELD,UNPARSEABLE_BASE }
    enum FailureClass { EXTRACTION_SCHEMA,SYMBOL_SYNTAX,SYMBOL_SEMANTIC,DECLARED_BASE_DEFECT,PRESERVATION_MISMATCH,SCOPE_CLOSURE_MISS }
    enum Representation { SYMBOL,EDIT_PATCH }
    record Admission(Status status,ContentRef planRef,List<Diagnostic> diagnostics){
        Admission{diagnostics=List.copyOf(diagnostics);}
    }
    record Context(RunIdentity identity,Attempt next,ContentRef request,ContentRef intent,ContentRef authorization,
                   ContentRef scopeBinding,ContentRef originalBase,ContentRef editContract,
                   ContentRef previousGeneration,ContentRef previousStage,ContentRef diagnostic,
                   ContentRef failedCandidate,FailureClass failureClass,R8Product.Stage failedStage,Mode mode){}
    /** Installed actual D17 producer. These references arise from the complete
     * original baseline or unique defect inspection and exact authorized paths;
     * the failed model candidate is never the baseline. */
    interface DefectResolver { Baseline observe(Context context); }
    record Baseline(BaseClass baseClass,ContentRef originalBase,ContentRef editContract,ContentRef diagnostic,
                    ContentRef baselineEvidence,ContentRef permittedScope,ContentRef preservationEligibility){
        Baseline{Objects.requireNonNull(baseClass);}
    }
    /** Installed actual authenticated owner/approved source boundary. A model
     * proposal or arbitrary JSON permission string must never implement this. */
    interface ExplicitAuthority { Permission observe(Context context); }
    record Permission(RunIdentity identity,String attemptId,ContentRef request,ContentRef authorization,
                      ContentRef originalBase,ContentRef editContract,ContentRef diagnostic,
                      Mode mode,ContentRef actualApproval,Set<Representation> representations,
                      boolean exactTechnicalScopeExtension){
        Permission{representations=Set.copyOf(representations);Objects.requireNonNull(mode);}
    }

    private final R8EvidenceStore store;
    private final R8StageJournal journal;
    private final R8Budget budget;
    private final DefectResolver defects;
    private final ExplicitAuthority authority;
    private final java.util.function.Supplier<ContentRef> guardedCapacity;
    private final Set<String> admittedNext=new HashSet<>(),automaticPrior=new HashSet<>();
    R8RepairAdmission(R8EvidenceStore store,R8StageJournal journal,R8Budget budget,DefectResolver resolver,ExplicitAuthority authority){
        this(store,journal,budget,resolver,authority,null);
    }
    R8RepairAdmission(R8EvidenceStore store,R8StageJournal journal,R8Budget budget,DefectResolver resolver,ExplicitAuthority authority,java.util.function.Supplier<ContentRef> guardedCapacity){
        this.store=Objects.requireNonNull(store);this.journal=Objects.requireNonNull(journal);this.budget=Objects.requireNonNull(budget);
        this.defects=resolver;this.authority=authority;this.guardedCapacity=guardedCapacity;
        same(store.identity(),journal.snapshot().identity(),"Repair admission journal");
    }

    synchronized Admission admitInitial(R8RequestScope.Matched matched,Attempt next,ContentRef actualDefectDiagnostic,String prefix){
        try{
            Map<String,Object> envelope=actualRequest(matched,next);
            same("REPAIR",envelope.get("operation"),"Explicit initial repair request operation");
            ContentRef base=R8ModelAttemptRecord.taggedRef(envelope.get("base_symbol"));
            ContentRef edit=R8ModelAttemptRecord.taggedRef(envelope.get("edit_contract"));
            present(base);present(edit);
            Map<String,Object> diagnostic=diagnostic(actualDefectDiagnostic);
            R8Product.Stage stage=R8Product.Stage.valueOf(text(diagnostic,"stage"));
            if(!Set.of(R8Product.Stage.PARSE_VALIDATE,R8Product.Stage.EDIT_CHECK).contains(stage))
                throw blocked("Explicit base defect diagnostic has no applicable typed candidate-stage identity");
            rejectUnknownOrPermission(diagnostic);
            Context context=new Context(store.identity(),next,matched.requestRef(),matched.planRef(),matched.authorizationRef(),
                    matched.recordRef(),base,edit,absent("Explicit initial repair has no earlier model attempt"),
                    absent("No earlier candidate stage"),actualDefectDiagnostic,absent("No failed generated candidate"),
                    FailureClass.DECLARED_BASE_DEFECT,stage,Mode.EXPLICIT_USER_ACTION);
            return admit(matched,envelope,context,null,prefix);
        }catch(AicException fault){return refuse(fault,actualDefectDiagnostic);}
    }

    synchronized Admission admitPrior(R8RequestScope.Matched matched,Attempt next,R8ModelAttemptRecord.Result prior,
            ContentRef actualFailureDiagnostic,Mode mode,String prefix){
        try{
            Map<String,Object> envelope=actualRequest(matched,next);
            Objects.requireNonNull(prior);Objects.requireNonNull(mode);
            if(prior.status()!=GenerationStatus.FAIL)throw blocked("Only an actual known failed candidate can trigger a follow-up");
            Map<String,Object> generation=read(prior.recordRef(),MODEL,"GenerationRecord");
            same("FAIL",generation.get("status"),"Actual previous generation record status");
            Map<String,Object> identity=object(generation.get("identity"));
            same(store.identity().wire(),identity.get("identity"),"Previous model attempt run");
            String failedId=text(identity,"attempt_id");
            if(failedId.equals(next.attemptId()))throw invalid("Repair attempt aliases the failed attempt");
            Phase previousPhase=Phase.valueOf(text(identity,"phase"));
            R8StageJournal.Attempt declared=journal.actualAttempt(failedId);same(previousPhase.name(),declared.kind().name(),"Actual previous declared model phase");same(declared.phaseOperationId(),identity.get("operation_id"),"Actual previous declared phase operation");
            if(previousPhase==Phase.INTAKE)throw blocked("An intake candidate is not a repairable generated symbol");
            R8ModelAttemptRecord.Observed observed=new R8ModelAttemptRecord.Observed(store,journal,failedId);
            Map<String,Object> failedStage=read(prior.terminalStageRef(),EVIDENCE,"StageRecord");
            same(store.identity().wire(),failedStage.get("identity"),"Failed stage run");
            same(R8StageJournal.known(failedId),failedStage.get("attempt_id"),"Failed stage attempt");
            same("FAIL",failedStage.get("status"),"Known previous failed stage");
            R8Product.Stage stage=R8Product.Stage.valueOf(text(failedStage,"stage"));
            if(!Set.of(R8Product.Stage.EXTRACT,R8Product.Stage.PARSE_VALIDATE,R8Product.Stage.EDIT_CHECK).contains(stage))
                throw blocked("Provider/transport failures and noncandidate stages cannot trigger repair");
            StageView terminal=observed.stage(stage);
            if(terminal==null||terminal.status()!=Status.FAIL||!prior.terminalStageRef().equals(terminal.latestStageRef()))
                throw invalid("Actual failed stage occurrence differs from repair cause");
            same(prior.recordRef(),observed.presentSlot(stage,Role.RESULT,"ATTEMPT_GENERATION_RECORD"),"Actual failed attempt result binding");
            observed.requirePass(R8Product.Stage.MODEL_INVOKE);
            if(stage!=R8Product.Stage.EXTRACT)observed.requirePass(R8Product.Stage.EXTRACT);
            if(stage==R8Product.Stage.EDIT_CHECK&&!observed.hasStage(R8Product.Stage.PARSE_VALIDATE,Status.PASS)){
                if(mode!=Mode.EXPLICIT_USER_ACTION||!journal.failureOnlyEdit(terminal.operation()))throw blocked("Nonpassing validation cannot authorize ordinary repair of EDIT_CHECK");
                ContentRef preservation=observed.presentSlot(stage,Role.VALIDATION,"PRESERVATION_REPORT");Map<String,Object> rejected=read(preservation,EDIT,"EditObservation");
                same(store.identity().wire(),rejected.get("identity"),"Actual rejected preservation run");same(failedId,rejected.get("attempt_id"),"Actual rejected preservation attempt");same("FAIL",rejected.get("status"),"Actual preservation rejection");
                same(R8ModelAttemptRecord.taggedRef(envelope.get("base_symbol")).wire(),rejected.get("base_ref"),"Actual rejected original base");same(R8ModelAttemptRecord.taggedRef(envelope.get("edit_contract")).wire(),rejected.get("contract_ref"),"Actual rejected original edit authority");
                observed.presentSlot(stage,Role.EDIT_DIFF,"FULL_SEMANTIC_DIFF");
            }
            Map<String,Object> invocation=read(ContentRef.read(generation.get("invocation_ref")),MODEL,"Invocation");
            same("PASS",invocation.get("state"),"Prior actual model invocation completion");
            same(identity,invocation.get("identity"),"Prior invocation identity");
            for(Object item:Json.array(invocation.get("physical_dispatches"))){
                Map<String,Object> dispatch=object(item);String state=text(dispatch,"state");
                if(Set.of("UNKNOWN","START_OBSERVED","RESERVED").contains(state))throw blocked("Previous actual dispatch commitment is unresolved");
            }
            Map<String,Object> raw=read(ContentRef.read(generation.get("raw_response_ref")),MODEL,"RawResponse");
            same(identity,raw.get("identity"),"Prior raw response identity");
            same("COMPLETE",raw.get("outcome"),"Known completed provider response");
            same(ContentRef.read(generation.get("invocation_ref")).wire(),raw.get("invocation_ref"),"Previous actual response invocation");
            Map<String,Object> priorRequest=read(ContentRef.read(generation.get("request_ref")),MODEL,"ModelRequest");
            same(matched.requestRef().wire(),priorRequest.get("request_envelope_ref"),"Unchanged original confirmed request");
            same(matched.rawRef().wire(),priorRequest.get("original_request_ref"),"Unchanged original raw request");
            same(matched.authorizationRef().wire(),priorRequest.get("authorization_ref"),"Unchanged original model authorization");
            same(matched.planRef().wire(),priorRequest.get("intent_plan_ref"),"Unchanged original confirmed intent");Map<String,Object> priorScope=read(ContentRef.read(priorRequest.get("scope_binding_ref")),REQUEST,"ScopeBindingRecord");same("MATCHED",priorScope.get("state"),"Actual prior matched original scope");same(matched.fingerprint(),priorScope.get("scope_fingerprint"),"Unchanged original request scope meaning");same(matched.authorizationRef().wire(),priorScope.get("authorization_ref"),"Unchanged original scoped authorization");same(matched.profiles().resource().wire(),priorRequest.get("resource_profile_ref"),"Unchanged original resource profile");same(envelope.get("format_profile"),priorRequest.get("format_profile"),"Unchanged original format");same(envelope.get("semantic_profile"),priorRequest.get("semantic_profile"),"Unchanged original semantic profile");same(envelope.get("target_profile"),priorRequest.get("target_profile"),"Unchanged original target");
            if(previousPhase==Phase.REPAIR)same(declared.cause().wire(),priorRequest.get("repair_cause_ref"),"Actual preceding repair plan");
            if(mode==Mode.AUTHORIZED_AUTOMATIC_FOLLOWUP){
                if(automaticPrior.contains(failedId))throw blocked("The same actual failure already has one automatic follow-up admission");
                if(previousPhase==Phase.REPAIR){
                    Map<String,Object> originalPlan=read(ContentRef.read(priorRequest.get("repair_cause_ref")),MODEL,"RepairPlan");
                    if(!"EXPLICIT_INITIAL".equals(originalPlan.get("trigger_kind")))throw blocked("Automatic chaining of a known-prior repair is forbidden");
                }
            }
            Map<String,Object> diagnostic=diagnostic(actualFailureDiagnostic);
            same(stage.name(),diagnostic.get("stage"),"Actual failed candidate diagnostic stage");
            boolean diagnosed=Json.array(failedStage.get("diagnostics")).stream().anyMatch(diagnostic::equals);
            if(!diagnosed||!journal.observesOutput(terminal.operation(),Role.DIAGNOSTIC,actualFailureDiagnostic))throw invalid("Actual failure diagnostic is not bound to the terminal candidate stage");
            rejectUnknownOrPermission(diagnostic);
            FailureClass classification=classify(stage,diagnostic,mode,observed,actualFailureDiagnostic);
            ContentRef base=R8ModelAttemptRecord.taggedRef(envelope.get("base_symbol")),edit=R8ModelAttemptRecord.taggedRef(envelope.get("edit_contract"));
            same(base.present(),edit.present(),"Actual original edit base/contract pair");
            if(!base.present()){same("GENERATE",envelope.get("operation"),"No-base repair originates only from GENERATE");same("NOT_APPLICABLE",object(envelope.get("base_symbol")).get("state"),"Explicit absence of original generation base");same("NOT_APPLICABLE",object(envelope.get("edit_contract")).get("state"),"Explicit absence of generation edit contract");if(previousPhase!=Phase.GENERATE&&previousPhase!=Phase.REPAIR)throw invalid("No-base repair source phase is not generation/repair");}
            if(base.present()){
                same(base.wire(),priorRequest.get("base_symbol_ref"),"Original edit base unchanged");
                same(edit.wire(),priorRequest.get("edit_contract_ref"),"Original edit contract unchanged");
            }else{
                require(ContentRef.read(priorRequest.get("base_symbol_ref")).availability()==R8EvidenceStore.Availability.NOT_CREATED&&ContentRef.read(priorRequest.get("edit_contract_ref")).availability()==R8EvidenceStore.Availability.NOT_CREATED,
                        "Failed candidate cannot become an original editing base");
            }
            ContentRef failedCandidate=failedCandidate(store,observed,generation,raw);
            Context context=new Context(store.identity(),next,matched.requestRef(),matched.planRef(),matched.authorizationRef(),
                    matched.recordRef(),base,edit,prior.recordRef(),prior.terminalStageRef(),actualFailureDiagnostic,failedCandidate,
                    classification,stage,mode);
            Admission result=admit(matched,envelope,context,failedId,prefix);
            if(result.status()==Status.PASS&&mode==Mode.AUTHORIZED_AUTOMATIC_FOLLOWUP)automaticPrior.add(failedId);
            return result;
        }catch(AicException fault){return refuse(fault,actualFailureDiagnostic);}
    }

    /** Recover the actual invalid private candidate when validation saw one; otherwise the actual failed extraction/response.
     * A patch or response is retained as causal input, never installed as an approved original base. */
    static ContentRef failedCandidate(R8EvidenceStore store,R8ModelAttemptRecord.Observed observed,
                                      Map<String,Object> generation,Map<String,Object> raw){
        ContentRef report=ContentRef.read(generation.get("validator_result_ref"));
        ContentRef bound=observed.slot(R8Product.Stage.PARSE_VALIDATE,Role.VALIDATION,"SEMANTIC_REPORT");
        same(report,bound,"Actual prior validation receipt");
        if(report.present()){
            Map<String,Object> validation=R8ModelAttemptRecord.read(store,report,"DP05_FinalValidationArtifacts.schema.json","ValidationRecord");
            same(store.identity().wire(),validation.get("identity"),"Actual failed candidate validation run");same(observed.attemptId(),validation.get("attempt_id"),"Actual failed candidate validation attempt");
            ContentRef candidate=ContentRef.read(validation.get("raw_ref"));if(candidate.present()){store.verifyPresent(candidate);return candidate;}
            if(candidate.availability()!=R8EvidenceStore.Availability.NOT_CREATED)throw blocked("Actual prior validator candidate bytes unavailable");
        }else if(report.availability()!=R8EvidenceStore.Availability.NOT_CREATED)throw blocked("Actual prior validation receipt unavailable");
        ContentRef symbol=ContentRef.read(generation.get("symbol_or_patch_ref"));same(symbol,observed.slot(R8Product.Stage.EXTRACT,Role.EXTRACTED,"SYMBOL_OR_PATCH_BYTES"),"Actual failed extraction representation");
        if(symbol.present()){store.verifyPresent(symbol);return symbol;}
        if(symbol.availability()!=R8EvidenceStore.Availability.NOT_CREATED)throw blocked("Actual failed representation bytes unavailable");
        ContentRef extracted=ContentRef.read(generation.get("extracted_bytes_ref"));same(extracted,observed.slot(R8Product.Stage.EXTRACT,Role.EXTRACTED,"PAYLOAD_BYTES"),"Actual extracted bytes");
        if(extracted.present()){store.verifyPresent(extracted);return extracted;}
        if(extracted.availability()!=R8EvidenceStore.Availability.NOT_CREATED)throw blocked("Actual extracted bytes unavailable");
        ContentRef response=ContentRef.read(raw.get("adapter_content_ref"));
        if(!response.present())throw blocked("Actual failed response bytes unavailable");store.verifyPresent(response);return response;
    }
    private Map<String,Object> actualRequest(R8RequestScope.Matched matched,Attempt next){
        matched.requireCurrent(store);
        same(store.identity(),next.run(),"New repair run");same(Phase.REPAIR,next.phase(),"New repair phase");
        if(matched.phase()!=R8RequestScope.Phase.CONFIRMED_OPERATION)throw invalid("Repair needs an actual confirmed request");
        if(admittedNext.contains(next.attemptId())||journal.snapshot().stages().stream().anyMatch(s->next.attemptId().equals(s.operation().attemptId())))
            throw invalid("Repair attempt identity already used");
        R8Policy.Grant grant=matched.grant();grant.require(R8Policy.Action.MODEL_REPAIR);
        same(grant.profile(),budget.profile(),"Actual repair resource profile");
        Map<String,Object> result=read(matched.requestRef(),REQUEST,"RequestEnvelope");
        same(matched.authorizationRef().wire(),result.get("authorization"),"Exact original authorization");
        same(matched.rawRef().wire(),result.get("original_request"),"Exact original request");
        return result;
    }

    private FailureClass classify(R8Product.Stage stage,Map<String,Object> diagnostic,Mode mode,
            R8ModelAttemptRecord.Observed observed,ContentRef actualDiagnostic){
        String code=text(diagnostic,"code"),category=text(diagnostic,"category");
        if("E_PRESERVATION_MISMATCH".equals(code)){
            if(mode!=Mode.EXPLICIT_USER_ACTION)throw blocked("A preservation violation cannot start automatic repair");
            same(R8Product.Stage.EDIT_CHECK,stage,"Actual preservation failure stage");
            return FailureClass.PRESERVATION_MISMATCH;
        }
        if("SCOPE_CLOSURE_MISS".equals(category)){
            same(R8Product.Stage.PARSE_VALIDATE,stage,"Actual scope closure miss stage");
            ContentRef ref=observed.presentSlot(stage,Role.VALIDATION,"MODEL_SCOPE_CONTAINMENT");
            Map<String,Object> proof=read(ref,MODEL,"ScopeContainmentRecord");
            same("FAIL",proof.get("status"),"Actual scope containment failure");
            same(actualDiagnostic.wire(),proof.get("diagnostic_ref"),"Actual scope miss diagnostic");
            require(!Json.array(proof.get("unadmitted_use_keys")).isEmpty()||!Json.array(proof.get("missing_definition_keys")).isEmpty(),
                    "Scope miss lacks an actual missing meaning or unadmitted use");
            return FailureClass.SCOPE_CLOSURE_MISS;
        }
        if(stage==R8Product.Stage.EXTRACT){
            if(!Set.of("E_SCHEMA","E_MODEL_RESPONSE").contains(code))throw blocked("Actual extraction failure is not eligible known schema failure");
            return FailureClass.EXTRACTION_SCHEMA;
        }
        if(stage==R8Product.Stage.PARSE_VALIDATE){
            ContentRef semantic=observed.slot(stage,Role.VALIDATION,"SEMANTIC_REPORT");
            if(semantic.present()){
                Map<String,Object> report=read(semantic,"DP05_FinalValidationArtifacts.schema.json","ValidationRecord");
                if("FAIL".equals(report.get("status")))return FailureClass.SYMBOL_SEMANTIC;
            }
            if("E_SCHEMA".equals(code))return FailureClass.SYMBOL_SYNTAX;
        }
        throw blocked("Actual failure is not an adopted repairable candidate cause");
    }

    private Admission admit(R8RequestScope.Matched matched,Map<String,Object> envelope,Context context,String failedId,String prefix){
        boolean initial=failedId==null;
        ContentRef permission=actualApproval(matched);
        Set<Representation> representations=context.originalBase().present()?Set.of(Representation.EDIT_PATCH):Set.of(Representation.SYMBOL);
        boolean independentPermission=!initial&&context.mode()==Mode.EXPLICIT_USER_ACTION||context.failureClass()==FailureClass.SCOPE_CLOSURE_MISS;
        if(independentPermission){
            if(authority==null)throw blocked("Actual independent repair approval/technical scope extension authority unavailable");
            Permission actual=authority.observe(context);
            if(actual==null)throw blocked("Actual independent repair approval unavailable");
            same(context.identity(),actual.identity(),"Repair approval run");same(context.next().attemptId(),actual.attemptId(),"Repair approval attempt");
            same(context.request(),actual.request(),"Repair approval original request");same(context.authorization(),actual.authorization(),"Repair approval original authorization");
            same(context.originalBase(),actual.originalBase(),"Repair approval original base");same(context.editContract(),actual.editContract(),"Repair approval original edit contract");
            same(context.diagnostic(),actual.diagnostic(),"Repair approval exact cause");same(context.mode(),actual.mode(),"Repair approval mode");
            present(actual.actualApproval());
            if(context.failureClass()==FailureClass.SCOPE_CLOSURE_MISS&&!actual.exactTechnicalScopeExtension())
                throw blocked("Actual original-meaning technical scope extension approval is unavailable");
            representations=actual.representations();permission=actual.actualApproval();
        }else if(initial&&authority!=null){
            // Optional separately observed representation permission for a user-requested initial repair.
            Permission actual=authority.observe(context);
            if(actual!=null){
                same(context.identity(),actual.identity(),"Initial repair permission run");same(context.next().attemptId(),actual.attemptId(),"Initial repair permission attempt");
                same(context.request(),actual.request(),"Initial repair permission request");same(context.authorization(),actual.authorization(),"Initial repair authorization");
                same(context.originalBase(),actual.originalBase(),"Initial repair original base");same(context.editContract(),actual.editContract(),"Initial repair original edit contract");
                same(context.diagnostic(),actual.diagnostic(),"Initial repair diagnostic");same(context.mode(),actual.mode(),"Initial repair permission mode");
                present(actual.actualApproval());permission=actual.actualApproval();representations=actual.representations();
            }
        }
        if(representations.isEmpty())throw blocked("Actual repair representation permission is empty");
        if(!context.originalBase().present()&&!representations.equals(Set.of(Representation.SYMBOL)))
            throw invalid("Generation retry without an editing base must use only SYMBOL");
        BaseClass baseClass=BaseClass.NO_ORIGINAL_BASE;
        ContentRef defect=absent("No original editing base"),scope=context.intent();
        if(context.originalBase().present()){
            if(defects==null)throw blocked("Actual D17 original base/defect resolver is unavailable");
            Baseline base=defects.observe(context);
            if(base==null)throw blocked("Actual original base/defect proof unavailable");
            same(context.originalBase(),base.originalBase(),"Original base evidence");
            same(context.editContract(),base.editContract(),"Original edit contract evidence");
            same(context.diagnostic(),base.diagnostic(),"Original base diagnostic relation");
            baseClass=base.baseClass();
            if(baseClass==BaseClass.NO_ORIGINAL_BASE||baseClass==BaseClass.UNPARSEABLE_BASE)
                throw blocked("Original edit source has no uniquely observable structural baseline");
            if(initial&&baseClass==BaseClass.VALID_BASE)throw blocked("Explicit initial repair requires a known original-base defect");
            defect=base.baselineEvidence();scope=base.permittedScope();
            verifyBaseline(context,base);
        }else if(initial)throw blocked("Explicit initial repair requires an actual original editing base");
        present(permission);present(scope);
        ContentRef remaining=retainRemaining(matched,context,prefix);
        Map<String,Object> wire=Json.obj("schema","AIC.RepairPlan/1","run_identity",context.identity().wire(),
                "request_ref",context.request().wire(),"current_attempt_id",context.next().attemptId(),
                "failed_attempt_id",initial?R8StageJournal.na("Explicit initial repair"):R8StageJournal.known(failedId),
                "source_request_operation",envelope.get("operation"),"failed_stage",context.failedStage().name(),
                "failure_class",context.failureClass().name(),"failed_candidate_ref",context.failedCandidate().wire(),
                "failure_diagnostic_ref",context.diagnostic().wire(),"original_base_ref",context.originalBase().wire(),
                "original_edit_contract_ref",context.editContract().wire(),"repair_permission_ref",permission.wire(),
                "remaining_budget_ref",remaining.wire(),"allowed_representation_kinds",representations.stream().map(Enum::name).sorted().toList(),
                "authorization_ref",context.authorization().wire(),"trigger_kind",initial?"EXPLICIT_INITIAL":"KNOWN_PRIOR_ATTEMPT",
                "authorization_mode",context.mode().name(),"base_class",baseClass.name(),"defect_baseline_ref",defect.wire(),
                "permitted_repair_scope_ref",scope.wire());
        matched.requireCurrent(store);
        ContentRef plan=store.putJson(prefix+"-repair-plan",MODEL,"RepairPlan",wire);
        admittedNext.add(context.next().attemptId());
        return new Admission(Status.PASS,plan,List.of());
    }
    private ContentRef actualApproval(R8RequestScope.Matched matched){
        Map<String,Object> scope=read(matched.recordRef(),REQUEST,"ScopeBindingRecord");
        same("MATCHED",scope.get("state"),"Actual repair request scope state");
        same(matched.authorizationRef().wire(),scope.get("authorization_ref"),"Actual repair authorization");
        ContentRef approval=ContentRef.read(scope.get("authority_approval_ref"));present(approval);return approval;
    }

    private void verifyBaseline(Context context,Baseline baseline){
        present(context.originalBase());present(context.editContract());present(baseline.baselineEvidence());present(baseline.permittedScope());
        Map<String,Object> contract=read(context.editContract(),EDIT,"EditContract");
        same(context.originalBase().wire(),contract.get("base_symbol"),"Immutable original edit contract base");
        same(context.authorization().wire(),contract.get("authorization_ref"),"Immutable original edit authorization");
        switch(baseline.baseClass()){
            case VALID_BASE -> {
                Map<String,Object> validated=read(baseline.baselineEvidence(),"DP05_FinalValidationArtifacts.schema.json","ValidationRecord");
                same("PASS",validated.get("status"),"Actual original base semantic validation");
                ContentRef raw=ContentRef.read(validated.get("raw_ref")),canonical=ContentRef.read(validated.get("canonical_ref"));
                if(!context.originalBase().equals(raw)&&!context.originalBase().equals(canonical))
                    throw invalid("Original valid baseline proof identifies a different source");
                same(context.editContract(),baseline.permittedScope(),"Exact permitted original edit scope");
            }
            case DECLARED_MISSING_FIELD -> {
                Map<String,Object> witness=read(baseline.baselineEvidence(),EDIT,"AbsentPathWitness");
                same(context.originalBase().wire(),witness.get("base_ref"),"Actual missing-field witness original base");
                same(context.originalBase().sha256(),witness.get("base_hash"),"Actual missing-field witness base digest");
                same(context.authorization().wire(),witness.get("authorization_ref"),"Actual missing-field witness original authorization");
                ContentRef originalDiagnostic=R8EditRepair.verifyWitnessOriginal(store,context.originalBase(),witness);
                if(!context.previousGeneration().present())same(context.diagnostic(),originalDiagnostic,"Initial original witness causal diagnostic");
                else if(!context.diagnostic().equals(originalDiagnostic)){
                    Map<String,Object> previous=read(context.previousGeneration(),MODEL,"GenerationRecord"),previousRequest=read(ContentRef.read(previous.get("request_ref")),MODEL,"ModelRequest");
                    Map<String,Object> priorPlan=read(ContentRef.read(previousRequest.get("repair_cause_ref")),MODEL,"RepairPlan");
                    same(baseline.baselineEvidence(),ContentRef.read(priorPlan.get("defect_baseline_ref")),"Followup preserves original absence proof");
                    same(baseline.permittedScope(),ContentRef.read(priorPlan.get("permitted_repair_scope_ref")),"Followup preserves exact original absence scope");
                    same(context.originalBase(),ContentRef.read(priorPlan.get("original_base_ref")),"Followup original base");same(context.editContract(),ContentRef.read(priorPlan.get("original_edit_contract_ref")),"Followup original edit contract");
                }
                present(ContentRef.read(witness.get("observed_parent_ref")));
                ContentRef neighbor=ContentRef.read(witness.get("neighbor_identity_ref"));
                if("UNIQUE_ORDERED_SLOT".equals(witness.get("absence_kind"))||"PHI_INCOMING_EDGE".equals(witness.get("absence_kind")))present(neighbor);
                else if(neighbor.present())present(neighbor);
                requirePermittedPath(contract,witness.get("entity"),witness.get("field_path"));
                if(!baseline.permittedScope().equals(baseline.baselineEvidence()))
                    throw invalid("Missing-field repair scope must be the exact actual typed absence witness");
            }
            case STRUCTURAL_INVALID_REFERENCE -> {
                Map<String,Object> structure=read(baseline.baselineEvidence(),REVISION,"StructureMap");
                same(context.identity().wire(),structure.get("identity"),"Actual structural defect inspection run");
                same(context.originalBase().wire(),structure.get("original_base_ref"),"Actual structural defect original base");
                same("PASS",structure.get("structural_comparison_state"),"Actual unique structural identity observation");
                if(!baseline.permittedScope().equals(baseline.baselineEvidence())&&!baseline.permittedScope().equals(context.editContract()))
                    throw invalid("Structural repair scope aliases unrelated evidence");
                // Actual D17 resolver establishes the diagnosed lexical value and unique path.
                // Every represented field permission remains within the original contract.
                for(Object item:Json.array(structure.get("required_permissions"))){
                    Map<String,Object> required=object(item);
                    String kind=text(required,"kind");
                    if(Set.of("FIELD_EXACT","FIELD_SUBTREE").contains(kind)){
                        Map<String,Object> selector=object(required.get("selector"));
                        requirePermittedPath(contract,selector.get("entity"),selector.get("path"));
                    }else if(!Set.of("REFERENCE_CLOSURE","DEPENDENCY_ABI_EFFECT_APPROVAL").contains(kind))
                        throw invalid("Structural invalid-reference proof would require an unrelated edit operation");
                }
            }
            case NO_ORIGINAL_BASE,UNPARSEABLE_BASE -> throw blocked("Actual baseline is not uniquely resolved for repair");
        }
        if(context.failureClass()==FailureClass.SCOPE_CLOSURE_MISS){
            // Read-only D17 eligibility proof for the prior candidate. This is not a
            // successful EDIT_CHECK and cannot advance the failed attempt.
            ContentRef eligibility=baseline.preservationEligibility();
            if(eligibility==null||!eligibility.present())throw blocked("Original edit scope-miss repair lacks actual preservation eligibility");
            Map<String,Object> observation=read(eligibility,EDIT,"EditObservation");
            same("PASS",observation.get("status"),"Known prior candidate obeys original preservation");
            same(context.identity().wire(),observation.get("identity"),"Actual preservation eligibility run");
            same(context.originalBase().wire(),observation.get("base_ref"),"Actual preservation eligibility original base");
            same(context.editContract().wire(),observation.get("contract_ref"),"Actual preservation eligibility original contract");
            Map<String,Object> generation=read(context.previousGeneration(),MODEL,"GenerationRecord");
            same(object(generation.get("identity")).get("attempt_id"),observation.get("attempt_id"),"Actual prior candidate preservation eligibility");
            Map<String,Object> validated=read(ContentRef.read(generation.get("validator_result_ref")),"DP05_FinalValidationArtifacts.schema.json","ValidationRecord");
            ContentRef candidate=ContentRef.read(observation.get("candidate_ref"));
            if(!candidate.equals(ContentRef.read(validated.get("canonical_ref")))&&!candidate.equals(ContentRef.read(validated.get("raw_ref"))))
                throw invalid("Preservation eligibility belongs to another candidate");
        }
    }
    private void requirePermittedPath(Map<String,Object> contract,Object entity,Object path){
        List<Object> target=Json.array(path);
        for(Object item:Json.array(contract.get("allowed_paths"))){
            Map<String,Object> rule=object(item);
            if(!Objects.equals(entity,rule.get("entity")))continue;
            List<Object> allowed=Json.array(rule.get("path"));
            if(allowed.equals(target)||"SUBTREE".equals(rule.get("coverage"))&&target.size()>=allowed.size()
                    &&target.subList(0,allowed.size()).equals(allowed))return;
        }
        throw invalid("Actual diagnosed repair path lies outside original edit authorization");
    }

    private ContentRef retainRemaining(R8RequestScope.Matched matched,Context context,String prefix){
        if(guardedCapacity!=null)return retainGuardedRemaining(matched,context,prefix);
        Map<String,Object> snapshot;
        Map<String,Object> remaining=new TreeMap<>();
        long wall;
        synchronized(budget){
            snapshot=budget.snapshot();
            if(Boolean.TRUE.equals(snapshot.get("uncertain"))||Boolean.TRUE.equals(snapshot.get("actual_known_violation")))
                throw blocked("Repair admission is frozen by unresolved or violated actual resource accounting");
            wall=budget.remainingRunWallMs();
            for(String field:List.of("model_logical_attempts","model_physical_requests","model_input_tokens","model_output_tokens",
                    "network_in_bytes","network_out_bytes","network_request_count","aggregate_input_bytes","total_artifact_bytes",
                    "io_bytes","filesystem_write_bytes","total_file_count"))remaining.put(field,Long.toString(budget.remaining(field)));
            if(budget.remaining("model_logical_attempts")<1||budget.remaining("model_input_tokens")<1
                    ||budget.remaining("model_output_tokens")<1||wall<=0)
                throw blocked("No actual remaining logical/token/wall budget for a separate repair");
            Map<String,Object> adapter=read(matched.modelScope().adapter(),MODEL,"AdapterDescriptor");
            if("REAL_REMOTE".equals(adapter.get("origin_kind"))&&(budget.remaining("model_physical_requests")<2
                    ||budget.remaining("network_request_count")<2||budget.remaining("network_in_bytes")<1||budget.remaining("network_out_bytes")<1))
                throw blocked("Remaining OpenAI repair budget cannot reserve count and generation HTTP starts");
            BigDecimal available=budget.profile().modelCost().subtract(new BigDecimal(text(snapshot,"cost_used_usd")))
                    .subtract(new BigDecimal(text(snapshot,"cost_reserved_usd")));
            if(available.signum()<0)throw blocked("No actual remaining cost reservation capacity");
            remaining.put("cost_usd",available.toPlainString());
        }
        remaining.put("run_wall_ms",Long.toString(wall));
        Map<String,Object> body=Json.obj("schema","AIC.RepairRemainingBudget/1","identity",context.identity().wire(),
                "attempt_id",context.next().attemptId(),"original_request_ref",context.request().wire(),
                "resource_profile_ref",matched.profiles().resource().wire(),"actual_ledger",snapshot,
                "remaining",remaining,"state","PRE_ADMISSION_OBSERVED");
        byte[] bytes=Json.canonicalMetadataBytes(body,matched.grant().profile().cap("per_file_bytes"),
                Math.toIntExact(matched.grant().profile().cap("parse_depth")),store::checkpointGuarded);
        // Actual price/count/whole reservation must still occur in the normal invocation preflight.
        return store.putBytes(prefix+"-repair-remaining-budget","application/json",bytes);
    }
    private ContentRef retainGuardedRemaining(R8RequestScope.Matched matched,Context context,String prefix){
        ContentRef guardedObservation=guardedCapacity.get();
        present(guardedObservation);Map<String,Object> capacity=store.readJson(guardedObservation);
        same("AIC.ModelCapacity/1",capacity.get("schema"),"Guarded repair capacity schema");
        same("REPAIR_ADMISSION",capacity.get("purpose"),"Guarded repair capacity purpose");
        same(context.identity().wire(),capacity.get("identity"),"Guarded repair capacity run");
        same(context.next().operationId(),capacity.get("operation_id"),"Guarded repair capacity operation");
        same(store.guardRef(matched.guardRef()).wire(),capacity.get("binding_ref"),"Guarded repair capacity binding");
        Map<String,Object> snapshot=object(capacity.get("actual_ledger")),remaining=new TreeMap<>(object(capacity.get("remaining")));
        if(Boolean.TRUE.equals(snapshot.get("uncertain"))||Boolean.TRUE.equals(snapshot.get("actual_known_violation")))
            throw blocked("Repair admission is frozen by unresolved or violated authoritative resource accounting");
        if(R8Budget.unsigned(remaining.get("model_logical_attempts"))<1||R8Budget.unsigned(remaining.get("model_input_tokens"))<1||
                R8Budget.unsigned(remaining.get("model_output_tokens"))<1||R8Budget.unsigned(capacity.get("run_wall_ms"))<1||
                R8Budget.unsigned(capacity.get("wall_ms"))<1)
            throw blocked("No authoritative remaining logical/token/wall budget for a separate repair");
        Map<String,Object> adapter=read(matched.modelScope().adapter(),MODEL,"AdapterDescriptor");
        if("REAL_REMOTE".equals(adapter.get("origin_kind"))&&(R8Budget.unsigned(remaining.get("model_physical_requests"))<2||
                R8Budget.unsigned(remaining.get("network_request_count"))<2||R8Budget.unsigned(remaining.get("network_in_bytes"))<1||
                R8Budget.unsigned(remaining.get("network_out_bytes"))<1))
            throw blocked("Authoritative remaining OpenAI repair budget cannot reserve count and generation HTTP starts");
        BigDecimal available=new BigDecimal(text(capacity,"remaining_cost_usd"));
        if(available.signum()<0)throw blocked("No authoritative remaining cost reservation capacity");
        remaining.put("cost_usd",available.toPlainString());remaining.put("run_wall_ms",capacity.get("run_wall_ms"));
        Map<String,Object> body=Json.obj("schema","AIC.RepairRemainingBudget/1","identity",context.identity().wire(),
                "attempt_id",context.next().attemptId(),"original_request_ref",context.request().wire(),
                "resource_profile_ref",matched.profiles().resource().wire(),"actual_ledger",snapshot,"guard_capacity_ref",guardedObservation.wire(),
                "remaining",remaining,"state","PRE_ADMISSION_OBSERVED");
        byte[] bytes=Json.canonicalMetadataBytes(body,matched.grant().profile().cap("per_file_bytes"),
                Math.toIntExact(matched.grant().profile().cap("parse_depth")),store::checkpointGuarded);
        return store.putBytes(prefix+"-repair-remaining-budget","application/json",bytes);
    }

    private Map<String,Object> diagnostic(ContentRef ref){return read(ref,EVIDENCE,"Diagnostic");}
    private static void rejectUnknownOrPermission(Map<String,Object> actual){
        if(Set.of("UNKNOWN","PARTIAL","STARTED").contains(text(actual,"effects_state")))
            throw blocked("Actual candidate failure has unresolved or ongoing effects");
        String code=text(actual,"code");
        if(Set.of("E_PERMISSION","E_ENFORCEMENT_UNAVAILABLE","E_DEADLINE","E_LIMIT","E_RESOURCE_LIMIT",
                "E_PROFILE_UNKNOWN","E_ARTIFACT_CONFLICT","E_CAPABILITY_UNSUPPORTED").contains(code))
            throw blocked("Actual authority/resource/profile failure is not eligible model repair");
    }
    private Admission refuse(AicException fault,ContentRef cause){
        Status status=switch(fault.code()){
            case "E_PERMISSION","E_ARTIFACT_CONFLICT","E_SCHEMA"->Status.REJECTED;
            case "E_DEADLINE"->Status.TIMEOUT;
            default->Status.BLOCKED;
        };
        ContentRef actual=absent("No verified repair diagnostic reference");
        if(cause!=null&&cause.present())try{store.verifyPresent(cause);actual=cause;}catch(AicException unavailable){/* preserve explicit absence */}
        Diagnostic d=Diagnostic.simple(R8Product.Stage.REQUEST_CHECK,fault.code(),"REPAIR_ADMISSION",R8StageJournal.Severity.ERROR,
                fault.getMessage(),actual,R8StageJournal.Effects.NO_EFFECT);
        return new Admission(status,absent("No actual admissible repair plan"),List.of(d));
    }
    private Map<String,Object> read(ContentRef ref,String schema,String definition){return R8ModelAttemptRecord.read(store,ref,schema,definition);}
    private void present(ContentRef ref){if(ref==null||!ref.present())throw blocked("Required actual repair evidence unavailable");store.verifyPresent(ref);}
    private static Map<String,Object> object(Object v){return Json.object(v);}
    private static String text(Map<String,Object> m,String k){return Json.text(m.get(k));}
    private static ContentRef absent(String why){return ContentRef.notCreated(why);}
    private static AicException blocked(String reason){return new AicException("E_REQUIRED_UNRESOLVED",reason);}
    private static AicException invalid(String reason){return new AicException("E_ARTIFACT_CONFLICT",reason);}
    private static void require(boolean condition,String reason){if(!condition)throw invalid(reason);}
    private static void same(Object expected,Object actual,String reason){if(!Objects.equals(expected,actual))throw invalid(reason+" differs");}
}
