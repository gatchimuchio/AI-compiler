package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8StageJournal.*;
import static aic.R8EditGraph.*;
import static aic.R8EditTransaction.*;
import java.util.*;

/** Immutable revision snapshots. Publication advances by independent observations, never by rewriting a prior revision. */
final class R8EditRevision {
    private final R8EvidenceStore store;
    private final R8StageJournal journal;
    R8EditRevision(R8EvidenceStore store,R8StageJournal journal){
        this.store=Objects.requireNonNull(store);this.journal=Objects.requireNonNull(journal);
        if(!store.identity().equals(journal.snapshot().identity()))throw invalid("Revision journal belongs to another run");
    }

    ContentRef retain(Baseline base,String attempt,ContentRef parent,ContentRef cause,Applied patch,
                      ContentRef candidate,R8SemanticValidation.Accepted accepted,R8EditEvidence.Comparison comparison,
                      ContentRef independentVerification,String prefix){return retainActual(base,attempt,parent,cause,patch,patch==null?none("No patch input"):patch.patch(),patch==null?List.of():patch.operationTrace(),candidate,accepted,comparison,independentVerification,prefix);}
    ContentRef retainFailedPatch(Baseline base,String attempt,ContentRef parent,ContentRef cause,ContentRef patchRef,PatchResult failed,String prefix){
        if(failed.success()||failed.failure()==null)throw invalid("Failed revision requires actual failed private patch outcome");store.verifyPresent(patchRef);
        return retainActual(base,attempt,parent,cause,null,patchRef,failed.operationTrace(),null,null,null,null,prefix);
    }
    private ContentRef retainActual(Baseline base,String attempt,ContentRef parent,ContentRef cause,Applied patch,ContentRef patchRef,List<Map<String,Object>> operationTrace,
                      ContentRef candidate,R8SemanticValidation.Accepted accepted,R8EditEvidence.Comparison comparison,ContentRef independentVerification,String prefix){
        if(base.store!=store)throw invalid("Revision base belongs to another run");base.scope.requireCurrent(store);
        Map<String,Object> envelope=request(base.scope,base.selection);

        String operation=Json.text(envelope.get("operation"));
        if(!Set.of("EDIT","REPAIR").contains(operation))throw invalid("Revision operation must be EDIT or REPAIR");
        same(base.base(),R8ModelAttemptRecord.taggedRef(envelope.get("base_symbol")),"Original editing baseline");same(base.contractRef(),R8ModelAttemptRecord.taggedRef(envelope.get("edit_contract")),"Original editing authority");
        Attempt declared=journal.actualAttempt(attempt);if(!Set.of(AttemptKind.EDIT,AttemptKind.REPAIR,AttemptKind.DIRECT).contains(declared.kind()))throw invalid("Editing revision requires actual editing occurrence");
        if(declared.kind()==AttemptKind.REPAIR)operation="REPAIR";
        if(declared.kind()==AttemptKind.DIRECT){
            if(journal.directEditScope(attempt)!=base.scope||base.scope.directEdit()==null)throw invalid("Direct revision lacks actual admitted editor authority");
            boolean directPatch=base.scope.directEdit().representation()==R8RequestScope.DirectRepresentation.EDIT_PATCH;
            if(directPatch!=patchRef.present()||directPatch&&!base.scope.directEdit().payload().equals(patchRef))throw invalid("Direct revision differs from original explicit input representation");
            if(!directPatch&&candidate!=null&&candidate.present()&&!base.scope.directEdit().payload().equals(candidate))throw invalid("Direct revision differs from exact approved Symbol bytes");
            if("REPAIR".equals(operation)&&!"UNIQUE_PARSEABLE_DEFECT".equals(base.baseClass))throw invalid("Direct repair revision lacks actual original-defect baseline");
            if(!base.scope.directEdit().causalDiagnostic().equals(declared.cause()))throw invalid("Direct revision cause differs from actual editor authorization");
        }
        if(patch!=null){if(candidate!=null&&candidate.present()&&!patch.candidate().equals(candidate))throw invalid("Revision candidate differs from actual patch output");candidate=patch.candidate();}
        candidate=optional(candidate,"No private candidate observed");parent=optional(parent,"No validated parent revision supplied");cause=optional(cause,"No repair cause supplied");
        if(declared.kind()==AttemptKind.DIRECT&&declared.cause().present())same(declared.cause(),cause,"Direct revision must retain actual original defect cause");
        PriorFailure failed=null;
        if(declared.kind()==AttemptKind.REPAIR){if(cause.present())same(declared.cause(),cause,"Actual editing repair cause");cause=declared.cause();failed=verifyRepairCause(base.scope,envelope,declared,cause,base);}
        else if(cause.present()&&!cause.equals(declared.cause()))throw invalid("Editing revision cause differs from declared attempt");
        if(failed!=null&&!parent.present()){
            var terminal=R8ModelAttemptRecord.read(store,failed.generation().terminalStageRef(),R8ModelAttemptRecord.EVIDENCE,"StageRecord");
            if(!"EXTRACT".equals(terminal.get("stage")))throw blocked("Actual previous private candidate revision is required for a repair continuation");
            parent=retain(base,failed.attempt().id(),null,failed.attempt().cause(),null,null,null,null,null,prefix+"-prior-extraction");
        }
        if(parent.present()){if(failed!=null&&failed.attempt().id().equals(store.readJson(parent).get("attempt_id")))verifyEditableRepairParent(parent,base,failed);else verifyParent(parent,base);}
        if(cause.present())store.verifyPresent(cause);
        if(candidate.present())store.verifyPresent(candidate);
        ContentRef semantic=accepted==null?none("No accepted semantic validation"):accepted.reportRef();
        ContentRef structure=comparison==null?none("No structure comparison"):comparison.structure();
        ContentRef observation=comparison==null?none("No preservation observation"):comparison.observation();
        List<StageView> actual=actualStages(attempt);
        StageView parse=one(actual,R8Product.Stage.PARSE_VALIDATE),edit=one(actual,R8Product.Stage.EDIT_CHECK);
        if(accepted!=null&&(parse==null||parse.status()!=Status.PASS||!parse.outputRefs().containsAll(List.of(accepted.typedRef(),accepted.reportRef()))))throw invalid("Revision semantic output lacks observed successful producer");
        var observed=new R8ModelAttemptRecord.Observed(store,journal,attempt);ContentRef actualSemantic=observed.slot(R8Product.Stage.PARSE_VALIDATE,Role.VALIDATION,"SEMANTIC_REPORT");
        if(actualSemantic.present()){if(accepted!=null)same(accepted.reportRef(),actualSemantic,"Actual accepted semantic report");Map<String,Object> validation=validation(actualSemantic,attempt,envelope);semantic=actualSemantic;ContentRef raw=ContentRef.read(validation.get("raw_ref"));if(raw.present()&&!(patchRef.present()&&patch==null)){if(candidate.present()&&!candidate.equals(raw)&&!candidate.equals(ContentRef.read(validation.get("canonical_ref"))))throw invalid("Editing revision candidate diverges from validated raw symbol");store.verifyPresent(raw);candidate=raw;}}
        else if(accepted!=null)throw invalid("Accepted semantic evidence is not bound to the actual stage");
        if(comparison!=null&&(edit==null||edit.status()!=comparison.status()||!edit.outputRefs().containsAll(List.of(observation,comparison.fullDiff()))))throw invalid("Revision comparison lacks actual applicable EDIT_CHECK terminal observation");
        if(comparison==null){ContentRef actualRejection=observed.slot(R8Product.Stage.EDIT_CHECK,Role.VALIDATION,"PRESERVATION_REPORT");if(actualRejection.present()){
            if(edit==null||edit.status()!=Status.FAIL||candidate.present()||!patchRef.present()||!journal.failureOnlyEdit(edit.operation()))throw invalid("Private rejection observation has no actual failed pre-candidate edit");var report=R8ModelAttemptRecord.read(store,actualRejection,"DP17_EditContract.candidate.schema.json","EditObservation");same(store.identity().wire(),report.get("identity"),"Actual rejected edit run");same(attempt,report.get("attempt_id"),"Actual rejected edit attempt");same(base.base().wire(),report.get("base_ref"),"Rejected original base");same(base.contractRef().wire(),report.get("contract_ref"),"Rejected edit authority");same(patchRef.wire(),report.get("patch_ref"),"Rejected private Patch");same("FAIL",report.get("status"),"Actual rejected edit classification");same(R8EvidenceStore.Availability.NOT_CREATED,ContentRef.read(report.get("candidate_ref")).availability(),"Rejected candidate absence");observation=actualRejection;
            ContentRef full=observed.presentSlot(R8Product.Stage.EDIT_CHECK,Role.EDIT_DIFF,"FULL_SEMANTIC_DIFF");Map<String,Object> diff=store.readJson(full);same(observation,ContentRef.read(diff.get("edit_observation_ref")),"Actual private rejection diff observation");structure=ContentRef.read(diff.get("structure_map_ref"));Map<String,Object> map=R8ModelAttemptRecord.read(store,structure,REVISION,"StructureMap");same(attempt,map.get("attempt_id"),"Actual private rejection structure attempt");same(base.base().wire(),map.get("original_base_ref"),"Actual private rejection structure base");same("FAIL",map.get("structural_comparison_state"),"Actual private rejection structure verdict");same(R8EvidenceStore.Availability.NOT_CREATED,ContentRef.read(map.get("candidate_ref")).availability(),"Private rejection structure candidate absence");
        }}
        independentVerification=verifiedIndependent(actual,independentVerification);
        String state=state(candidate,parse,edit,actual);if(patchRef.present()&&patch==null&&!candidate.present()&&(edit==null||!edit.status().terminal())&&(parse==null||!parse.status().terminal()))state="FAILED";
        String verdict=edit==null||!edit.status().terminal()?"NOT_RUN":switch(edit.status()){case PASS->"PASS";case FAIL->"FAIL";case BLOCKED->"BLOCKED";case REJECTED->"REJECTED";default->"UNKNOWN";};
        if("READY_FOR_AUTHORIZED_DOWNSTREAM".equals(state)&&(accepted==null||!semantic.present()||comparison==null||comparison.status()!=Status.PASS))throw blocked("Applicable editing revision readiness requires actual accepted validation and preservation evidence");
        List<Map<String,Object>> stages=stageRows(actual);
        Map<String,Object> value=Json.obj("schema","AIC.EditRevisionState/1","identity",store.identity().wire(),"attempt_id",attempt,"operation",operation,
                "request_envelope_ref",base.scope.requestRef().wire(),"original_request_ref",ContentRef.read(envelope.get("original_request")).wire(),"intent_plan_ref",base.scope.planRef().wire(),"authorization_ref",base.scope.authorizationRef().wire(),"resource_profile_ref",base.scope.profiles().resource().wire(),
                "format_profile_ref",base.selection.formatProfile,"semantic_profile_ref",base.selection.semanticProfile,"target_profile_ref",envelope.get("target_profile"),"original_base_class",base.baseClass,
                "original_base_raw_ref",base.base().wire(),"original_base_structure_ref",base.structureRef().wire(),"original_base_semantic_ref",base.validationRef().wire(),"parent_revision_ref",parent.wire(),"edit_contract_ref",base.contractRef().wire(),"repair_cause_ref",cause.wire(),"patch_ref",patchRef.wire(),
                "candidate_raw_ref",candidate.wire(),"candidate_semantic_ref",semantic.wire(),"structure_map_ref",structure.wire(),"edit_observation_ref",observation.wire(),"operation_trace",operationTrace,"structure_verdict",verdict,"independent_verification_ref",independentVerification.wire(),"stages",stages,
                "result_manifest_ref",none("No publication observed at this snapshot").wire(),"commit_observation_ref",none("No separate publication observation").wire(),"actual_revision_state",state);
        return store.putJson(prefix,REVISION,"RevisionState",value);
    }

    /** The schema's GENERATED_ATTEMPT_NO_APPROVED_BASE family covers both the initial generated attempt
     * and its separately admitted full-SYMBOL repair. Each snapshot retains actual stage and cause records. */
    ContentRef retainGeneratedAttempt(R8RequestScope.Matched scope,R8FormatCodec.Selection selection,String attempt,
                                      ContentRef parent,R8ModelAttemptRecord.Result generation,
                                      ContentRef independentVerification,String prefix){
        scope.requireCurrent(store);Map<String,Object> envelope=request(scope,selection);
        same("GENERATE",envelope.get("operation"),"Generated lineage original operation");
        requireNoBase(envelope);Attempt declared=journal.actualAttempt(attempt);
        if(declared.kind()!=AttemptKind.GENERATE&&declared.kind()!=AttemptKind.REPAIR)throw invalid("No-base revision requires actual generation or generation repair attempt");
        if(generation==null){same(scope.operationId(),declared.phaseOperationId(),"Current admitted phase operation");if(!Set.of(scope.requestRef(),scope.planRef(),scope.rawRef(),scope.recordRef()).contains(declared.source()))throw invalid("Admitted generation does not identify its accepted source");}
        List<StageView> actual=actualStages(attempt);R8ModelAttemptRecord.Observed observed=new R8ModelAttemptRecord.Observed(store,journal,attempt);
        ContentRef cause=none("Initial generated attempt has no repair cause");parent=optional(parent,"No preceding no-base revision");
        if(declared.kind()==AttemptKind.REPAIR){
            cause=declared.cause();PriorFailure failed=verifyRepairCause(scope,envelope,declared,cause,null);
            if(parent.present())verifyGeneratedParent(parent,scope,selection,failed);
            else{
                // The failed prior model result is retained in its own original attempt, even if no revision snapshot had yet been requested.
                parent=retainGeneratedAttempt(scope,selection,failed.attempt().id(),null,failed.generation(),null,prefix+"-prior");
            }
        }else if(parent.present())throw invalid("Initial generated attempt has no prior generated revision");
        if(one(actual,R8Product.Stage.EDIT_CHECK)!=null&&one(actual,R8Product.Stage.EDIT_CHECK).status()!=Status.NOT_APPLICABLE)
            throw invalid("No-base generated attempt cannot have an applicable EDIT_CHECK");
        Map<String,Object> record=generation==null?null:actualGeneration(scope,declared,observed,generation);
        if(record==null&&observed.ordered().stream().anyMatch(s->s.status().terminal()&&s.status()!=Status.NOT_APPLICABLE)&&
                observed.ordered().stream().noneMatch(s->s.status()==Status.RUNNING||s.status()==Status.READY)
                &&(observed.stage(R8Product.Stage.PARSE_VALIDATE)!=null&&observed.stage(R8Product.Stage.PARSE_VALIDATE).status().terminal()
                   ||observed.ordered().stream().anyMatch(s->!Set.of(Status.PASS,Status.NOT_RUN,Status.NOT_APPLICABLE).contains(s.status()))))
            throw blocked("Actual closed generated attempt needs its immutable GenerationRecord");
        ContentRef semantic=observed.slot(R8Product.Stage.PARSE_VALIDATE,Role.VALIDATION,"SEMANTIC_REPORT");
        ContentRef candidate=observed.slot(R8Product.Stage.EXTRACT,Role.EXTRACTED,"SYMBOL_OR_PATCH_BYTES");
        if(semantic.present()){
            Map<String,Object> receipt=validation(semantic,attempt,envelope);
            ContentRef raw=ContentRef.read(receipt.get("raw_ref"));
            if(raw.present()){store.verifyPresent(raw);candidate=raw;}
            else if(raw.availability()!=R8EvidenceStore.Availability.NOT_CREATED)throw blocked("Actual generated candidate raw bytes are unavailable");
        }
        if(candidate.present())store.verifyPresent(candidate);
        else if(candidate.availability()!=R8EvidenceStore.Availability.NOT_CREATED)throw blocked("Actual generated candidate is unavailable");
        independentVerification=verifiedIndependent(actual,independentVerification);
        boolean ready=record!=null&&"COMPLETE".equals(record.get("status"));
        if(ready){
            observed.requirePass(R8Product.Stage.PARSE_VALIDATE);Map<String,Object> receipt=validation(semantic,attempt,envelope);same("PASS",receipt.get("status"),"Actual generated validator acceptance");
            ContentRef canonical=observed.presentSlot(R8Product.Stage.PARSE_VALIDATE,Role.SYMBOL,"CANONICAL_CANDIDATE");same(canonical,ContentRef.read(receipt.get("canonical_ref")),"Actual accepted canonical symbol");
            observed.presentSlot(R8Product.Stage.PARSE_VALIDATE,Role.IR,"TYPED_IR");observed.presentSlot(R8Product.Stage.PARSE_VALIDATE,Role.SOURCE_MAP,"CANONICAL_IDS");
            ContentRef containment=observed.presentSlot(R8Product.Stage.PARSE_VALIDATE,Role.VALIDATION,"MODEL_SCOPE_CONTAINMENT");
            Map<String,Object> proof=R8ModelAttemptRecord.read(store,containment,R8ModelAttemptRecord.MODEL,"ScopeContainmentRecord");
            same("PASS",proof.get("status"),"Actual generated model scope");same(record.get("identity"),proof.get("identity"),"Current generated containment occurrence");
            same(canonical,ContentRef.read(proof.get("actual_candidate_ref")),"Actual scoped candidate");same(semantic,ContentRef.read(proof.get("full_validator_ref")),"Actual scoped validator");
        }
        String state=generatedState(candidate,actual,record,ready);
        ContentRef noBase=none("Generated request has no approved original edit baseline"),noContract=none("Original generation authorized no EditContract");
        Map<String,Object> value=Json.obj("schema","AIC.EditRevisionState/1","identity",store.identity().wire(),"attempt_id",attempt,"operation","GENERATE_REPAIR_ATTEMPT",
                "request_envelope_ref",scope.requestRef().wire(),"original_request_ref",scope.rawRef().wire(),"intent_plan_ref",scope.planRef().wire(),"authorization_ref",scope.authorizationRef().wire(),"resource_profile_ref",scope.profiles().resource().wire(),
                "format_profile_ref",selection.formatProfile,"semantic_profile_ref",selection.semanticProfile,"target_profile_ref",envelope.get("target_profile"),"original_base_class","GENERATED_ATTEMPT_NO_APPROVED_BASE",
                "original_base_raw_ref",noBase.wire(),"original_base_structure_ref",noBase.wire(),"original_base_semantic_ref",noBase.wire(),"parent_revision_ref",parent.wire(),"edit_contract_ref",noContract.wire(),"repair_cause_ref",cause.wire(),"patch_ref",none("Only full SYMBOL is authorized for generation repair").wire(),
                "candidate_raw_ref",candidate.wire(),"candidate_semantic_ref",semantic.wire(),"structure_map_ref",none("Original edit comparison is inapplicable").wire(),"edit_observation_ref",none("Original edit preservation is inapplicable").wire(),"operation_trace",List.of(),"structure_verdict","NOT_RUN",
                "independent_verification_ref",independentVerification.wire(),"stages",stageRows(actual),"result_manifest_ref",none("No publication observed at this snapshot").wire(),"commit_observation_ref",none("No separate publication observation").wire(),"actual_revision_state",state);
        return store.putJson(prefix,REVISION,"RevisionState",value);
    }
    private record PriorFailure(Attempt attempt,R8ModelAttemptRecord.Result generation,ContentRef candidate,ContentRef diagnostic){}
    private PriorFailure verifyRepairCause(R8RequestScope.Matched scope,Map<String,Object> envelope,Attempt attempt,ContentRef cause,Baseline original){
        same(AttemptKind.REPAIR,attempt.kind(),"Actual repair attempt");same(attempt.cause(),cause,"Actual declared repair cause");
        Map<String,Object> plan=R8ModelAttemptRecord.read(store,cause,R8ModelAttemptRecord.MODEL,"RepairPlan");
        same(store.identity().wire(),plan.get("run_identity"),"Repair cause run");same(attempt.id(),plan.get("current_attempt_id"),"Current repair attempt");
        same(scope.requestRef(),ContentRef.read(plan.get("request_ref")),"Repair original request");same(scope.authorizationRef(),ContentRef.read(plan.get("authorization_ref")),"Repair unchanged authority");
        same(envelope.get("operation"),plan.get("source_request_operation"),"Original request operation");
        for(String ref:List.of("repair_permission_ref","remaining_budget_ref","permitted_repair_scope_ref","failure_diagnostic_ref"))store.verifyPresent(ContentRef.read(plan.get(ref)));
        if(original==null){
            requireNoBase(envelope);same("NO_ORIGINAL_BASE",plan.get("base_class"),"Generation repair base class");
            requireAbsent(ContentRef.read(plan.get("original_base_ref")),"Generation original base");requireAbsent(ContentRef.read(plan.get("original_edit_contract_ref")),"Generation edit contract");
            requireAbsent(ContentRef.read(plan.get("defect_baseline_ref")),"Generation baseline witness");
            same(List.of("SYMBOL"),plan.get("allowed_representation_kinds"),"Generation repair representation");same(scope.planRef(),ContentRef.read(plan.get("permitted_repair_scope_ref")),"Generation repair original confirmed intent");
            if(!Set.of("EXTRACTION_SCHEMA","SYMBOL_SYNTAX","SYMBOL_SEMANTIC","SCOPE_CLOSURE_MISS").contains(plan.get("failure_class")))throw invalid("No-base generation repair has no eligible known failure");
        }else{
            same(original.base(),ContentRef.read(plan.get("original_base_ref")),"Repair immutable original base");same(original.contractRef(),ContentRef.read(plan.get("original_edit_contract_ref")),"Repair immutable edit authority");
        }
        ContentRef diagnostic=ContentRef.read(plan.get("failure_diagnostic_ref"));
        if("EXPLICIT_INITIAL".equals(plan.get("trigger_kind"))){
            if(original==null||attempt.previousAttempt()!=null)throw invalid("Explicit initial repair needs an actual original defective edit target");
            return null;
        }
        same("KNOWN_PRIOR_ATTEMPT",plan.get("trigger_kind"),"Actual repair trigger");
        String priorId=attempt.previousAttempt();if(priorId==null||priorId.equals(attempt.id()))throw invalid("Repair attempt does not identify distinct actual failed predecessor");
        same(R8StageJournal.known(priorId),plan.get("failed_attempt_id"),"Repair actual prior attempt identity");Attempt prior=journal.actualAttempt(priorId);
        if(original==null&&prior.kind()!=AttemptKind.GENERATE&&prior.kind()!=AttemptKind.REPAIR)throw invalid("No-base repair predecessor is not an actual generated attempt");
        if(original!=null&&prior.kind()!=AttemptKind.EDIT&&prior.kind()!=AttemptKind.REPAIR)throw invalid("Edit repair predecessor does not derive from original target");
        R8Product.Stage stage=R8Product.Stage.valueOf(Json.text(plan.get("failed_stage")));
        if(!Set.of(R8Product.Stage.EXTRACT,R8Product.Stage.PARSE_VALIDATE,R8Product.Stage.EDIT_CHECK).contains(stage)||original==null&&stage==R8Product.Stage.EDIT_CHECK)
            throw invalid("Repair cause not a known applicable candidate failure");
        R8ModelAttemptRecord.Observed observed=new R8ModelAttemptRecord.Observed(store,journal,priorId);StageView view=observed.stage(stage);
        if(view==null||view.status()!=Status.FAIL||!journal.observesOutput(view.operation(),Role.DIAGNOSTIC,diagnostic))throw invalid("Repair cause lacks exact prior terminal diagnostic producer");
        Map<String,Object> observedDiagnostic=R8ModelAttemptRecord.read(store,diagnostic,R8ModelAttemptRecord.EVIDENCE,"Diagnostic");
        if(view.diagnostics().stream().noneMatch(d->d.wire().equals(observedDiagnostic)))throw invalid("Repair diagnostic differs from actual terminal occurrence");
        if(Set.of("UNKNOWN","PARTIAL","STARTED").contains(observedDiagnostic.get("effects_state")))throw blocked("Unresolved prior effects cannot authorize repair");
        observed.requirePass(R8Product.Stage.MODEL_INVOKE);
        if(stage!=R8Product.Stage.EXTRACT)observed.requirePass(R8Product.Stage.EXTRACT);
        ContentRef generationRef=observed.presentSlot(stage,Role.RESULT,"ATTEMPT_GENERATION_RECORD");
        var generation=new R8ModelAttemptRecord.Result(generationRef,view.latestStageRef(),R8ModelAttemptRecord.GenerationStatus.FAIL);
        Map<String,Object> record=actualGeneration(scope,prior,observed,generation);
        Map<String,Object> raw=R8ModelAttemptRecord.read(store,ContentRef.read(record.get("raw_response_ref")),R8ModelAttemptRecord.MODEL,"RawResponse");
        same("COMPLETE",raw.get("outcome"),"Actual completed prior model response");
        Map<String,Object> invocation=R8ModelAttemptRecord.read(store,ContentRef.read(record.get("invocation_ref")),R8ModelAttemptRecord.MODEL,"Invocation");
        same("PASS",invocation.get("state"),"Known prior actual invocation");
        for(Object dispatch: array(invocation.get("physical_dispatches")))if(Set.of("UNKNOWN","START_OBSERVED","RESERVED").contains(Json.object(dispatch).get("state")))throw blocked("Unresolved prior model dispatch");
        ContentRef candidate=R8RepairAdmission.failedCandidate(store,observed,record,raw);
        same(candidate,ContentRef.read(plan.get("failed_candidate_ref")),"Exact causal failed candidate or extraction response");
        return new PriorFailure(prior,generation,candidate,diagnostic);
    }
    private Map<String,Object> actualGeneration(R8RequestScope.Matched scope,Attempt declared,R8ModelAttemptRecord.Observed observed,R8ModelAttemptRecord.Result result){
        Map<String,Object> record=R8ModelAttemptRecord.read(store,result.recordRef(),R8ModelAttemptRecord.MODEL,"GenerationRecord");
        same(result.status().name(),record.get("status"),"Actual GenerationRecord result");Map<String,Object> id=Json.object(record.get("identity"));
        same(store.identity().wire(),id.get("identity"),"Actual GenerationRecord run");same(declared.id(),id.get("attempt_id"),"Actual GenerationRecord attempt");same(declared.kind().name(),id.get("phase"),"Actual GenerationRecord phase");same(declared.phaseOperationId(),id.get("operation_id"),"Actual GenerationRecord operation");
        StageView terminal=observed.ordered().stream().filter(s->s.latestStageRef().equals(result.terminalStageRef())).findFirst().orElseThrow(()->invalid("Generation terminal observation belongs to another attempt"));
        same(R8ModelAttemptRecord.classify(terminal.status()),result.status(),"Actual terminal generation status");
        ContentRef bound=observed.slot(terminal.operation().stage(),Role.RESULT,"ATTEMPT_GENERATION_RECORD");
        if(bound.present())same(bound,result.recordRef(),"Actual bound GenerationRecord");
        else if(observed.ordered().stream().anyMatch(s->s.status()==Status.READY||s.status()==Status.RUNNING))throw invalid("Unbound model record cannot describe a live attempt");
        List<Map<String,Object>> diagnostics=new ArrayList<>();
        for(StageView view:observed.ordered())if(view.operation().stage()!=terminal.operation().stage())for(Diagnostic d:view.diagnostics())diagnostics.add(d.wire());
        for(Diagnostic d:terminal.diagnostics())diagnostics.add(d.wire());same(diagnostics,record.get("diagnostics"),"Actual retained generation diagnostics");
        for(Object raw:array(record.get("stage_refs"))){
            ContentRef ref=ContentRef.read(raw);if(!observed.snapshot().stageRefs().contains(ref))throw invalid("GenerationRecord references an unobserved stage snapshot");
            Map<String,Object> stage=R8ModelAttemptRecord.read(store,ref,R8ModelAttemptRecord.EVIDENCE,"StageRecord");same(store.identity().wire(),stage.get("identity"),"Generation stage run");same(R8StageJournal.known(declared.id()),stage.get("attempt_id"),"Generation stage attempt");
            boolean actual=observed.ordered().stream().anyMatch(v->v.operation().id().equals(stage.get("operation_id"))&&v.operation().stage().name().equals(stage.get("stage")));if(!actual)throw invalid("Generation stage occurrence is unrelated");
        }
        sameSlot(observed,record,"request_ref",R8Product.Stage.MODEL_PREPARE,Role.PROMPT,"MODEL_REQUEST");
        sameSlot(observed,record,"prepared_prompt_ref",R8Product.Stage.MODEL_PREPARE,Role.PROMPT,"PREPARED_PROMPT");
        sameSlot(observed,record,"invocation_ref",R8Product.Stage.MODEL_INVOKE,Role.RESOURCE_LEDGER,"MODEL_INVOCATION");
        sameSlot(observed,record,"raw_response_ref",R8Product.Stage.MODEL_INVOKE,Role.RAW_RESPONSE,"RAW_METADATA");
        sameSlot(observed,record,"symbol_or_patch_ref",R8Product.Stage.EXTRACT,Role.EXTRACTED,"SYMBOL_OR_PATCH_BYTES");
        sameSlot(observed,record,"extracted_bytes_ref",R8Product.Stage.EXTRACT,Role.EXTRACTED,"PAYLOAD_BYTES");
        sameSlot(observed,record,"validator_result_ref",R8Product.Stage.PARSE_VALIDATE,Role.VALIDATION,"SEMANTIC_REPORT");
        sameSlot(observed,record,"edit_check_ref",R8Product.Stage.EDIT_CHECK,Role.VALIDATION,"PRESERVATION_REPORT");
        ContentRef request=ContentRef.read(record.get("request_ref"));
        if(request.present()){
            Map<String,Object> model=R8ModelAttemptRecord.read(store,request,R8ModelAttemptRecord.MODEL,"ModelRequest");
            same(record.get("identity"),model.get("identity"),"Actual original model request occurrence");
            same(scope.requestRef(),ContentRef.read(model.get("request_envelope_ref")),"Actual original accepted request");
            same(scope.rawRef(),ContentRef.read(model.get("original_request_ref")),"Actual original raw request");
            same(scope.planRef(),ContentRef.read(model.get("intent_plan_ref")),"Actual original accepted intent");
            same(scope.authorizationRef(),ContentRef.read(model.get("authorization_ref")),"Unchanged original authority");
            same(scope.profiles().resource(),ContentRef.read(model.get("resource_profile_ref")),"Unchanged original resources");
            Map<String,Object> original=store.readJson(scope.requestRef());same(original.get("format_profile"),model.get("format_profile"),"Original model format");same(original.get("semantic_profile"),model.get("semantic_profile"),"Original model semantics");same(original.get("target_profile"),model.get("target_profile"),"Original model target");
            Map<String,Object> scoped=R8ModelAttemptRecord.read(store,ContentRef.read(model.get("scope_binding_ref")),"DP02_FinalRequestEnvelope.schema.json","ScopeBindingRecord");
            same("MATCHED",scoped.get("state"),"Actual bound request scope");same(scope.fingerprint(),scoped.get("scope_fingerprint"),"Unchanged original semantic scope");same(scope.authorizationRef(),ContentRef.read(scoped.get("authorization_ref")),"Original model scoped authorization");
            if(declared.kind()==AttemptKind.REPAIR)same(declared.cause(),ContentRef.read(model.get("repair_cause_ref")),"Actual declared repair prompt cause");
            if("GENERATE".equals(original.get("operation"))){
                requireAbsent(ContentRef.read(model.get("base_symbol_ref")),"Model original generation base");requireAbsent(ContentRef.read(model.get("edit_contract_ref")),"Model generation contract");
                ContentRef wrapper=observed.slot(R8Product.Stage.EXTRACT,Role.EXTRACTED,"MODEL_CLAIMS");if(wrapper.present()){Map<String,Object> response=R8ModelAttemptRecord.read(store,wrapper,R8ModelAttemptRecord.MODEL,"ModelResponse");same("SYMBOL",response.get("representation_kind"),"Generation must remain full SYMBOL");}
            }else{
                same(R8ModelAttemptRecord.taggedRef(original.get("base_symbol")),ContentRef.read(model.get("base_symbol_ref")),"Model original edit base");
                same(R8ModelAttemptRecord.taggedRef(original.get("edit_contract")),ContentRef.read(model.get("edit_contract_ref")),"Model original edit contract");
            }
        }else if(!Set.of(R8ModelAttemptRecord.GenerationStatus.NOT_RUN,R8ModelAttemptRecord.GenerationStatus.BLOCKED,R8ModelAttemptRecord.GenerationStatus.REJECTED,R8ModelAttemptRecord.GenerationStatus.FAIL,R8ModelAttemptRecord.GenerationStatus.TIMEOUT).contains(result.status()))
            throw invalid("Observed generated attempt lacks original request binding");
        return record;
    }
    private static void sameSlot(R8ModelAttemptRecord.Observed observed,Map<String,Object> record,String key,R8Product.Stage stage,Role role,String slot){
        same(observed.slot(stage,role,slot),ContentRef.read(record.get(key)),"Actual GenerationRecord "+key);
    }
    private Map<String,Object> request(R8RequestScope.Matched scope,R8FormatCodec.Selection selection){
        Map<String,Object> envelope=R8ModelAttemptRecord.read(store,scope.requestRef(),"DP02_FinalRequestEnvelope.schema.json","RequestEnvelope");
        same(scope.rawRef(),ContentRef.read(envelope.get("original_request")),"Original immutable raw request");same(scope.authorizationRef(),ContentRef.read(envelope.get("authorization")),"Original actual authorization");
        same(selection.formatProfile,envelope.get("format_profile"),"Original format profile");same(selection.semanticProfile,envelope.get("semantic_profile"),"Original semantic profile");
        same(scope.profiles().format(),selection.formatRef,"Original actual format bytes");same(scope.profiles().semantic(),selection.semanticRef,"Original actual semantic bytes");
        return envelope;
    }
    private static void requireNoBase(Map<String,Object> envelope){
        same("NOT_APPLICABLE",Json.object(envelope.get("base_symbol")).get("state"),"Original generation base absence");
        same("NOT_APPLICABLE",Json.object(envelope.get("edit_contract")).get("state"),"Original generation edit authority absence");
    }
    private static void requireAbsent(ContentRef ref,String label){if(ref.availability()!=R8EvidenceStore.Availability.NOT_CREATED)throw invalid(label+" must remain explicitly absent");}
    private Map<String,Object> validation(ContentRef semantic,String attempt,Map<String,Object> envelope){
        Map<String,Object> record=R8ModelAttemptRecord.read(store,semantic,"DP05_FinalValidationArtifacts.schema.json","ValidationRecord");
        same(store.identity().wire(),record.get("identity"),"Actual candidate validation run");same(attempt,record.get("attempt_id"),"Actual candidate validation attempt");
        same(envelope.get("format_profile"),record.get("format_profile"),"Actual validation format");same(envelope.get("semantic_profile"),record.get("semantic_profile"),"Actual validation semantics");same(envelope.get("target_profile"),record.get("target_profile"),"Actual validation target");
        return record;
    }
    private List<StageView> actualStages(String attempt){
        JournalSnapshot snapshot=journal.snapshot();if(snapshot.poisoned())throw blocked("Actual revision journal unavailable");
        return snapshot.stages().stream().filter(s->s.operation().stage()!=R8Product.Stage.RESULT_COMMIT&&
            (attempt.equals(s.operation().attemptId())||s.operation().stage()==R8Product.Stage.VERIFY&&journal.selectsAttempt(s.operation(),attempt))).toList();
    }
    private List<Map<String,Object>> stageRows(List<StageView> actual){
        List<Map<String,Object>> rows=new ArrayList<>();for(StageView stage:actual){
            Map<String,Object> row=R8ModelAttemptRecord.read(store,stage.latestStageRef(),R8ModelAttemptRecord.EVIDENCE,"StageRecord");
            same(store.identity().wire(),row.get("identity"),"Revision actual stage run");same(stage.operation().id(),row.get("operation_id"),"Revision actual stage occurrence");same(stage.status().name(),row.get("status"),"Revision actual state");rows.add(row);
        }return List.copyOf(rows);
    }
    private ContentRef verifiedIndependent(List<StageView> actual,ContentRef independent){
        independent=optional(independent,"No actual independent verification observation");
        if(independent.present()){
            StageView verify=one(actual,R8Product.Stage.VERIFY);if(verify==null||!verify.status().terminal()||!verify.outputRefs().contains(independent))throw invalid("Revision independent verification belongs to another selected attempt");store.verifyPresent(independent);
        }return independent;
    }
    private void verifyGeneratedParent(ContentRef parent,R8RequestScope.Matched scope,R8FormatCodec.Selection selection,PriorFailure failed){
        Map<String,Object> record=R8ModelAttemptRecord.read(store,parent,REVISION,"RevisionState");
        same(store.identity().wire(),record.get("identity"),"Generated predecessor revision run");same(failed.attempt().id(),record.get("attempt_id"),"Generated predecessor revision actual attempt");
        same(scope.requestRef(),ContentRef.read(record.get("request_envelope_ref")),"Generated predecessor original accepted request");same(scope.rawRef(),ContentRef.read(record.get("original_request_ref")),"Generated predecessor original source bytes");
        same(scope.planRef(),ContentRef.read(record.get("intent_plan_ref")),"Generated predecessor original intent");same(scope.authorizationRef(),ContentRef.read(record.get("authorization_ref")),"Generated predecessor original authority");
        same(scope.profiles().resource(),ContentRef.read(record.get("resource_profile_ref")),"Generated predecessor original resource");
        same(selection.formatProfile,record.get("format_profile_ref"),"Generated predecessor original format");same(selection.semanticProfile,record.get("semantic_profile_ref"),"Generated predecessor original semantics");
        same("GENERATE_REPAIR_ATTEMPT",record.get("operation"),"Generated predecessor revision family");same("GENERATED_ATTEMPT_NO_APPROVED_BASE",record.get("original_base_class"),"Generated predecessor base class");
        for(String field:List.of("original_base_raw_ref","original_base_structure_ref","original_base_semantic_ref","edit_contract_ref","patch_ref","structure_map_ref","edit_observation_ref"))requireAbsent(ContentRef.read(record.get(field)),field);
        if(!Set.of("VALIDATION_FAILED","FAILED").contains(record.get("actual_revision_state")))throw invalid("Generated predecessor has no actual failed revision state");
        Map<String,Object> terminal=R8ModelAttemptRecord.read(store,failed.generation().terminalStageRef(),R8ModelAttemptRecord.EVIDENCE,"StageRecord");
        if(!array(record.get("stages")).contains(terminal))throw invalid("Generated predecessor revision omits actual causal terminal stage");
        ContentRef candidate=ContentRef.read(record.get("candidate_raw_ref"));if(candidate.present())same(failed.candidate(),candidate,"Generated predecessor exact invalid candidate");
    }
    private static String generatedState(ContentRef candidate,List<StageView> actual,Map<String,Object> generation,boolean ready){
        StageView parse=one(actual,R8Product.Stage.PARSE_VALIDATE);
        if(parse!=null&&parse.status().terminal()&&!Set.of(Status.PASS,Status.NOT_APPLICABLE).contains(parse.status()))return "VALIDATION_FAILED";
        if(actual.stream().anyMatch(s->s.status()==Status.REJECTED))return "REJECTED";
        if(actual.stream().anyMatch(s->s.status()==Status.BLOCKED||s.status()==Status.UNSUPPORTED))return "BLOCKED";
        if(generation!=null&&Set.of("FAIL","UNKNOWN","TIMEOUT").contains(generation.get("status")))return "FAILED";
        if(actual.stream().anyMatch(s->s.status().terminal()&&!Set.of(Status.PASS,Status.NOT_APPLICABLE).contains(s.status())))return "FAILED";
        return ready?"READY_FOR_AUTHORIZED_DOWNSTREAM":candidate.present()?"PRIVATE_CANDIDATE":"ADMITTED";
    }
    /** The caller uses a postpublication evidence store when the original manifest has already been sealed. */
    static ContentRef retainPublication(R8EvidenceStore priorStore,R8EvidenceStore postStore,ContentRef prior,
                                        R8EvidenceManifest.ObservedPublication observed,String artifactId){
        Objects.requireNonNull(observed);priorStore.verifyPresent(prior);Map<String,Object> previous=priorStore.readJson(prior);
        R8Schema.ofAsset(REVISION).validate("RevisionState",previous);
        same(priorStore.identity(),postStore.identity(),"Postpublication revision run");same(priorStore.identity().wire(),previous.get("identity"),"Actual revision identity");
        if(!"READY_FOR_AUTHORIZED_DOWNSTREAM".equals(previous.get("actual_revision_state")))throw invalid("Publication revision must derive from an accepted original revision");
        same(prior,observed.selectedRevision(),"Actual selected revision for publication");priorStore.verifyPresent(observed.preparedManifest());same(observed.preparedManifest().sha256(),observed.actual().sha256(),"Exact observed publication manifest digest");Map<String,Object> prepared=priorStore.readJson(observed.preparedManifest());R8Schema.ofAsset("DP19_Evidence.draft.schema.json").validate("Manifest",prepared);same(priorStore.identity().wire(),prepared.get("identity"),"Prepared manifest run");
        boolean selected=false;for(Object value:Json.array(prepared.get("binding_refs"))){ContentRef ref=ContentRef.read(value);priorStore.verifyPresent(ref);Map<String,Object> binding=priorStore.readJson(ref);if("RESULT".equals(binding.get("role"))&&"SELECTED_REVISION".equals(binding.get("slot_id"))&&prior.equals(ContentRef.read(binding.get("content"))))selected=true;}if(!selected)throw invalid("Prepared manifest lacks actual selected revision binding");
        if(observed.committed()){if(!observed.manifest().present())throw invalid("Actual committed revision lacks published manifest reference");same(observed.preparedManifest().sha256(),observed.manifest().sha256(),"Published selected manifest digest");}if(observed.observation().present())postStore.verifyPresent(observed.observation());
        Map<String,Object> next=new LinkedHashMap<>(previous);next.put("parent_revision_ref",prior.wire());
        next.put("result_manifest_ref",observed.manifest().wire());next.put("commit_observation_ref",observed.observation().wire());
        String status=observed.committed()?"COMMITTED":observed.actual().state()==R8PrivateStage.PublicationState.UNKNOWN?"COMMIT_UNKNOWN":"FAILED";
        next.put("actual_revision_state",status);
        return postStore.putJson(artifactId,REVISION,"RevisionState",next);
    }

    /** Undo is acquisition of exact immutable original bytes. Any new edit needs a fresh authorized request. */
    static byte[] retrieveOriginal(R8EvidenceStore store,ContentRef revision,ContentRef expectedOriginal){
        store.verifyPresent(revision);Map<String,Object> actual=store.readJson(revision);R8Schema.ofAsset(REVISION).validate("RevisionState",actual);
        same(store.identity().wire(),actual.get("identity"),"Original revision run");
        ContentRef ref=ContentRef.read(actual.get("original_base_raw_ref"));if(!ref.present())throw blocked("Generated revision has no original editable target to retrieve");same(expectedOriginal,ref,"Expected immutable original base");
        return store.readVerified(ref);
    }
    private void verifyEditableRepairParent(ContentRef parent,Baseline original,PriorFailure failed){
        Map<String,Object> record=R8ModelAttemptRecord.read(store,parent,REVISION,"RevisionState");
        same(store.identity().wire(),record.get("identity"),"Editing repair predecessor run");
        same(failed.attempt().id(),record.get("attempt_id"),"Actual failed editing predecessor identity");
        same(original.scope.requestRef(),ContentRef.read(record.get("request_envelope_ref")),"Unchanged original editing request");
        same(original.scope.rawRef(),ContentRef.read(record.get("original_request_ref")),"Unchanged original request bytes");
        same(original.scope.planRef(),ContentRef.read(record.get("intent_plan_ref")),"Unchanged original intent");
        same(original.scope.authorizationRef(),ContentRef.read(record.get("authorization_ref")),"Unchanged original editing authority");
        same(original.base(),ContentRef.read(record.get("original_base_raw_ref")),"Unchanged original base bytes");
        ContentRef structure=ContentRef.read(record.get("original_base_structure_ref"));store.verifyPresent(structure);store.verifyPresent(original.structureRef());same(original.structureRef().sha256(),structure.sha256(),"Unchanged original structural content");
        same(original.validationRef(),ContentRef.read(record.get("original_base_semantic_ref")),"Unchanged original base validation");
        same(original.contractRef(),ContentRef.read(record.get("edit_contract_ref")),"Unchanged original editing grant");
        if(!Set.of("VALIDATION_FAILED","EDIT_FAILED","FAILED").contains(record.get("actual_revision_state")))throw invalid("Editing repair predecessor does not identify an actual failed revision");
        Map<String,Object> terminal=R8ModelAttemptRecord.read(store,failed.generation().terminalStageRef(),R8ModelAttemptRecord.EVIDENCE,"StageRecord");
        if(!array(record.get("stages")).contains(terminal))throw invalid("Editing repair predecessor omits actual causal failed stage");
        ContentRef candidate=ContentRef.read(record.get("candidate_raw_ref"));if(candidate.present())same(failed.candidate(),candidate,"Actual invalid editing candidate lineage");
        else{ContentRef patch=ContentRef.read(record.get("patch_ref"));if(patch.present())same(failed.candidate(),patch,"Actual rejected Patch lineage");}
    }    private void verifyParent(ContentRef parent,Baseline base){store.verifyPresent(parent);Map<String,Object> record=store.readJson(parent);R8Schema.ofAsset(REVISION).validate("RevisionState",record);
        if(!"COMMITTED".equals(record.get("actual_revision_state")))throw invalid("A failed or uncommitted private candidate cannot be a new original");
        if(!base.base().equals(ContentRef.read(record.get("candidate_raw_ref")))&&!base.base().equals(ContentRef.read(record.get("original_base_raw_ref"))))throw invalid("Revision parent has no exact original-base identity");
    }
    private static StageView one(List<StageView> stages,R8Product.Stage stage){List<StageView> matches=stages.stream().filter(s->s.operation().stage()==stage).toList();if(matches.size()>1)throw invalid("Ambiguous actual revision stage "+stage);return matches.isEmpty()?null:matches.get(0);}
    private static ContentRef optional(ContentRef ref,String reason){return ref==null?none(reason):ref;}
    private static String state(ContentRef candidate,StageView parse,StageView edit,List<StageView> stages){
        if(edit!=null&&edit.status().terminal()){if(edit.status()!=Status.PASS)return "EDIT_FAILED";if(stages.stream().anyMatch(s->Set.of(R8Product.Stage.LOWER,R8Product.Stage.ENCODE,R8Product.Stage.OBJECT_WRITE,R8Product.Stage.LINK,R8Product.Stage.EXECUTE,R8Product.Stage.VERIFY).contains(s.operation().stage())&&Set.of(Status.FAIL,Status.REJECTED,Status.UNKNOWN,Status.BLOCKED,Status.TIMEOUT,Status.INCONCLUSIVE).contains(s.status())))return "FAILED";return "READY_FOR_AUTHORIZED_DOWNSTREAM";}
        if(parse!=null&&parse.status().terminal()&&parse.status()!=Status.PASS)return "VALIDATION_FAILED";
        if(stages.stream().anyMatch(s->s.status()==Status.REJECTED))return "REJECTED";
        if(stages.stream().anyMatch(s->s.status()==Status.BLOCKED))return "BLOCKED";
        if(stages.stream().anyMatch(s->Set.of(Status.FAIL,Status.UNKNOWN,Status.TIMEOUT,Status.INCONCLUSIVE).contains(s.status())))return "FAILED";
        return candidate.present()?"PRIVATE_CANDIDATE":"ADMITTED";
    }
}
