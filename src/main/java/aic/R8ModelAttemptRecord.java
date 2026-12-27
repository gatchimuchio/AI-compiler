package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8StageJournal.Diagnostic;
import aic.R8StageJournal.Operation;
import aic.R8StageJournal.Role;
import aic.R8StageJournal.StageView;
import aic.R8StageJournal.Status;
import aic.R8SemanticDemand.Attempt;
import aic.R8SemanticDemand.Phase;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/** A model attempt record only describes actual applicable prebuild work. */
final class R8ModelAttemptRecord {
    static final String MODEL="DP03_FinalModelContracts.schema.json",EVIDENCE="DP19_Evidence.draft.schema.json";
    private R8ModelAttemptRecord(){}
    enum GenerationStatus { NOT_RUN,BLOCKED,REJECTED,FAIL,TIMEOUT,UNKNOWN,COMPLETE }
    record Result(ContentRef recordRef,ContentRef terminalStageRef,GenerationStatus status){}

    /** Actual journal snapshots and role bindings, indexed for one immutable attempt. */
    static final class Observed {
        private final R8EvidenceStore store;
        private final R8StageJournal.JournalSnapshot snapshot;
        private final Map<R8Product.Stage,StageView> stages=new EnumMap<>(R8Product.Stage.class);
        private final Map<String,ContentRef> slots=new HashMap<>();
        private final Map<String,StageView> operations=new HashMap<>();
        private final String id;
        Observed(R8EvidenceStore store,R8StageJournal journal,String attempt){
            this.store=store;this.id=attempt;snapshot=journal.snapshot();
            require(!snapshot.poisoned()&&snapshot.identity().equals(store.identity()),"Actual model journal is unavailable");
            for(StageView view:snapshot.stages())if(attempt.equals(view.operation().attemptId())){
                R8Product.Stage stage=view.operation().stage();
                if(!relevant(stage))continue;
                if(stages.putIfAbsent(stage,view)!=null)throw invalid("Repeated model candidate stage in one attempt");
                operations.put(view.operation().id(),view);
                store.verifyPresent(view.latestStageRef());
                Map<String,Object> actual=read(store,view.latestStageRef(),EVIDENCE,"StageRecord");
                same(store.identity().wire(),actual.get("identity"),"Actual stage run");
                same(R8StageJournal.known(attempt),actual.get("attempt_id"),"Actual stage attempt");
                same(view.operation().id(),actual.get("operation_id"),"Actual stage occurrence");
                same(view.status().name(),actual.get("status"),"Actual stage state");
            }
            for(ContentRef binding:snapshot.bindingRefs()){
                store.checkpointGuarded();
                Map<String,Object> row=read(store,binding,EVIDENCE,"ArtifactBinding");
                if(!R8StageJournal.known(attempt).equals(row.get("attempt_id")))continue;
                StageView view=operations.get(text(row,"operation_id"));if(view==null)continue;
                same(store.identity().wire(),row.get("identity"),"Actual binding run");
                ContentRef content=ContentRef.read(row.get("content"));
                if(content.present())store.verifyPresent(content);
                String key=slotKey(view.operation().stage(),text(row,"role"),text(row,"slot_id"));
                if(slots.putIfAbsent(key,content)!=null)throw invalid("Duplicated actual model role binding");
            }
        }
        private static boolean relevant(R8Product.Stage s){return switch(s){
            case MODEL_PREPARE,MODEL_INVOKE,EXTRACT,PARSE_VALIDATE,EDIT_CHECK->true;default->false;};}
        private static String slotKey(R8Product.Stage stage,String role,String slot){return stage.name()+"/"+role+"/"+slot;}
        StageView stage(R8Product.Stage stage){return stages.get(stage);}
        ContentRef slot(R8Product.Stage stage,Role role,String id){
            return slots.getOrDefault(slotKey(stage,role.name(),id),ContentRef.notCreated("Actual "+stage+"/"+role+":"+id+" occurrence not created"));
        }
        ContentRef presentSlot(R8Product.Stage stage,Role role,String id){
            ContentRef ref=slot(stage,role,id);if(!ref.present())throw invalid("Required actual model occurrence "+stage+"/"+role+":"+id+" absent");return ref;
        }
        List<StageView> ordered(){return List.copyOf(stages.values());}
        List<ContentRef> stageRefs(){return stages.values().stream().map(StageView::latestStageRef).toList();}
        boolean hasStage(R8Product.Stage stage,Status state){return stages.containsKey(stage)&&stages.get(stage).status()==state;}
        void requirePass(R8Product.Stage s){if(!hasStage(s,Status.PASS))throw invalid("Prior actual "+s+" stage did not pass");}
        R8StageJournal.JournalSnapshot snapshot(){return snapshot;}
        String attemptId(){return id;}
    }

    /** Bind and finish one actual candidate terminal stage. The record observes the
     * existing RUNNING snapshot and already produced acceptance artifacts; the
     * separate terminal stage transition occurs afterwards, avoiding a self cycle. */
    static Result close(R8EvidenceStore store,R8StageJournal journal,Attempt attempt,R8RequestScope.Matched matched,
            Operation terminalOperation,Status actualStatus,List<Diagnostic> diagnostics,ContentRef budgetLedger,
            List<ContentRef> profileRefs,String prefix){
        matched.requireCurrent(store);
        same(store.identity(),attempt.run(),"Attempt record run");same(attempt.attemptId(),terminalOperation.attemptId(),"Current attempt");
        same(matched.operationId(),attempt.operationId(),"Actual admitted phase operation");
        Observed observed=new Observed(store,journal,attempt.attemptId());
        StageView terminal=observed.stage(terminalOperation.stage());
        if(terminal==null||terminal.operation()!=terminalOperation||terminal.status()!=Status.RUNNING)
            throw invalid("Attempt completion requires an actual running candidate terminal stage");
        require(actualStatus.terminal()&&actualStatus!=Status.NOT_APPLICABLE,"Attempt needs an actual terminal stage state");
        require(terminalOperation.stage()!=R8Product.Stage.MODEL_PREPARE,"The preparation refusal is retained separately after the closed stage");
        GenerationStatus status=classify(actualStatus);
        if(status==GenerationStatus.COMPLETE)complete(store,matched,attempt,terminalOperation.stage(),observed,false);
        else failure(observed,terminalOperation.stage(),actualStatus,diagnostics,false);
        ContentRef record=retain(store,matched,attempt,observed,terminalOperation.stage(),actualStatus,diagnostics,budgetLedger,status,prefix);
        List<ContentRef> parents=new ArrayList<>();
        for(ContentRef r:observed.stageRefs())if(r.present())parents.add(r);
        Map<String,Object> wire=read(store,record,MODEL,"GenerationRecord");
        for(String k:contentFields()){
            ContentRef r=ContentRef.read(wire.get(k));if(r.present())parents.add(r);
        }
        R8StageJournal.ArtifactOutput output=new R8StageJournal.ArtifactOutput(Role.RESULT,"ATTEMPT_GENERATION_RECORD",record,
                List.copyOf(new LinkedHashSet<>(parents)),profileRefs);
        ContentRef stage=journal.finishWithBindings(terminalOperation,actualStatus,List.of(output),diagnostics,budgetLedger);
        return new Result(record,stage,status);
    }

    /** A prestart refusal or previously closed attempt cannot gain new output
     * content in the original stage. Retain the independent terminal observation
     * from real closed stage refs for its later selected publication parent. */
    static Result retainClosed(R8EvidenceStore store,R8StageJournal journal,Attempt attempt,R8RequestScope.Matched matched,
            ContentRef budgetLedger,String prefix){
        matched.requireCurrent(store);
        same(store.identity(),attempt.run(),"Attempt record run");
        same(matched.operationId(),attempt.operationId(),"Attempt scope occurrence");
        Observed observed=new Observed(store,journal,attempt.attemptId());
        List<StageView> views=observed.ordered();
        if(views.isEmpty())throw invalid("No actual attempt stage occurrence has been declared");
        StageView terminal=null;
        for(StageView view:views){
            if(view.status()==Status.RUNNING||view.status()==Status.READY)throw invalid("Cannot record a live model attempt as closed");
            if(view.status()!=Status.NOT_RUN&&view.status()!=Status.NOT_APPLICABLE)terminal=view;
        }
        if(terminal==null)terminal=views.get(views.size()-1);
        GenerationStatus status=classify(terminal.status());
        if(status==GenerationStatus.COMPLETE)complete(store,matched,attempt,terminal.operation().stage(),observed,true);
        else failure(observed,terminal.operation().stage(),terminal.status(),terminal.diagnostics(),true);
        // If the selected actual terminal stage already recorded this attempt, preserve that immutable record.
        ContentRef prior=observed.slot(terminal.operation().stage(),Role.RESULT,"ATTEMPT_GENERATION_RECORD");
        if(prior.present()){
            Map<String,Object> wire=read(store,prior,MODEL,"GenerationRecord");
            same(attempt.wire(),wire.get("identity"),"Original terminal model attempt identity");same(status.name(),wire.get("status"),"Original terminal model attempt state");
            return new Result(prior,terminal.latestStageRef(),status);
        }
        ContentRef record=retain(store,matched,attempt,observed,terminal.operation().stage(),terminal.status(),
                terminal.diagnostics(),budgetLedger,status,prefix);
        return new Result(record,terminal.latestStageRef(),status);
    }

    private static void complete(R8EvidenceStore store,R8RequestScope.Matched matched,Attempt attempt,
            R8Product.Stage resultStage,Observed observed,boolean alreadyClosed){
        observed.requirePass(R8Product.Stage.MODEL_PREPARE);
        observed.requirePass(R8Product.Stage.MODEL_INVOKE);
        Map<String,Object> invocation=read(store,observed.presentSlot(R8Product.Stage.MODEL_INVOKE,Role.RESOURCE_LEDGER,"MODEL_INVOCATION"),MODEL,"Invocation");
        same(attempt.wire(),invocation.get("identity"),"Actual complete invocation identity");
        same("PASS",invocation.get("state"),"Actual complete invocation state");
        if(attempt.phase()==Phase.INTAKE){
            same(R8Product.Stage.EXTRACT,resultStage,"Intake terminal stage");
            ContentRef candidate=observed.presentSlot(R8Product.Stage.EXTRACT,Role.CLAUSES,"INTAKE_CANDIDATE");
            read(store,candidate,MODEL,"IntakeCandidate");
            observed.presentSlot(R8Product.Stage.EXTRACT,Role.EXTRACTED,"PAYLOAD_BYTES");
            return;
        }
        observed.requirePass(R8Product.Stage.EXTRACT);
        Map<String,Object> envelope=read(store,matched.requestRef(),"DP02_FinalRequestEnvelope.schema.json","RequestEnvelope");
        ContentRef base=taggedRef(envelope.get("base_symbol"));
        boolean edit=attempt.phase()==Phase.EDIT||attempt.phase()==Phase.REPAIR&&base.present();
        same(edit?R8Product.Stage.EDIT_CHECK:R8Product.Stage.PARSE_VALIDATE,resultStage,"Actual applicable prebuild terminal stage");
        if(edit)observed.requirePass(R8Product.Stage.PARSE_VALIDATE);
        ContentRef semantic=observed.presentSlot(R8Product.Stage.PARSE_VALIDATE,Role.VALIDATION,"SEMANTIC_REPORT");
        Map<String,Object> validation=read(store,semantic,"DP05_FinalValidationArtifacts.schema.json","ValidationRecord");
        same("PASS",validation.get("status"),"Actual semantic validator acceptance");
        same(store.identity().wire(),validation.get("identity"),"Actual semantic validator run");
        same(attempt.attemptId(),validation.get("attempt_id"),"Actual semantic validator attempt");
        ContentRef candidate=observed.presentSlot(R8Product.Stage.PARSE_VALIDATE,Role.SYMBOL,"CANONICAL_CANDIDATE");
        same(candidate.wire(),validation.get("canonical_ref"),"Actual accepted canonical candidate");
        ContentRef containment=observed.presentSlot(R8Product.Stage.PARSE_VALIDATE,Role.VALIDATION,"MODEL_SCOPE_CONTAINMENT");
        Map<String,Object> scoped=read(store,containment,MODEL,"ScopeContainmentRecord");
        same(attempt.wire(),scoped.get("identity"),"Actual containment attempt");
        same("PASS",scoped.get("status"),"Actual semantic scope containment");
        same(candidate.wire(),scoped.get("actual_candidate_ref"),"Actual contained canonical candidate");
        same(semantic.wire(),scoped.get("full_validator_ref"),"Actual contained validator receipt");
        observed.presentSlot(R8Product.Stage.PARSE_VALIDATE,Role.IR,"TYPED_IR");
        observed.presentSlot(R8Product.Stage.PARSE_VALIDATE,Role.SOURCE_MAP,"CANONICAL_IDS");
        if(edit){
            ContentRef editContract=taggedRef(envelope.get("edit_contract"));
            require(base.present()&&editContract.present(),"Applicable preservation baseline unavailable");
            ContentRef preservation=observed.presentSlot(R8Product.Stage.EDIT_CHECK,Role.VALIDATION,"PRESERVATION_REPORT");
            ContentRef structure=observed.presentSlot(R8Product.Stage.EDIT_CHECK,Role.EDIT_DIFF,"FULL_SEMANTIC_DIFF");
            store.verifyPresent(structure);
            Map<String,Object> report=read(store,preservation,"DP17_EditContract.candidate.schema.json","EditObservation");
            same("PASS",report.get("status"),"Actual edit preservation acceptance");
            same(store.identity().wire(),report.get("identity"),"Actual edit preservation run");
            same(attempt.attemptId(),report.get("attempt_id"),"Actual edit preservation attempt");
            same(base.wire(),report.get("base_ref"),"Immutable original edit base");
            same(editContract.wire(),report.get("contract_ref"),"Immutable original edit contract");
            ContentRef actual=ContentRef.read(report.get("candidate_ref"));
            if(!actual.equals(candidate)&&!actual.equals(ContentRef.read(validation.get("raw_ref"))))throw invalid("Actual preservation candidate differs from accepted graph");
        }
        if(alreadyClosed)observed.requirePass(resultStage);
    }

    private static void failure(Observed observed,R8Product.Stage terminal,Status status,List<Diagnostic> diagnostics,boolean alreadyClosed){
        if(status==Status.NOT_RUN||status==Status.NOT_APPLICABLE)return;
        if(diagnostics.isEmpty())throw invalid("Noncomplete model attempt lacks actual terminal diagnostic");
        for(StageView view:observed.ordered()){
            if(view.operation().stage().ordinal()>terminal.ordinal()&&view.status()!=Status.NOT_RUN&&view.status()!=Status.NOT_APPLICABLE)
                throw invalid("Failed model attempt has an affected later stage that actually started");
        }
        for(Diagnostic d:diagnostics)if(d.stage()!=terminal)throw invalid("Actual terminal diagnostic belongs to another stage");
        if(alreadyClosed&&observed.stage(terminal).status()!=status)throw invalid("Actual closed terminal model state differs");
    }

    private static ContentRef retain(R8EvidenceStore store,R8RequestScope.Matched matched,Attempt attempt,Observed observed,
            R8Product.Stage terminal,Status actualStatus,List<Diagnostic> diagnostics,ContentRef budgetLedger,
            GenerationStatus status,String prefix){
        ContentRef request=observed.slot(R8Product.Stage.MODEL_PREPARE,Role.PROMPT,"MODEL_REQUEST");
        ContentRef preparation=observed.slot(R8Product.Stage.MODEL_PREPARE,Role.PROMPT,"PREPARED_PROMPT");
        ContentRef invocation=observed.slot(R8Product.Stage.MODEL_INVOKE,Role.RESOURCE_LEDGER,"MODEL_INVOCATION");
        ContentRef raw=observed.slot(R8Product.Stage.MODEL_INVOKE,Role.RAW_RESPONSE,"RAW_METADATA");
        Map<String,Object> model=observedModel(store,matched,attempt,request,preparation,invocation,raw);
        Map<String,Object> invocationId=invocation.present()?R8StageJournal.known(text(read(store,invocation,MODEL,"Invocation"),"invocation_id")):
                invocation.availability()==R8EvidenceStore.Availability.NOT_CREATED?R8StageJournal.na("No invocation occurred"):R8StageJournal.unknown("Invocation identity unavailable");
        if(budgetLedger==null)budgetLedger=ContentRef.notCreated("No resource ledger observed");
        if(budgetLedger.present())store.verifyPresent(budgetLedger);
        List<Map<String,Object>> actualDiagnostics=new ArrayList<>();
        for(StageView view:observed.ordered())if(view.operation().stage()!=terminal)for(Diagnostic d:view.diagnostics())actualDiagnostics.add(d.wire());
        for(Diagnostic d:diagnostics)actualDiagnostics.add(d.wire());
        Map<String,Object> body=Json.obj("schema","AIC.GenerationRecord/2","identity",attempt.wire(),
                "model",model,"invocation_id",invocationId,"request_ref",request.wire(),
                "prepared_prompt_ref",preparation.wire(),"invocation_ref",invocation.wire(),"raw_response_ref",raw.wire(),
                "extracted_bytes_ref",observed.slot(R8Product.Stage.EXTRACT,Role.EXTRACTED,"PAYLOAD_BYTES").wire(),
                "model_claims_ref",observed.slot(R8Product.Stage.EXTRACT,Role.EXTRACTED,"MODEL_CLAIMS").wire(),
                "intake_candidate_ref",observed.slot(R8Product.Stage.EXTRACT,Role.CLAUSES,"INTAKE_CANDIDATE").wire(),
                "symbol_or_patch_ref",observed.slot(R8Product.Stage.EXTRACT,Role.EXTRACTED,"SYMBOL_OR_PATCH_BYTES").wire(),
                "validator_result_ref",observed.slot(R8Product.Stage.PARSE_VALIDATE,Role.VALIDATION,"SEMANTIC_REPORT").wire(),
                "edit_check_ref",observed.slot(R8Product.Stage.EDIT_CHECK,Role.VALIDATION,"PRESERVATION_REPORT").wire(),
                "budget_ledger_ref",budgetLedger.wire(),"stage_refs",observed.stageRefs().stream().map(ContentRef::wire).toList(),
                "status",status.name(),"diagnostics",actualDiagnostics);
        return store.putJson(prefix+"-attempt-generation",MODEL,"GenerationRecord",body);
    }
    private static List<String> contentFields(){return List.of("request_ref","prepared_prompt_ref","invocation_ref","raw_response_ref",
            "extracted_bytes_ref","model_claims_ref","intake_candidate_ref","symbol_or_patch_ref","validator_result_ref","edit_check_ref","budget_ledger_ref");}

    private static Map<String,Object> observedModel(R8EvidenceStore store,R8RequestScope.Matched matched,Attempt attempt,ContentRef request,
            ContentRef prepared,ContentRef invocation,ContentRef raw){
        Map<String,Object> actual=null;
        List<ContentRef> refs=List.of(request,prepared,invocation,raw);
        List<String> definitions=List.of("ModelRequest","PreparedPrompt","Invocation","RawResponse");
        for(int i=0;i<refs.size();i++)if(refs.get(i).present()){
            Map<String,Object> body=read(store,refs.get(i),MODEL,definitions.get(i));
            same(attempt.wire(),body.get("identity"),"Actual model record identity");
            Map<String,Object> model=object(body.get("model"));
            if(actual==null)actual=model;else same(actual,model,"Actual model occurrence identity");
            if(i==1)same(request.wire(),body.get("request_ref"),"Actual prepared request");
            if(i==2){same(prepared.wire(),body.get("prepared_prompt_ref"),"Actual dispatched preparation");same(request.wire(),body.get("request_ref"),"Actual dispatched request");}
            if(i==3)same(invocation.wire(),body.get("invocation_ref"),"Actual response invocation");
        }
        if(actual!=null)return actual;
        // No invocation claims are inferred from configuration. Its selected adapter is actual scope evidence.
        R8RequestScope.ModelScope scope=matched.modelScope();
        Map<String,Object> adapter=read(store,scope.adapter(),MODEL,"AdapterDescriptor");
        ContentRef settings=scope.settings()==null?ContentRef.notCreated("No adapter settings created"):scope.settings();
        Object modelId=R8StageJournal.unknown("No actual model dispatch identity"),revision=R8StageJournal.unknown("No actual model revision observed");
        if(settings.present()&&"REAL_REMOTE".equals(adapter.get("origin_kind"))){
            Map<String,Object> configured=read(store,settings,MODEL,"ProviderSettings");
            modelId=R8StageJournal.known(text(configured,"model_id"));revision=configured.get("model_revision");
        }
        return Json.obj("origin_kind",adapter.get("origin_kind"),"adapter_id",adapter.get("adapter_id"),"adapter_version",adapter.get("adapter_version"),
                "provider_id",adapter.get("provider_id"),"model_id",modelId,"model_revision",revision,
                "configuration_ref",settings.wire(),"source_response_ref",ContentRef.notCreated("No response source observed").wire(),
                "source_provenance_ref",ContentRef.notCreated("No response provenance observed").wire());
    }

    static GenerationStatus classify(Status status){return switch(status){
        case PASS->GenerationStatus.COMPLETE;case NOT_APPLICABLE,NOT_RUN->GenerationStatus.NOT_RUN;
        case BLOCKED,UNSUPPORTED->GenerationStatus.BLOCKED;case REJECTED->GenerationStatus.REJECTED;
        case TIMEOUT->GenerationStatus.TIMEOUT;case UNKNOWN->GenerationStatus.UNKNOWN;
        case FAIL,CANCELLED,CONFLICT,INCONCLUSIVE->GenerationStatus.FAIL;
        case READY,RUNNING->throw invalid("Live attempt has no terminal model record");
    };}
    static Map<String,Object> read(R8EvidenceStore store,ContentRef ref,String schema,String definition){
        store.verifyPresent(ref);Map<String,Object> row=store.readJson(ref);R8Schema.ofAsset(schema).validate(definition,row);return row;
    }
    static ContentRef taggedRef(Object item){
        Map<String,Object> m=object(item);
        return "KNOWN".equals(m.get("state"))?ContentRef.read(m.get("value")):ContentRef.notCreated("No original editing occurrence");
    }
    static String text(Map<String,Object> m,String k){return Json.text(m.get(k));}
    static Map<String,Object> object(Object v){return Json.object(v);}
    static AicException invalid(String reason){return new AicException("E_ARTIFACT_CONFLICT",reason);}
    static void require(boolean accepted,String reason){if(!accepted)throw invalid(reason);}
    static void same(Object a,Object b,String reason){if(!Objects.equals(a,b))throw invalid(reason+" differs");}
}
