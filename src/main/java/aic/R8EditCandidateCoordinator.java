package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8EditTransaction.Applied;
import aic.R8EditTransaction.Baseline;
import aic.R8EditTransaction.PatchResult;
import aic.R8StageJournal.Dependency;
import aic.R8StageJournal.DependencyUse;
import aic.R8StageJournal.Diagnostic;
import aic.R8StageJournal.Effects;
import aic.R8StageJournal.Operation;
import aic.R8StageJournal.Role;
import aic.R8StageJournal.Severity;
import aic.R8StageJournal.Status;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/** Actual D17 private patch, D04/D05 validation, D03 containment and terminal preservation occurrence. */
final class R8EditCandidateCoordinator {
    @FunctionalInterface interface Ledger { ContentRef actual(String occurrence); }
    record Result(Status status,ContentRef candidate,R8FormatCodec.Structural structural,R8SemanticValidation.Accepted accepted,
                  R8ScopeContainment.Result containment,R8EditEvidence.Comparison comparison,R8ModelAttemptRecord.Result generation,ContentRef revision){}
    private final R8EvidenceStore store;
    private final R8StageJournal journal;
    private final R8FormatCodec codec;
    private final R8SemanticValidation validator;
    private final R8EditEvidence evidence;
    private final R8EditRevision revisions;
    R8EditCandidateCoordinator(R8EvidenceStore store,R8StageJournal journal,R8FormatCodec codec,R8SemanticValidation validator){
        this.store=Objects.requireNonNull(store);this.journal=Objects.requireNonNull(journal);this.codec=Objects.requireNonNull(codec);this.validator=Objects.requireNonNull(validator);evidence=new R8EditEvidence(store,journal);revisions=new R8EditRevision(store,journal);
    }
    private static AicException invalid(String reason){return new AicException("E_ARTIFACT_CONFLICT",reason);}
    private static List<ContentRef> refs(ContentRef... values){var result=new LinkedHashSet<ContentRef>();for(ContentRef r:values)if(r!=null&&r.present())result.add(r);return List.copyOf(result);}
    private static List<ContentRef> refs(List<ContentRef> values,ContentRef... more){var result=new LinkedHashSet<>(values);result.addAll(refs(more));return List.copyOf(result);}
    private ContentRef ledger(Ledger provider,String label){ContentRef actual=Objects.requireNonNull(provider.actual(label));store.verifyPresent(actual);return actual;}
    private static List<Dependency> prerequisites(R8StageJournal journal,Operation earlier,List<Dependency> original){
        List<Dependency> actual=new ArrayList<>(List.of(journal.dependency(earlier,DependencyUse.PRIOR_STAGE,ContentRef.notCreated("Same actual candidate occurrence"))));
        for(Dependency item:original){if(item.use()!=DependencyUse.ORIGINAL_BASE)throw invalid("Candidate prerequisite must retain original authorized base");actual.add(item);}return List.copyOf(actual);
    }
    private Operation start(R8Product.Stage stage,String attempt,String id,List<ContentRef> inputs,List<Dependency> dependencies,ContentRef resource){
        Operation operation=journal.open(stage,attempt,id,inputs,dependencies);journal.ready(operation,inputs,resource);journal.startLocal(operation,resource);return operation;
    }
    private static Status failedPatch(AicException failure){return switch(failure.code()){
        case "E_JSON","E_SCHEMA","E_TYPE","E_DOMINANCE","E_MEMORY","E_ABI","E_CAPABILITY_UNSUPPORTED","E_PRESERVATION_MISMATCH"->Status.FAIL;
        case "E_LIMIT","E_RESOURCE_LIMIT","E_PERMISSION","E_ENFORCEMENT_UNAVAILABLE","E_REQUIRED_UNRESOLVED"->Status.BLOCKED;
        case "E_DEADLINE"->Status.TIMEOUT;default->Status.UNKNOWN;};}
    private static Diagnostic patchDiagnostic(R8Product.Stage stage,AicException failure,ContentRef patch){return Diagnostic.simple(stage,failure.code(),"PATCH_TRANSACTION",Severity.ERROR,failure.getMessage(),patch,Effects.NO_EFFECT);}
    private void bindDiagnostic(Operation op,Diagnostic diagnostic,List<ContentRef> parents,List<ContentRef> profiles,String prefix){
        ContentRef ref=store.putJson(prefix+"-diagnostic","DP19_Evidence.draft.schema.json","Diagnostic",diagnostic.wire());journal.bind(op,Role.DIAGNOSTIC,"ACTUAL_CAUSE",ref,parents,profiles);
    }
    /** A trusted editor provides the already approved direct input; the same D04/D05 and D17 gates run without any model stage. */
    Result processDirect(R8RequestScope.Matched scope,Operation authorization,String attempt,ContentRef originalValidation,
                         R8Budget budget,R8SemanticValidation.DomainVerifier domains,Ledger ledgers,List<ContentRef> actualProfiles,
                         List<Dependency> originalDependencies,ContentRef parentRevision,String prefix){
        Objects.requireNonNull(scope);Objects.requireNonNull(budget);Objects.requireNonNull(domains);Objects.requireNonNull(ledgers);
        scope.requireCurrent(store);R8RequestScope.DirectEditInput input=scope.directEdit();
        if(input==null||authorization.stage()!=R8Product.Stage.AUTHORIZATION||!journal.requireOutput(authorization,Role.AUTHORIZATION,"ACCEPTED_GRANT").equals(scope.authorizationRef()))
            throw invalid("Actual approved direct editor source and authorization required");
        R8FormatCodec.Selection selection=codec.resolve(scope.profiles().format(),scope.profiles().semantic(),R8FormatCodec.InputRole.NORMAL_SYMBOL_INPUT);
        Map<String,Object> envelope=store.readJson(scope.requestRef());
        Baseline base="REPAIR".equals(envelope.get("operation"))?new R8EditRepair(store,scope,selection,originalValidation,evidence,prefix+"-repair-base").admitDirect(attempt):
                R8EditTransaction.admit(store,scope,selection,originalValidation,journal,prefix+"-base");
        journal.declareDirectEditAttempt(attempt,authorization,scope);
        List<ContentRef> profiles=refs(actualProfiles,selection.formatRef,selection.semanticRef,scope.profiles().target(),scope.profiles().resource());
        for(ContentRef ref:profiles)store.verifyPresent(ref);
        List<ContentRef> inputs=refs(profiles,scope.recordRef(),scope.requestRef(),scope.planRef(),scope.authorizationRef(),base.base(),base.contractRef(),base.structureRef(),base.validationRef(),base.absence,input.payload(),input.causalDiagnostic());
        Applied patch=null;PatchResult privatePatch=null;ContentRef raw=input.payload();
        if(input.representation()==R8RequestScope.DirectRepresentation.EDIT_PATCH){
            privatePatch=R8EditTransaction.applyResult(base,raw,prefix+"-private-patch");
            if(!privatePatch.success())return rejectedDirectPatch(base,attempt,raw,privatePatch,inputs,profiles,originalDependencies,parentRevision,input.causalDiagnostic(),ledgers,prefix);
            patch=privatePatch.applied();raw=patch.candidate();inputs=refs(inputs,raw);
        }
        ContentRef parseStart=ledger(ledgers,prefix+"-parse-admission");
        Operation parse=journal.openDirectEditParse(prefix+"-parse",attempt,raw,privatePatch,inputs,originalDependencies);
        journal.ready(parse,inputs,parseStart);journal.startLocal(parse,parseStart);
        directContainmentNotApplicable(parse,base,profiles);
        R8FormatCodec.Structural structural=codec.decode(parse,raw,selection,prefix+"-decode");
        R8SemanticValidation.Result validation=validator.validate(parse,structural,scope.grant(),scope.profiles().target(),parseStart,budget,domains,prefix+"-validate");
        journal.finishWithBindings(parse,validation.status(),List.of(),validation.diagnostics(),ledger(ledgers,prefix+"-parse-terminal"));
        if(validation.status()!=Status.PASS){
            ContentRef revision=revisions.retain(base,attempt,parentRevision,input.causalDiagnostic(),patch,raw,null,null,null,prefix+"-revision");
            return new Result(validation.status(),raw,structural,null,null,null,null,revision);
        }
        R8SemanticValidation.Accepted accepted=Objects.requireNonNull(validation.accepted());
        List<ContentRef> compareInputs=refs(inputs,raw,structural.canonical(),structural.sourceMap(),accepted.reportRef(),accepted.typedRef());
        ContentRef editStart=ledger(ledgers,prefix+"-edit-admission");
        Operation edit=start(R8Product.Stage.EDIT_CHECK,attempt,prefix+"-edit-check",compareInputs,prerequisites(journal,parse,originalDependencies),editStart);
        R8EditEvidence.Comparison comparison=evidence.prepare(edit,base,patch,raw,accepted,editStart,prefix+"-comparison");
        journal.finishWithBindings(edit,comparison.status(),List.of(),comparison.diagnostics(),ledger(ledgers,prefix+"-edit-terminal"));
        ContentRef revision=revisions.retain(base,attempt,parentRevision,input.causalDiagnostic(),patch,raw,accepted,comparison,null,prefix+"-revision");
        return new Result(comparison.status(),raw,structural,accepted,null,comparison,null,revision);
    }
    private void directContainmentNotApplicable(Operation parse,Baseline base,List<ContentRef> profiles){
        journal.bind(parse,Role.VALIDATION,"MODEL_SCOPE_CONTAINMENT",ContentRef.notCreated("NOT_APPLICABLE: actual direct editor input has no model meaning card"),
                refs(base.scope.recordRef(),base.scope.requestRef(),base.scope.directEdit().payload()),profiles);
    }
    private Result rejectedDirectPatch(Baseline base,String attempt,ContentRef patch,PatchResult result,List<ContentRef> inputs,List<ContentRef> profiles,
                                      List<Dependency> originals,ContentRef parent,ContentRef cause,Ledger ledgers,String prefix){
        AicException failure=Objects.requireNonNull(result.failure());Status status=failedPatch(failure);ContentRef start=ledger(ledgers,prefix+"-patch-rejection-admission");Operation terminal;
        if(failure.code().equals("E_PRESERVATION_MISMATCH")){
            Diagnostic diagnostic=patchDiagnostic(R8Product.Stage.EDIT_CHECK,failure,patch);
            R8EditEvidence.Comparison comparison=evidence.rejectedPatch(base,attempt,patch,result,diagnostic,prefix+"-private-rejection");
            List<ContentRef> actualInputs=refs(inputs,comparison.observation(),comparison.structure(),comparison.fullDiff());
            terminal=journal.openRejectedDirectPatch(prefix+"-edit-rejection",attempt,base,patch,result,comparison.observation(),actualInputs,originals);
            journal.ready(terminal,actualInputs,start);journal.startLocal(terminal,start);
            evidence.bindComparison(terminal,base,comparison,ContentRef.notCreated("No complete direct candidate observed"),patch,traceParents(result),prefix+"-private-rejection");
        }else{
            terminal=journal.openDirectEditParse(prefix+"-patch-rejection",attempt,ContentRef.notCreated("No complete direct candidate observed"),result,inputs,originals);
            journal.ready(terminal,inputs,start);journal.startLocal(terminal,start);directContainmentNotApplicable(terminal,base,profiles);
        }
        Diagnostic diagnostic=patchDiagnostic(terminal.stage(),failure,patch);
        if(terminal.stage()!=R8Product.Stage.EDIT_CHECK)bindDiagnostic(terminal,diagnostic,refs(patch,base.contractRef()),profiles,prefix+"-patch-failure");
        journal.finishWithBindings(terminal,status,List.of(),List.of(diagnostic),ledger(ledgers,prefix+"-patch-rejection-terminal"));
        ContentRef revision=revisions.retainFailedPatch(base,attempt,parent,cause,patch,result,prefix+"-revision");
        return new Result(status,ContentRef.notCreated("No complete private candidate published"),null,null,null,null,null,revision);
    }
    private static List<ContentRef> traceParents(PatchResult result){
        List<ContentRef> traceParents=new ArrayList<>();
        for(Map<String,Object> trace:result.operationTrace()){
            for(String key:List.of("patch_operation_ref","actual_old_fragment_ref","actual_new_fragment_ref","related_difference_ref")){
                ContentRef ref=ContentRef.read(trace.get(key));if(ref.present()&&!traceParents.contains(ref))traceParents.add(ref);
            }
            for(Object raw:Json.array(trace.get("diagnostic_refs"))){ContentRef ref=ContentRef.read(raw);if(ref.present()&&!traceParents.contains(ref))traceParents.add(ref);}
        }
        return List.copyOf(traceParents);
    }
    Result process(Baseline base,Operation extract,R8ModelExtraction.Result extracted,R8SemanticDemand.Published demand,R8ScopedMeaning.Published meaning,
                   ContentRef preparedPrompt,R8Budget budget,R8SemanticValidation.DomainVerifier domains,Ledger ledgers,List<ContentRef> actualProfiles,
                   List<Dependency> originalDependencies,ContentRef parentRevision,ContentRef repairCause,String prefix){
        return processConstructed(base,extract,extracted,demand,meaning,preparedPrompt,budget,
                (parse,structural,start,label)->validator.validate(parse,structural,base.scope.grant(),base.scope.profiles().target(),start,budget,domains,label),
                ledgers,actualProfiles,originalDependencies,parentRevision,repairCause,prefix);
    }
    @FunctionalInterface interface CandidateValidation {
        R8SemanticValidation.Result actual(Operation parse,R8FormatCodec.Structural structural,ContentRef resource,String prefix);
    }
    Result processConstructed(Baseline base,Operation extract,R8ModelExtraction.Result extracted,R8SemanticDemand.Published demand,R8ScopedMeaning.Published meaning,
                   ContentRef preparedPrompt,R8Budget budget,CandidateValidation domains,Ledger ledgers,List<ContentRef> actualProfiles,
                   List<Dependency> originalDependencies,ContentRef parentRevision,ContentRef repairCause,String prefix){
        Objects.requireNonNull(base);Objects.requireNonNull(extracted);Objects.requireNonNull(demand);Objects.requireNonNull(meaning);Objects.requireNonNull(budget);Objects.requireNonNull(domains);Objects.requireNonNull(ledgers);
        if(base.store!=store||extract.stage()!=R8Product.Stage.EXTRACT||!extracted.accepted())throw invalid("Actual accepted extraction and immutable editing baseline required");base.scope.requireCurrent(store);R8SemanticDemand.Attempt attempt=demand.demand().attempt();String id=attempt.attemptId();
        if(!id.equals(extract.attemptId())||!attempt.run().equals(store.identity())||!attempt.operationId().equals(base.scope.operationId())||!base.scope.recordRef().equals(demand.demand().scope())||!demand.rootProof().equals(meaning.rootProof())||(attempt.phase()!=R8SemanticDemand.Phase.EDIT&&attempt.phase()!=R8SemanticDemand.Phase.REPAIR))throw invalid("Actual editing model demand differs from original scope");
        var declared=journal.actualAttempt(id);if(declared.kind()!=R8StageJournal.AttemptKind.EDIT&&declared.kind()!=R8StageJournal.AttemptKind.REPAIR)throw invalid("Actual edit or repair journal attempt required");if(declared.kind()==R8StageJournal.AttemptKind.REPAIR&&!declared.cause().equals(repairCause))throw invalid("Actual declared repair cause differs");
        if(!journal.requireOutput(extract,Role.EXTRACTED,"SYMBOL_OR_PATCH_BYTES").equals(extracted.payload())||!journal.requireOutput(extract,Role.EXTRACTED,"PATCH_WRAPPER").equals(extracted.wrapper()))throw invalid("Exact actual extracted private edit response differs");
        var observed=new R8ModelAttemptRecord.Observed(store,journal,id);if(!observed.presentSlot(R8Product.Stage.MODEL_PREPARE,Role.PROMPT,"PREPARED_PROMPT").equals(preparedPrompt))throw invalid("Actual prepared edit prompt differs");
        Map<String,Object> wrapper=R8ModelAttemptRecord.read(store,extracted.wrapper(),R8ModelAttemptRecord.MODEL,"ModelResponse");
        Map<String,Object> prepared=R8ModelAttemptRecord.read(store,preparedPrompt,R8ModelAttemptRecord.MODEL,"PreparedPrompt");ContentRef visible=ContentRef.read(prepared.get("request_content_ref"));store.verifyPresent(visible);
        String representation=Json.text(wrapper.get("representation_kind"));
        if(!representation.equals(extracted.representation().name())||!Json.array(store.readJson(visible).get("allowed_representation_kinds")).contains(representation)
                ||!java.util.Arrays.equals(Json.text(wrapper.get("symbol_or_patch")).getBytes(java.nio.charset.StandardCharsets.UTF_8),store.readVerified(extracted.payload())))throw invalid("Actual extracted edit representation or its authorized prepared payload differs");
        List<ContentRef> profiles=refs(actualProfiles,base.selection.formatRef,base.selection.semanticRef,base.scope.profiles().target(),base.scope.profiles().resource());for(ContentRef ref:profiles)store.verifyPresent(ref);
        List<ContentRef> inputs=refs(profiles,base.scope.recordRef(),base.scope.requestRef(),base.scope.authorizationRef(),base.base(),base.contractRef(),base.structureRef(),base.validationRef(),extracted.payload(),extracted.wrapper(),preparedPrompt,demand.rootProof(),meaning.closureProof(),meaning.renderRef(),meaning.semanticProjection(),meaning.renderBytesRef(),repairCause);
        inputs=refs(inputs,demand.branchFacts().toArray(ContentRef[]::new));
        Applied patch=null;ContentRef raw=extracted.payload();
        if(extracted.representation()==R8ModelExtraction.Representation.EDIT_PATCH){
            PatchResult result=R8EditTransaction.applyResult(base,raw,prefix+"-private-patch");if(!result.success())return rejectedPatch(base,extract,raw,result,attempt,inputs,profiles,originalDependencies,parentRevision,repairCause,ledgers,prefix);
            patch=result.applied();raw=patch.candidate();inputs=refs(inputs,raw);
        }else if(extracted.representation()!=R8ModelExtraction.Representation.SYMBOL)throw invalid("An edit requires a private Patch or permitted full Symbol");
        ContentRef parseStart=ledger(ledgers,prefix+"-parse-admission");Operation parse=start(R8Product.Stage.PARSE_VALIDATE,id,prefix+"-parse",inputs,prerequisites(journal,extract,originalDependencies),parseStart);
        R8FormatCodec.Selection modelSelection=codec.resolve(base.selection.formatRef,base.selection.semanticRef,R8FormatCodec.InputRole.MODEL_EXTRACTION);
        R8FormatCodec.Structural structural=codec.decode(parse,raw,modelSelection,prefix+"-decode");R8SemanticValidation.Result validation=domains.actual(parse,structural,parseStart,prefix+"-validate");
        R8ScopeContainment.Result containment=null;Status status=validation.status();List<Diagnostic> diagnostics=validation.diagnostics();
        if(status==Status.PASS){
            try{containment=R8ScopeContainment.check(store,journal,parse,base.scope,structural,validation.accepted(),preparedPrompt,demand,meaning,profiles,prefix+"-scope");}
            catch(AicException failure){status=Status.UNKNOWN;Diagnostic actual=Diagnostic.simple(R8Product.Stage.PARSE_VALIDATE,failure.code(),"MODEL_SCOPE_CONTAINMENT",Severity.ERROR,failure.getMessage(),validation.report(),Effects.NO_EFFECT);diagnostics=List.of(actual);bindDiagnostic(parse,actual,refs(validation.report(),raw),profiles,prefix+"-containment-evidence");}
            if(containment!=null){status=containment.status();diagnostics=containment.diagnostics();if(status!=Status.PASS){ContentRef diagnostic=ContentRef.read(store.readJson(containment.ref()).get("diagnostic_ref"));store.verifyPresent(diagnostic);journal.bind(parse,Role.DIAGNOSTIC,"ACTUAL_CAUSE",diagnostic,refs(containment.ref(),validation.report(),raw),profiles);}}
        }
        ContentRef parseEnd=ledger(ledgers,prefix+"-parse-terminal");if(status!=Status.PASS){
            if(containment!=null&&status==Status.FAIL&&diagnostics.stream().anyMatch(d->"SCOPE_CLOSURE_MISS".equals(d.category()))){
                ContentRef appliedPatch=patch==null?ContentRef.notCreated("Authorized full Symbol"):patch.patch();R8EditEvidence.Comparison actual=evidence.compareScopeFailure(base,id,raw,appliedPatch,validation.report(),parse,prefix+"-scope-preservation");
                if(actual.status()==Status.FAIL){
                    // A scope miss cannot hide a known preservation violation. Neither occurrence can pass.
                    journal.finishWithBindings(parse,Status.FAIL,List.of(),diagnostics,parseEnd);
                    List<ContentRef> comparisonInputs=refs(inputs,raw,structural.canonical(),structural.sourceMap(),validation.report(),validation.accepted().typedRef(),containment.ref(),actual.observation(),actual.structure(),actual.fullDiff());
                    Operation edit=journal.openObservedPreservationFailure(prefix+"-scope-preservation-rejection",extract,parse,base,raw,actual,comparisonInputs,originalDependencies);
                    ContentRef editStart=ledger(ledgers,prefix+"-scope-preservation-admission");journal.ready(edit,comparisonInputs,editStart);journal.startLocal(edit,editStart);
                    evidence.bindComparison(edit,base,actual,raw,appliedPatch,refs(validation.report(),validation.accepted().typedRef(),containment.ref()),prefix+"-scope-preservation");
                    R8ModelAttemptRecord.Result generation=R8ModelAttemptRecord.close(store,journal,attempt,base.scope,edit,Status.FAIL,actual.diagnostics(),ledger(ledgers,prefix+"-scope-preservation-terminal"),profiles,prefix+"-generation");
                    ContentRef revision=revisions.retain(base,id,parentRevision,repairCause,patch,raw,null,actual,null,prefix+"-revision");return new Result(Status.FAIL,raw,structural,null,containment,actual,generation,revision);
                }
            }
            R8ModelAttemptRecord.Result generation=R8ModelAttemptRecord.close(store,journal,attempt,base.scope,parse,status,diagnostics,parseEnd,profiles,prefix+"-generation");ContentRef revision=revisions.retain(base,id,parentRevision,repairCause,patch,raw,null,null,null,prefix+"-revision");return new Result(status,raw,structural,null,containment,null,generation,revision);
        }
        journal.finishWithBindings(parse,Status.PASS,List.of(),List.of(),parseEnd);R8SemanticValidation.Accepted accepted=Objects.requireNonNull(validation.accepted());
        List<ContentRef> compareInputs=refs(inputs,raw,structural.canonical(),structural.sourceMap(),accepted.reportRef(),accepted.typedRef(),Objects.requireNonNull(containment).ref());ContentRef editStart=ledger(ledgers,prefix+"-edit-admission");
        Operation edit=start(R8Product.Stage.EDIT_CHECK,id,prefix+"-edit-check",compareInputs,prerequisites(journal,parse,originalDependencies),editStart);
        R8EditEvidence.Comparison comparison=evidence.prepare(edit,base,patch,raw,accepted,editStart,prefix+"-comparison");ContentRef editEnd=ledger(ledgers,prefix+"-edit-terminal");
        R8ModelAttemptRecord.Result generation=R8ModelAttemptRecord.close(store,journal,attempt,base.scope,edit,comparison.status(),comparison.diagnostics(),editEnd,profiles,prefix+"-generation");
        ContentRef revision=revisions.retain(base,id,parentRevision,repairCause,patch,raw,accepted,comparison,null,prefix+"-revision");return new Result(comparison.status(),raw,structural,accepted,containment,comparison,generation,revision);
    }
    private Result rejectedPatch(Baseline base,Operation extract,ContentRef patch,PatchResult result,R8SemanticDemand.Attempt attempt,List<ContentRef> inputs,List<ContentRef> profiles,
                                 List<Dependency> originals,ContentRef parent,ContentRef cause,Ledger ledgers,String prefix){
        AicException failure=Objects.requireNonNull(result.failure());Status status=failedPatch(failure);ContentRef start=ledger(ledgers,prefix+"-patch-rejection-admission");Operation terminal;
        if(failure.code().equals("E_PRESERVATION_MISMATCH")){
            Diagnostic diagnostic=patchDiagnostic(R8Product.Stage.EDIT_CHECK,failure,patch);R8EditEvidence.Comparison comparison=evidence.rejectedPatch(base,attempt.attemptId(),patch,result,diagnostic,prefix+"-private-rejection");List<ContentRef> actualInputs=refs(inputs,comparison.observation(),comparison.structure(),comparison.fullDiff());
            terminal=journal.openRejectedPrivatePatch(prefix+"-edit-rejection",extract,base,patch,result,comparison.observation(),actualInputs,originals);journal.ready(terminal,actualInputs,start);journal.startLocal(terminal,start);
            evidence.bindComparison(terminal,base,comparison,ContentRef.notCreated("No complete candidate observed"),patch,traceParents(result),prefix+"-private-rejection");
        }else terminal=start(R8Product.Stage.PARSE_VALIDATE,attempt.attemptId(),prefix+"-patch-rejection",inputs,prerequisites(journal,extract,originals),start);
        Diagnostic diagnostic=patchDiagnostic(terminal.stage(),failure,patch);if(terminal.stage()!=R8Product.Stage.EDIT_CHECK)bindDiagnostic(terminal,diagnostic,refs(patch,base.contractRef()),profiles,prefix+"-patch-failure");
        R8ModelAttemptRecord.Result generation=R8ModelAttemptRecord.close(store,journal,attempt,base.scope,terminal,status,List.of(diagnostic),ledger(ledgers,prefix+"-patch-rejection-terminal"),profiles,prefix+"-generation");ContentRef revision=revisions.retainFailedPatch(base,attempt.attemptId(),parent,cause,patch,result,prefix+"-revision");
        return new Result(status,ContentRef.notCreated("No complete private candidate published"),null,null,null,null,generation,revision);
    }
}
