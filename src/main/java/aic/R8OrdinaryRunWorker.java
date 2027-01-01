package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8StageJournal.Dependency;
import aic.R8StageJournal.DependencyUse;
import aic.R8StageJournal.Operation;
import aic.R8StageJournal.Status;
import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Ordinary RUN producer. Every model, validation, native build and execution uses one guarded journal. */
final class R8OrdinaryRunWorker {
    record Result(Status status,String code,String detail,ContentRef request,ContentRef artifact,
                  List<ContentRef> profiles,R8RequestOracle.Mode mode,R8Product.ArtifactKind kind,
                  List<R8NativeRunCoordinator.Result> executions,ContentRef revision,Operation selectedAttempt){
        Result{profiles=List.copyOf(profiles);executions=List.copyOf(executions);}
    }
    private record Candidate(R8RequestScope.Matched matched,R8SemanticDemand.Attempt attempt,
                             R8ModelPreparation.Prepared prepared,R8ModelExtraction.Result extracted,Operation extraction,R8ModelAttemptRecord.Result generation){}
    private record Effects(Map<R8EffectBroker.EffectKey,R8EffectBroker.Usage> usage,ContentRef permission){}
    private record Validated(R8SemanticDomains.Validation validation,ContentRef revision,Operation terminal,
                             R8ModelAttemptRecord.Result generation,List<Dependency> preservation){}
    private record Original(Operation operation,ContentRef validation,R8FormatCodec.Selection selection,R8RequestScope.Matched scope){}
    private record RepairSource(ContentRef plan,ContentRef priorRevision,Operation priorTerminal){}
    private final R8GuardWorker.Session worker;private final R8EvidenceStore store;private final R8StageJournal journal;
    private final R8Policy.Grant grant;private final R8Budget budget;private final Map<String,ContentRef> inputs;
    private final ContentRef guard,authorization,resources,target,admission,provider;
    private final R8InstalledRequestAuthority authority;private final R8InstalledModelClient model;
    private final R8RequestIntake intake;private final R8InstalledDependencyRegistry dependencies;
    private R8OrdinaryRunWorker(R8GuardWorker.Session worker,R8EvidenceStore store,R8StageJournal journal,R8Policy.Grant grant,
                                R8Budget budget,Map<String,ContentRef> inputs,Map<String,ContentRef> acquisitionProofs,
                                ContentRef guard,ContentRef authorization,ContentRef resources,ContentRef target,ContentRef admission,ContentRef provider){
        this.worker=worker;this.store=store;this.journal=journal;this.grant=grant;this.budget=budget;this.inputs=inputs;
        this.guard=guard;this.authorization=authorization;this.resources=resources;this.target=target;this.admission=admission;this.provider=provider;
        authority=new R8InstalledRequestAuthority(store,journal,worker,grant,authorization,provider,inputs,acquisitionProofs);
        model=new R8InstalledModelClient(worker,store);
        intake=new R8RequestIntake(store.identity(),store,journal,grant,guard,authorization,resources);
        dependencies=new R8InstalledDependencyRegistry(store,worker,grant,authorization,provider,inputs,acquisitionProofs);
    }

    static Result run(R8GuardWorker.Session worker,R8EvidenceStore store,R8StageJournal journal,R8Policy.Grant grant,
            R8Budget budget,Map<String,ContentRef> inputs,Map<String,ContentRef> acquisitionProofs,ContentRef guard,
            ContentRef authorization,ContentRef resources,ContentRef target,ContentRef admission,ContentRef provider)throws IOException{
        return new R8OrdinaryRunWorker(worker,store,journal,grant,budget,inputs,acquisitionProofs,guard,authorization,resources,target,admission,provider).run();
    }

    private Result run()throws IOException{
        Map<String,Object> selected=store.readJson(input(R8RunController.SELECTION));
        require(R8RunController.DRAFT.equals(selected.get("schema"))&&Set.of("RAW","CONFIRMED").contains(selected.get("mode")),"E_SCHEMA","Actual guarded RUN acquisition selection differs");
        ContentRef originalAuth=ContentRef.read(selected.get("selected_authorization_ref"));
        require(authorization.sha256().equals(originalAuth.sha256())&&authorization.sizeBytes()==originalAuth.sizeBytes(),"E_PERMISSION","RUN authorization differs from acquisition selection");
        boolean raw="RAW".equals(selected.get("mode"));ContentRef source=input(Json.text(selected.get("source_id")));
        if(selected.get("original_input_ref")!=null)authority.declare(ContentRef.read(selected.get("original_input_ref")));
        ContentRef context=raw?input(Json.text(selected.get("context_id"))):null;
        if(selected.get("original_context_ref")!=null)authority.declare(ContentRef.read(selected.get("original_context_ref")));
        String run=store.identity().runId(),prefix=run+"-run";
        R8IntentPlanner.OperationIds ids=R8IntentPlanner.OperationIds.stable(store.identity());
        R8RequestIntake.Fixed fixed;R8RequestScope.Profiles profiles;String priorIntake=null;ContentRef intakeCause=none();
        if(raw){
            ContentRef normalized=authority.normalizeContext(context);profiles=authority.profiles(store.readJson(normalized),true);
            List<ContentRef> profileRefs=profiles.admitted();
            Operation acquire=journal.open(R8Product.Stage.REQUEST_CHECK,null,prefix+"-acquire",refs(source,normalized,authority.proof(source)),List.of());
            var acquired=intake.acquireRaw(acquire,source,normalized,authority.proof(source),authority,admission,profileRefs);
            if(acquired.status()!=Status.PASS)return failure(acquire,none(),profileRefs,null,null,List.of());
            priorIntake=run+"-intake";String phaseOperation=prefix+"-model-intake";
            journal.declareAttempt(priorIntake,R8StageJournal.AttemptKind.INTAKE,acquired.rawRef(),null,none(),phaseOperation);
            var attempt=new R8SemanticDemand.Attempt(store.identity(),priorIntake,R8SemanticDemand.Phase.INTAKE,phaseOperation);
            Candidate candidate=candidate(attempt,acquire,acquired,null,null,profiles,prefix+"-intake");
            if(candidate==null||!candidate.extracted().accepted())return failedLast(none(),profileRefs,null,null,List.of());
            intakeCause=candidate.extracted().wrapper();
            Operation confirm=journal.open(R8Product.Stage.REQUEST_CHECK,null,prefix+"-confirm",refs(acquired.rawRef(),acquired.acquisitionRef(),acquired.contextRef(),intakeCause),
                    List.of(journal.dependency(candidate.extraction(),DependencyUse.CONFIRMED_INTAKE,intakeCause)));
            fixed=intake.confirmCandidate(confirm,acquired,intakeCause,authority,profiles,profileRefs,List.copyOf(ids.ids().values()),admission);
        }else{
            ContentRef normalized=authority.normalizeEnvelope(source);profiles=authority.profiles(store.readJson(normalized),false);
            Operation check=journal.open(R8Product.Stage.REQUEST_CHECK,null,prefix+"-read-envelope",refs(normalized),List.of());
            fixed=intake.readAdvanced(check,normalized,authority,profiles,profiles.admitted(),admission);
        }
        if(!fixed.readyForPlan())return failure(fixed.operation(),fixed.requestEnvelope(),profiles.admitted(),null,null,List.of());
        profiles=authority.profiles(fixed.envelope(),false);
        R8RequestOracle.Report oracle=authority.oracle(fixed,ids);
        R8IntentPlanner.Plan plan=new R8IntentPlanner(store.identity(),store,journal,grant,intake).plan(fixed,oracle,ids,authority,profiles.admitted(),admission);
        if(!plan.readyForAuthorization())return failure(fixed.operation(),fixed.requestEnvelope(),profiles.admitted(),oracle.mode(),plan.emittedKind(),List.of());
        String operation=Json.text(fixed.envelope().get("operation"));
        ContentRef optimization=input("run-optimization-profile");Map<String,Object> actualOptimization=store.readJson(optimization);
        R8Schema.ofAsset(R8LegalIR.SCHEMA).validate("OptimizationProfile",actualOptimization);
        var execution=store.readJson(profiles.execution());var optimizationId=ProfileRef.read(execution.get("optimization_profile"));
        require("DP12-OPTIMIZATION".equals(optimizationId.id())&&"1".equals(optimizationId.version())&&optimization.sha256().equals(optimization.sha256()),"E_PROFILE_UNKNOWN","Actual confirmed optimization selection differs");
        // Build provenance consumes these five actual profiles in the established native order.
        List<ContentRef> buildProfiles=refs(profiles.format(),profiles.semantic(),profiles.target(),profiles.resource(),optimization,profiles.execution(),profiles.model());
        R8FormatCodec codec=new R8FormatCodec(store,journal,grant,guard,authorization,resources);
        R8FormatCodec.Selection selection=codec.resolve(profiles.format(),profiles.semantic(),R8FormatCodec.InputRole.NORMAL_SYMBOL_INPUT);
        boolean editing=!"GENERATE".equals(operation);
        Original original=editing?original(fixed,plan,profiles,codec,selection,prefix+"-original"):null;
        if(editing&&original==null)return failedLast(fixed.requestEnvelope(),buildProfiles,oracle.mode(),plan.emittedKind(),List.of());
        if("EDIT".equals(operation)&&journal.view(original.operation()).status()!=Status.PASS)
            return failure(original.operation(),fixed.requestEnvelope(),buildProfiles,oracle.mode(),plan.emittedKind(),List.of());
        R8SemanticDemand.Phase candidatePhase=R8SemanticDemand.Phase.valueOf(operation);
        String attemptId=run+"-"+operation.toLowerCase(java.util.Locale.ROOT);
        String operationId=ids.id(R8IntentPlanner.Kind.valueOf("MODEL_"+operation));
        var attempt=new R8SemanticDemand.Attempt(store.identity(),attemptId,candidatePhase,operationId);
        R8RequestScope.Matched matched=null;RepairSource repair=null;R8EditTransaction.Baseline baseline=null;
        if(editing){
            matched=authority.match(scopeInput(attempt.operationId(),fixed.acquired(),plan,profiles));
            if(candidatePhase==R8SemanticDemand.Phase.REPAIR){
                if(!Set.of(Status.FAIL,Status.REJECTED).contains(journal.view(original.operation()).status()))
                    return refuseKnownStage(R8Product.Stage.EDIT_CHECK,prefix+"-repair-defect",fixed.requestEnvelope(),buildProfiles,oracle.mode(),plan.emittedKind(),"Explicit repair requires an actual uniquely repairable original-base defect");
                ContentRef diagnostic=actualDiagnostic(original.operation());
                if(!diagnostic.present())return failure(original.operation(),fixed.requestEnvelope(),buildProfiles,oracle.mode(),plan.emittedKind(),List.of());
                var resolver=repairResolver(matched,original,prefix+"-repair");
                R8RequestScope.Matched repairScope=matched;
                var admitted=new R8RepairAdmission(store,journal,budget,resolver,null,()->model.repairCapacity(repairScope,prefix+"-repair-capacity"))
                        .admitInitial(matched,attempt,diagnostic,prefix+"-repair");
                if(admitted.status()!=Status.PASS)return repairRefusal(admitted,prefix+"-repair-refused",fixed.requestEnvelope(),buildProfiles,oracle.mode(),plan.emittedKind());
                repair=new RepairSource(admitted.planRef(),null,null);baseline=resolver.baseline(attemptId);
            }else baseline=R8EditTransaction.admit(store,matched,selection,original.validation(),journal,prefix+"-base");
        }
        journal.declareAttempt(attemptId,R8StageJournal.AttemptKind.valueOf(operation),fixed.requestEnvelope(),
                repair!=null?null:priorIntake,repair!=null?repair.plan():priorIntake==null?none():intakeCause,operationId);
        Candidate generated=candidate(attempt,fixed.operation(),fixed.acquired(),plan,oracle,profiles,prefix+"-candidate",matched,original,repair);
        if(generated==null)return failedLast(fixed.requestEnvelope(),buildProfiles,oracle.mode(),plan.emittedKind(),List.of());
        Validated validated=validateCandidate(generated,baseline,original,repair,plan,profiles,buildProfiles,codec,selection,prefix+"-validation");
        if(grant.permittedActions().contains(R8Policy.Action.MODEL_REPAIR)&&journal.view(validated.terminal()).status()!=Status.PASS&&validated.generation()!=null&&
                validated.generation().status()==R8ModelAttemptRecord.GenerationStatus.FAIL){
            ContentRef cause=actualDiagnostic(validated.terminal());
            if(cause.present()){
                String nextId=run+"-followup",nextOperation=ids.id(R8IntentPlanner.Kind.MODEL_REPAIR)+"-followup";
                var next=new R8SemanticDemand.Attempt(store.identity(),nextId,R8SemanticDemand.Phase.REPAIR,nextOperation);
                R8RequestScope.Matched followup=authority.match(scopeInput(next.operationId(),fixed.acquired(),plan,profiles));
                R8EditRepair resolver=editing?repairResolver(followup,original,prefix+"-followup"):null;
                var admitted=new R8RepairAdmission(store,journal,budget,resolver,null,()->model.repairCapacity(followup,prefix+"-followup-capacity")).admitPrior(followup,next,validated.generation(),cause,
                        R8RepairAdmission.Mode.AUTHORIZED_AUTOMATIC_FOLLOWUP,prefix+"-followup");
                if(admitted.status()==Status.PASS){
                    var retry=new RepairSource(admitted.planRef(),validated.revision(),validated.terminal());
                    journal.declareAttempt(nextId,R8StageJournal.AttemptKind.REPAIR,fixed.requestEnvelope(),attemptId,retry.plan(),nextOperation);
                    Candidate repaired=candidate(next,fixed.operation(),fixed.acquired(),plan,oracle,profiles,prefix+"-followup",followup,original,retry);
                    if(repaired==null)return failedLast(fixed.requestEnvelope(),buildProfiles,oracle.mode(),plan.emittedKind(),List.of());
                    validated=validateCandidate(repaired,editing?resolver.baseline(nextId):null,original,retry,plan,profiles,buildProfiles,codec,selection,prefix+"-followup-validation");
                    generated=repaired;attemptId=nextId;
                }else repairRefusal(admitted,prefix+"-followup-refused",fixed.requestEnvelope(),buildProfiles,oracle.mode(),plan.emittedKind());
            }
        }
        if(journal.view(validated.terminal()).status()!=Status.PASS)
            return failure(validated.terminal(),fixed.requestEnvelope(),buildProfiles,oracle.mode(),plan.emittedKind(),List.of());
        var validation=validated.validation();
        var prepared=new R8GuardedCompilationWorker.Prepared(store,journal,grant,budget,fixed.requestEnvelope(),guard,authorization,resources,target,
                buildProfiles,Json.object(actualOptimization.get("selection")),plan,validation,List.of(validation),validated.preservation());
        var built=R8GuardedCompilationWorker.buildNative(worker,prepared,provider,admission,attemptId);
        if(!editing)skip(R8Product.Stage.EDIT_CHECK,prefix+"-generation-no-edit",plan.intentPlan(),"Generation has no original edit preservation operation");
        List<R8NativeRunCoordinator.Result> nativeRuns=new ArrayList<>();
        if(oracle.mode()==R8RequestOracle.Mode.COMPILE_ONLY){
            if(plan.emittedKind()==R8Product.ArtifactKind.OBJECT)skip(R8Product.Stage.LINK,prefix+"-object-no-link",plan.intentPlan(),"Direct object emission does not link");
            skip(R8Product.Stage.EXECUTE,prefix+"-compile-no-execute",plan.intentPlan(),"Confirmed compile-only scope");
            skip(R8Product.Stage.VERIFY,prefix+"-compile-no-verify",plan.intentPlan(),"Confirmed compile-only scope");
        }else{
            Effects allowed=effects(plan);R8NativeProcessClient client=new R8NativeProcessClient(worker,store);
            if(plan.emittedKind()==R8Product.ArtifactKind.EXE){
                var cases=R8InstalledNativeRunLaunch.prepare(store,journal,worker,generated.matched(),plan,oracle,allowed.usage(),allowed.permission(),prefix+"-execute",store::checkpointGuarded);
                for(var runCase:cases){
                    var result=R8NativeRunCoordinator.runExecutable(store,journal,client,built.linked(),runCase,store::checkpointGuarded);nativeRuns.add(result);
                    if(result.status()!=Status.PASS)return failure(result.operation(),fixed.requestEnvelope(),buildProfiles,oracle.mode(),plan.emittedKind(),nativeRuns);
                }
            }else{
                for(var result:consumers(prepared,built,generated.matched(),plan,oracle,allowed,client,prefix+"-consumer")){
                    nativeRuns.add(result);if(result.status()!=Status.PASS)return failure(result.operation(),fixed.requestEnvelope(),buildProfiles,oracle.mode(),plan.emittedKind(),nativeRuns);
                }
            }
            require(nativeRuns.size()==oracle.bank().entries().size(),"E_ENFORCEMENT_UNAVAILABLE","The fixed independent input bank did not complete all native observations");
            if(oracle.mode()==R8RequestOracle.Mode.VERIFY_WITHIN_SCOPE)return inconclusiveVerification(attemptId,prefix+"-verification",fixed.requestEnvelope(),buildProfiles,oracle.mode(),plan.emittedKind(),nativeRuns,"The required D16 verdict evidence was not produced");
            skip(R8Product.Stage.VERIFY,prefix+"-execute-no-verify",plan.intentPlan(),"Confirmed execute-unverified scope");
        }
        return new Result(Status.PASS,"NONE","Actual requested native build and applicable execution retained",fixed.requestEnvelope(),built.artifact(),buildProfiles,oracle.mode(),plan.emittedKind(),nativeRuns,validated.revision(),validated.terminal());
    }

    private R8RequestScope.Input scopeInput(String operation,R8RequestIntake.Acquired acquired,R8IntentPlanner.Plan plan,R8RequestScope.Profiles profiles){
        return new R8RequestScope.Input(plan==null?R8RequestScope.Phase.RAW_INTAKE:R8RequestScope.Phase.CONFIRMED_OPERATION,
                acquired.rawRef(),acquired.acquisitionRef(),acquired.contextRef()!=null&&acquired.contextRef().present()?acquired.contextRef():null,
                plan==null?null:plan.requestEnvelope(),plan==null?null:plan.intentPlan(),
                authorization,authority.ownerApproval(),guard,profiles,model.modelScope(profiles.model(),grant),operation);
    }
    private List<ContentRef> scopeInputs(R8RequestScope.Input input){
        return refs(input.profiles().admitted(),input.raw(),input.context(),input.acquisition(),input.request(),input.plan(),authorization,guard,admission,
                authority.ownerApproval(),input.model().adapter(),input.model().settings());
    }
    private R8SemanticDomains.Authorities semanticAuthorities(R8IntentPlanner.Plan plan){
        return new R8SemanticDomains.Authorities(authorization,dependencies.approvals(),dependencies.acquisition(),
                plan.effectAdmissions().get(plan.operationIds().id(R8IntentPlanner.Kind.PARSE_VALIDATE)),null,
                graph->dependencies.registrations(graph,Map.of(),List.of()));
    }
    private Original original(R8RequestIntake.Fixed fixed,R8IntentPlanner.Plan plan,R8RequestScope.Profiles profiles,
                              R8FormatCodec codec,R8FormatCodec.Selection selection,String prefix){
        ContentRef base=R8ModelAttemptRecord.taggedRef(fixed.envelope().get("base_symbol"));
        ContentRef contract=R8ModelAttemptRecord.taggedRef(fixed.envelope().get("edit_contract"));store.verifyPresent(base);store.verifyPresent(contract);
        String attempt=prefix+"-base",authorizationId=prefix+"-authorization";
        journal.declareAttempt(attempt,R8StageJournal.AttemptKind.DIRECT,base,null,none());
        var authInput=scopeInput(authorizationId,fixed.acquired(),plan,profiles);var inputs=scopeInputs(authInput);
        Operation auth=local(R8Product.Stage.AUTHORIZATION,attempt,authorizationId,inputs,List.of(journal.dependency(fixed.operation(),DependencyUse.RUN_LEVEL,none())));
        var authorized=authority.authorizeRunning(auth,authInput,admission,admission);
        if(authorized.status()!=Status.PASS)return null;
        journal.registerOriginalBaseRead(attempt,auth,authorized.matched());
        Operation parse=local(R8Product.Stage.PARSE_VALIDATE,attempt,prefix+"-validate",refs(inputs,base,contract,authorized.matched().recordRef()),List.of(prior(auth)));
        R8FormatCodec.Structural structural=codec.decodeAndConvert(parse,base,selection,selection,prefix+"-symbol");
        var validation=R8SemanticDomains.validate(store,journal,codec,parse,structural,grant,target,admission,budget,semanticAuthorities(plan),prefix+"-validate");
        bindDiagnostics(parse,validation.result().diagnostics(),validation.result().report(),profiles.admitted(),prefix+"-defect");
        journal.finishWithBindings(parse,validation.result().status(),List.of(),validation.result().diagnostics(),admission);
        return new Original(parse,validation.result().report(),selection,authorized.matched());
    }
    private R8EditRepair repairResolver(R8RequestScope.Matched matched,Original original,String prefix){
        return new R8EditRepair(store,matched,original.selection(),original.validation(),new R8EditEvidence(store,journal),prefix+"-base");
    }
    private List<Dependency> originalDependencies(Original original){
        return original==null?List.of():List.of(journal.dependency(original.operation(),DependencyUse.ORIGINAL_BASE,original.validation()));
    }
    private Candidate candidate(R8SemanticDemand.Attempt attempt,Operation requestCheck,R8RequestIntake.Acquired acquired,
             R8IntentPlanner.Plan plan,R8RequestOracle.Report oracle,R8RequestScope.Profiles profiles,String prefix){
        return candidate(attempt,requestCheck,acquired,plan,oracle,profiles,prefix,null,null,null);
    }
    private Candidate candidate(R8SemanticDemand.Attempt attempt,Operation requestCheck,R8RequestIntake.Acquired acquired,
            R8IntentPlanner.Plan plan,R8RequestOracle.Report oracle,R8RequestScope.Profiles profiles,String prefix,
            R8RequestScope.Matched matched,Original original,RepairSource repair){
        var authInput=scopeInput(attempt.operationId(),acquired,plan,profiles);var scopeInputs=scopeInputs(authInput);
        Operation auth=local(R8Product.Stage.AUTHORIZATION,attempt.attemptId(),attempt.operationId(),scopeInputs,List.of(journal.dependency(requestCheck,DependencyUse.RUN_LEVEL,none())));
        if(matched==null){
            var authorized=authority.authorizeRunning(auth,authInput,admission,admission);if(authorized.status()!=Status.PASS)return null;
            matched=authorized.matched();
        }else R8RequestScope.finishAuthorization(store,journal,auth,matched,admission,admission);
        List<Dependency> preparationDependencies=new ArrayList<>(List.of(prior(auth)));preparationDependencies.addAll(originalDependencies(original));
        if(repair!=null&&repair.priorTerminal()!=null)preparationDependencies.add(journal.dependency(repair.priorTerminal(),DependencyUse.REPAIR_CAUSE,repair.plan()));
        List<ContentRef> prepareInputs=refs(scopeInputs,matched.recordRef(),original==null?null:original.validation(),repair==null?null:repair.plan());
        Operation preparation=local(R8Product.Stage.MODEL_PREPARE,attempt.attemptId(),prefix+"-prepare",prepareInputs,preparationDependencies);
        R8ModelPreparation.Prepared prepared;
        try{
            prepared=new R8ModelPreparation(store,journal).prepare(preparation,matched,attempt,acquired,plan,null,repair==null?null:repair.plan(),oracle,budget,null,null,null,model.secretAccess(matched),prefix+"-prompt");
            journal.finishWithBindings(preparation,Status.PASS,List.of(),List.of(),admission);
        }catch(AicException failure){finishFailure(preparation,failure,admission);
            R8ModelAttemptRecord.retainClosed(store,journal,attempt,matched,admission,prefix+"-preparation-attempt");return null;}
        List<ContentRef> promptInputs=refs(prepared.demand().branchFacts(),prepared.modelRequest(),prepared.prompt(),prepared.prepared(),prepared.projection(),prepared.demand().rootProof(),prepared.meaning().closureProof(),prepared.meaning().renderRef(),matched.recordRef());
        Operation invoke=journal.open(R8Product.Stage.MODEL_INVOKE,attempt.attemptId(),prefix+"-invoke",promptInputs,List.of(prior(preparation)));
        journal.ready(invoke,promptInputs,admission);
        R8ModelEvidence.Published observed=model.invoke(journal,invoke,matched,prepared,profiles.admitted(),prefix+"-invoke",store::checkpointGuarded);
        if(journal.view(invoke).status()!=Status.PASS){
            R8ModelAttemptRecord.retainClosed(store,journal,attempt,matched,admission,prefix+"-invocation-attempt");return null;
        }
        List<ContentRef> extractionInputs=refs(prepared.prepared(),observed.invocation(),observed.rawResponse(),observed.usage(),matched.recordRef());
        Operation extraction=local(R8Product.Stage.EXTRACT,attempt.attemptId(),prefix+"-extract",extractionInputs,List.of(prior(invoke)));
        Map<String,Object> visible=store.readJson(prepared.projected().requestContentRef());
        Set<R8ModelExtraction.Representation> permitted=Json.array(visible.get("allowed_representation_kinds")).stream().map(Json::text).map(R8ModelExtraction.Representation::valueOf).collect(java.util.stream.Collectors.toUnmodifiableSet());
        var result=new R8ModelExtraction(store,journal).extract(extraction,matched,prepared.prepared(),observed.invocation(),observed.rawResponse(),profiles.format(),profiles.semantic(),permitted,prefix+"-extract");
        R8ModelAttemptRecord.Result generation=null;
        if(attempt.phase()==R8SemanticDemand.Phase.INTAKE||result.status()!=Status.PASS)
            generation=R8ModelAttemptRecord.close(store,journal,attempt,matched,extraction,result.status(),result.diagnostics(),admission,profiles.admitted(),prefix+"-attempt");
        else journal.finishWithBindings(extraction,result.status(),List.of(),result.diagnostics(),admission);
        return new Candidate(matched,attempt,prepared,result,extraction,generation);
    }

    private Validated validateCandidate(Candidate candidate,R8EditTransaction.Baseline baseline,Original original,RepairSource repair,
            R8IntentPlanner.Plan plan,R8RequestScope.Profiles profiles,List<ContentRef> buildProfiles,R8FormatCodec codec,
            R8FormatCodec.Selection selection,String prefix){
        ContentRef parent=repair==null?null:repair.priorRevision(),cause=repair==null?none():repair.plan();
        if(!candidate.extracted().accepted()){
            // The extraction failed before a private candidate was materialized.
            var revisions=new R8EditRevision(store,journal);
            ContentRef revision=baseline==null?revisions.retainGeneratedAttempt(candidate.matched(),selection,
                    candidate.attempt().attemptId(),parent,candidate.generation(),null,prefix+"-revision"):
                    revisions.retain(baseline,candidate.attempt().attemptId(),parent,cause,null,null,null,null,null,prefix+"-revision");
            return new Validated(null,revision,candidate.extraction(),candidate.generation(),List.of());
        }
        if(baseline!=null){
            R8SemanticDomains.Validation[] actual=new R8SemanticDomains.Validation[1];
            var edited=new R8EditCandidateCoordinator(store,journal,codec,new R8SemanticValidation(store,journal,codec)).processConstructed(
                    baseline,candidate.extraction(),candidate.extracted(),candidate.prepared().demand(),candidate.prepared().meaning(),candidate.prepared().prepared(),budget,
                    (parse,structural,resource,label)->{
                        actual[0]=R8SemanticDomains.validate(store,journal,codec,parse,structural,grant,target,resource,budget,semanticAuthorities(plan),label);
                        bindDiagnostics(parse,actual[0].result().diagnostics(),actual[0].result().report(),buildProfiles,label+"-cause");
                        return actual[0].result();
                    },ignored->admission,buildProfiles,originalDependencies(original),parent,cause,prefix);
            Operation terminal=journal.snapshot().stages().stream().filter(v->edited.generation().terminalStageRef().equals(v.latestStageRef()))
                    .findFirst().orElseThrow(()->new AicException("E_ARTIFACT_CONFLICT","Actual edit terminal absent")).operation();
            List<Dependency> preservation=edited.status()==Status.PASS?List.of(journal.dependency(terminal,DependencyUse.PRIOR_STAGE,edited.comparison().observation())):List.of();
            return new Validated(actual[0],edited.revision(),terminal,edited.generation(),preservation);
        }
        require(candidate.extracted().representation()==R8ModelExtraction.Representation.SYMBOL,"E_SCHEMA","Actual generation must produce a Symbol");
        var preparation=candidate.prepared();List<ContentRef> parseInputs=refs(preparation.demand().branchFacts(),candidate.extracted().payload(),candidate.extracted().wrapper(),
                preparation.prepared(),preparation.demand().rootProof(),preparation.meaning().closureProof(),preparation.meaning().renderRef(),profiles.format(),profiles.semantic(),plan.intentPlan());
        Operation parse=local(R8Product.Stage.PARSE_VALIDATE,candidate.attempt().attemptId(),prefix+"-parse",parseInputs,List.of(prior(candidate.extraction())));
        var modelSelection=codec.resolve(profiles.format(),profiles.semantic(),R8FormatCodec.InputRole.MODEL_EXTRACTION);
        var structural=codec.decodeAndConvert(parse,candidate.extracted().payload(),modelSelection,modelSelection,prefix+"-symbol");
        var validation=R8SemanticDomains.validate(store,journal,codec,parse,structural,grant,target,admission,budget,semanticAuthorities(plan),prefix);
        Status status=validation.result().status();List<R8StageJournal.Diagnostic> diagnostics=validation.result().diagnostics();
        if(status==Status.PASS){
            var containment=R8ScopeContainment.check(store,journal,parse,candidate.matched(),structural,validation.result().accepted(),preparation.prepared(),preparation.demand(),preparation.meaning(),buildProfiles,prefix+"-containment");
            status=containment.status();diagnostics=containment.diagnostics();
            if(status!=Status.PASS){
                ContentRef diagnostic=ContentRef.read(store.readJson(containment.ref()).get("diagnostic_ref"));
                store.verifyPresent(diagnostic);journal.bind(parse,R8StageJournal.Role.DIAGNOSTIC,"ACTUAL_CAUSE",diagnostic,refs(containment.ref(),validation.result().report()),buildProfiles);
            }
        }else bindDiagnostics(parse,diagnostics,validation.result().report(),buildProfiles,prefix+"-diagnostics");
        var generation=R8ModelAttemptRecord.close(store,journal,candidate.attempt(),candidate.matched(),parse,status,diagnostics,admission,buildProfiles,prefix+"-attempt");
        ContentRef revision=new R8EditRevision(store,journal).retainGeneratedAttempt(candidate.matched(),selection,candidate.attempt().attemptId(),parent,generation,null,prefix+"-revision");
        return new Validated(validation,revision,parse,generation,List.of());
    }
    private void bindDiagnostics(Operation operation,List<R8StageJournal.Diagnostic> diagnostics,ContentRef parent,List<ContentRef> profiles,String prefix){
        int index=0;
        for(var diagnostic:diagnostics){
            ContentRef ref=store.putJson(prefix+"-"+index,"DP19_Evidence.draft.schema.json","Diagnostic",diagnostic.wire());
            journal.bind(operation,R8StageJournal.Role.DIAGNOSTIC,operation.stage().name()+"/"+index,ref,refs(parent),profiles);index++;
        }
    }
    private ContentRef actualDiagnostic(Operation operation){
        var diagnostics=journal.view(operation).diagnostics();
        if(diagnostics.size()!=1)return none();Map<String,Object> expected=diagnostics.get(0).wire();
        for(ContentRef binding:journal.snapshot().bindingRefs()){
            Map<String,Object> row=store.readJson(binding);
            if(operation.id().equals(row.get("operation_id"))&&"DIAGNOSTIC".equals(row.get("role"))){
                ContentRef actual=ContentRef.read(row.get("content"));
                if(actual.present()&&expected.equals(store.readJson(actual)))return actual;
            }
        }
        return none();
    }
    private Result repairRefusal(R8RepairAdmission.Admission refused,String id,ContentRef request,List<ContentRef> profiles,
                                 R8RequestOracle.Mode mode,R8Product.ArtifactKind kind){
        var diagnostic=refused.diagnostics().get(0);
        Operation operation=journal.open(diagnostic.stage(),null,id,refs(request),List.of());
        journal.refuse(operation,refused.status(),refused.diagnostics(),admission);
        return failure(operation,request,profiles,mode,kind,List.of());
    }

    private Effects effects(R8IntentPlanner.Plan plan){
        String operation=plan.operationIds().id(R8IntentPlanner.Kind.EXECUTE);var actual=plan.effectAdmissions().get(operation);
        if(actual==null||actual.effects().isEmpty())return new Effects(Map.of(),none());
        Map<R8EffectBroker.EffectKey,R8EffectBroker.Usage> selected=new LinkedHashMap<>();
        for(String effect:actual.effects()){
            var permits=grant.effectPermits().stream().filter(p->p.effectId().equals(effect)&&p.operationIds().contains(operation)).toList();
            require(permits.size()==1&&permits.get(0).resourceIds().size()<=1,"E_PERMISSION","Actual independently authorized effect resource occurrence is ambiguous");
            var permit=permits.get(0);String resource=permit.resourceIds().stream().findFirst().orElse(null);
            grant.requireEffect(effect,permit.serviceId(),operation,resource);selected.put(new R8EffectBroker.EffectKey(effect,permit.serviceId(),resource),new R8EffectBroker.Usage(permit.maxUses(),permit.maxBytes()));
        }
        return new Effects(Map.copyOf(selected),actual.evidence());
    }

    private List<R8NativeRunCoordinator.Result> consumers(R8GuardedCompilationWorker.Prepared prepared,R8GuardedCompilationWorker.NativeBuild built,
            R8RequestScope.Matched matched,R8IntentPlanner.Plan plan,R8RequestOracle.Report oracle,Effects effects,R8NativeProcessClient client,String prefix){
        var bank=oracle.bank();var kind=plan.emittedKind();require(bank!=null&&bank.readiness()==R8RequestOracle.Readiness.READY&&!bank.entries().isEmpty(),"E_ENFORCEMENT_UNAVAILABLE","Actual independently fixed consumer input population unavailable");
        require(effects.usage().isEmpty()||bank.entries().size()==1,"E_PERMISSION","Multiple effectful consumer cases require separately authorized physical operation IDs");
        Operation originalOp=built.linked()!=null?built.linked().operation():built.archive()!=null?built.archive().operation():built.objects().get(0).operation();
        ContentRef record=built.linked()!=null||built.archive()!=null?journal.requireOutput(originalOp,R8StageJournal.Role.LINK_OUTPUT,"TOOL_STDOUT_STDERR_STATUS"):built.objects().get(0).actual().emitted().formatRef();
        var selected=built.root().context().actualPlatform().compilerInstallation();var abi=selected.abiProfile();
        List<R8NativeRunCoordinator.Result> results=new ArrayList<>();List<Object> rows=Json.array(store.readJson(bank.ref()).get("entries"));
        for(int index=0;index<bank.entries().size();index++){
            var input=bank.entries().get(index);String casePrefix=prefix+"-"+index;
            var graph=built.resolved().resolution().root().graph();var function=graph.functions().get(input.entryId());require(function!=null,"E_INPUT","Fixed input does not name an actual exported function");
            var exports=graph.exports().values().stream().filter(e->{var symbol=R8TypedCore.record(e.syntax().field("symbol"));return "FUNCTION".equals(R8TypedCore.text(symbol,"kind"))&&function.id().equals(R8TypedCore.text(symbol,"id"));}).toList();
            require(exports.size()==1,"E_ENFORCEMENT_UNAVAILABLE","Actual independently selected public export is unavailable or ambiguous");
            var original=R8NativeConsumerSource.acquire(store,worker,grant,journal,kind,originalOp,built.artifact(),record,abi,casePrefix+"-source",store::checkpointGuarded);
            var values=R8NativeInputValues.read(store,input,graph,function,grant.profile(),store::checkpointGuarded);
            var caller=R8NativeConsumerCaller.build(store,grant,built.artifact(),built.objects(),function,exports.get(0).id(),input,values,
                    original.dependency().id(),original.dependency().version(),original.lock(),built.root().context().targetProfile(),casePrefix+"-caller",store::checkpointGuarded);
            var link=R8GuardedCompilationWorker.linkInputs(worker,prepared,built.root(),built.basis(),provider,R8Product.ArtifactKind.EXE,casePrefix+"-link");
            var linked=R8NativeLinkCoordinator.linkIndependent(store,journal,client,built.resolved(),built.objects(),original,caller,link,store::checkpointGuarded);
            if(linked.status()!=Status.PASS)throw R8GuardedCompilationWorker.failure(journal,linked.operation());
            var selectedInput=store.putJson(casePrefix+"-input","DP02_FinalRequestEnvelope.schema.json","InputBankEntry",Json.object(rows.get(index)));
            String operationId=plan.operationIds().id(R8IntentPlanner.Kind.EXECUTE);if(rows.size()>1)operationId+="-input-"+Archive.sha256(Json.bytes(input.inputId()));
            var targetProfile=built.root().context().targetProfile();var host=R8Product.current().host(grant.host());ContentRef hostRef=register(worker.scope().hostProfile());
            var hostIdentity=R8ModuleResolver.profileRef(grant.host().id,host.version(),hostRef);var resourceBody=store.readJson(resources);
            var resourceIdentity=R8ModuleResolver.profileRef(Json.text(resourceBody.get("id")),Json.text(resourceBody.get("version")),resources);
            var actualProfiles=new R8NativeExecutableLaunch.Profiles(target,targetProfile,hostIdentity,provider,resources,resourceIdentity,authorization,guard,caller.abiPlan());
            var image=linked.linked().artifact();Path executable=store.bundleRoot().resolve(R8EvidenceStore.relative(image.location())).normalize();
            ContentRef argumentPlan=store.putBytes(casePrefix+"-argument-plan","application/json",Json.canonicalBytes(Json.obj("kind","ACTUAL_NATIVE_ARGUMENT_MATERIALIZATION","input_ref",selectedInput.wire(),"argv",List.of(executable.toString()),"actual_caller_source_ref",caller.source().wire(),"actual_caller_object_ref",caller.object().wire()),grant.profile().cap("per_file_bytes")));
            var runInputs=new R8NativeRunCoordinator.Inputs(grant,resources,selectedInput,refs(prepared.profiles(),matched.recordRef(),bank.ref(),bank.domain(),original.record(),caller.source(),caller.abiPlan()),
                    (op,result,selectedRef)->R8InstalledNativeRunLaunch.settings(store,journal,worker,grant,op,image,actualProfiles,argumentPlan,List.of(),Map.of(),effects.usage(),effects.permission(),casePrefix+"-execute"),worker.deadline(),worker.deadline(),casePrefix,operationId);
            var actual=switch(kind){case OBJECT->R8NativeRunCoordinator.runObject(store,journal,client,linked,built.objects().get(0),runInputs,store::checkpointGuarded);
                case STATIC_LIBRARY->R8NativeRunCoordinator.runStaticLibrary(store,journal,client,linked,built.archive(),runInputs,store::checkpointGuarded);
                case SHARED_LIBRARY->R8NativeRunCoordinator.runSharedLibrary(store,journal,client,linked,built.linked(),runInputs,store::checkpointGuarded);
                default->throw new AicException("E_SCHEMA","Invalid independent consumer artifact kind");};
            results.add(actual);if(actual.status()!=Status.PASS)break;
        }
        return List.copyOf(results);
    }

    private ContentRef register(R8GuardChannel.Ref actual){for(ContentRef ref:store.references())if(ref.artifactId().equals(actual.artifactId())){require(store.guardRef(ref).equals(actual),"E_ARTIFACT_CONFLICT","Actual retained guard reference differs");return ref;}return store.registerGuarded(actual,true,null);}
    private Operation local(R8Product.Stage stage,String attempt,String id,List<ContentRef> refs,List<Dependency> predecessor){Operation op=journal.open(stage,attempt,id,refs,predecessor);journal.ready(op,refs,admission);journal.startLocal(op,admission);return op;}
    private Dependency prior(Operation op){return journal.dependency(op,DependencyUse.PRIOR_STAGE,none());}
    private void skip(R8Product.Stage stage,String id,ContentRef plan,String reason){Operation op=journal.open(stage,null,id,List.of(plan),List.of());journal.skip(op,plan,reason);}
    private Result refuseKnownStage(R8Product.Stage stage,String id,ContentRef request,List<ContentRef> profiles,R8RequestOracle.Mode mode,R8Product.ArtifactKind kind,String detail){
        Operation op=journal.open(stage,null,id,refs(request),List.of());var diagnostic=R8StageJournal.Diagnostic.simple(stage,"E_ENFORCEMENT_UNAVAILABLE","ACTUAL_OPERATION_UNAVAILABLE",R8StageJournal.Severity.ERROR,detail,request,R8StageJournal.Effects.NO_EFFECT);
        journal.refuse(op,Status.BLOCKED,List.of(diagnostic),admission);return failure(op,request,profiles,mode,kind,List.of());
    }
    private Result inconclusiveVerification(String attemptId,String id,ContentRef request,List<ContentRef> profiles,R8RequestOracle.Mode mode,R8Product.ArtifactKind kind,
            List<R8NativeRunCoordinator.Result> executions,String detail){
        List<ContentRef> inputs=new ArrayList<>(refs(request));List<Dependency> predecessors=new ArrayList<>();
        for(R8NativeRunCoordinator.Result execution:executions){
            if(execution.stageRecord().present()){
                inputs.add(execution.stageRecord());
                predecessors.add(journal.dependency(execution.operation(),DependencyUse.PRIOR_STAGE,execution.stageRecord()));
            }
        }
        Operation op=journal.open(R8Product.Stage.VERIFY,attemptId,id,refs(inputs),predecessors);
        var diagnostic=R8StageJournal.Diagnostic.simple(R8Product.Stage.VERIFY,"E_ENFORCEMENT_UNAVAILABLE","INCONCLUSIVE",R8StageJournal.Severity.ERROR,
                detail,request,R8StageJournal.Effects.NO_EFFECT);
        journal.refuse(op,Status.INCONCLUSIVE,List.of(diagnostic),admission);
        return failure(op,request,profiles,mode,kind,executions);
    }
    private void finishFailure(Operation op,AicException failure,ContentRef resource){var diagnostic=R8StageJournal.Diagnostic.simple(op.stage(),failure.code(),"RUN_STAGE",R8StageJournal.Severity.ERROR,failure.getMessage(),resource,R8StageJournal.Effects.NO_EFFECT);
        journal.finishWithBindings(op,R8RequestIntake.status(failure),List.of(),List.of(diagnostic),resource);}
    private Result failedLast(ContentRef request,List<ContentRef> profiles,R8RequestOracle.Mode mode,R8Product.ArtifactKind kind,List<R8NativeRunCoordinator.Result> executions){
        var views=journal.snapshot().stages();for(int i=views.size()-1;i>=0;i--)if(views.get(i).status().terminal()&&views.get(i).status()!=Status.PASS&&views.get(i).status()!=Status.NOT_APPLICABLE)return failure(views.get(i).operation(),request,profiles,mode,kind,executions);
        throw new AicException("E_ARTIFACT_CONFLICT","Failed model candidate lacks an actual terminal diagnostic");
    }
    private Result failure(Operation op,ContentRef request,List<ContentRef> profiles,R8RequestOracle.Mode mode,R8Product.ArtifactKind kind,List<R8NativeRunCoordinator.Result> executions){
        var view=journal.view(op);var diagnostic=view.diagnostics().stream().findFirst().orElse(null);
        return new Result(view.status(),diagnostic==null?"E_ENFORCEMENT_UNAVAILABLE":diagnostic.code(),diagnostic==null?"Actual RUN stage did not complete":diagnostic.message(),request,none(),profiles,mode,kind,executions,none(),null);
    }
    private ContentRef input(String id){ContentRef ref=inputs.get(id);require(ref!=null,"E_INPUT","Actual guarded RUN input unavailable: "+id);return ref;}
    private static ContentRef none(){return ContentRef.notCreated("No applicable prior occurrence");}
    private static List<ContentRef> refs(ContentRef... refs){return refs(List.of(),refs);}
    private static List<ContentRef> refs(List<ContentRef> initial,ContentRef... more){var values=new LinkedHashSet<>(initial);for(ContentRef ref:more)if(ref!=null&&ref.present())values.add(ref);return List.copyOf(values);}
    private static void require(boolean ok,String code,String reason){if(!ok)throw new AicException(code,reason);}
}
