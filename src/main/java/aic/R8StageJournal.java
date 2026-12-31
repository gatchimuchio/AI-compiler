package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8EvidenceStore.RunIdentity;
import java.time.Instant;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;

/** DP19 immutable occurrence and causal journal. A saved stage never changes. */
final class R8StageJournal {
    private static final String SCHEMA="DP19_Evidence.draft.schema.json";
    enum Status { NOT_APPLICABLE,NOT_RUN,READY,RUNNING,PASS,FAIL,REJECTED,UNSUPPORTED,BLOCKED,TIMEOUT,UNKNOWN,CONFLICT,INCONCLUSIVE,CANCELLED;
        boolean terminal(){return this!=NOT_RUN&&this!=READY&&this!=RUNNING;}
    }
    enum EventKind { STAGE_TRANSITION,ARTIFACT_OBSERVED,RESOURCE_RESERVED,RESOURCE_CONSUMED,RESOURCE_RELEASED,EFFECT_STARTED,EFFECT_OBSERVED,CACHE_DECISION,COMMIT_STARTED,COMMIT_OBSERVED,RECONCILIATION }
    enum Role { RAW_REQUEST,CONTEXT,CLAUSES,PROFILE,FORMAT_CARD,PROMPT,RAW_RESPONSE,EXTRACTED,SYMBOL,EDIT_DIFF,VALIDATION,IR,MIR,MACHINE_BYTES,
        OBJECT,RELOCATION,SOURCE_MAP,LINK_INPUT,LINK_OUTPUT,RUNTIME,CONSUMER_INPUT,STDOUT,STDERR,EXIT,EFFECTS,ORACLE,VERDICT,DIAGNOSTIC,RESOURCE_LEDGER,AUTHORIZATION,BUILD_RECORD,RESULT }
    enum AttemptKind { DIRECT,INTAKE,GENERATE,EDIT,REPAIR,VERIFY }
    enum DependencyUse { PRIOR_STAGE,RUN_LEVEL,CONFIRMED_INTAKE,REPAIR_CAUSE,ORIGINAL_BASE,SELECTED_ATTEMPT,TERMINAL_RESULT }
    enum Severity { INFO,WARNING,ERROR,FATAL }
    enum Effects { NOT_APPLICABLE,NO_EFFECT,STARTED,OBSERVED,PARTIAL,UNKNOWN }

    record Attempt(String id,AttemptKind kind,ContentRef source,String previousAttempt,ContentRef cause,String phaseOperationId){
        Attempt{required(id);Objects.requireNonNull(kind);Objects.requireNonNull(source);Objects.requireNonNull(cause);
            if(kind!=AttemptKind.DIRECT&&kind!=AttemptKind.VERIFY)required(phaseOperationId);
        }
    }
    record Operation(String id,String attemptId,R8Product.Stage stage){
        Operation{required(id);if(attemptId!=null)required(attemptId);Objects.requireNonNull(stage);}
        String operationId(){return id;}
    }
    record Dependency(Operation predecessor,DependencyUse use,ContentRef justification){
        Dependency{Objects.requireNonNull(predecessor);Objects.requireNonNull(use);Objects.requireNonNull(justification);}
    }
    record ArtifactOutput(Role role,String slotId,ContentRef content,List<ContentRef> parents,List<ContentRef> profiles){
        ArtifactOutput{Objects.requireNonNull(role);required(slotId);Objects.requireNonNull(content);parents=List.copyOf(parents);profiles=List.copyOf(profiles);}
    }
    record Diagnostic(String code,String category,R8Product.Stage stage,Severity severity,Map<String,Object> sourceSpan,
                      Map<String,Object> semanticNode,Map<String,Object> profile,Map<String,Object> expected,Map<String,Object> actual,
                      Map<String,Object> nativeCode,String message,ContentRef cause,Effects effects,Map<String,Object> recoveryCondition){
        Diagnostic{
            required(code);required(category);required(message);Objects.requireNonNull(stage);Objects.requireNonNull(severity);Objects.requireNonNull(cause);Objects.requireNonNull(effects);
            sourceSpan=immutable(sourceSpan);semanticNode=immutable(semanticNode);profile=immutable(profile);expected=immutable(expected);actual=immutable(actual);nativeCode=immutable(nativeCode);recoveryCondition=immutable(recoveryCondition);
            R8Schema.ofAsset(SCHEMA).validate("Diagnostic",wire(code,category,stage,severity,sourceSpan,semanticNode,profile,expected,actual,nativeCode,message,cause,effects,recoveryCondition));
        }
        Map<String,Object> wire(){return wire(code,category,stage,severity,sourceSpan,semanticNode,profile,expected,actual,nativeCode,message,cause,effects,recoveryCondition);}
        private static Map<String,Object> wire(String code,String category,R8Product.Stage stage,Severity severity,Map<String,Object> sourceSpan,
                      Map<String,Object> semanticNode,Map<String,Object> profile,Map<String,Object> expected,Map<String,Object> actual,
                      Map<String,Object> nativeCode,String message,ContentRef cause,Effects effects,Map<String,Object> recoveryCondition){
            return Json.obj("code",code,"category",category,"stage",stage.name(),"severity",severity.name(),"source_span",sourceSpan,"semantic_node",semanticNode,
                    "profile",profile,"expected",expected,"actual",actual,"native_code",nativeCode,"message",message,"causal_ref",cause.wire(),"effects_state",effects.name(),"recovery_condition",recoveryCondition);
        }
        static Diagnostic simple(R8Product.Stage stage,String code,String category,Severity severity,String message,ContentRef cause,Effects effects){
            return new Diagnostic(code,category,stage,severity,na("No source span for this diagnostic"),na("No semantic node identified"),na("No profile field identified"),
                    unknown("No typed expected observation supplied"),unknown("No typed observed value supplied"),na("No native error code"),message,cause,effects,unknown("Recovery condition not established"));
        }
    }
    record StageView(Operation operation,Status status,ContentRef latestStageRef,List<ContentRef> inputRefs,List<ContentRef> outputRefs,List<Diagnostic> diagnostics){
        StageView{inputRefs=List.copyOf(inputRefs);outputRefs=List.copyOf(outputRefs);diagnostics=List.copyOf(diagnostics);}
    }
    record JournalSnapshot(RunIdentity identity,List<ContentRef> stageRefs,List<ContentRef> eventRefs,List<ContentRef> bindingRefs,List<ContentRef> artifactRefs,List<StageView> stages,boolean complete,boolean poisoned){
        JournalSnapshot{stageRefs=List.copyOf(stageRefs);eventRefs=List.copyOf(eventRefs);bindingRefs=List.copyOf(bindingRefs);artifactRefs=List.copyOf(artifactRefs);stages=List.copyOf(stages);}
    }
    private record Slot(Role role,String id){}
    private record Binding(ArtifactOutput output,ContentRef ref){}
    private static final class State {
        final Operation operation;final List<Dependency> dependencies;
        final LinkedHashMap<Slot,Binding> bindings=new LinkedHashMap<>();
        final LinkedHashSet<ContentRef> outputs=new LinkedHashSet<>();
        Status status=Status.NOT_RUN;ContentRef latest,resource=ContentRef.notCreated("No resource ledger observed");
        List<ContentRef> inputs;List<Diagnostic> diagnostics=List.of();Instant started,completed;
        boolean closed,externalStart,commitObserved,rejectedPrivatePatch,directPatchFailed,guardEntered;Operation failedContainment;StageView persisted;
        ContentRef directCandidate;
        State(Operation op,List<ContentRef> inputs,List<Dependency> predecessors){operation=op;this.inputs=List.copyOf(inputs);dependencies=List.copyOf(predecessors);}
    }
    private final R8EvidenceStore store;private final RunIdentity identity;
    private final Map<String,Attempt> attempts=new LinkedHashMap<>();private final Map<String,State> operations=new LinkedHashMap<>();
    private final Map<ContentRef,Set<Operation>> producers=new HashMap<>();
    private record DirectEdit(Operation authorization,R8RequestScope.Matched scope){}
    private final Map<Operation,R8RequestScope.Matched> confirmedScopes=new HashMap<>();
    private final Map<String,DirectEdit> directEdits=new HashMap<>();
    private final Map<String,DirectEdit> originalBaseReads=new HashMap<>();
    private record DirectModulePopulation(ContentRef plan,Set<ContentRef> sources){}
    private final Map<String,DirectModulePopulation> directModulePopulations=new HashMap<>();
    private final List<ContentRef> stageRefs=new ArrayList<>(),eventRefs=new ArrayList<>(),bindingRefs=new ArrayList<>();
    private final LinkedHashSet<ContentRef> artifacts=new LinkedHashSet<>();
    private long nextEvent=1;private boolean poisoned,publicationOnly,writingSelectedRevision;private Operation publicationOperation;

    R8StageJournal(R8EvidenceStore store,RunIdentity identity){this.store=Objects.requireNonNull(store);this.identity=Objects.requireNonNull(identity);same(identity,store.identity(),"Journal run identity");}
    R8StageJournal(R8EvidenceStore store){this(store,store.identity());}
    static Map<String,Object> known(Object value){return Json.obj("state","KNOWN","value",Objects.requireNonNull(value));}
    static Map<String,Object> unknown(String reason){required(reason);return Json.obj("state","UNKNOWN","reason",reason);}
    static Map<String,Object> na(String reason){required(reason);return Json.obj("state","NOT_APPLICABLE","reason",reason);}
    private static Map<String,Object> immutable(Map<String,Object> value){return Json.object(freeze(Json.parse(Json.bytes(Objects.requireNonNull(value)))));}
    private static Object freeze(Object value){
        if(value instanceof Map<?,?> map){Map<String,Object> copy=new LinkedHashMap<>();for(var e:map.entrySet())copy.put((String)e.getKey(),freeze(e.getValue()));return java.util.Collections.unmodifiableMap(copy);}
        if(value instanceof List<?> list)return java.util.Collections.unmodifiableList(list.stream().map(R8StageJournal::freeze).toList());return value;
    }
    private static AicException invalid(String reason){return new AicException("E_ARTIFACT_CONFLICT",reason);}
    private static void required(String s){if(s==null||s.isBlank())throw invalid("Missing immutable journal identity");}
    private static void same(Object a,Object b,String reason){if(!Objects.equals(a,b))throw invalid(reason+" differs");}
    private void usable(){if(poisoned)throw invalid("Journal has incomplete observed persistence; no continuation or publication");}
    private State state(Operation operation){State s=operations.get(operation.id());if(s==null||s.operation!=operation)throw invalid("Unregistered or aliased stage occurrence");return s;}
    private static Map<String,Object> attemptValue(Operation operation){return operation.attemptId()==null?na("Run-level occurrence"):known(operation.attemptId());}

    synchronized Attempt declareAttempt(String id,AttemptKind kind,ContentRef source,String previousAttempt,ContentRef cause){
        return declareAttempt(id,kind,source,previousAttempt,cause,null);
    }
    synchronized Attempt declareAttempt(String id,AttemptKind kind,ContentRef source,String previousAttempt,ContentRef cause,String phaseOperationId){
        usable();if(publicationOnly)throw invalid("Publication continuation cannot declare attempts");Attempt a=new Attempt(id,kind,source,previousAttempt,cause,phaseOperationId);present(source);
        if(attempts.containsKey(id))throw invalid("Attempt identity already declared");
        if(kind==AttemptKind.REPAIR){
            if(!cause.present())throw invalid("Repair attempt requires an actual retained RepairPlan");present(cause);
            Map<String,Object> plan=repairPlan(a);Map<String,Object> priorIdentity=Json.object(plan.get("failed_attempt_id"));
            if("EXPLICIT_INITIAL".equals(plan.get("trigger_kind"))){
                if(previousAttempt!=null||!"NOT_APPLICABLE".equals(priorIdentity.get("state"))||!"EXPLICIT_USER_ACTION".equals(plan.get("authorization_mode"))
                        ||!"DECLARED_BASE_DEFECT".equals(plan.get("failure_class"))||!ContentRef.read(plan.get("original_base_ref")).present()
                        ||!ContentRef.read(plan.get("defect_baseline_ref")).present())throw invalid("Explicit initial repair lacks actual defective original base and authority");
            }else{
                if(previousAttempt==null||!attempts.containsKey(previousAttempt)||!"KNOWN".equals(priorIdentity.get("state"))||!previousAttempt.equals(priorIdentity.get("value")))throw invalid("Known prior repair requires exact prior attempt");
                Attempt prior=attempts.get(previousAttempt);
                if(prior.kind()==AttemptKind.INTAKE||prior.kind()==AttemptKind.VERIFY||prior.kind()==AttemptKind.DIRECT)throw invalid("Repair of a non-model candidate attempt");
                if("AUTHORIZED_AUTOMATIC_FOLLOWUP".equals(plan.get("authorization_mode"))){
                    if(prior.kind()==AttemptKind.REPAIR&&!"EXPLICIT_INITIAL".equals(repairPlan(prior).get("trigger_kind")))throw invalid("Automatic repair cannot chain from a previous follow-up");
                    for(Attempt existing:attempts.values())if(existing.kind()==AttemptKind.REPAIR&&previousAttempt.equals(existing.previousAttempt())
                            &&"AUTHORIZED_AUTOMATIC_FOLLOWUP".equals(repairPlan(existing).get("authorization_mode")))throw invalid("Actual prior attempt already has an automatic follow-up");
                }
            }
        }else if(previousAttempt!=null){
            Attempt prior=attempts.get(previousAttempt);
            if(prior==null||prior.kind()!=AttemptKind.INTAKE||(kind!=AttemptKind.GENERATE&&kind!=AttemptKind.EDIT)||!cause.present())throw invalid("Invalid distinct attempt ancestry");present(cause);
        }else if(cause.present())present(cause);
        attempts.put(id,a);return a;
    }
    /** The actual confirmed grant stage retains its producer-issued scope. Neither a model nor a direct candidate selects a different path afterwards. */
    synchronized void recordConfirmedScope(Operation authorization,R8RequestScope.Matched scope){
        usable();if(authorization.stage()!=R8Product.Stage.AUTHORIZATION||!authorization.id().equals(scope.operationId())||state(authorization).status!=Status.RUNNING)
            throw invalid("Actual running scope authorization required");
        if(confirmedScopes.putIfAbsent(authorization,scope)!=null)throw invalid("Duplicate request scope authorization");
    }
    synchronized Attempt declareDirectEditAttempt(String id,Operation authorization,R8RequestScope.Matched scope){
        usable();scope.requireCurrent(store);
        if(scope.directEdit()==null||confirmedScopes.get(authorization)!=scope||state(authorization).status!=Status.PASS
                ||!requireOutput(authorization,Role.AUTHORIZATION,"ACCEPTED_GRANT").equals(scope.authorizationRef()))
            throw invalid("Actual accepted direct editor authorization required");
        if(authorization.attemptId()!=null&&!id.equals(authorization.attemptId()))throw invalid("Direct attempt authorization belongs to another attempt");
        Attempt attempt=attempts.get(id);ContentRef payload=scope.directEdit().payload(),cause=scope.directEdit().causalDiagnostic();
        if(attempt==null)attempt=declareAttempt(id,AttemptKind.DIRECT,payload,null,cause);
        else if(attempt.kind()!=AttemptKind.DIRECT||attempt.previousAttempt()!=null||!attempt.source().equals(payload)||!attempt.cause().equals(cause))
            throw invalid("Existing direct attempt differs from exact authorized editor source");
        if(directEdits.putIfAbsent(id,new DirectEdit(authorization,scope))!=null)throw invalid("Repeated direct editor attempt declaration");
        return attempt;
    }
    /** A separate DIRECT occurrence observes the exact preserved input without obtaining build or effect authority. */
    synchronized void registerOriginalBaseRead(String attemptId,Operation authorization,R8RequestScope.Matched scope){
        Attempt attempt=actualAttempt(attemptId);scope.requireCurrent(store);
        if(attempt.kind()!=AttemptKind.DIRECT||!attemptId.equals(authorization.attemptId())||
                confirmedScopes.get(authorization)!=scope||state(authorization).status!=Status.PASS)
            throw invalid("Actual original-base read requires independent scope authorization");
        Map<String,Object> request=store.readJson(scope.requestRef());
        if(!Set.of("EDIT","REPAIR").contains(request.get("operation"))||
                !attempt.source().equals(R8ModelAttemptRecord.taggedRef(request.get("base_symbol")))||
                originalBaseReads.putIfAbsent(attemptId,new DirectEdit(authorization,scope))!=null)
            throw invalid("Exact original-base read scope differs");
    }
    synchronized R8RequestScope.Matched directEditScope(String attempt){
        DirectEdit admitted=directEdits.get(attempt);if(admitted==null)throw invalid("Direct attempt lacks actual editor admission");return admitted.scope();
    }
    synchronized Dependency directAuthorization(String attempt){
        DirectEdit admitted=directEdits.get(attempt);if(admitted==null)throw invalid("Direct authorization unavailable");
        return dependency(admitted.authorization(),admitted.authorization().attemptId()==null?DependencyUse.RUN_LEVEL:DependencyUse.PRIOR_STAGE,
                ContentRef.notCreated("Actual direct editor authorization predecessor"));
    }
    /** Both valid direct representations bind the exact actual candidate before PARSE_VALIDATE can advance. A private failed Patch is failure only. */
    synchronized Operation openDirectEditParse(String operationId,String attempt,ContentRef candidate,R8EditTransaction.PatchResult privatePatch,
                                               List<ContentRef> inputs,List<Dependency> originals){
        R8RequestScope.Matched scope=directEditScope(attempt);scope.requireCurrent(store);boolean failed=privatePatch!=null&&!privatePatch.success();
        if(scope.directEdit().representation()==R8RequestScope.DirectRepresentation.EDIT_PATCH){
            if(privatePatch==null||!failed&&!privatePatch.applied().patch().equals(scope.directEdit().payload())
                    ||failed&&(privatePatch.failure()==null||"E_PRESERVATION_MISMATCH".equals(privatePatch.failure().code())||candidate.present())
                    ||!failed&&!privatePatch.applied().candidate().equals(candidate))throw invalid("Actual direct private Patch transaction result differs");
        }else if(privatePatch!=null||!scope.directEdit().payload().equals(candidate))throw invalid("Actual direct full Symbol differs from approved bytes");
        List<Dependency> deps=new ArrayList<>(List.of(directAuthorization(attempt)));
        for(Dependency dep:originals){if(dep.use()!=DependencyUse.ORIGINAL_BASE)throw invalid("Direct baseline predecessor required");deps.add(dep);}
        Operation op=open(R8Product.Stage.PARSE_VALIDATE,attempt,operationId,inputs,deps);State state=state(op);state.directCandidate=candidate;state.directPatchFailed=failed;return op;
    }
    /** Read-only exact in-run attempt identity; no new declaration or authorization. */
    synchronized Attempt actualAttempt(String id){
        usable();Attempt attempt=attempts.get(id);if(attempt==null)throw invalid("Actual declared attempt unavailable");return attempt;
    }
    synchronized boolean observesOutput(Operation operation,Role role,ContentRef content){
        usable();return state(operation).bindings.values().stream().anyMatch(b->b.output().role()==role&&b.output().content().equals(content));
    }
    synchronized boolean selectsAttempt(Operation operation,String attempt){
        return selectedAttempts(operation).stream().anyMatch(a->a.id().equals(attempt));
    }
    synchronized List<Attempt> selectedAttempts(Operation operation){
        usable();Set<String> ids=new LinkedHashSet<>();Set<Operation> visited=new HashSet<>();List<Operation> remaining=new ArrayList<>(List.of(operation));
        while(!remaining.isEmpty()){
            Operation current=remaining.remove(remaining.size()-1);if(!visited.add(current))continue;
            for(Dependency d:state(current).dependencies){
                if(d.use()==DependencyUse.SELECTED_ATTEMPT&&d.predecessor().attemptId()!=null)ids.add(d.predecessor().attemptId());
                if(d.use()==DependencyUse.SELECTED_ATTEMPT||d.use()==DependencyUse.PRIOR_STAGE)remaining.add(d.predecessor());
            }
        }
        return ids.stream().map(this::actualAttempt).toList();
    }
    /** Follow only the actual selected/terminal result chain. Original-base and repair-cause edges are not a result selection. */
    synchronized List<Attempt> resultPathAttempts(Operation commit){
        usable();if(publicationOnly||commit.stage()!=R8Product.Stage.RESULT_COMMIT)throw invalid("Only the actual worker can establish the selected result path");
        Set<String> ids=new LinkedHashSet<>();Set<Operation> visited=new HashSet<>();List<Operation> pending=new ArrayList<>(List.of(commit));
        while(!pending.isEmpty()){
            Operation current=pending.remove(pending.size()-1);if(!visited.add(current))continue;
            for(Dependency d:state(current).dependencies)if(Set.of(DependencyUse.PRIOR_STAGE,DependencyUse.SELECTED_ATTEMPT,DependencyUse.TERMINAL_RESULT).contains(d.use())){
                if(d.predecessor().attemptId()!=null)ids.add(d.predecessor().attemptId());pending.add(d.predecessor());
            }
        }
        return ids.stream().map(this::actualAttempt).toList();
    }
    synchronized boolean publicationContinuation(){return publicationOnly;}
    /** Actual worker READY selection persists via the existing RESULT role and is imported unchanged by the controller. */
    synchronized ArtifactOutput selectedRevisionBinding(Operation commit){
        State s=state(commit);if(commit.stage()!=R8Product.Stage.RESULT_COMMIT)throw invalid("Revision selection belongs to RESULT_COMMIT");
        Binding binding=s.bindings.get(new Slot(Role.RESULT,"SELECTED_REVISION"));return binding==null?null:binding.output();
    }
    synchronized void retainSelectedRevision(Operation commit,ContentRef revision,List<ContentRef> parents){
        usable();State s=state(commit);
        if(publicationOnly||commit.stage()!=R8Product.Stage.RESULT_COMMIT||s.status!=Status.READY||selectedRevisionBinding(commit)!=null)
            throw invalid("Only the actual worker READY occurrence can retain its revision selection once");
        if(revision.present()){
            Map<String,Object> value=store.readJson(revision);R8Schema.ofAsset("DP17_FinalRevisionArtifacts.schema.json").validate("RevisionState",value);
            same(identity.wire(),value.get("identity"),"Selected revision run");same("READY_FOR_AUTHORIZED_DOWNSTREAM",value.get("actual_revision_state"),"Selected revision readiness");
            if(!selectsAttempt(commit,Json.text(value.get("attempt_id"))))throw invalid("Worker revision does not name the actually selected attempt");
        }else if(revision.availability()!=R8EvidenceStore.Availability.NOT_CREATED)throw invalid("Unavailable revision cannot represent no selection");
        writingSelectedRevision=true;try{bind(commit,Role.RESULT,"SELECTED_REVISION",revision,parents,List.of());}finally{writingSelectedRevision=false;}
    }
    synchronized boolean failureOnlyEdit(Operation operation){State s=state(operation);return s.rejectedPrivatePatch||s.failedContainment!=null;}
    synchronized ContentRef actualBoundOutput(Operation operation,Role role,String slot){
        usable();State s=state(operation);Binding b=s.bindings.get(new Slot(role,slot));if(b==null)throw invalid("Actual producer role/slot missing");present(b.output.content());return b.output.content();
    }
    private Map<String,Object> repairPlan(Attempt attempt){
        present(attempt.cause());Map<String,Object> plan=store.readJson(attempt.cause());R8Schema.ofAsset("DP03_FinalModelContracts.schema.json").validate("RepairPlan",plan);
        same(identity.wire(),plan.get("run_identity"),"Repair plan run identity");same(attempt.id(),plan.get("current_attempt_id"),"Repair plan new attempt");
        for(String name:List.of("request_ref","failure_diagnostic_ref","repair_permission_ref","remaining_budget_ref","authorization_ref","permitted_repair_scope_ref"))present(ContentRef.read(plan.get(name)));
        if("UNPARSEABLE_BASE".equals(plan.get("base_class")))throw invalid("Unparseable baseline cannot start repair");
        return plan;
    }
    private boolean requiresOriginalEditCheck(Attempt attempt){
        if(attempt==null)return false;if(attempt.kind()==AttemptKind.EDIT||directEdits.containsKey(attempt.id()))return true;
        return attempt.kind()==AttemptKind.REPAIR&&ContentRef.read(repairPlan(attempt).get("original_base_ref")).present();
    }
    synchronized Dependency dependency(Operation predecessor,DependencyUse use,ContentRef justification){
        usable();state(predecessor);Dependency d=new Dependency(predecessor,use,justification);
        if(use!=DependencyUse.PRIOR_STAGE&&use!=DependencyUse.RUN_LEVEL)present(justification);else checked(justification);return d;
    }
    synchronized void registerDirectModulePopulation(String attemptId,ContentRef intent,List<ContentRef> moduleSources){
        usable();if(publicationOnly)throw invalid("Publication continuation cannot admit module sources");
        Attempt attempt=actualAttempt(attemptId);
        if(attempt.kind()!=AttemptKind.DIRECT||directEdits.containsKey(attemptId)||moduleSources.isEmpty())throw invalid("Actual ordinary direct module population required");
        present(intent);Map<String,Object> plan=store.readJson(intent);
        same("AUTHORIZED_DIRECT_COMPILE_INTENT",plan.get("kind"),"Direct module intent kind");same(identity.wire(),plan.get("identity"),"Direct module intent run");same(attemptId,plan.get("attempt_id"),"Direct module intent attempt");
        same(moduleSources.stream().map(ContentRef::wire).toList(),plan.get("module_source_refs"),"Exact ordered direct module source population");
        Set<ContentRef> sources=new LinkedHashSet<>(moduleSources);if(sources.size()!=moduleSources.size())throw invalid("Repeated actual direct module source");for(ContentRef source:sources)present(source);
        if(directModulePopulations.putIfAbsent(attemptId,new DirectModulePopulation(intent,Set.copyOf(sources)))!=null)throw invalid("Direct module source population already registered");
    }
    synchronized Operation open(R8Product.Stage stage,String attemptId,String operationId,List<ContentRef> inputs,List<Dependency> predecessors){
        usable();if(publicationOnly)throw invalid("Publication continuation cannot open worker stages");Operation operation=new Operation(operationId,attemptId,stage);
        if(operations.containsKey(operation.id()))throw invalid("Operation identity already used");
        if(attemptId!=null&&!attempts.containsKey(attemptId))throw invalid("Unknown stage attempt");
        if(isModel(stage)&&attemptId!=null&&!Set.of(AttemptKind.INTAKE,AttemptKind.GENERATE,AttemptKind.EDIT,AttemptKind.REPAIR).contains(attempts.get(attemptId).kind()))throw invalid("Model occurrence requires an actual declared model attempt");
        if(originalBaseReads.containsKey(attemptId)&&stage!=R8Product.Stage.PARSE_VALIDATE)
            throw invalid("Original-base read cannot perform candidate, build or external stages");
        DirectModulePopulation population=attemptId==null?null:directModulePopulations.get(attemptId);
        if(stage==R8Product.Stage.PARSE_VALIDATE&&population!=null){
            List<ContentRef> module=inputs.stream().filter(population.sources()::contains).distinct().toList();
            if(!inputs.contains(population.plan())||module.size()!=1||operations.values().stream().anyMatch(s->stage==s.operation.stage()&&attemptId.equals(s.operation.attemptId())&&s.inputs.contains(module.get(0))))throw invalid("Direct parse lacks one unused admitted module source");
        }else if(attemptId!=null&&(isModel(stage)||stage==R8Product.Stage.PARSE_VALIDATE||stage==R8Product.Stage.EDIT_CHECK)&&operations.values().stream().anyMatch(s->stage==s.operation.stage()&&attemptId.equals(s.operation.attemptId())))throw invalid("Repeated candidate/model stage needs a distinct attempt");
        List<Dependency> dependencies=List.copyOf(predecessors);Set<String> unique=new HashSet<>();
        for(Dependency d:dependencies){state(d.predecessor());if(!unique.add(d.predecessor().id()))throw invalid("Duplicate predecessor occurrence");validateDependency(operation,d,false);}
        List<ContentRef> admitted=checkedInputs(operation,dependencies,inputs,false);
        State s=new State(operation,withPredecessors(admitted,dependencies),dependencies);operations.put(operation.id(),s);
        persistTransition(s,ContentRef.notCreated("Initial occurrence declaration"));return operation;
    }
    /** A private Patch rejected before a Symbol exists has an EDIT_CHECK failure occurrence, never a successful parse. */
    synchronized Operation openRejectedPrivatePatch(String operationId,Operation extracted,R8EditTransaction.Baseline base,ContentRef patch,
                                                     R8EditTransaction.PatchResult rejected,ContentRef observation,List<ContentRef> inputs,List<Dependency> originalDependencies){
        Attempt attempt=actualAttempt(extracted.attemptId());if(extracted.stage()!=R8Product.Stage.EXTRACT||!requiresOriginalEditCheck(attempt)||!requireOutput(extracted,Role.EXTRACTED,"SYMBOL_OR_PATCH_BYTES").equals(patch))throw invalid("Exact actual extracted original edit Patch required");
        return openRejectedPatch(operationId,attempt.id(),dependency(extracted,DependencyUse.PRIOR_STAGE,ContentRef.notCreated("Actual extracted private rejection source")),base,patch,rejected,observation,inputs,originalDependencies);
    }
    synchronized Operation openRejectedDirectPatch(String operationId,String attempt,R8EditTransaction.Baseline base,ContentRef patch,
                                                     R8EditTransaction.PatchResult rejected,ContentRef observation,List<ContentRef> inputs,List<Dependency> originals){
        R8RequestScope.Matched scope=directEditScope(attempt);
        if(scope!=base.scope||scope.directEdit().representation()!=R8RequestScope.DirectRepresentation.EDIT_PATCH||!scope.directEdit().payload().equals(patch))throw invalid("Exact direct authorized rejected Patch required");
        return openRejectedPatch(operationId,attempt,directAuthorization(attempt),base,patch,rejected,observation,inputs,originals);
    }
    private Operation openRejectedPatch(String operationId,String attemptId,Dependency predecessor,R8EditTransaction.Baseline base,ContentRef patch,
                                        R8EditTransaction.PatchResult rejected,ContentRef observation,List<ContentRef> inputs,List<Dependency> originalDependencies){
        usable();if(rejected.success()||rejected.failure()==null||!"E_PRESERVATION_MISMATCH".equals(rejected.failure().code())||base.store!=store)throw invalid("Actual private preservation rejection required");base.scope.requireCurrent(store);
        Attempt attempt=actualAttempt(attemptId);present(observation);Map<String,Object> proof=store.readJson(observation);R8Schema.ofAsset("DP17_EditContract.candidate.schema.json").validate("EditObservation",proof);same(identity.wire(),proof.get("identity"),"Private rejection run");same(attempt.id(),proof.get("attempt_id"),"Private rejection attempt");same(base.base(),ContentRef.read(proof.get("base_ref")),"Private rejection original base");same(base.contractRef(),ContentRef.read(proof.get("contract_ref")),"Private rejection authority");same(patch,ContentRef.read(proof.get("patch_ref")),"Private rejection patch");same("FAIL",proof.get("status"),"Private rejection state");same(R8EvidenceStore.Availability.NOT_CREATED,ContentRef.read(proof.get("candidate_ref")).availability(),"Private rejection candidate absence");
        if(Json.array(proof.get("diagnostics")).stream().map(Json::object).noneMatch(d->"E_PRESERVATION_MISMATCH".equals(d.get("code"))&&"EDIT_CHECK".equals(d.get("stage"))&&"NO_EFFECT".equals(d.get("effects_state"))))throw invalid("Private rejection lacks exact no-effect preservation diagnostic");
        Set<ContentRef> actualInputs=new LinkedHashSet<>(inputs);actualInputs.add(patch);actualInputs.add(observation);List<Dependency> dependencies=new ArrayList<>(List.of(predecessor));for(Dependency d:originalDependencies){if(d.use()!=DependencyUse.ORIGINAL_BASE)throw invalid("Private rejection predecessor must preserve original base");dependencies.add(d);}Operation operation=open(R8Product.Stage.EDIT_CHECK,attempt.id(),operationId,List.copyOf(actualInputs),dependencies);state(operation).rejectedPrivatePatch=true;return operation;
    }
    /** Record the independently observed forbidden preservation difference of an otherwise typed candidate.
     * The failed containment remains a failed parse; this occurrence can only end in FAIL. */
    synchronized Operation openObservedPreservationFailure(String operationId,Operation extracted,Operation parse,
            R8EditTransaction.Baseline base,ContentRef raw,R8EditEvidence.Comparison comparison,List<ContentRef> inputs,List<Dependency> originals){
        usable();base.scope.requireCurrent(store);Attempt attempt=actualAttempt(extracted.attemptId());State parsed=state(parse);
        if(base.store!=store||!requiresOriginalEditCheck(attempt)||parse.stage()!=R8Product.Stage.PARSE_VALIDATE||!extracted.attemptId().equals(parse.attemptId())||parsed.status!=Status.FAIL||comparison.status()!=Status.FAIL)throw invalid("Actual failed containment and forbidden comparison required");
        if(parsed.diagnostics.stream().noneMatch(d->"SCOPE_CLOSURE_MISS".equals(d.category())&&"E_MODEL_RESPONSE".equals(d.code())))throw invalid("Actual scope containment failure required");
        Map<String,Object> validation=store.readJson(actualBoundOutput(parse,Role.VALIDATION,"SEMANTIC_REPORT"));same("PASS",validation.get("status"),"Actual full validation status");same(raw,ContentRef.read(validation.get("raw_ref")),"Actual full validated candidate");
        ContentRef containment=actualBoundOutput(parse,Role.VALIDATION,"MODEL_SCOPE_CONTAINMENT");same("FAIL",store.readJson(containment).get("status"),"Actual containment status");
        present(comparison.observation());present(comparison.structure());present(comparison.fullDiff());Map<String,Object> proof=store.readJson(comparison.observation());R8Schema.ofAsset("DP17_EditContract.candidate.schema.json").validate("EditObservation",proof);
        same(identity.wire(),proof.get("identity"),"Observed preservation run");same(attempt.id(),proof.get("attempt_id"),"Observed preservation attempt");same(base.base(),ContentRef.read(proof.get("base_ref")),"Observed preservation original base");same(base.contractRef(),ContentRef.read(proof.get("contract_ref")),"Observed preservation authority");same(raw,ContentRef.read(proof.get("candidate_ref")),"Observed preservation candidate");same("FAIL",proof.get("status"),"Observed preservation failure");
        if(comparison.diagnostics().stream().noneMatch(d->d.stage()==R8Product.Stage.EDIT_CHECK&&"E_PRESERVATION_MISMATCH".equals(d.code())))throw invalid("Actual forbidden preservation diagnostic required");
        List<Dependency> dependencies=new ArrayList<>(List.of(dependency(extracted,DependencyUse.PRIOR_STAGE,ContentRef.notCreated("Actual extraction source")),dependency(parse,DependencyUse.PRIOR_STAGE,ContentRef.notCreated("Actual failed containment with full validation"))));
        for(Dependency d:originals){if(d.use()!=DependencyUse.ORIGINAL_BASE)throw invalid("Preservation failure predecessor must retain original base");dependencies.add(d);}Set<ContentRef> actualInputs=new LinkedHashSet<>(inputs);actualInputs.add(raw);actualInputs.add(comparison.observation());actualInputs.add(comparison.structure());actualInputs.add(comparison.fullDiff());actualInputs.add(containment);
        Operation operation=open(R8Product.Stage.EDIT_CHECK,attempt.id(),operationId,List.copyOf(actualInputs),dependencies);state(operation).failedContainment=parse;return operation;
    }
    synchronized void ready(Operation operation,List<ContentRef> inputs,ContentRef resource){
        usable();State s=state(operation);same(Status.NOT_RUN,s.status,"READY predecessor state");requireOpen(s);checked(resource);
        if(isModel(operation.stage())&&operation.attemptId()==null)throw invalid("Inactive model occurrence cannot enter READY without an actual model attempt");
        for(Dependency d:s.dependencies)validateDependency(operation,d,true);
        requireStageChain(s);List<ContentRef> admitted=checkedInputs(operation,s.dependencies,inputs,true);
        // A later READY snapshot may add acquired prerequisite evidence but may not silently drop original inputs.
        Set<ContentRef> all=new LinkedHashSet<>(s.inputs);all.addAll(withPredecessors(admitted,s.dependencies));
        for(ContentRef r:all)if(r.present())present(r);
        s.inputs=List.copyOf(all);s.resource=resource;s.status=Status.READY;persistTransition(s,resource);
        if(operation.stage()!=R8Product.Stage.RESULT_COMMIT)s.guardEntered=store.guardStageBoundary(operation,s.latest,true);
    }
    private static boolean isModel(R8Product.Stage stage){return stage==R8Product.Stage.MODEL_PREPARE||stage==R8Product.Stage.MODEL_INVOKE||stage==R8Product.Stage.EXTRACT;}
    private static boolean isExternal(R8Product.Stage stage){return stage==R8Product.Stage.MODEL_INVOKE||stage==R8Product.Stage.LINK||stage==R8Product.Stage.EXECUTE||stage==R8Product.Stage.RESULT_COMMIT;}
    private void requireOpen(State s){if(s.closed)throw invalid("Stage occurrence has closed");writable(s);}
    private void writable(State s){if(publicationOnly&&s.operation!=publicationOperation)throw invalid("Publication continuation cannot edit prior worker occurrence");}
    private void validateDependency(Operation op,Dependency d,boolean ready){
        State p=state(d.predecessor());Operation prior=p.operation;checked(d.justification());
        switch(d.use()){
            case PRIOR_STAGE->{
                same(op.attemptId(),prior.attemptId(),"Attempt identity across stage chain");
                if(prior.stage()==R8Product.Stage.LINK&&op.stage()==R8Product.Stage.LINK){
                    // An independent caller may link a preceding completed library result in the same attempt.
                    if(!p.closed||p.status!=Status.PASS||!d.justification().equals(output(p,Role.LINK_OUTPUT,"ACTUAL_EXE_STATIC_SHARED")))throw invalid("Independent consumer link requires the exact preceding completed library artifact");
                    Map<String,Object> detail=store.readJson(output(p,Role.LINK_OUTPUT,"TOOL_STDOUT_STDERR_STATUS"));
                    Map<String,Object> record=store.readJson(ContentRef.read(detail.get("actual_link_record_ref"))),plan=store.readJson(ContentRef.read(record.get("plan_ref")));
                    if(!Set.of("STATIC_LIBRARY","SHARED_LIBRARY").contains(plan.get("artifact_kind")))throw invalid("Independent consumer link predecessor is not a completed library");
                }else if(prior.stage()==R8Product.Stage.PARSE_VALIDATE&&op.stage()==R8Product.Stage.PARSE_VALIDATE){
                    DirectModulePopulation population=directModulePopulations.get(op.attemptId());
                    if(population==null||!p.closed||p.status!=Status.PASS||!p.inputs.contains(population.plan())
                            ||!d.justification().equals(output(p,Role.VALIDATION,"SEMANTIC_REPORT")))throw invalid("Direct module dependency requires an exact admitted completed module validation");
                }else if(prior.stage().ordinal()>=op.stage().ordinal())throw invalid("Stage chain is not ordered");
            }
            case RUN_LEVEL->{if(op.attemptId()!=null&&prior.attemptId()!=null||prior.stage().ordinal()>=op.stage().ordinal())throw invalid("Invalid run-level predecessor");}
            case CONFIRMED_INTAKE->{
                present(d.justification());Attempt source=attempts.get(prior.attemptId());
                if(prior.stage()!=R8Product.Stage.EXTRACT||op.stage()!=R8Product.Stage.REQUEST_CHECK||source==null||source.kind()!=AttemptKind.INTAKE)throw invalid("Invalid intake confirmation chain");
            }
            case REPAIR_CAUSE->{
                present(d.justification());Attempt next=attempts.get(op.attemptId());
                if(next==null||next.kind()!=AttemptKind.REPAIR||!Objects.equals(next.previousAttempt(),prior.attemptId())||op.stage()!=R8Product.Stage.MODEL_PREPARE||!next.cause().equals(d.justification()))throw invalid("Repair occurrence lacks exact prior cause");
                Map<String,Object> plan=repairPlan(next);same("KNOWN_PRIOR_ATTEMPT",plan.get("trigger_kind"),"Prior repair trigger");same(prior.stage().name(),plan.get("failed_stage"),"Failed source stage");
                if(ready&&p.status!=Status.FAIL&&p.status!=Status.REJECTED)throw invalid("Repair cause is not an actual known failed candidate");
                if(ready){
                    ContentRef expected=ContentRef.read(plan.get("failure_diagnostic_ref"));
                    if(p.bindings.values().stream().noneMatch(b->b.output().role()==Role.DIAGNOSTIC&&b.output().content().equals(expected)))throw invalid("Repair diagnostic is not an actual failed-stage occurrence");
                    boolean explicit="EXPLICIT_USER_ACTION".equals(plan.get("authorization_mode"));
                    if(p.diagnostics.stream().anyMatch(x->Set.of("E_PERMISSION","E_LIMIT","E_RESOURCE_LIMIT","E_DEADLINE").contains(x.code())||x.effects()==Effects.UNKNOWN||x.effects()==Effects.PARTIAL
                            ||x.code().equals("E_PRESERVATION_MISMATCH")&&!explicit))throw invalid("Repair cannot extend authority or unknown effect");
                }
                return;
            }
            case ORIGINAL_BASE->{
                present(d.justification());Attempt next=attempts.get(op.attemptId());
                if(next==null||next.kind()!=AttemptKind.EDIT&&next.kind()!=AttemptKind.REPAIR&&!directEdits.containsKey(next.id())||!Set.of(R8Product.Stage.MODEL_PREPARE,R8Product.Stage.PARSE_VALIDATE,R8Product.Stage.EDIT_CHECK).contains(op.stage()))throw invalid("Invalid original-base predecessor");
                DirectEdit baseline=originalBaseReads.get(prior.attemptId());
                if(baseline!=null){
                    if(prior.stage()!=R8Product.Stage.PARSE_VALIDATE)throw invalid("Original-base read predecessor must be validation");
                    if(ready){
                        same(d.justification(),actualBoundOutput(prior,Role.VALIDATION,"SEMANTIC_REPORT"),"Exact original-base validation receipt");
                        Map<String,Object> original=store.readJson(baseline.scope().requestRef());
                        same(R8ModelAttemptRecord.taggedRef(original.get("base_symbol")),actualAttempt(prior.attemptId()).source(),"Original-base bytes");
                        same(baseline.scope().requestRef(),next.source(),"Candidate original request");
                        if(Set.of(Status.FAIL,Status.REJECTED).contains(p.status)&&next.kind()==AttemptKind.REPAIR){
                            Map<String,Object> repair=repairPlan(next);
                            same(baseline.scope().requestRef(),ContentRef.read(repair.get("request_ref")),"Repair original request");
                            same(actualAttempt(prior.attemptId()).source(),ContentRef.read(repair.get("original_base_ref")),"Defective original-base bytes");
                            if(!Set.of("STRUCTURAL_INVALID_REFERENCE","DECLARED_MISSING_FIELD").contains(repair.get("base_class"))||
                                    !ContentRef.read(repair.get("defect_baseline_ref")).present())
                                throw invalid("Failed original-base validation requires authorized unique defect proof");
                            if("EXPLICIT_INITIAL".equals(repair.get("trigger_kind"))&&!observesOutput(prior,Role.DIAGNOSTIC,ContentRef.read(repair.get("failure_diagnostic_ref"))))
                                throw invalid("Initial repair lacks exact original-base diagnostic");
                            return;
                        }
                    }
                }
            }
            case SELECTED_ATTEMPT->{present(d.justification());if(op.stage()!=R8Product.Stage.VERIFY&&op.stage()!=R8Product.Stage.RESULT_COMMIT||prior.stage().ordinal()>=op.stage().ordinal()||originalBaseReads.containsKey(prior.attemptId()))throw invalid("Invalid selected attempt predecessor");}
            case TERMINAL_RESULT->{present(d.justification());if(op.stage()!=R8Product.Stage.RESULT_COMMIT||prior.stage()==R8Product.Stage.RESULT_COMMIT)throw invalid("Invalid terminal result predecessor");if(ready&&!p.closed)throw invalid("Result has unresolved predecessor");return;}
        }
        if(ready&&p.status!=Status.PASS&&p.status!=Status.NOT_APPLICABLE){
            State consumer=state(op);if(consumer.failedContainment!=prior||d.use()!=DependencyUse.PRIOR_STAGE||p.status!=Status.FAIL)throw invalid("Required predecessor has no successful actual result");
        }
    }
    private void requireStageChain(State s){
        Set<R8Product.Stage> direct=new HashSet<>();for(Dependency d:s.dependencies)if(state(d.predecessor()).status==Status.PASS)direct.add(d.predecessor().stage());
        R8Product.Stage stage=s.operation.stage();Attempt attempt=attempts.get(s.operation.attemptId());
        Set<R8Product.Stage> necessary=switch(stage){
            case REQUEST_CHECK,RESULT_COMMIT->Set.of();case AUTHORIZATION->Set.of(R8Product.Stage.REQUEST_CHECK);
            case MODEL_PREPARE->Set.of(R8Product.Stage.AUTHORIZATION);case MODEL_INVOKE->Set.of(R8Product.Stage.MODEL_PREPARE);case EXTRACT->Set.of(R8Product.Stage.MODEL_INVOKE);
            case PARSE_VALIDATE->attempt!=null&&attempt.kind()!=AttemptKind.DIRECT&&attempt.kind()!=AttemptKind.VERIFY?Set.of(R8Product.Stage.EXTRACT):Set.of(R8Product.Stage.AUTHORIZATION);
            case EDIT_CHECK->s.rejectedPrivatePatch&&attempt!=null&&directEdits.containsKey(attempt.id())?Set.of(R8Product.Stage.AUTHORIZATION):
                    s.rejectedPrivatePatch||s.failedContainment!=null?Set.of(R8Product.Stage.EXTRACT):Set.of(R8Product.Stage.PARSE_VALIDATE);
            case LOWER->requiresOriginalEditCheck(attempt)?Set.of(R8Product.Stage.PARSE_VALIDATE,R8Product.Stage.EDIT_CHECK):Set.of(R8Product.Stage.PARSE_VALIDATE);
            case ENCODE->Set.of(R8Product.Stage.LOWER);case OBJECT_WRITE->Set.of(R8Product.Stage.ENCODE);
            case LINK->attempt!=null&&attempt.kind()==AttemptKind.VERIFY?Set.of(R8Product.Stage.AUTHORIZATION):Set.of(R8Product.Stage.OBJECT_WRITE);
            case EXECUTE->attempt!=null&&attempt.kind()==AttemptKind.VERIFY?Set.of(R8Product.Stage.AUTHORIZATION):Set.of(R8Product.Stage.LINK);
            case VERIFY->Set.of(R8Product.Stage.EXECUTE);
        };
        if(!direct.containsAll(necessary))throw invalid("Stage lacks required direct predecessor evidence: "+stage);
        if(attempt!=null&&attempt.kind()==AttemptKind.DIRECT&&stage==R8Product.Stage.PARSE_VALIDATE){
            for(Dependency dep:s.dependencies){
                R8RequestScope.Matched confirmed=confirmedScopes.get(dep.predecessor());
                if(confirmed!=null){DirectEdit admitted=directEdits.get(attempt.id());
                    DirectEdit original=originalBaseReads.get(attempt.id());
                    if(original!=null){
                        if(original.scope()!=confirmed||original.authorization()!=dep.predecessor()||!s.inputs.contains(attempt.source()))
                            throw invalid("Original-base read lacks exact approved bytes and authority");
                    }else if(admitted==null||admitted.scope()!=confirmed||s.directCandidate==null)throw invalid("Confirmed request cannot use an unadmitted direct parse or bypass its private edit transaction");}
            }
        }
        if(attempt!=null&&directEdits.containsKey(attempt.id())&&Set.of(R8Product.Stage.PARSE_VALIDATE,R8Product.Stage.EDIT_CHECK,R8Product.Stage.LOWER).contains(stage)){
            DirectEdit admitted=directEdits.get(attempt.id());
            if(!ancestors(s.dependencies).contains(admitted.authorization()))throw invalid("Direct editor stage lacks its exact authorized predecessor");
            if(stage==R8Product.Stage.PARSE_VALIDATE&&(s.directCandidate==null||!s.inputs.contains(attempt.source())))throw invalid("Direct parse lacks exact private transaction or full Symbol source");
            if(stage==R8Product.Stage.LOWER&&s.dependencies.stream().anyMatch(d->Set.of(R8Product.Stage.PARSE_VALIDATE,R8Product.Stage.EDIT_CHECK).contains(d.predecessor().stage())&&!attempt.id().equals(d.predecessor().attemptId())))
                throw invalid("Direct lowering must retain same-attempt validation and preservation");
        }
        if(isModel(stage)&&ancestors(s.dependencies).stream().map(confirmedScopes::get).filter(Objects::nonNull).anyMatch(scope->scope.directEdit()!=null))
            throw invalid("Actual direct editor authority cannot authorize model preparation, invocation or extraction");
        if(stage==R8Product.Stage.MODEL_PREPARE&&attempt!=null&&attempt.kind()==AttemptKind.REPAIR){
            Map<String,Object> plan=repairPlan(attempt);
            if("KNOWN_PRIOR_ATTEMPT".equals(plan.get("trigger_kind"))&&s.dependencies.stream().noneMatch(d->d.use()==DependencyUse.REPAIR_CAUSE&&attempt.previousAttempt().equals(d.predecessor().attemptId())&&attempt.cause().equals(d.justification())))
                throw invalid("Repair model preparation lacks actual failed-stage causal predecessor");
        }
        if(stage==R8Product.Stage.RESULT_COMMIT&&s.dependencies.isEmpty())throw invalid("Result publication requires actual predecessor records");
    }
    private void present(ContentRef ref){Objects.requireNonNull(ref);if(!ref.present())throw invalid("Required prior content is unavailable");store.verifyPresent(ref);artifacts.add(ref);}
    private void checked(ContentRef ref){Objects.requireNonNull(ref);if(ref.present())present(ref);}
    private List<ContentRef> checkedInputs(Operation op,List<Dependency> dependencies,List<ContentRef> supplied,boolean ready){
        Set<Operation> ancestors=ancestors(dependencies);LinkedHashSet<ContentRef> inputs=new LinkedHashSet<>();
        for(ContentRef ref:supplied){
            checked(ref);if(!inputs.add(ref))throw invalid("Duplicate input content reference");
            Set<Operation> source=producers.get(ref);
            if(source!=null&&!source.isEmpty()&&!source.contains(op)&&source.stream().noneMatch(ancestors::contains))throw invalid("Input belongs to an unselected occurrence/attempt");
        }
        for(Dependency d:dependencies)if(op.stage()==R8Product.Stage.LINK&&d.predecessor().stage()==R8Product.Stage.LINK&&d.use()==DependencyUse.PRIOR_STAGE&&!inputs.contains(d.justification()))throw invalid("Independent consumer link lacks the exact preceding library input");
        for(Dependency d:dependencies)if(op.stage()==R8Product.Stage.PARSE_VALIDATE&&d.predecessor().stage()==R8Product.Stage.PARSE_VALIDATE&&d.use()==DependencyUse.PRIOR_STAGE&&!inputs.contains(d.justification()))throw invalid("Direct module parse lacks the exact accepted dependency receipt");
        if(ready&&op.stage()==R8Product.Stage.MODEL_INVOKE){
            for(String slot:List.of("SEMANTIC_ROOT_PROOF","SEMANTIC_CLOSURE_PROOF","SCOPED_MEANING_RENDER"))requireInput(ancestors,inputs,Role.FORMAT_CARD,slot,op.attemptId());
            for(String slot:List.of("PREPARED_PROMPT","PROMPT_BYTES","MODEL_REQUEST"))requireInput(ancestors,inputs,Role.PROMPT,slot,op.attemptId());
            requireBranchFacts(ancestors,inputs,op.attemptId());
        }
        if(ready&&op.stage()==R8Product.Stage.PARSE_VALIDATE&&op.attemptId()!=null&&Set.of(AttemptKind.GENERATE,AttemptKind.EDIT,AttemptKind.REPAIR).contains(attempts.get(op.attemptId()).kind())){
            for(String slot:List.of("SEMANTIC_ROOT_PROOF","SEMANTIC_CLOSURE_PROOF","SCOPED_MEANING_RENDER"))requireInput(ancestors,inputs,Role.FORMAT_CARD,slot,op.attemptId());
            requireBranchFacts(ancestors,inputs,op.attemptId());
        }
        return List.copyOf(inputs);
    }
    private void requireInput(Set<Operation> ancestors,Set<ContentRef> inputs,Role role,String id,String attempt){
        boolean found=false;for(Operation p:ancestors){
            if(!Objects.equals(attempt,p.attemptId()))continue;State s=state(p);Binding b=s.bindings.get(new Slot(role,id));
            if(s.status==Status.PASS&&b!=null&&b.output.content().present()&&inputs.contains(b.output.content()))found=true;
        }
        if(!found)throw invalid("Missing same-attempt actual required input "+role+":"+id);
    }
    private void requireBranchFacts(Set<Operation> ancestors,Set<ContentRef> inputs,String attempt){
        for(Operation p:ancestors)if(Objects.equals(attempt,p.attemptId())&&p.stage()==R8Product.Stage.MODEL_PREPARE){
            State s=state(p);if(s.status!=Status.PASS)throw invalid("Scoped candidate lacks successful prepared scope");
            for(var e:s.bindings.entrySet())if(e.getKey().role==Role.FORMAT_CARD&&e.getKey().id.startsWith("SEMANTIC_BRANCH_FACT/")){
                ContentRef ref=e.getValue().output.content();if(!ref.present()||!inputs.contains(ref))throw invalid("Missing same-attempt actual branch fact occurrence");present(ref);
            }
        }
    }
    private Set<Operation> ancestors(List<Dependency> dependencies){
        Set<Operation> out=new HashSet<>();List<Operation> remaining=new ArrayList<>();for(Dependency d:dependencies)remaining.add(d.predecessor());
        while(!remaining.isEmpty()){
            Operation op=remaining.remove(remaining.size()-1);if(out.add(op))for(Dependency d:state(op).dependencies)remaining.add(d.predecessor());
        }return out;
    }
    private List<ContentRef> withPredecessors(List<ContentRef> inputs,List<Dependency> predecessors){
        Set<ContentRef> refs=new LinkedHashSet<>(inputs);for(Dependency d:predecessors){refs.add(state(d.predecessor()).latest);if(d.justification().present())refs.add(d.justification());}return List.copyOf(refs);
    }
    synchronized void startLocal(Operation operation,ContentRef resource){
        usable();State s=state(operation);if(isExternal(operation.stage()))throw invalid("External stage needs actual observed start evidence");
        start(s,null,resource);
    }
    /** D15's direct static archive writer is the bounded local LINK realization. */
    synchronized void startInternalArchive(Operation operation,ContentRef linkPlan,ContentRef resource){
        usable();State s=state(operation);same(R8Product.Stage.LINK,operation.stage(),"Internal archive LINK stage");
        requireOpen(s);same(Status.READY,s.status,"Internal archive prestart state");present(linkPlan);
        if(!s.inputs.contains(linkPlan))throw invalid("Actual internal archive plan is absent from admitted LINK inputs");
        Map<String,Object> plan=store.readJson(linkPlan);R8Schema.ofAsset(R8NativeLinkCommand.SCHEMA).validate("LinkPlan",plan);same(identity.wire(),plan.get("identity"),"Internal archive run identity");
        if(!"INTERNAL_STATIC_ARCHIVE".equals(plan.get("mode"))||!"STATIC_LIBRARY".equals(plan.get("artifact_kind"))||!Json.array(plan.get("argv")).isEmpty()||!Json.array(plan.get("sdk_and_loader_refs")).isEmpty()||ContentRef.read(plan.get("linker_tool_ref")).availability()!=R8EvidenceStore.Availability.NOT_CREATED)throw invalid("Internal archive plan has an external linker effect or different artifact mode");
        start(s,null,resource);
    }
    synchronized void startExternal(Operation operation,ContentRef actualStart,ContentRef resource){
        startExternal(operation,actualStart,null,resource);
    }
    synchronized void startExternal(Operation operation,ContentRef actualStart,Instant observedStart,ContentRef resource){
        usable();State s=state(operation);if(!isExternal(operation.stage()))throw invalid("Unexpected external start for local stage");present(actualStart);start(s,actualStart,resource,observedStart);
    }
    /** Attach a real guard START observation to the admitted native stage, including its separate tool probes and SIGN. */
    synchronized void recordNativeStart(Operation operation,ContentRef action,ContentRef reservationPlan,ContentRef actualStart){
        usable();State s=state(operation);requireOpen(s);present(action);present(reservationPlan);present(actualStart);present(s.resource);
        Map<String,Object> plan=store.readJson(action),start=store.readJson(actualStart),proposal=store.readJson(reservationPlan);R8Schema.ofAsset("DP20_RevisedProviderProtocol.schema.json").validate("ActionPlan",plan);
        same(identity.wire(),plan.get("identity"),"Native effect run identity");same(identity.runId(),start.get("run_id"),"Native START run");same(action.artifactId(),start.get("action_id"),"Actual native START action");same(plan.get("operation_id"),start.get("operation_id"),"Actual native START operation");same(plan.get("actor_id"),start.get("actor_id"),"Actual native START actor");same("START_OBSERVED",start.get("effect"),"Native physical start observation");same(store.guardRef(reservationPlan).wire(),plan.get("resource_reservation_plan_ref"),"Native START approved reservation source");
        Map<String,Object> attempt=Json.object(plan.get("attempt_id"));if(operation.attemptId()==null)same("NOT_APPLICABLE",attempt.get("state"),"Run-level native START attempt");else{same("KNOWN",attempt.get("state"),"Actual native START attempt state");same(operation.attemptId(),attempt.get("value"),"Actual native START attempt");}
        if("AIC.NativeLaunchProposal/1".equals(proposal.get("schema")))same(operation.id(),proposal.get("parent_stage_operation_id"),"Admitted native parent stage");
        else if("AIC.NativeLaunchPermit/1".equals(proposal.get("schema"))){
            R8GuardChannel.Ref actor=R8GuardChannel.Ref.read(proposal.get("actor_proof_ref"));ContentRef source=store.references().stream().filter(ContentRef::present).filter(r->r.artifactId().equals(actor.artifactId())&&store.guardRef(r).equals(actor)).findFirst().orElseThrow(()->invalid("Actual installed native permit actor source unavailable"));
            same(operation.id(),store.readJson(source).get("stage_operation_id"),"Admitted native permit stage");
        }else throw invalid("Actual native proposal or permit source unavailable");
        String kind=Json.text(plan.get("operation_kind"));
        if(operation.stage()==R8Product.Stage.LINK){if(!Set.of("LINK","SIGN").contains(kind))throw invalid("Unexpected native action in LINK");}
        else if(operation.stage()==R8Product.Stage.EXECUTE){if(!Set.of("EXECUTE","VERIFY").contains(kind))throw invalid("Unexpected native action in EXECUTE");same(operation.id(),plan.get("operation_id"),"Actual native EXECUTE identity");}
        else throw invalid("Native start belongs to another stage");
        if(s.status==Status.READY)start(s,actualStart,s.resource,null);
        else if(s.status==Status.RUNNING)persistEvent(s,EventKind.EFFECT_STARTED,actualStart);
        else throw invalid("Actual native start outside admitted or running stage");
    }
    private void start(State s,ContentRef actualStart,ContentRef resource){
        start(s,actualStart,resource,Instant.now());
    }
    private void start(State s,ContentRef actualStart,ContentRef resource,Instant observedStart){
        requireOpen(s);same(Status.READY,s.status,"RUNNING predecessor state");checked(resource);
        if(s.operation.stage()==R8Product.Stage.RESULT_COMMIT){
            authorizeCommitStart(s.operation);
        }
        s.started=observedStart;s.status=Status.RUNNING;s.resource=resource;s.externalStart=actualStart!=null;
        persistTransition(s,actualStart==null?resource:actualStart);
        if(actualStart!=null)persistEvent(s,s.operation.stage()==R8Product.Stage.RESULT_COMMIT?EventKind.COMMIT_STARTED:EventKind.EFFECT_STARTED,actualStart);
    }
    synchronized ContentRef authorizeCommitStart(Operation operation){
        usable();State s=state(operation);same(R8Product.Stage.RESULT_COMMIT,operation.stage(),"Publication stage");same(Status.READY,s.status,"Publication prestart state");requireOpen(s);
        Binding gate=s.bindings.get(new Slot(Role.RESOURCE_LEDGER,"PUBLICATION_GATE"));if(gate==null)throw invalid("Actual publication gate not bound");present(gate.output.content());
        Map<String,Object> actual=store.readJson(gate.output.content());R8Schema.ofAsset("DP19_RevisedResourcePublication.schema.json").validate("Gate",actual);
        same(identity.wire(),actual.get("identity"),"Publication gate run identity");
        if(!"ALLOW_NORMAL_COMMIT".equals(actual.get("decision"))||!Boolean.FALSE.equals(actual.get("resource_violation_observed")))throw invalid("Actual resource gate denies ordinary publication");
        return gate.output.content();
    }
    private void persistTransition(State s,ContentRef causal){
        try{
            long seq=nextEvent;Map<String,Object> wire=Json.obj("identity",identity.wire(),"attempt_id",attemptValue(s.operation),"operation_id",s.operation.id(),"stage",s.operation.stage().name(),"status",s.status.name(),
                    "input_refs",wires(s.inputs),"output_refs",wires(List.copyOf(s.outputs)),"started_at",s.started!=null?known(s.started.toString()):s.externalStart?unknown("Actual external start observed; exact start timestamp unavailable"):na("No actual operation start"),
                    "completed_observed_at",s.completed==null?na("No terminal operation observation"):known(s.completed.toString()),"diagnostics",s.diagnostics.stream().map(Diagnostic::wire).toList(),"resource_ledger_ref",s.resource.wire());
            ContentRef ref=store.putJson("journal-stage-"+seq,SCHEMA,"StageRecord",wire);store.verifyPresent(ref);s.latest=ref;stageRefs.add(ref);
            s.persisted=new StageView(s.operation,s.status,ref,s.inputs,List.copyOf(s.outputs),s.diagnostics);
            persistEvent(s,EventKind.STAGE_TRANSITION,causal);
        }catch(RuntimeException e){poisoned=true;throw e;}
    }
    private void persistEvent(State s,EventKind kind,ContentRef cause){
        try{
            checked(cause);if(s.latest==null)throw invalid("Event cannot reference future stage record");store.verifyPresent(s.latest);
            ContentRef causal=cause.present()?cause:eventRefs.isEmpty()?cause:eventRefs.get(eventRefs.size()-1);
            long seq=nextEvent;nextEvent=Math.addExact(nextEvent,1);
            Map<String,Object> wire=Json.obj("identity",identity.wire(),"attempt_id",attemptValue(s.operation),"event_seq",Long.toString(seq),"observed_at",known(Instant.now().toString()),
                    "event_kind",kind.name(),"stage",s.operation.stage().name(),"stage_ref",s.latest.wire(),"causal_ref",causal.wire(),"operation_id",s.operation.id());
            ContentRef ref=store.putJson("journal-event-"+seq,SCHEMA,"EventRecord",wire);store.verifyPresent(ref);eventRefs.add(ref);
        }catch(RuntimeException e){poisoned=true;throw e;}
    }
    private static List<Map<String,Object>> wires(List<ContentRef> refs){return refs.stream().map(ContentRef::wire).toList();}
    synchronized ContentRef event(Operation operation,EventKind kind,ContentRef actualCause){
        usable();State s=state(operation);writable(s);Objects.requireNonNull(kind);present(actualCause);
        if(Set.of(EventKind.STAGE_TRANSITION,EventKind.ARTIFACT_OBSERVED,EventKind.COMMIT_STARTED,EventKind.EFFECT_STARTED).contains(kind))throw invalid("Internal event must originate from actual stage or binding lifecycle");
        if(kind==EventKind.RECONCILIATION){if(!s.closed)throw invalid("Reconciliation requires prior closed observation");}
        else{
            requireOpen(s);if(s.status!=Status.READY&&s.status!=Status.RUNNING)throw invalid("Event outside admitted stage");
            if(kind==EventKind.COMMIT_OBSERVED){if(operation.stage()!=R8Product.Stage.RESULT_COMMIT||s.status!=Status.RUNNING||!s.externalStart||s.commitObserved)throw invalid("Commit observation without distinct actual start");s.commitObserved=true;}
        }
        persistEvent(s,kind,actualCause);return eventRefs.get(eventRefs.size()-1);
    }
    synchronized ContentRef bind(Operation operation,Role role,String slotId,ContentRef content,List<ContentRef> parents,List<ContentRef> profiles){
        usable();State s=state(operation);writable(s);
        if(role==Role.RESULT&&slotId.equals("SELECTED_REVISION")&&!writingSelectedRevision)throw invalid("Selected revision requires the actual worker selection transaction");
        ArtifactOutput out=new ArtifactOutput(role,slotId,content,parents,profiles);
        validateOutput(s,out);
        if(s.status==Status.READY){
            if(s.operation.stage()!=R8Product.Stage.RESULT_COMMIT||!READY_COMMIT.contains(new Slot(role,slotId)))throw invalid("READY artifact binding is restricted to actual publication preparation");
        }else if(s.status!=Status.RUNNING&&!s.closed)throw invalid("Artifact has no actual producing stage snapshot");
        else if(s.closed&&!s.outputs.contains(content))throw invalid("Closed stage cannot acquire new output content");
        return persistBinding(s,out);
    }
    private ContentRef persistBinding(State s,ArtifactOutput out){
        try{
            if(s.latest==null)throw invalid("Artifact binding requires immutable prior stage snapshot");store.verifyPresent(s.latest);
            Map<String,Object> wire=Json.obj("schema","AIC.ArtifactBinding/2","identity",identity.wire(),"attempt_id",attemptValue(s.operation),"operation_id",s.operation.id(),"role",out.role().name(),"slot_id",out.slotId(),
                    "content",out.content().wire(),"producer_stage_ref",s.latest.wire(),"parent_refs",wires(out.parents()),"profile_refs",wires(out.profiles()),"observed_at",known(Instant.now().toString()));
            ContentRef ref=store.putJson("journal-binding-"+(bindingRefs.size()+1),SCHEMA,"ArtifactBinding",wire);store.verifyPresent(ref);
            s.bindings.put(new Slot(out.role(),out.slotId()),new Binding(out,ref));s.outputs.add(out.content());bindingRefs.add(ref);
            boolean admissionEcho=s.operation.stage()==R8Product.Stage.AUTHORIZATION&&s.inputs.contains(out.content())&&
                    (out.role()==Role.AUTHORIZATION&&out.slotId().equals("ACCEPTED_GRANT")||out.role()==Role.RESOURCE_LEDGER&&
                            Set.of("ADMISSION_SNAPSHOT","GUARD_BINDING_AND_MEASUREMENT_PLAN").contains(out.slotId()));
            if(out.content().present()&&!admissionEcho)producers.computeIfAbsent(out.content(),k->new HashSet<>()).add(s.operation);
            persistEvent(s,EventKind.ARTIFACT_OBSERVED,ref);return ref;
        }catch(RuntimeException e){poisoned=true;throw e;}
    }
    private void validateOutput(State s,ArtifactOutput out){
        Slot slot=new Slot(out.role(),out.slotId());if(!allowedSlot(s.operation.stage(),slot))throw invalid("Role/slot does not belong to producing stage: "+slot);
        if(s.bindings.containsKey(slot))throw invalid("Duplicate actual role/slot occurrence");
        checked(out.content());Set<ContentRef> seen=new HashSet<>();Set<Operation> ancestors=ancestors(s.dependencies);ancestors.add(s.operation);
        for(ContentRef p:out.parents()){
            present(p);if(!seen.add(p)||p.equals(out.content()))throw invalid("Duplicate or self-referential artifact parent");
            Set<Operation> source=producers.get(p);if(!publicationOnly&&source!=null&&source.stream().noneMatch(ancestors::contains))throw invalid("Artifact parent belongs to another unselected attempt");
        }
        Set<ContentRef> admittedProfiles=new HashSet<>(s.inputs);
        for(Operation op:ancestors)admittedProfiles.addAll(state(op).inputs);
        if(publicationOnly)for(State prior:operations.values()){
            admittedProfiles.addAll(prior.inputs);for(Binding b:prior.bindings.values())admittedProfiles.addAll(b.output.profiles());
        }
        seen.clear();for(ContentRef p:out.profiles()){
            present(p);if(!seen.add(p)||p.equals(out.content()))throw invalid("Duplicate or self-referential profile reference");
            if(!admittedProfiles.contains(p))throw invalid("Artifact profile was not an admitted occurrence or predecessor profile");
        }
        if(out.content().present())validateRoleContent(s,out);
    }
    private void validateRoleContent(State s,ArtifactOutput out){
        if(out.role()==Role.SOURCE_MAP&&out.slotId().equals("CANONICAL_IDS")){
            Map<String,Object> map=store.readJson(out.content());
            R8Schema.ofAsset("DP04_FinalSourceMap.schema.json").validateRoot(map);
            ContentRef raw=ContentRef.read(map.get("raw_ref")),canonical=ContentRef.read(map.get("canonical_ref"));
            present(raw);present(canonical);
            if(!out.parents().containsAll(List.of(raw,canonical)))
                throw invalid("Source map lacks actual raw and emitted canonical parent occurrences");
            for(String profile:List.of("format_profile","semantic_profile")){
                String digest=Json.text(Json.object(map.get(profile)).get("sha256"));
                if(out.profiles().stream().noneMatch(ref->digest.equals(ref.sha256())))
                    throw invalid("Source map lacks exact admitted "+profile+" occurrence");
            }
        }
        String slot=out.slotId(),def=null,asset="DP03_FinalModelContracts.schema.json";
        if(R8ConcurrencyEvidence.atomicSlot(out.role().name(),slot))R8ConcurrencyEvidence.verifyAtomic(store.readJson(out.content()),out.parents(),store::readVerified);
        if(out.role()==Role.FORMAT_CARD){
            if(slot.equals("SEMANTIC_ROOT_PROOF"))def="ScopeRootProof";
            else if(slot.equals("SEMANTIC_CLOSURE_PROOF"))def="ScopeClosureProof";
            else if(slot.equals("SCOPED_MEANING_RENDER"))def="ScopedMeaningRender";
            else if(slot.equals("PROMPT_CAPABILITY_INDEX"))def="PromptCapabilityIndex";
            else if(slot.equals("PROMPT_PROJECTION"))def="PromptProjection";
            else if(slot.startsWith("SEMANTIC_BRANCH_FACT/"))def="ScopeBranchFact";
        }else if(out.role()==Role.VALIDATION&&slot.equals("MODEL_SCOPE_CONTAINMENT"))def="ScopeContainmentRecord";
        else if(out.role()==Role.PROMPT&&slot.equals("PREPARED_PROMPT"))def="PreparedPrompt";
        else if(out.role()==Role.PROMPT&&slot.equals("MODEL_REQUEST"))def="ModelRequest";
        else if(out.role()==Role.CLAUSES&&slot.equals("INTAKE_CANDIDATE"))def="IntakeCandidate";
        else if(out.role()==Role.RAW_RESPONSE&&slot.equals("RAW_METADATA"))def="RawResponse";
        else if(out.role()==Role.RAW_RESPONSE&&slot.equals("ACTUAL_MODEL_OBSERVATION"))def="ActualModelObservation";
        else if(out.role()==Role.RESOURCE_LEDGER&&slot.equals("MODEL_INVOCATION"))def="Invocation";
        else if(out.role()==Role.RESOURCE_LEDGER&&slot.equals("MODEL_USAGE"))def="Usage";
        else if(out.role()==Role.RESOURCE_LEDGER&&slot.equals("MODEL_PREFLIGHT"))def="ProviderPreflight";
        else if(out.role()==Role.RESOURCE_LEDGER&&slot.equals("MODEL_COUNT_OBSERVATION"))def="CountObservation";
        else if(out.role()==Role.CLAUSES&&slot.equals("REPAIR_PLAN"))def="RepairPlan";
        if(def==null){
            asset="DP02_FinalRequestEnvelope.schema.json";
            def=switch(out.role().name()+":"+slot){
                case "RAW_REQUEST:SOURCE_ACQUISITION"->"SourceAcquisition";case "CLAUSES:CONFIRMED_CLAUSE_MAP"->"ClauseMap";case "CLAUSES:REQUEST_ENVELOPE"->"RequestEnvelope";
                case "CLAUSES:INTENT_PLAN"->"IntentPlan";case "CLAUSES:INTAKE_CONFIRMATION"->"IntakeConfirmation";case "CLAUSES:INTAKE_DECISION"->"IntakeDecisionRecord";
                case "CLAUSES:INTENT_OPERATION_GRAPH"->"IntentOperationGraph";case "ORACLE:FIXED_INPUT_BANK"->"InputBank";case "ORACLE:SCOPE_BINDING_RECORD"->"ScopeBindingRecord";
                case "CLAUSES:REALIZATION_TRACE"->"ClauseRealizationTrace";default->null;
            };
        }
        if(def==null&&out.role()==Role.RESULT&&slot.equals("SELECTED_REVISION")){asset="DP17_FinalRevisionArtifacts.schema.json";def="RevisionState";}
        if(def==null&&out.role()==Role.IR&&slot.equals("TYPED_IR")){asset="DP05_FinalValidationArtifacts.schema.json";def="TypedIR";}
        if(def==null&&out.role()==Role.VALIDATION&&slot.equals("SEMANTIC_REPORT")){asset="DP05_FinalValidationArtifacts.schema.json";def="ValidationRecord";}
        if(def==null&&out.role()==Role.VALIDATION&&slot.matches("LAYOUT_RECORD/(0|[1-9][0-9]*)")){asset="DP07_FinalLayoutArtifacts.schema.json";def="LayoutRecord";}
        if(def==null&&out.role()==Role.VALIDATION&&slot.matches("CONSTANT_EVALUATION/(0|[1-9][0-9]*)")){asset="DP07_FinalLayoutArtifacts.r2.schema.json";def="ConstantEvaluation";}
        if(def==null&&out.role()==Role.VALIDATION&&slot.matches("FOREIGN_BINDING/(0|[1-9][0-9]*)")){asset="DP09_FinalForeignBinding.schema.json";def="ForeignBinding";}
        if(def==null){def=R8ServiceEvidence.definition(out.role().name(),slot);if(def!=null)asset=R8ServiceEvidence.ASSET;}
        if(def==null){def=R8ConcurrencyEvidence.definition(out.role().name(),slot);if(def!=null)asset=R8ConcurrencyEvidence.ASSET;}
        if(def==null&&out.role()==Role.IR&&slot.equals("STATIC_DATA_PLAN")){asset="DP07_FinalLayoutArtifacts.r2.schema.json";def="StaticDataPlan";}
        if(def==null&&out.role()==Role.EFFECTS&&slot.matches("MEMORY_(STATE|TRANSITION)/(0|[1-9][0-9]*)")){
            asset="DP08_FinalMemoryArtifacts.schema.json";def=slot.startsWith("MEMORY_STATE/")?"MemoryState":"MemoryTransition";
        }
        if(def==null&&out.role()==Role.RUNTIME&&slot.matches("FRAME_RECORD/(0|[1-9][0-9]*)")){asset=R8AbiEvidence.SCHEMA;def="FrameRecord";}
        if(def==null&&out.role()==Role.MIR&&slot.matches("CALL_PLAN/(0|[1-9][0-9]*)")){asset=R8AbiEvidence.SCHEMA;def="CallPlan";}
        if(def==null&&out.role()==Role.MIR&&slot.equals("LEGALIZED_IR")){asset=R8MachineIR.SCHEMA;def="MIRModule";}
        if(def==null&&out.role()==Role.MACHINE_BYTES&&slot.equals("ENCODED_SECTIONS")){asset="DP13_FinalEncoderOutput.schema.json";def="MachineByteSections";}
        if(def==null&&out.role()==Role.RELOCATION&&slot.equals("OBJECT_RECORDS")){asset="DP14_FinalFormatRecords.r3.schema.json";def="FormatRecord";}
        if(def==null&&out.role()==Role.BUILD_RECORD&&slot.equals("ACTUAL_PROVENANCE")){asset=SCHEMA;def="BuildRecord";}
        if(def!=null){
            Map<String,Object> actual=store.readJson(out.content());R8Schema.ofAsset(asset).validate(def,actual);
            Map<String,Object> runIdentity=identity.wire();for(String key:runIdentity.keySet())if(actual.containsKey(key))same(runIdentity.get(key),actual.get(key),"Artifact run field "+key);
            Object run=actual.get("identity");if(run instanceof Map<?,?>){if(asset.equals(SCHEMA)&&def.equals("BuildRecord"))same(identity.wire(),run,"Actual build record run identity");else validateActualIdentity(s,Json.object(run));}
            if(s.operation.attemptId()!=null&&actual.containsKey("attempt_id")){
                Object attempt=actual.get("attempt_id");if(attempt instanceof String) same(s.operation.attemptId(),attempt,"Artifact stage attempt");
                else if(attempt instanceof Map<?,?> m&&"KNOWN".equals(m.get("state")))same(s.operation.attemptId(),m.get("value"),"Artifact stage attempt");
            }
            if(def.equals("ValidationRecord"))same(s.operation.id(),actual.get("operation_id"),"Actual typed validation stage operation");
            if(def.equals("ForeignBinding"))R8ForeignBinding.verifyEvidenceParents(actual,out.parents());
            if(asset.equals(R8ServiceEvidence.ASSET)){
                store.attachActualType(out.content(),new R8EvidenceStore.TypedSchema(asset,def));
                if(def.equals("ServiceBinding"))R8ServiceDomain.verifyEvidenceParents(actual,out.parents());
                else if(def.equals("ModuleGraph"))R8ServiceEvidence.verifyModuleParents(actual,out.parents());
                else{
                    if(!Set.of(R8Product.Stage.EXECUTE,R8Product.Stage.VERIFY).contains(s.operation.stage()))throw invalid("Actual D10 runtime evidence stage differs");
                    ContentRef typed=R8ServiceEvidence.selectedTypedParent(out.parents(),this::typedIrParent,store::readJson,def,actual);
                    if(def.equals("ServiceObservation"))R8ServiceEvidence.verifyServiceObservation(actual,identity,typed,store.readJson(typed),out.parents(),store::readJson);
                    else R8ServiceEvidence.verifyInitObservation(actual,identity,typed,store.readJson(typed),out.parents(),store::readJson);
                }
            }
            if(asset.equals(R8ConcurrencyEvidence.ASSET)){
                store.attachActualType(out.content(),new R8EvidenceStore.TypedSchema(asset,def));
                R8ConcurrencyEvidence.typedParent(actual,out.parents(),this::typedIrParent,store::readJson);
                R8ConcurrencyEvidence.verify(actual,identity,s.operation.stage().name(),out.parents(),store::readVerified,store::checkpointGuarded);
            }
            if(Set.of("FrameRecord","CallPlan").contains(def))R8AbiEvidence.verifyEvidenceParents(def,actual,out.parents());
            if(def.equals("MemoryState"))same(s.operation.stage()==R8Product.Stage.EXECUTE?"NATIVE_OBSERVATION":"REFERENCE",actual.get("origin"),"Actual stage memory observation origin");
            if(def.equals("MemoryTransition")){
                same(s.operation.id(),actual.get("operation_id"),"Actual memory transition stage operation");
                for(String field:List.of("before_state","after_state")){
                    ContentRef linked=ContentRef.read(actual.get(field));
                    if(!linked.present()){
                        if("COMPLETED".equals(actual.get("status")))throw invalid("Completed memory transition state unavailable");
                        continue;
                    }
                    if(s.bindings.values().stream().noneMatch(binding->binding.output().role()==Role.EFFECTS
                            &&binding.output().slotId().startsWith("MEMORY_STATE/")&&binding.output().content().equals(linked)))
                        throw invalid("Memory transition state has no actual same-stage producer");
                    same(s.operation.stage()==R8Product.Stage.EXECUTE?"NATIVE_OBSERVATION":"REFERENCE",store.readJson(linked).get("origin"),"Memory transition state origin");
                }
            }
        }
        if(out.role()==Role.RESOURCE_LEDGER&&slot.equals("PUBLICATION_GATE")){
            Map<String,Object> gate=store.readJson(out.content());R8Schema.ofAsset("DP19_RevisedResourcePublication.schema.json").validate("Gate",gate);same(identity.wire(),gate.get("identity"),"Publication gate identity");
        }
    }
    private void validateActualIdentity(State s,Map<String,Object> actual){
        Map<String,Object> expected=identity.wire();
        if(actual.get("identity") instanceof Map<?,?>){
            same(expected,actual.get("identity"),"Artifact run identity");Attempt a=attempts.get(s.operation.attemptId());
            if(a==null||a.phaseOperationId()==null)throw invalid("Actual model artifact lacks declared attempt/phase operation");
            same(a.id(),actual.get("attempt_id"),"Artifact attempt identity");same(a.kind().name(),actual.get("phase"),"Artifact model phase");same(a.phaseOperationId(),actual.get("operation_id"),"Artifact phase operation identity");
        }else for(String key:expected.keySet())if(actual.containsKey(key))same(expected.get(key),actual.get(key),"Artifact "+key);
    }
    synchronized ContentRef requireOutput(Operation operation,Role role,String slot){
        usable();State s=state(operation);same(Status.PASS,s.status,"Output producer status");Binding b=s.bindings.get(new Slot(role,slot));
        if(b==null)throw invalid("Actual producer role/slot missing");present(b.output.content());return b.output.content();
    }
    synchronized ContentRef finishWithBindings(Operation operation,Status status,List<ArtifactOutput> outputs,List<Diagnostic> diagnostics,ContentRef resource){
        usable();State s=state(operation);requireOpen(s);same(Status.RUNNING,s.status,"Terminal predecessor state");
        Set<Slot> unique=new HashSet<>();for(ArtifactOutput out:outputs){if(out.role()==Role.RESULT&&out.slotId().equals("SELECTED_REVISION"))throw invalid("Selected revision must be fixed in actual worker READY state");validateOutput(s,out);if(!unique.add(new Slot(out.role(),out.slotId())))throw invalid("Duplicate terminal output slot");}
        for(ArtifactOutput out:outputs)persistBinding(s,out);
        return finish(operation,status,List.copyOf(s.outputs),diagnostics,resource);
    }
    synchronized ContentRef finish(Operation operation,Status status,List<ContentRef> outputs,List<Diagnostic> diagnostics,ContentRef resource){
        usable();State s=state(operation);requireOpen(s);same(Status.RUNNING,s.status,"Terminal predecessor state");
        if(!status.terminal()||status==Status.NOT_APPLICABLE||(s.rejectedPrivatePatch||s.failedContainment!=null)&&status!=Status.FAIL||s.directPatchFailed&&status==Status.PASS)throw invalid("Invalid started-stage terminal state");
        List<ContentRef> listed=List.copyOf(outputs);Set<ContentRef> unique=new LinkedHashSet<>(listed);if(unique.size()!=listed.size()||!unique.equals(s.outputs))throw invalid("Terminal outputs must be actual role-bound content");
        checked(resource);validateDiagnostics(s,status,diagnostics,true);
        if(status==Status.PASS){requirePassOutputs(s);if(operation.stage()==R8Product.Stage.RESULT_COMMIT&&!s.commitObserved)throw invalid("Commit PASS requires actual distinct commit observation");}
        s.diagnostics=List.copyOf(diagnostics);s.resource=resource;s.status=status;s.completed=Instant.now();s.closed=true;persistTransition(s,resource);
        if(s.guardEntered)store.guardStageBoundary(operation,s.latest,false);return s.latest;
    }
    synchronized ContentRef refuse(Operation operation,Status terminal,List<Diagnostic> diagnostics,ContentRef resource){
        usable();State s=state(operation);requireOpen(s);if(s.status!=Status.NOT_RUN&&s.status!=Status.READY)throw invalid("Prestart refusal after actual work began");
        if(!terminal.terminal()||terminal==Status.PASS||terminal==Status.NOT_APPLICABLE)throw invalid("Invalid prestart refusal classification");
        checked(resource);validateDiagnostics(s,terminal,diagnostics,false);s.diagnostics=List.copyOf(diagnostics);s.resource=resource;s.status=terminal;s.completed=Instant.now();s.closed=true;persistTransition(s,resource);
        if(s.guardEntered)store.guardStageBoundary(operation,s.latest,false);return s.latest;
    }
    synchronized ContentRef skip(Operation operation,ContentRef actualScopeProof,String reason){
        usable();State s=state(operation);same(Status.NOT_RUN,s.status,"Nonapplicable predecessor state");requireOpen(s);present(actualScopeProof);required(reason);
        s.status=Status.NOT_APPLICABLE;s.closed=true;s.diagnostics=List.of(Diagnostic.simple(operation.stage(),"NOT_APPLICABLE","APPLICABILITY",Severity.INFO,reason,actualScopeProof,Effects.NOT_APPLICABLE));
        persistTransition(s,actualScopeProof);return s.latest;
    }
    synchronized ContentRef leaveNotRun(Operation operation,ContentRef dependencyFailure,String reason){
        usable();State s=state(operation);same(Status.NOT_RUN,s.status,"Dependent NOT_RUN predecessor state");requireOpen(s);present(dependencyFailure);required(reason);
        if(s.dependencies.stream().map(d->state(d.predecessor())).noneMatch(p->p.closed&&p.status!=Status.PASS&&p.status!=Status.NOT_APPLICABLE&&p.latest.equals(dependencyFailure)))
            throw invalid("Dependent NOT_RUN requires actual earlier closed non-success stage snapshot");
        s.closed=true;s.diagnostics=List.of(Diagnostic.simple(operation.stage(),"NOT_RUN","DEPENDENCY",Severity.INFO,reason,dependencyFailure,Effects.NO_EFFECT));persistTransition(s,dependencyFailure);return s.latest;
    }
    private void validateDiagnostics(State s,Status status,List<Diagnostic> diagnostics,boolean started){
        if(status!=Status.PASS&&diagnostics.isEmpty())throw invalid("Terminal refusal lacks actual diagnostic");
        for(Diagnostic d:diagnostics){
            same(s.operation.stage(),d.stage(),"Diagnostic stage");checked(d.cause());
            if(status==Status.PASS&&(d.severity()==Severity.ERROR||d.severity()==Severity.FATAL))throw invalid("Successful stage carries a terminal error diagnostic");
            if(!started&&status!=Status.UNKNOWN&&d.effects()!=Effects.NO_EFFECT&&d.effects()!=Effects.NOT_APPLICABLE)throw invalid("Prestart refusal misstates actual effects");
            for(Map<String,Object> value:List.of(d.expected(),d.actual()))if("KNOWN".equals(value.get("state"))&&value.get("value") instanceof Map<?,?> m&&"CONTENT_REF".equals(m.get("kind")))checked(ContentRef.read(m.get("value")));
        }
        if(status==Status.UNKNOWN&&s.externalStart&&diagnostics.stream().noneMatch(d->d.effects()==Effects.UNKNOWN||d.effects()==Effects.PARTIAL))throw invalid("Unknown actual external outcome lacks unresolved effect diagnostic");
    }
    private static final Set<Slot> READY_COMMIT=Set.of(new Slot(Role.RESOURCE_LEDGER,"PUBLICATION_GATE"),new Slot(Role.RESOURCE_LEDGER,"DEADLINE_CHECK"),new Slot(Role.RESOURCE_LEDGER,"FINAL_RESOURCE_EVIDENCE"),
            new Slot(Role.RESULT,"STAGED_RUN_RESULT"),new Slot(Role.RESULT,"SELECTED_REVISION"),new Slot(Role.BUILD_RECORD,"ACTUAL_PROVENANCE"),new Slot(Role.AUTHORIZATION,"COMMIT_GRANT"),new Slot(Role.RESULT,"RUN_RESULT"));
    private static final Map<R8Product.Stage,Set<String>> SLOTS=Map.ofEntries(
            Map.entry(R8Product.Stage.REQUEST_CHECK,Set.of("RAW_REQUEST:STORED_ORIGINAL","RAW_REQUEST:SOURCE_ACQUISITION","CLAUSES:INTAKE_CANDIDATE","CLAUSES:CONFIRMED_CLAUSE_MAP","CLAUSES:REQUEST_ENVELOPE","CLAUSES:INTENT_PLAN","CLAUSES:INTAKE_CONFIRMATION","CLAUSES:INTAKE_DECISION","CLAUSES:INTENT_OPERATION_GRAPH","ORACLE:ORIGIN_RECORDS","ORACLE:FIXED_INPUT_BANK","ORACLE:SCOPE_BINDING_RECORD")),
            Map.entry(R8Product.Stage.AUTHORIZATION,Set.of("AUTHORIZATION:ACCEPTED_GRANT","RESOURCE_LEDGER:ADMISSION_SNAPSHOT","RESOURCE_LEDGER:GUARD_BINDING_AND_MEASUREMENT_PLAN")),
            Map.entry(R8Product.Stage.MODEL_PREPARE,Set.of("PROMPT:MODEL_REQUEST","PROMPT:MODEL_TEMPLATE","PROMPT:PREPARED_PROMPT","PROMPT:PROMPT_BYTES","FORMAT_CARD:SEMANTIC_ROOT_PROOF","FORMAT_CARD:SEMANTIC_CLOSURE_PROOF","FORMAT_CARD:SCOPED_MEANING_RENDER","FORMAT_CARD:SEMANTIC_BRANCH_FACT","FORMAT_CARD:PROMPT_CAPABILITY_INDEX","FORMAT_CARD:PROMPT_PROJECTION")),
            Map.entry(R8Product.Stage.MODEL_INVOKE,Set.of("PROMPT:DISPATCH.REQUEST_BYTES/count","PROMPT:DISPATCH.REQUEST_BYTES/generate","RAW_RESPONSE:DISPATCH.RESPONSE_BYTES/count","RAW_RESPONSE:DISPATCH.RESPONSE_BYTES/generate","RAW_RESPONSE:RAW_METADATA","RESOURCE_LEDGER:MODEL_INVOCATION","RESOURCE_LEDGER:MODEL_USAGE","RESOURCE_LEDGER:MODEL_PREFLIGHT","RESOURCE_LEDGER:MODEL_COUNT_OBSERVATION","RAW_RESPONSE:WIRE_BYTES","RAW_RESPONSE:ACTUAL_MODEL_OBSERVATION","RESULT:ATTEMPT_GENERATION_RECORD")),
            Map.entry(R8Product.Stage.EXTRACT,Set.of("EXTRACTED:PAYLOAD_BYTES","EXTRACTED:MODEL_CLAIMS","CLAUSES:INTAKE_CANDIDATE","EXTRACTED:PATCH_WRAPPER","EXTRACTED:SYMBOL_OR_PATCH_BYTES","CLAUSES:MODEL_RELATION_CLAIMS","RESULT:ATTEMPT_GENERATION_RECORD")),
            Map.entry(R8Product.Stage.PARSE_VALIDATE,Set.of("SYMBOL:CANONICAL_CANDIDATE","VALIDATION:SEMANTIC_REPORT","IR:TYPED_IR","SOURCE_MAP:CANONICAL_IDS","CLAUSES:REALIZATION_TRACE","VALIDATION:MODEL_SCOPE_CONTAINMENT","VALIDATION:RESULT","CLAUSES:REPAIR_PLAN","VALIDATION:ABSENT_PATH_WITNESS","EDIT_DIFF:PRESERVATION","RESULT:ATTEMPT_GENERATION_RECORD")),
            Map.entry(R8Product.Stage.EDIT_CHECK,Set.of("EDIT_DIFF:FULL_SEMANTIC_DIFF","VALIDATION:PRESERVATION_REPORT","EDIT_DIFF:PRESERVATION","VALIDATION:RESULT","CLAUSES:REPAIR_PLAN","VALIDATION:ABSENT_PATH_WITNESS","RESULT:ATTEMPT_GENERATION_RECORD")),
            Map.entry(R8Product.Stage.LOWER,Set.of("MIR:LEGALIZED_IR","SOURCE_MAP:METER_AND_NODE_MAP","RELOCATION:SYMBOLIC_RELOCS","BUILD_RECORD:ACTUAL_PROVENANCE","IR:STATIC_DATA_PLAN")),
            Map.entry(R8Product.Stage.ENCODE,Set.of("MACHINE_BYTES:ENCODED_SECTIONS","RELOCATION:TARGET_RELOCS","SOURCE_MAP:PC_MAP","BUILD_RECORD:ACTUAL_PROVENANCE")),
            Map.entry(R8Product.Stage.OBJECT_WRITE,Set.of("OBJECT:ACTUAL_OBJECT_BYTES","RELOCATION:OBJECT_RECORDS","SOURCE_MAP:OBJECT_MAP","BUILD_RECORD:ACTUAL_PROVENANCE")),
            Map.entry(R8Product.Stage.LINK,Set.of("LINK_OUTPUT:ACTUAL_EXE_STATIC_SHARED","LINK_OUTPUT:TOOL_STDOUT_STDERR_STATUS","BUILD_RECORD:ACTUAL_PROVENANCE")),
            Map.entry(R8Product.Stage.EXECUTE,Set.of("STDOUT:ACTUAL_BYTES","STDERR:ACTUAL_BYTES","EXIT:CODE_SIGNAL_UNKNOWN","EFFECTS:ACTUAL_GUARD_TRACE","RESOURCE_LEDGER:EXECUTION_GUARD_OBSERVATION","RESOURCE_LEDGER:FINAL_RESOURCE_EVIDENCE")),
            Map.entry(R8Product.Stage.VERIFY,Set.of("ORACLE:SYMBOL_REFERENCE_REPORT","ORACLE:INDEPENDENT_REQUEST_REPORT","VERDICT:DOMAIN_OBLIGATIONS_AND_VERDICT_SET","VERDICT:CLAUSE_REALIZATION_TRACE_WITH_VERDICTS","RESULT:ATTEMPT_GENERATION_RECORD")),
            Map.entry(R8Product.Stage.RESULT_COMMIT,Set.of("RESULT:COMMITTED_MANIFEST","RESULT:POST_COMMIT_OBSERVATION","RESULT:RESOURCE_FAILURE_EVIDENCE","RESULT:ATTEMPT_GENERATION_RECORD")));
    private static boolean allowedSlot(R8Product.Stage stage,Slot slot){
        if(slot.role==Role.DIAGNOSTIC)return slot.id.equals(stage.name())||slot.id.matches(stage.name()+"/(0|[1-9][0-9]*)")||stage==R8Product.Stage.EXTRACT&&slot.id.equals("MODEL_DIAGNOSTIC_CLAIMS")
                ||(stage==R8Product.Stage.PARSE_VALIDATE||stage==R8Product.Stage.EDIT_CHECK)&&slot.id.equals("ACTUAL_CAUSE");
        if(stage==R8Product.Stage.RESULT_COMMIT&&READY_COMMIT.contains(slot))return true;
        String key=slot.role.name()+":"+slot.id;
        if(key.equals("FORMAT_CARD:SEMANTIC_BRANCH_FACT"))return false;
        if(SLOTS.get(stage).contains(key))return true;
        if(stage==R8Product.Stage.PARSE_VALIDATE&&slot.role==Role.VALIDATION&&slot.id.matches("(LAYOUT_RECORD|CONSTANT_EVALUATION|FOREIGN_BINDING|SERVICE_BINDING|MODULE_GRAPH|ATOMIC_BINDING)/(0|[1-9][0-9]*)"))return true;
        if((stage==R8Product.Stage.EXECUTE||stage==R8Product.Stage.VERIFY)&&slot.role==Role.EFFECTS&&slot.id.matches("(MEMORY_(STATE|TRANSITION)|SERVICE_OBSERVATION|INIT_OBSERVATION|CONCURRENCY_WITNESS)/(0|[1-9][0-9]*)"))return true;
        if((stage==R8Product.Stage.ENCODE||stage==R8Product.Stage.OBJECT_WRITE)&&slot.role==Role.RUNTIME&&slot.id.matches("FRAME_RECORD/(0|[1-9][0-9]*)"))return true;
        if(stage==R8Product.Stage.ENCODE&&slot.role==Role.MIR&&slot.id.matches("CALL_PLAN/(0|[1-9][0-9]*)"))return true;
        return stage==R8Product.Stage.MODEL_PREPARE&&slot.role==Role.FORMAT_CARD&&slot.id.matches("SEMANTIC_BRANCH_FACT/(0|[1-9][0-9]*)");
    }
    private ContentRef output(State s,Role role,String id){Binding b=s.bindings.get(new Slot(role,id));if(b==null||!b.output.content().present())throw invalid("PASS lacks actual output "+role+":"+id);present(b.output.content());return b.output.content();}
    private void requirePassOutputs(State s){
        Attempt a=attempts.get(s.operation.attemptId());
        switch(s.operation.stage()){
            case REQUEST_CHECK->output(s,Role.RAW_REQUEST,"STORED_ORIGINAL");
            case AUTHORIZATION->{output(s,Role.AUTHORIZATION,"ACCEPTED_GRANT");output(s,Role.RESOURCE_LEDGER,"ADMISSION_SNAPSHOT");}
            case MODEL_PREPARE->validatePreparedProofs(s);
            case MODEL_INVOKE->{output(s,Role.RAW_RESPONSE,"RAW_METADATA");output(s,Role.RESOURCE_LEDGER,"MODEL_INVOCATION");output(s,Role.RESOURCE_LEDGER,"MODEL_USAGE");}
            case EXTRACT->{output(s,Role.EXTRACTED,"PAYLOAD_BYTES");if(a!=null&&a.kind()==AttemptKind.INTAKE)output(s,Role.CLAUSES,"INTAKE_CANDIDATE");if(a!=null&&(a.kind()==AttemptKind.EDIT||a.kind()==AttemptKind.REPAIR))output(s,Role.EXTRACTED,"PATCH_WRAPPER");}
            case PARSE_VALIDATE->{output(s,Role.SYMBOL,"CANONICAL_CANDIDATE");output(s,Role.VALIDATION,"SEMANTIC_REPORT");ContentRef typed=output(s,Role.IR,"TYPED_IR");output(s,Role.SOURCE_MAP,"CANONICAL_IDS");validateLayoutProofs(s,typed);
                R8ServiceEvidence.staticScope(typed,store.readJson(typed),serviceSlots(s),store::readJson);
                R8ConcurrencyEvidence.atomicStatic(store.readJson(typed),atomicSlots(s),store::readVerified);
                if(a!=null&&Set.of(AttemptKind.GENERATE,AttemptKind.EDIT,AttemptKind.REPAIR).contains(a.kind())){Map<String,Object> proof=store.readJson(output(s,Role.VALIDATION,"MODEL_SCOPE_CONTAINMENT"));same("PASS",proof.get("status"),"Actual contextual containment");}
                if(a!=null&&directEdits.containsKey(a.id())){
                    Map<String,Object> report=store.readJson(output(s,Role.VALIDATION,"SEMANTIC_REPORT"));same("PASS",report.get("status"),"Actual direct validation state");same(s.directCandidate,ContentRef.read(report.get("raw_ref")),"Direct private candidate validated bytes");
                    Binding containment=s.bindings.get(new Slot(Role.VALIDATION,"MODEL_SCOPE_CONTAINMENT"));
                    if(containment==null||containment.output().content().availability()!=R8EvidenceStore.Availability.NOT_CREATED)throw invalid("Direct edit model containment must be explicitly inapplicable");
                }}
            case EDIT_CHECK->{output(s,Role.EDIT_DIFF,"FULL_SEMANTIC_DIFF");ContentRef report=output(s,Role.VALIDATION,"PRESERVATION_REPORT");
                if(a!=null&&directEdits.containsKey(a.id())){
                    Map<String,Object> proof=store.readJson(report);R8Schema.ofAsset("DP17_EditContract.candidate.schema.json").validate("EditObservation",proof);
                    Map<String,Object> request=store.readJson(directEdits.get(a.id()).scope().requestRef());
                    same(identity.wire(),proof.get("identity"),"Direct preservation run");same(a.id(),proof.get("attempt_id"),"Direct preservation attempt");same("PASS",proof.get("status"),"Actual direct preservation state");
                    same(R8ModelAttemptRecord.taggedRef(request.get("base_symbol")),ContentRef.read(proof.get("base_ref")),"Direct preservation original base");
                    same(R8ModelAttemptRecord.taggedRef(request.get("edit_contract")),ContentRef.read(proof.get("contract_ref")),"Direct preservation original grant");
                    State parse=s.dependencies.stream().map(d->state(d.predecessor())).filter(d->d.operation.stage()==R8Product.Stage.PARSE_VALIDATE&&a.id().equals(d.operation.attemptId())).findFirst().orElseThrow(()->invalid("Direct preservation lacks same-attempt parse"));
                    same(parse.directCandidate,ContentRef.read(proof.get("candidate_ref")),"Direct preservation exact candidate");
                }}
            case LOWER->{output(s,Role.MIR,"LEGALIZED_IR");output(s,Role.SOURCE_MAP,"METER_AND_NODE_MAP");output(s,Role.RELOCATION,"SYMBOLIC_RELOCS");output(s,Role.IR,"STATIC_DATA_PLAN");}
            case ENCODE->{output(s,Role.MACHINE_BYTES,"ENCODED_SECTIONS");output(s,Role.RELOCATION,"TARGET_RELOCS");output(s,Role.SOURCE_MAP,"PC_MAP");}
            case OBJECT_WRITE->{output(s,Role.OBJECT,"ACTUAL_OBJECT_BYTES");output(s,Role.RELOCATION,"OBJECT_RECORDS");output(s,Role.SOURCE_MAP,"OBJECT_MAP");}
            case LINK->{output(s,Role.LINK_OUTPUT,"ACTUAL_EXE_STATIC_SHARED");output(s,Role.LINK_OUTPUT,"TOOL_STDOUT_STDERR_STATUS");}
            case EXECUTE->{output(s,Role.STDOUT,"ACTUAL_BYTES");output(s,Role.STDERR,"ACTUAL_BYTES");output(s,Role.EXIT,"CODE_SIGNAL_UNKNOWN");output(s,Role.EFFECTS,"ACTUAL_GUARD_TRACE");output(s,Role.RESOURCE_LEDGER,"EXECUTION_GUARD_OBSERVATION");R8ServiceEvidence.verifyHistory(serviceSlots(s),store::readJson,this::typedIrParent,true);requireKnownConcurrency(s);}
            case VERIFY->{output(s,Role.ORACLE,"SYMBOL_REFERENCE_REPORT");output(s,Role.ORACLE,"INDEPENDENT_REQUEST_REPORT");output(s,Role.VERDICT,"DOMAIN_OBLIGATIONS_AND_VERDICT_SET");R8ServiceEvidence.verifyHistory(serviceSlots(s),store::readJson,this::typedIrParent,true);requireKnownConcurrency(s);}
            case RESULT_COMMIT->{output(s,Role.RESULT,"COMMITTED_MANIFEST");output(s,Role.RESULT,"POST_COMMIT_OBSERVATION");}
        }
    }
    private boolean typedIrParent(ContentRef r){R8EvidenceStore.TypedSchema type=store.typedSchema(r);return type!=null&&"DP05_FinalValidationArtifacts.schema.json".equals(type.asset())&&"TypedIR".equals(type.def());}
    private List<R8ServiceEvidence.Slot> serviceSlots(State s){
        return s.bindings.values().stream().map(Binding::output).filter(out->R8ServiceEvidence.definition(out.role().name(),out.slotId())!=null)
                .map(out->new R8ServiceEvidence.Slot(out.slotId(),out.content(),out.parents())).toList();
    }
    private List<R8ServiceEvidence.Slot> atomicSlots(State s){return s.bindings.values().stream().map(Binding::output).filter(out->R8ConcurrencyEvidence.atomicSlot(out.role().name(),out.slotId())).map(out->new R8ServiceEvidence.Slot(out.slotId(),out.content(),out.parents())).toList();}
    private void requireKnownConcurrency(State s){
        List<R8ServiceEvidence.Slot> observations=s.bindings.values().stream().map(Binding::output).filter(out->R8ConcurrencyEvidence.definition(out.role().name(),out.slotId())!=null)
                .map(out->new R8ServiceEvidence.Slot(out.slotId(),out.content(),out.parents())).toList();
        if(observations.isEmpty()&&R8ConcurrencyEvidence.requiredByAcceptedGraph(s.inputs,this::typedIrParent,ref->{
            R8EvidenceStore.TypedSchema type=store.typedSchema(ref);return type!=null&&SCHEMA.equals(type.asset())&&"StageRecord".equals(type.def())?R8ConcurrencyEvidence.stageRefs(store.readJson(ref),s.operation.attemptId()):List.of();
        },store::readJson))throw invalid("Actual admitted concurrency obligations have no witness");
        R8ConcurrencyEvidence.knownSlots(observations,store::readJson);
    }
    private void validateLayoutProofs(State s,ContentRef typed){
        Map<String,Object> ir=store.readJson(typed),module=Json.object(ir.get("module"));Set<String> types=new LinkedHashSet<>(),constants=new LinkedHashSet<>();
        for(Object raw:Json.array(module.get("types"))){Map<String,Object> type=Json.object(raw);if(!"void".equals(type.get("kind")))types.add(Json.text(type.get("id")));}
        for(Object raw:Json.array(module.get("constants")))constants.add(Json.text(Json.object(raw).get("id")));
        Set<String> foreignImports=new LinkedHashSet<>();
        for(Object rawFunction:Json.array(module.get("functions")))for(Object rawBlock:Json.array(Json.object(rawFunction).get("blocks")))
            for(Object rawNode:Json.array(Json.object(rawBlock).get("instructions"))){
                Map<String,Object> node=Json.object(rawNode);if("call.foreign".equals(node.get("op")))foreignImports.add(Json.text(Json.object(Json.array(node.get("operands")).get(0)).get("id")));
            }
        Set<String> observedTypes=new LinkedHashSet<>(),observedConstants=new LinkedHashSet<>(),observedForeign=new LinkedHashSet<>();Set<ContentRef> tables=new HashSet<>();
        for(Object raw:Json.array(ir.get("tables")))tables.add(ContentRef.read(Json.object(raw).get("content")));
        for(Binding binding:s.bindings.values()){
            ArtifactOutput out=binding.output();if(out.role()!=Role.VALIDATION)continue;
            if(!out.slotId().startsWith("LAYOUT_RECORD/")&&!out.slotId().startsWith("CONSTANT_EVALUATION/")&&!out.slotId().startsWith("FOREIGN_BINDING/"))continue;
            present(out.content());if(!tables.contains(out.content()))throw invalid("Typed IR lacks actual domain evidence reference");Map<String,Object> body=store.readJson(out.content());
            if(out.slotId().startsWith("LAYOUT_RECORD/")){
                same(module.get("id"),body.get("module_id"),"Actual layout module");String id=Json.text(body.get("type_id"));
                if(!types.contains(id)||"logical".equals(body.get("layout_mode"))&&!observedTypes.add(id))throw invalid("Unexpected or duplicate actual logical layout occurrence");
            }else if(out.slotId().startsWith("CONSTANT_EVALUATION/")){
                String id=Json.text(body.get("constant_id"));if(!constants.contains(id)||!observedConstants.add(id)||!"PASS".equals(body.get("status")))throw invalid("Actual required constant evaluation missing or failed");
            }else{
                same(module.get("id"),body.get("module_id"),"Actual foreign binding module");String id=Json.text(body.get("foreign_import_id"));
                if(!foreignImports.contains(id)||!observedForeign.add(id))throw invalid("Unexpected or duplicate actual foreign binding occurrence");
            }
        }
        same(types,observedTypes,"Actual sized-type logical layout population");same(constants,observedConstants,"Actual constant evaluation population");same(foreignImports,observedForeign,"Actual foreign binding population");
    }
    private void validatePreparedProofs(State s){
        ContentRef request=output(s,Role.PROMPT,"MODEL_REQUEST");ContentRef template=output(s,Role.PROMPT,"MODEL_TEMPLATE"),prepared=output(s,Role.PROMPT,"PREPARED_PROMPT"),bytes=output(s,Role.PROMPT,"PROMPT_BYTES");
        ContentRef index=output(s,Role.FORMAT_CARD,"PROMPT_CAPABILITY_INDEX"),projection=output(s,Role.FORMAT_CARD,"PROMPT_PROJECTION");
        ContentRef root=output(s,Role.FORMAT_CARD,"SEMANTIC_ROOT_PROOF"),closure=output(s,Role.FORMAT_CARD,"SEMANTIC_CLOSURE_PROOF"),render=output(s,Role.FORMAT_CARD,"SCOPED_MEANING_RENDER");
        Map<String,Object> roots=store.readJson(root),closed=store.readJson(closure),rendered=store.readJson(render),prompt=store.readJson(prepared);
        same("READY",roots.get("status"),"Actual model scope root state");same("EXACT_CLOSED",closed.get("verification_state"),"Actual model scope closure state");same("COMPLETE_WITH_SCOPE",rendered.get("state"),"Actual scoped render state");
        same(root.wire(),closed.get("root_proof_ref"),"Actual scope closure root reference");same(root.wire(),rendered.get("root_proof_ref"),"Actual render root reference");same(closure.wire(),rendered.get("closure_proof_ref"),"Actual render closure reference");
        same(render.wire(),prompt.get("scoped_meaning_render_ref"),"Actual prepared prompt render reference");same(request.wire(),prompt.get("request_ref"),"Actual prepared model request reference");same(bytes.wire(),prompt.get("prompt_ref"),"Actual prepared prompt bytes reference");
        same(template.wire(),prompt.get("template_ref"),"Actual prepared model template reference");same(index.wire(),prompt.get("capability_list_ref"),"Actual full capability index reference");same(projection.wire(),prompt.get("prompt_projection_ref"),"Actual model prompt projection reference");
        Map<String,Object> projected=store.readJson(projection);same(request.wire(),projected.get("request_ref"),"Actual projection model request reference");same(index.wire(),projected.get("complete_capability_index_ref"),"Actual projection capability index reference");same(render.wire(),projected.get("scoped_meaning_render_ref"),"Actual projection scoped render reference");
        Map<Long,ContentRef> indexed=new java.util.TreeMap<>();Set<List<Object>> identities=new HashSet<>();
        for(var e:s.bindings.entrySet())if(e.getKey().role==Role.FORMAT_CARD&&e.getKey().id.startsWith("SEMANTIC_BRANCH_FACT/")){
            long ordinal=R8Budget.unsigned(e.getKey().id.substring("SEMANTIC_BRANCH_FACT/".length()));ContentRef ref=e.getValue().output.content();present(ref);
            Map<String,Object> fact=store.readJson(ref);if(!identities.add(List.of(fact.get("selector_kind"),fact.get("selector_key"))))throw invalid("Duplicate canonical branch fact identity");
            indexed.put(ordinal,ref);
        }
        List<ContentRef> facts=new ArrayList<>();long next=0;for(var e:indexed.entrySet()){if(e.getKey()!=next++)throw invalid("Branch fact ordinal gap");facts.add(e.getValue());}
        same(wires(facts),roots.get("branch_fact_refs"),"Actual root branch fact occurrences");same(wires(facts),closed.get("branch_fact_refs"),"Actual closure branch fact occurrences");
    }
    synchronized StageView view(Operation operation){State s=state(operation);if(s.persisted==null)throw invalid("Stage occurrence has no actual persisted snapshot");return s.persisted;}
    synchronized Operation publicationOperation(){if(publicationOperation==null)throw invalid("No publication-only continuation occurrence");return publicationOperation;}
    /** Continue only actual RESULT_COMMIT metadata after the measured worker has quiesced. */
    static R8StageJournal resumePublication(R8EvidenceStore controller,JournalSnapshot prefix){
        Objects.requireNonNull(prefix);if(prefix.poisoned()||!prefix.complete())throw invalid("Incomplete worker journal cannot enter publication");
        R8StageJournal j=new R8StageJournal(controller,prefix.identity());j.readPublicationPrefix(prefix);return j;
    }
    /** Reacquire the latest stage view from the actual registered immutable
     * snapshot, without trusting controller/worker status text. */
    static StageView retainedView(R8EvidenceStore store,ContentRef ref){
        Map<String,Object> record=store.readJson(ref);R8Schema.ofAsset(SCHEMA).validate("StageRecord",record);
        same(store.identity().wire(),record.get("identity"),"Retained stage run identity");
        Operation op=new Operation(Json.text(record.get("operation_id")),readAttempt(record.get("attempt_id")),R8Product.Stage.valueOf(Json.text(record.get("stage"))));
        List<Diagnostic> diagnostics=Json.array(record.get("diagnostics")).stream().map(R8StageJournal::readDiagnostic).toList();
        return new StageView(op,Status.valueOf(Json.text(record.get("status"))),ref,readRefs(record.get("input_refs")),readRefs(record.get("output_refs")),diagnostics);
    }
    private void readPublicationPrefix(JournalSnapshot prefix){
        Set<ContentRef> stageSet=unique(prefix.stageRefs()),eventSet=unique(prefix.eventRefs()),bindingSet=unique(prefix.bindingRefs());
        if(!java.util.Collections.disjoint(stageSet,eventSet)||!java.util.Collections.disjoint(stageSet,bindingSet)||!java.util.Collections.disjoint(eventSet,bindingSet))throw invalid("Journal record references alias different record kinds");
        Set<ContentRef> knownStages=new HashSet<>(),knownEvents=new HashSet<>(),knownBindings=new HashSet<>();Set<String> externalStarts=new HashSet<>();
        for(ContentRef ref:prefix.artifactRefs()){present(ref);artifacts.add(ref);}
        Map<ContentRef,State> stageOwners=new HashMap<>();
        int nextStageIndex=0,nextBindingIndex=0;long seq=1;
        for(ContentRef eventRef:prefix.eventRefs()){
            Map<String,Object> event=actualRecord(eventRef,"EventRecord");same(identity.wire(),event.get("identity"),"Event run identity");same(Long.toString(seq++),event.get("event_seq"),"Contiguous event sequence");
            EventKind kind=EventKind.valueOf(Json.text(event.get("event_kind")));ContentRef stageRef=ContentRef.read(event.get("stage_ref")),cause=ContentRef.read(event.get("causal_ref"));
            if(kind==EventKind.STAGE_TRANSITION){
                if(nextStageIndex>=prefix.stageRefs().size()||!prefix.stageRefs().get(nextStageIndex++).equals(stageRef)||!knownStages.add(stageRef))throw invalid("Missing or reordered actual stage transition reference");
                Map<String,Object> stage=actualRecord(stageRef,"StageRecord");State owner=readStage(stageRef,stage,stageSet,eventSet,bindingSet,knownStages,knownEvents,knownBindings);
                stageOwners.put(stageRef,owner);stageRefs.add(stageRef);
            }
            State owner=stageOwners.get(stageRef);if(owner==null||!stageRef.equals(owner.latest))throw invalid("Event references a future or superseded stage snapshot");
            same(owner.operation.id(),event.get("operation_id"),"Event producing occurrence");same(owner.operation.stage().name(),event.get("stage"),"Event stage");same(attemptValue(owner.operation),event.get("attempt_id"),"Event attempt");
            if(kind==EventKind.ARTIFACT_OBSERVED){
                if(nextBindingIndex>=prefix.bindingRefs().size()||!prefix.bindingRefs().get(nextBindingIndex++).equals(cause)||!knownBindings.add(cause))throw invalid("Missing or reordered actual artifact binding event");
                Map<String,Object> b=actualRecord(cause,"ArtifactBinding");readBinding(owner,stageRef,b,cause,stageSet,eventSet,bindingSet,knownStages,knownEvents,knownBindings);bindingRefs.add(cause);
            }
            if(kind==EventKind.COMMIT_STARTED||kind==EventKind.COMMIT_OBSERVED)throw invalid("Worker prefix already contains actual commit execution");
            if(kind==EventKind.EFFECT_STARTED){if(!cause.present()||owner.status!=Status.RUNNING||!owner.externalStart||!externalStarts.add(owner.operation.id()))throw invalid("Actual external start event missing or duplicates a stage start");}
            if(kind!=EventKind.STAGE_TRANSITION&&kind!=EventKind.ARTIFACT_OBSERVED){
                if(kind==EventKind.RECONCILIATION){if(!owner.closed)throw invalid("Reconciliation precedes actual terminal state");}
                else if(owner.status!=Status.READY&&owner.status!=Status.RUNNING)throw invalid("Non-transition event outside actual admitted stage");
            }
            checkPrior(cause,stageSet,eventSet,bindingSet,knownStages,knownEvents,knownBindings);knownEvents.add(eventRef);eventRefs.add(eventRef);
        }
        if(nextStageIndex!=prefix.stageRefs().size()||nextBindingIndex!=prefix.bindingRefs().size())throw invalid("Worker prefix has records without contiguous causal events");
        nextEvent=seq;List<StageView> actualViews=new ArrayList<>();int ready=0;
        for(State s:operations.values()){
            actualViews.add(s.persisted);
            if(s.operation.stage()==R8Product.Stage.RESULT_COMMIT&&s.status==Status.READY){publicationOperation=s.operation;ready++;}
            else if(!s.closed)throw invalid("Worker prefix has an unfinished nonpublication occurrence");
            if(s.externalStart&&!externalStarts.contains(s.operation.id()))throw invalid("Actual external stage has no start observation in journal prefix");
            if(s.closed)for(Binding b:s.bindings.values())if(!s.persisted.outputRefs().contains(b.output.content()))throw invalid("Closed occurrence omits actual artifact binding content");
        }
        if(ready!=1||!actualViews.equals(prefix.stages()))throw invalid("Actual saved worker stage views differ or publication READY is absent");
        // Verification does not silently add prior stage/event records to the worker's artifact inventory.
        Set<ContentRef> actualInventory=new HashSet<>(artifacts);actualInventory.removeAll(stageSet);actualInventory.removeAll(eventSet);actualInventory.removeAll(bindingSet);
        if(!Set.copyOf(prefix.artifactRefs()).containsAll(actualInventory))throw invalid("Worker prefix omits actual referenced content from artifact inventory");
        artifacts.clear();artifacts.addAll(prefix.artifactRefs());
        publicationOnly=true;if(!snapshot().complete())throw invalid("Worker prefix does not cover all stage occurrences");
    }
    private static Set<ContentRef> unique(List<ContentRef> refs){Set<ContentRef> result=new HashSet<>();for(ContentRef ref:refs)if(!ref.present()||!result.add(ref))throw invalid("Duplicate or unavailable immutable journal record reference");return result;}
    private Map<String,Object> actualRecord(ContentRef ref,String type){present(ref);Map<String,Object> value=store.readJson(ref);R8Schema.ofAsset(SCHEMA).validate(type,value);return value;}
    private void checkPrior(ContentRef ref,Set<ContentRef> allStages,Set<ContentRef> allEvents,Set<ContentRef> allBindings,Set<ContentRef> stages,Set<ContentRef> events,Set<ContentRef> bindings){
        checked(ref);if(allStages.contains(ref)&&!stages.contains(ref)||allEvents.contains(ref)&&!events.contains(ref)||allBindings.contains(ref)&&!bindings.contains(ref))throw invalid("Journal record points to future content");
    }
    private static List<ContentRef> readRefs(Object value){return Json.array(value).stream().map(ContentRef::read).toList();}
    private static String readAttempt(Object value){Map<String,Object> m=Json.object(value);String state=Json.text(m.get("state"));if(state.equals("KNOWN"))return Json.text(m.get("value"));if(state.equals("NOT_APPLICABLE"))return null;throw invalid("Unknown attempt identity in actual publication prefix");}
    private static Instant readTime(Object value){Map<String,Object> m=Json.object(value);return "KNOWN".equals(m.get("state"))?Instant.parse(Json.text(m.get("value"))):null;}
    private State readStage(ContentRef ref,Map<String,Object> wire,Set<ContentRef> allStages,Set<ContentRef> allEvents,Set<ContentRef> allBindings,Set<ContentRef> stages,Set<ContentRef> events,Set<ContentRef> bindings){
        same(identity.wire(),wire.get("identity"),"Stage run identity");String id=Json.text(wire.get("operation_id"));
        Operation op=new Operation(id,readAttempt(wire.get("attempt_id")),R8Product.Stage.valueOf(Json.text(wire.get("stage"))));Status next=Status.valueOf(Json.text(wire.get("status")));
        List<ContentRef> inputs=readRefs(wire.get("input_refs")),outputs=readRefs(wire.get("output_refs"));
        for(ContentRef content:inputs){if(content.equals(ref))throw invalid("Stage input points to itself");checkPrior(content,allStages,allEvents,allBindings,stages,events,bindings);}
        for(ContentRef content:outputs){if(content.equals(ref))throw invalid("Stage output points to itself");checkPrior(content,allStages,allEvents,allBindings,stages,events,bindings);}
        ContentRef resource=ContentRef.read(wire.get("resource_ledger_ref"));checkPrior(resource,allStages,allEvents,allBindings,stages,events,bindings);
        List<Diagnostic> diagnostics=new ArrayList<>();for(Object value:Json.array(wire.get("diagnostics"))){Diagnostic d=readDiagnostic(value);same(op.stage(),d.stage(),"Stage diagnostic identity");checkPrior(d.cause(),allStages,allEvents,allBindings,stages,events,bindings);diagnostics.add(d);}
        State s=operations.get(id);Instant started=readTime(wire.get("started_at")),completed=readTime(wire.get("completed_observed_at"));
        if(s==null){
            if(next!=Status.NOT_RUN||started!=null||completed!=null||!outputs.isEmpty()||!diagnostics.isEmpty())throw invalid("Actual journal occurrence lacks exact initial NOT_RUN snapshot");
            s=new State(op,inputs,List.of());operations.put(id,s);
        }else{
            same(s.operation,op,"Stage occurrence identity across snapshots");if(s.closed)throw invalid("Prior terminal stage was overwritten");Status old=s.status;
            boolean valid=old==Status.NOT_RUN&&(next==Status.READY||next.terminal()&&next!=Status.PASS||next==Status.NOT_RUN&&diagnostics.stream().anyMatch(d->d.code().equals("NOT_RUN")))
                    ||old==Status.READY&&(next==Status.RUNNING||next.terminal()&&next!=Status.PASS&&next!=Status.NOT_APPLICABLE)
                    ||old==Status.RUNNING&&next.terminal()&&next!=Status.NOT_APPLICABLE;
            if(!valid)throw invalid("Illegal actual stage transition in worker prefix");
            if(!inputs.containsAll(s.inputs)||!outputs.containsAll(s.outputs))throw invalid("Existing actual stage input or output reference disappeared");
            if(old==Status.RUNNING){same(s.started,started,"Stage start observation changed");}
            if(next==Status.RUNNING)s.externalStart=isExternal(op.stage());
            if(old!=Status.RUNNING&&next!=Status.RUNNING&&started!=null)throw invalid("Unstarted actual stage declares start time");
            if(!next.terminal()&&completed!=null)throw invalid("Nonterminal actual stage declares completion");
            if(next==Status.NOT_RUN)s.closed=true;
        }
        if(s.operation.stage()==R8Product.Stage.RESULT_COMMIT&&next!=Status.NOT_RUN&&next!=Status.READY)throw invalid("Publication continuation prefix already started or closed commit");
        s.status=next;s.inputs=List.copyOf(inputs);s.outputs.addAll(outputs);s.resource=resource;s.started=started;s.completed=completed;s.diagnostics=List.copyOf(diagnostics);s.closed|=next.terminal();s.latest=ref;
        if(next!=Status.NOT_RUN&&next!=Status.READY&&next!=Status.RUNNING&&next!=Status.NOT_APPLICABLE&&completed==null)throw invalid("Actual terminal stage completion observation missing");
        s.persisted=new StageView(s.operation,next,ref,inputs,outputs,diagnostics);return s;
    }
    private static Diagnostic readDiagnostic(Object value){Map<String,Object> d=Json.object(value);return new Diagnostic(Json.text(d.get("code")),Json.text(d.get("category")),R8Product.Stage.valueOf(Json.text(d.get("stage"))),Severity.valueOf(Json.text(d.get("severity"))),
            Json.object(d.get("source_span")),Json.object(d.get("semantic_node")),Json.object(d.get("profile")),Json.object(d.get("expected")),Json.object(d.get("actual")),Json.object(d.get("native_code")),Json.text(d.get("message")),ContentRef.read(d.get("causal_ref")),Effects.valueOf(Json.text(d.get("effects_state"))),Json.object(d.get("recovery_condition")));}
    private void readBinding(State owner,ContentRef stage,Map<String,Object> wire,ContentRef ref,Set<ContentRef> allStages,Set<ContentRef> allEvents,Set<ContentRef> allBindings,Set<ContentRef> stages,Set<ContentRef> events,Set<ContentRef> bindings){
        same(identity.wire(),wire.get("identity"),"Artifact binding run identity");same(owner.operation.id(),wire.get("operation_id"),"Artifact producer occurrence");same(attemptValue(owner.operation),wire.get("attempt_id"),"Artifact producer attempt");same(stage,ContentRef.read(wire.get("producer_stage_ref")),"Actual binding prior stage snapshot");
        ArtifactOutput output=new ArtifactOutput(Role.valueOf(Json.text(wire.get("role"))),Json.text(wire.get("slot_id")),ContentRef.read(wire.get("content")),readRefs(wire.get("parent_refs")),readRefs(wire.get("profile_refs")));
        Slot key=new Slot(output.role(),output.slotId());if(!allowedSlot(owner.operation.stage(),key)||owner.bindings.containsKey(key))throw invalid("Duplicate or invalid actual producer slot");
        if(owner.status==Status.READY&&(owner.operation.stage()!=R8Product.Stage.RESULT_COMMIT||!READY_COMMIT.contains(key))||owner.status==Status.NOT_RUN&&!owner.closed)throw invalid("Actual binding lacks a producing occurrence state");
        if(owner.closed&&!owner.outputs.contains(output.content()))throw invalid("Actual closed-stage artifact content absent from its snapshot");
        checkPrior(output.content(),allStages,allEvents,allBindings,stages,events,bindings);
        for(ContentRef p:output.parents()){if(!p.present()||p.equals(output.content()))throw invalid("Invalid actual artifact parent content");checkPrior(p,allStages,allEvents,allBindings,stages,events,bindings);}
        for(ContentRef p:output.profiles()){if(!p.present()||p.equals(output.content()))throw invalid("Invalid actual artifact profile content");checkPrior(p,allStages,allEvents,allBindings,stages,events,bindings);}
        owner.bindings.put(key,new Binding(output,ref));owner.outputs.add(output.content());if(output.content().present())producers.computeIfAbsent(output.content(),k->new HashSet<>()).add(owner.operation);
    }
    synchronized JournalSnapshot snapshot(){
        List<StageView> views=new ArrayList<>();Set<R8Product.Stage> covered=java.util.EnumSet.noneOf(R8Product.Stage.class);boolean complete=!poisoned&&!operations.isEmpty();int readyPublication=0;
        for(State s:operations.values()){
            if(s.persisted==null){complete=false;continue;}
            views.add(s.persisted);covered.add(s.operation.stage());
            if(!s.closed){if(s.status==Status.READY&&s.operation.stage()==R8Product.Stage.RESULT_COMMIT){readyPublication++;}else complete=false;}
        }
        if(readyPublication>1||covered.size()!=R8Product.Stage.values().length)complete=false;
        return new JournalSnapshot(identity,stageRefs,eventRefs,bindingRefs,List.copyOf(artifacts),views,complete,poisoned);
    }
}
