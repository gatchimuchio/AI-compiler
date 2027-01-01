package aic;

import aic.R8GuardChannel.Ref;
import java.io.IOException;
import java.time.Instant;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Product-owned admission of the actual compiler worker and its common resource controllers. */
final class R8InstalledGuardRuntime implements R8GuardAssembly.RuntimeIntegrations {
    private R8Policy.Grant grant;
    private R8Budget budget;
    private R8ProtectedActorAuthority actors;
    private R8GuardWorkerOutputBudget streams;
    private Ref resource,authorization,workerJar,privateRoot,ownerApproval;
    private Map<String,Object> resourceDocument;
    private R8SymbolCodec.Limits graphLimits;
    private boolean stopped;
    private R8LinuxModelActor modelActor;
    private Map<String,Object> modelReadback;
    private R8NativeManagedAuthority.AdmissionProducer nativeAdmission;
    private Map<String,Object> nativeReadback;
    private final R8LinuxLinkMeter linuxLinkMeter=new R8LinuxLinkMeter();

    static R8GuardAssembly.RequiredControlScope scope(R8Policy.Grant grant){
        var actions=grant.permittedActions();
        var stages=EnumSet.of(R8Product.Stage.REQUEST_CHECK,R8Product.Stage.AUTHORIZATION);
        if(grant.operation()==R8Product.Operation.COMPILE||grant.operation()==R8Product.Operation.RUN){
            stages.addAll(Set.of(R8Product.Stage.PARSE_VALIDATE,R8Product.Stage.LOWER,R8Product.Stage.ENCODE,R8Product.Stage.OBJECT_WRITE));
            // A direct editor may use this stage as well. The exact granted profile must admit it.
            if(List.of("per_stage_wall","per_stage_cpu","per_stage_memory").stream().allMatch(group->grant.profile().stageLimits(group).containsKey("EDIT_CHECK")))
                stages.add(R8Product.Stage.EDIT_CHECK);
        }
        if(actions.stream().anyMatch(a->Set.of(R8Policy.Action.MODEL_INTAKE,R8Policy.Action.MODEL_GENERATE,R8Policy.Action.MODEL_EDIT,R8Policy.Action.MODEL_REPAIR).contains(a)))
            stages.addAll(Set.of(R8Product.Stage.MODEL_PREPARE,R8Product.Stage.MODEL_INVOKE,R8Product.Stage.EXTRACT));
        if(actions.contains(R8Policy.Action.MODEL_EDIT)||actions.contains(R8Policy.Action.MODEL_REPAIR))stages.add(R8Product.Stage.EDIT_CHECK);
        if(actions.contains(R8Policy.Action.LINK)||actions.contains(R8Policy.Action.SIGN))stages.add(R8Product.Stage.LINK);
        if(actions.contains(R8Policy.Action.EXECUTE)||actions.contains(R8Policy.Action.VERIFY))stages.add(R8Product.Stage.EXECUTE);
        if(actions.contains(R8Policy.Action.VERIFY))stages.add(R8Product.Stage.VERIFY);
        if(actions.contains(R8Policy.Action.COMMIT_ARTIFACT))stages.add(R8Product.Stage.RESULT_COMMIT);
        return new R8GuardAssembly.RequiredControlScope(R8ControlInventory.requiredFields(stages),stages);
    }
    @Override public R8HostProviders.RuntimeAdapters hostAdapters(){
        // The concrete Linux controller checks the exact operation and physical trace authority before it admits a linker.
        return new R8HostProviders.RuntimeAdapters(null,"Linux".equals(System.getProperty("os.name"))?linuxLinkMeter:null);
    }
    @Override public R8GuardAssembly.RequiredControlScope requiredScope(R8GuardLauncher.VerifiedBootstrap verified,R8Policy.Grant grant){return scope(grant);}
    @Override public String attemptId(R8GuardLauncher.VerifiedBootstrap verified){return verified.bootstrap().request().runId()+"-attempt-1";}
    @Override public void attachActorAuthority(R8ProtectedActorAuthority actual){
        if(actors!=null)throw blocked("Common actor admission already bound");actors=java.util.Objects.requireNonNull(actual);
    }
    @Override public void installAuthorities(R8GuardLauncher.VerifiedBootstrap verified,R8Policy.Grant actual,R8HostProviders.Bound host,
                                             R8PrivateStage stage,R8Budget actualBudget,R8LocalApprovalLedger ledger,byte[] authorization,
                                             java.util.function.Supplier<R8GuardSupervisor> supervisor)throws IOException{
        var fields=scope(actual).fields();
        if(fields.contains("native_steps")){
            switch(actual.host()){
                case LINUX->{
                    var authority=R8LinuxInstalledNativeAuthority.install(actual,host,stage,actors,supervisor);
                    nativeAdmission=R8NativeManagedAuthority.linux(supervisor,host,authority);nativeReadback=Map.copyOf(authority.readback());
                }
                case WINDOWS->{
                    var authority=R8WindowsInstalledNativeAuthority.install(actual,host,actors,supervisor);
                    nativeAdmission=R8NativeManagedAuthority.windows(supervisor,host,authority);nativeReadback=Map.copyOf(authority.readback());
                }
                case MACOS->throw blocked("Actual Darwin pre-payload loader/startup and terminal authority unavailable");
            }
        }
        if(fields.contains("model_logical_attempts")){
            if(actual.host()!=R8Product.Host.LINUX)throw blocked("Actual measured model egress controller unavailable on the selected host");
            modelActor=R8LinuxModelActor.install(verified,actual,host,stage,actualBudget,ledger,authorization,supervisor);
            modelReadback=Map.copyOf(modelActor.readback());
        }
    }
    @Override public R8NativeManagedAuthority.AdmissionProducer nativeManagedAdmission(R8GuardLauncher.VerifiedBootstrap verified,R8Policy.Grant actual,
            R8HostProviders.Bound host,R8PrivateStage stage,java.util.function.Supplier<R8GuardSupervisor> supervisor){
        if(actual!=grant)throw blocked("Actual installed native runtime authority differs");
        return nativeAdmission;
    }
    @Override public R8InstalledModelAuthority.MeasuredActor modelMeasuredActor(R8GuardLauncher.VerifiedBootstrap verified,R8Policy.Grant actual,
            R8HostProviders.Bound host,R8PrivateStage stage,java.util.function.Supplier<R8GuardSupervisor> supervisor){
        if(actual!=grant)throw blocked("Actual model actor authority differs");
        return modelActor;
    }
    @Override public void closeRuntime(){if(modelActor!=null)modelActor.close();}
    @Override public void configure(R8Policy.Grant actual,R8Budget actualBudget,R8ExecutionGuard.Spec spec,
                                    Ref authorization,Ref resource,Ref workerJar,Ref privateRoot,Ref ownerApproval,
                                    Map<String,Object> resourceDocument){
        if(grant!=null||actualBudget.profile()!=actual.profile()||!actual.authorizationDigest().equals(authorization.sha256())
                ||spec.control().get("grant")!=actual||actors==null||!actors.ledger().snapshot().runId().equals(spec.runId()))
            throw blocked("Actual worker guard authority differs");
        this.grant=actual;this.budget=actualBudget;this.authorization=authorization;this.resource=resource;
        this.workerJar=workerJar;this.privateRoot=privateRoot;this.ownerApproval=ownerApproval;
        this.resourceDocument=Map.copyOf(resourceDocument);
        var required=scope(actual);
        if(required.fields().contains("max_nodes"))graphLimits=R8SymbolCodec.Limits.from(actual.profile());
        streams=new R8GuardWorkerOutputBudget(spec,actual,actualBudget);
    }
    @Override public R8GuardWorkerOutputBudget streamBudget(){return streams;}
    private static AicException blocked(String reason){return new AicException("E_ENFORCEMENT_UNAVAILABLE",reason);}
    private Map<String,Object> readback(R8ControlInventory.Definition d,R8ExecutionGuard.Spec spec){
        String field=d.field();var p=budget.profile();
        return switch(field){
            case "id","version","approval_ref" -> Json.obj("controller","R8Policy.authorize","actual_resource_value",resourceDocument.get(field));
            case "allowed_ops" -> Json.obj("controller","R8Policy.Grant.require","actual_actions",grant.permittedActions().stream().map(Enum::name).sorted().toList());
            case "filesystem_roots" -> {
                var roots=grant.coveringRootIdentities(R8Policy.RootAccess.CREATE_PRIVATE,spec.approvedRoot(),true);
                yield Json.obj("controller","R8Policy.Grant.requireRoot","actual_worker_root",spec.approvedRoot().toString(),"actual_root_identities",roots.stream().sorted().toList());
            }
            case "authorization_expiry" -> {
                if(!Instant.now().isBefore(grant.expiry()))throw blocked("Actual guard authorization expired");
                yield Json.obj("controller","R8Policy.Grant.require","actual_expiry",grant.expiry().toString());
            }
            case "process_tree_limit","child_count" -> {
                var a=actors.ledger().snapshot();
                if(a.unresolved()||a.admissionsClosed()||a.knownLimitViolation())throw blocked("Actual actor admission ledger unavailable");
                yield Json.obj("controller","R8ActorLedger","process_limit",a.processLimit(),"child_limit",a.childLimit(),
                        "process_spent",a.processSpent(),"child_spent",a.childSpent(),"process_held",a.processHeld(),"child_held",a.childHeld(),
                        "actual_history",a.retainedHistory().stream().map(Ref::wire).toList());
            }
            case "compile_wall_time" -> {
                if(spec.wallMs()>d.limit())throw blocked("Actual compiler wall control exceeds admitted limit");
                yield Json.obj("controller","R8ExecutionGuard/R8Budget","actual_worker_wall_ms",spec.wallMs(),"actual_remaining_run_wall_ms",budget.remainingRunWallMs());
            }
            case "per_stage_wall" -> {
                var stage=R8Product.Stage.valueOf(d.scope().substring("STAGE:".length()));
                yield Json.obj("controller","R8Budget.startStage/finishStage","actual_stage",stage.name(),"actual_stage_wall_ms",p.stageCap(field,stage),"actual_allowance",budget.allowance(stage).wallMs());
            }
            case "aggregate_stage_budgets" -> Json.obj("controller","R8Budget","actual_limits",p.aggregateLimits(),"actual_snapshot",budget.snapshot());
            case "commit_start_deadline" -> {
                budget.requireCommitStart();yield Json.obj("controller","R8Budget.requireCommitStart","actual_snapshot",budget.snapshot());
            }
            case "stream_seekability_and_byte_cap" -> Json.obj("controller","R8GuardWorker.importPending/R8GuardSupervisor.import","actual_stream_cap",p.streamCap(),"actual_seekability",p.streamSeekability());
            case "per_file_bytes","artifact_bytes" -> Json.obj("controller","R8PrivateStage.reserve/R8GuardWorker.importPending","actual_limit",p.cap(field),"actual_snapshot",budget.snapshot());
            case "aggregate_input_bytes","total_artifact_bytes","filesystem_write_bytes","total_file_count","io_bytes" -> Json.obj("controller","R8Budget.reserve/R8PrivateStage/R8GuardSupervisor","actual_limit",p.cap(field),"actual_remaining",budget.remaining(field),"actual_output_reservation",streams.reservationReadback());
            case "per_path_file_count" -> Json.obj("controller","R8Budget.reserveFileEntries/R8PrivateStage","actual_limit",p.cap(field),"actual_output_reservation",streams.reservationReadback(),"actual_snapshot",budget.snapshot());
            case "stdout_bytes","stderr_bytes" -> streams.reservationReadback();
            case "model_logical_attempts","model_physical_requests","model_input_tokens","model_output_tokens",
                    "network_in_bytes","network_out_bytes","network_request_count" -> {
                if(modelReadback==null)throw blocked("Actual measured model actor unavailable");
                yield Json.obj("controller","R8ModelBrokerProvider/R8EffectBroker/R8Budget","actual_actor",modelReadback,
                        "actual_limit",p.cap(field),"actual_remaining",budget.remaining(field));
            }
            case "model_cost" -> {
                if(modelReadback==null)throw blocked("Actual measured model actor unavailable");
                yield Json.obj("controller","R8ModelBrokerProvider/R8Budget","actual_actor",modelReadback,
                        "actual_cost_limit",p.modelCost().toPlainString(),"actual_remaining_cost",budget.remainingModelCost().toPlainString());
            }
            case "model_wall_time" -> {
                if(modelReadback==null)throw blocked("Actual measured model actor unavailable");
                yield Json.obj("controller","R8ModelBrokerProvider/R8Budget","actual_actor",modelReadback,
                        "actual_limit",p.cap(field),"actual_stage_allowance_ms",budget.allowance(R8Product.Stage.MODEL_INVOKE).wallMs());
            }
            case "native_wall_time","native_heap","native_stack_depth","native_steps","native_threads" -> {
                if(nativeReadback==null)throw blocked("Actual installed protected native runtime controller unavailable");
                Object cap=Json.object(nativeReadback.get("actual_control_limits")).get(field);
                if(R8Budget.unsigned(cap)!=p.cap(field))throw blocked("Actual installed native controller limit differs");
                yield Json.obj("controller","R8NativeManagedAuthority/R8ProtectedNativeManagedPlan","actual_installation",nativeReadback,
                        "actual_limit",Long.toString(p.cap(field)),"actual_scope","PRE_ADMISSION_INSTALLATION; exact lease, machine code and protected mapping proof required before native release");
            }
            case "parse_depth","record_count","max_identifiers","max_modules","max_functions","max_blocks","max_nodes","max_constants","max_types" -> {
                if(graphLimits==null)throw blocked("Actual symbol codec limits unavailable");
                yield Json.obj("controller","R8SymbolCodec.Limits/R8SymbolJson","per_file_bytes",graphLimits.perFileBytes(),"parse_depth",graphLimits.parseDepth(),
                        "record_count",graphLimits.records(),"max_identifiers",graphLimits.identifiers(),"max_modules",graphLimits.modules(),"max_functions",graphLimits.functions(),
                        "max_blocks",graphLimits.blocks(),"max_nodes",graphLimits.nodes(),"max_constants",graphLimits.constants(),"max_types",graphLimits.types());
            }
            default -> throw blocked("Actual worker control producer not supplied: "+d.field()+"/"+d.scope());
        };
    }
    @Override public R8GuardEvidence.ActualControl control(R8ControlInventory.Definition definition,R8ExecutionGuard.Spec spec,R8Policy.Grant actual,R8GuardEvidence.Retainer retain){
        if(stopped||actual!=grant||spec.control().get("grant")!=grant)throw blocked("Actual logical guard producer is unbound");
        Map<String,Object> readback=readback(definition,spec);
        Ref configuration=retain.retain("actual-compiler-logical-control",Json.obj("kind","ACTUAL_COMPILER_LOGICAL_CONTROL_CONFIGURATION",
                "run_id",spec.runId(),"operation_id",spec.operationId(),"control_id",definition.id(),"metric",definition.metric(),"scope",definition.scope(),
                "limit",Long.toString(definition.limit()),"unit",definition.unit(),"actual_consumer_readback",readback,
                "authorization_ref",authorization.wire(),"resource_profile_ref",resource.wire(),"worker_jar_ref",workerJar.wire(),"private_root_ref",privateRoot.wire()));
        return new R8GuardEvidence.ActualControl(spec.runId()+"/"+definition.id(),configuration,privateRoot,null,workerJar,
                List.of(configuration,authorization,resource,workerJar,ownerApproval,privateRoot),
                "Verified same-JAR admission and reservation configuration; consumption and terminal effects require later independent evidence.");
    }
    @Override public Map<String,Object> meterMap(){return R8GuardChannel.na("Compiler worker scope; exact native charge map retained and verified at each selected native operation");}
    @Override public Map<String,Object> runtime(){return R8GuardChannel.na("Compiler worker scope; exact target runtime is bound by the native operation guard");}
    @Override public void stop(String reason){stopped=true;if(actors!=null)actors.ledger().closeAdmissions();if(modelActor!=null)modelActor.stop(reason);}
    @Override public R8EffectBroker.Provider effectProvider(R8Policy.Grant actual,R8Budget actualBudget){
        if(actual!=grant||actualBudget!=budget)throw blocked("Actual common effect ledger differs");
        return new R8EffectBroker.Provider(){
            @Override public R8EffectBroker.ReservationPlan prepare(R8EffectBroker.Plan plan,R8Policy.Grant g,long deadline){throw blocked("Actual requested external effect provider unavailable");}
            @Override public R8EffectBroker.Observation start(R8EffectBroker.Lease lease,R8EffectBroker.ReservationPlan reservation,long deadline){throw blocked("No admitted external effect reservation");}
            @Override public R8EffectBroker.Observation observe(R8EffectBroker.Lease lease,Ref event,R8GuardChannel.Effect expected){throw blocked("No admitted external effect observation");}
            @Override public R8EffectBroker.SettlementObservation finalizeSettlement(R8EffectBroker.Lease lease,Ref settlement){throw blocked("No admitted external effect settlement");}
            @Override public void closeAdmissions(String reason){stop(reason);}
        };
    }
}
