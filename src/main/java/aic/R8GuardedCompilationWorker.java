package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8StageJournal.DependencyUse;
import aic.R8StageJournal.Operation;
import aic.R8StageJournal.Role;
import aic.R8StageJournal.Status;
import java.io.IOException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Same-JAR private worker. Direct compile uses the real guarded source, request and
 * semantic stages before producing native build inputs. Public API selection is separate. */
public final class R8GuardedCompilationWorker {
    private static final String PUBLIC_SCHEMA="DP18_PublicContracts.candidate.schema.json";
    private R8GuardedCompilationWorker(){}

    public static int runPrivate(String[] args){
        try{R8GuardWorker.run(args,R8GuardedCompilationWorker::execute);return 0;}
        catch(AicException failure){System.err.println("Guarded worker interrupted: "+failure.code());return 4;}
        catch(Exception failure){System.err.println("Guarded worker did not complete");return 4;}
    }

    record DirectIntent(R8Product.ArtifactKind emittedKind,ContentRef intentPlan,ContentRef requestEnvelope)
            implements R8NativeCompilation.Intent {
        @Override public boolean readyForAuthorization(){return intentPlan.present()&&requestEnvelope.present();}
    }

    record Prepared(R8EvidenceStore store,R8StageJournal journal,R8Policy.Grant grant,R8Budget budget,
                    ContentRef request,ContentRef guard,ContentRef authorization,ContentRef resources,
                    ContentRef target,List<ContentRef> profiles,Map<String,Object> optimization,
                    DirectIntent intent,R8SemanticDomains.Validation validation){
        Prepared{profiles=List.copyOf(profiles);optimization=Map.copyOf(optimization);}
    }

    private static void require(boolean condition,String code,String message){if(!condition)throw new AicException(code,message);}
    private static ContentRef absent(){return ContentRef.notCreated("No preceding cause for direct compile");}
    private static R8GuardChannel.Ref providerSource(Map<String,Object> provider,String id){
        List<R8GuardChannel.Ref> matches=Json.array(provider.get("source_evidence_refs")).stream().map(R8GuardChannel.Ref::read).filter(r->r.artifactId().equals(id)).toList();
        require(matches.size()==1,"E_ENFORCEMENT_UNAVAILABLE","Actual installed source unavailable: "+id);return matches.get(0);
    }
    private static ContentRef register(R8EvidenceStore store,R8GuardChannel.Ref actual,boolean metadata){
        for(ContentRef prior:store.references())if(prior.artifactId().equals(actual.artifactId())){
            require(store.guardRef(prior).equals(actual),"E_ARTIFACT_CONFLICT","Repeated actual input identity differs");return prior;
        }
        return store.registerGuarded(actual,metadata,null);
    }
    private static ContentRef input(Map<String,ContentRef> inputs,String id){
        ContentRef actual=inputs.get(id);require(actual!=null,"E_INPUT","Exact guarded input unavailable: "+id);return actual;
    }
    private static ContentRef declaredInput(Map<String,ContentRef> inputs,Object value){
        ContentRef declared=ContentRef.read(value);ContentRef actual=input(inputs,declared.artifactId());
        require(actual.sizeBytes()==declared.sizeBytes()&&actual.sha256().equals(declared.sha256()),"E_ARTIFACT_CONFLICT","Guarded import does not match declared input identity");return actual;
    }
    private static ContentRef adoptedProfile(R8EvidenceStore store,Map<String,Object> declared,R8RequestScope.ProfileKind kind,
                                             R8Policy.Grant grant,String id,byte[] bytes){
        require(Archive.sha256(bytes).equals(declared.get("sha256")),"E_PROFILE_UNKNOWN","Requested frozen profile digest differs");
        ContentRef ref=store.putBytes(id,"application/json",bytes);R8RequestScope.validateProfile(store,declared,kind,ref,grant);return ref;
    }
    private static R8StageJournal.Dependency prior(R8StageJournal journal,Operation operation){
        return journal.dependency(operation,DependencyUse.PRIOR_STAGE,absent());
    }
    private static Operation open(R8StageJournal journal,R8Product.Stage stage,String attempt,String id,List<ContentRef> inputs,
                                  List<R8StageJournal.Dependency> predecessors,ContentRef resource){
        Operation operation=journal.open(stage,attempt,id,inputs,predecessors);journal.ready(operation,inputs,resource);journal.startLocal(operation,resource);return operation;
    }

    /** Produce the real /2 source reference only after the guarded import receipt is confirmed. */
    private static ContentRef compileRequest(R8EvidenceStore store,Map<String,ContentRef> inputs,ContentRef authorization,R8Budget budget){
        ContentRef supplied=inputs.get("compile-request"),draft=inputs.get("compile-request-draft");
        require(supplied==null||draft==null,"E_ARTIFACT_CONFLICT","Conflicting direct compile requests");
        if(supplied!=null)return supplied;
        require(draft!=null,"E_INPUT","Exact guarded compile request or CLI acquisition draft unavailable");
        Map<String,Object> value=store.readJson(draft);
        require(value.keySet().equals(Set.of("schema","source_id","source_kind","format_profile","semantic_profile","target_profile",
                "emit_kind","optimization_profile","output_path","resource_profile","import_lock_id","link_options_id"))
                &&"AIC.InternalDirectCompileDraft/1".equals(value.get("schema"))
                &&Set.of("symbol","bundle").contains(value.get("source_kind")),"E_SCHEMA","Invalid guarded direct compile acquisition draft");
        ContentRef source=input(inputs,Json.text(value.get("source_id")));
        Object lock=value.get("import_lock_id"),link=value.get("link_options_id");
        Map<String,Object> dependencies=Json.obj("module_refs",List.of(),
                "import_lock_ref",lock==null?R8EvidenceStore.na("No explicitly selected import lock"):R8EvidenceStore.known(input(inputs,Json.text(lock)).wire()),
                "link_options_ref",link==null?R8EvidenceStore.na("No explicitly selected link options"):R8EvidenceStore.known(input(inputs,Json.text(link)).wire()));
        Map<String,Object> actual=Json.obj("schema","AIC.CompileRequest/2","source_ref",source.wire(),"format_profile",value.get("format_profile"),
                "semantic_profile",value.get("semantic_profile"),"target_profile",value.get("target_profile"),"emit_kind",value.get("emit_kind"),
                "optimization_profile",value.get("optimization_profile"),"dependencies",dependencies,"output_path",value.get("output_path"),
                "resource_profile",value.get("resource_profile"),"authorization",authorization.wire());
        R8Schema.ofAsset(PUBLIC_SCHEMA).validate("CompileRequest",actual);
        ContentRef request=store.putBytes("compile-request","application/json",Json.canonicalBytes(actual,budget.profile().cap("per_file_bytes")));
        inputs.put("compile-request",request);return request;
    }

    /** Consume independently admitted request and source bytes; candidate data cannot mint an authority. */
    static Prepared prepare(R8EvidenceStore store,R8StageJournal journal,R8Policy.Grant grant,R8Budget budget,
                            Map<String,ContentRef> inputs,ContentRef guard,ContentRef authorization,ContentRef resources,
                            ContentRef target,ContentRef admission,String attempt,R8SemanticDomains.Authorities authorities){
        require(grant.operation()==R8Product.Operation.COMPILE,"E_PERMISSION","Direct compile requires exact compile authorization");
        grant.require(R8Policy.Action.READ_INPUT);grant.require(R8Policy.Action.WRITE_STAGING);
        store.requireGuardedAdmission(guard,authorization,resources);
        ContentRef request=compileRequest(store,inputs,authorization,budget);
        Operation check=open(journal,R8Product.Stage.REQUEST_CHECK,null,attempt+"-request",List.of(request,authorization,resources,target),List.of(),admission);
        Map<String,Object> body=store.readJson(request);
        R8Schema.ofAsset(PUBLIC_SCHEMA).validate("CompileRequest",body);
        ContentRef source=declaredInput(inputs,body.get("source_ref"));ContentRef declaredAuthorization=ContentRef.read(body.get("authorization"));
        require(authorization.sha256().equals(declaredAuthorization.sha256())&&authorization.sizeBytes()==declaredAuthorization.sizeBytes(),"E_PERMISSION","Compile request uses a different authorization");
        R8RequestScope.validateProfile(store,Json.object(body.get("target_profile")),R8RequestScope.ProfileKind.TARGET,target,grant);
        R8RequestScope.validateProfile(store,Json.object(body.get("resource_profile")),R8RequestScope.ProfileKind.RESOURCE,resources,grant);
        R8Product.ArtifactKind kind=R8Product.ArtifactKind.from(Json.text(body.get("emit_kind")));
        if(kind!=R8Product.ArtifactKind.OBJECT)grant.require(R8Policy.Action.LINK);
        require(grant.permittedActions().stream().noneMatch(a->Set.of(R8Policy.Action.MODEL_INTAKE,R8Policy.Action.MODEL_GENERATE,R8Policy.Action.MODEL_EDIT,R8Policy.Action.MODEL_REPAIR,R8Policy.Action.EXECUTE,R8Policy.Action.VERIFY).contains(a)),"E_PERMISSION","Direct compile grant contains an unrelated model or execution action");
        Map<String,Object> dependencies=Json.object(body.get("dependencies"));
        List<Object> modules=Json.array(dependencies.get("module_refs"));
        for(Object module:modules)declaredInput(inputs,module);
        boolean dependencyScope=!modules.isEmpty();
        for(String name:List.of("import_lock_ref","link_options_ref")){
            Map<String,Object> optional=Json.object(dependencies.get(name));
            if("KNOWN".equals(optional.get("state"))){declaredInput(inputs,optional.get("value"));dependencyScope=true;}
            else if("UNKNOWN".equals(optional.get("state")))dependencyScope=true;
        }
        ContentRef draft=inputs.get("compile-request-draft");
        if(draft!=null&&"bundle".equals(store.readJson(draft).get("source_kind")))dependencyScope=true;
        require(!dependencyScope,"E_ENFORCEMENT_UNAVAILABLE","Actual bundle, dependency or link-option registration producer unavailable");
        Map<String,Object> format=Json.object(body.get("format_profile")),semantic=Json.object(body.get("semantic_profile"));
        ContentRef formatRef=adoptedProfile(store,format,R8RequestScope.ProfileKind.FORMAT,grant,"direct-format",R8Product.current().exactRowAsset("DP24_FinalFormatRegistry.jsonl","id",Json.text(format.get("id"))));
        ContentRef semanticRef=adoptedProfile(store,semantic,R8RequestScope.ProfileKind.SEMANTIC,grant,"direct-semantic",R8Product.current().asset("DP05_FinalSemanticProfile.json"));
        Map<String,Object> optimizationId=Json.object(body.get("optimization_profile"));
        List<ContentRef> optimizationCandidates=inputs.values().stream().filter(r->r.sha256().equals(optimizationId.get("sha256"))).distinct().toList();
        require(optimizationCandidates.size()==1,"E_PROFILE_UNKNOWN","Exact optimization configuration missing or ambiguous");
        ContentRef optimizationRef=optimizationCandidates.get(0);Map<String,Object> optimization=store.readJson(optimizationRef);
        require("DP12-OPTIMIZATION".equals(optimizationId.get("id"))&&"1".equals(optimizationId.get("version")),"E_PROFILE_UNKNOWN","Optimization configuration identity differs");
        R8Schema.ofAsset(R8LegalIR.SCHEMA).validate("OptimizationProfile",optimization);
        Map<String,Object> selection=Json.object(optimization.get("selection"));
        List<ContentRef> profiles=List.of(formatRef,semanticRef,target,resources,optimizationRef);
        journal.declareAttempt(attempt,R8StageJournal.AttemptKind.DIRECT,source,null,absent());
        journal.bind(check,Role.RAW_REQUEST,"STORED_ORIGINAL",source,List.of(request),profiles);
        journal.finishWithBindings(check,Status.PASS,List.of(),List.of(),admission);
        Operation auth=open(journal,R8Product.Stage.AUTHORIZATION,attempt,attempt+"-authorization",List.of(request,authorization,guard,admission),List.of(journal.dependency(check,DependencyUse.RUN_LEVEL,absent())),admission);
        ContentRef plan=store.putBytes("direct-compile-intent","application/json",Json.canonicalBytes(Json.obj("kind","AUTHORIZED_DIRECT_COMPILE_INTENT","identity",store.identity().wire(),"attempt_id",attempt,"compile_request_ref",request.wire(),"source_ref",source.wire(),"emitted_kind",kind.name(),"target_profile_ref",target.wire(),"authorization_ref",authorization.wire(),"guard_ref",guard.wire()),budget.profile().cap("per_file_bytes")));
        journal.bind(auth,Role.AUTHORIZATION,"ACCEPTED_GRANT",authorization,List.of(request,guard,plan),profiles);
        journal.bind(auth,Role.RESOURCE_LEDGER,"ADMISSION_SNAPSHOT",admission,List.of(authorization,guard),profiles);
        journal.finishWithBindings(auth,Status.PASS,List.of(),List.of(),admission);
        Operation parse=open(journal,R8Product.Stage.PARSE_VALIDATE,attempt,attempt+"-parse",List.of(source,formatRef,semanticRef,plan),List.of(prior(journal,auth)),admission);
        R8FormatCodec codec=new R8FormatCodec(store,journal,grant,guard,authorization,resources);
        var selected=codec.resolve(formatRef,semanticRef,R8FormatCodec.InputRole.NORMAL_SYMBOL_INPUT);
        var structural=codec.decode(parse,source,selected,attempt+"-symbol");
        R8SemanticDomains.Validation validated=R8SemanticDomains.validate(store,journal,codec,parse,structural,grant,target,admission,budget,authorities,attempt+"-validation");
        journal.finishWithBindings(parse,validated.result().status(),List.of(),validated.result().diagnostics(),admission);
        return new Prepared(store,journal,grant,budget,request,guard,authorization,resources,target,profiles,selection,new DirectIntent(kind,plan,request),validated);
    }

    /** Actual root compiler input consumed by the ordinary native object pipeline once its
     * installed platform and build provenance are available. */
    static R8NativeObjectPipeline.BuildUnit nativeRoot(Prepared prepared,R8NativeCompilation.Platform actual,
            ContentRef buildBasis,ContentRef lowerResource,ContentRef encodeResource,ContentRef writeResource,
            R8NativeObjectPipeline.ObjectProfiles profiles,String objectId,String prefix){
        require(actual.compilerInstallation().intent()==prepared.intent(),"E_ARTIFACT_CONFLICT","Installed native compiler uses a different direct intention");
        return R8NativeObjectPipeline.rootUnit(prepared.store(),prepared.journal(),prepared.validation(),actual,prepared.resources(),prepared.optimization(),
                prepared.profiles(),buildBasis,List.of(),lowerResource,encodeResource,writeResource,profiles,objectId,prefix);
    }

    /** Every inactive stage has either the explicit compile-only scope or a real earlier
     * unsuccessful occurrence as its causal reason. No absent stage is promoted to PASS. */
    private static void closeUnstarted(R8StageJournal journal,R8Policy.Grant grant,ContentRef admission,String code,String detail,Status outcome){
        var views=journal.snapshot().stages();
        var failed=views.stream().filter(v->v.status().terminal()&&v.status()!=Status.PASS&&v.status()!=Status.NOT_APPLICABLE).findFirst().orElse(null);
        if(failed==null&&outcome!=Status.PASS){
            Operation op=journal.open(R8Product.Stage.REQUEST_CHECK,null,"worker-request-refused",List.of(admission),List.of());
            journal.refuse(op,outcome,List.of(R8StageJournal.Diagnostic.simple(op.stage(),code,"GUARDED_WORKER",R8StageJournal.Severity.ERROR,detail,admission,R8StageJournal.Effects.NO_EFFECT)),admission);
            failed=journal.view(op);
        }
        Set<R8Product.Stage> directExcluded=Set.of(R8Product.Stage.MODEL_PREPARE,R8Product.Stage.MODEL_INVOKE,R8Product.Stage.EXTRACT,R8Product.Stage.EDIT_CHECK,R8Product.Stage.EXECUTE,R8Product.Stage.VERIFY);
        for(R8Product.Stage stage:R8Product.Stage.values()){
            if(journal.snapshot().stages().stream().anyMatch(v->v.operation().stage()==stage))continue;
            boolean excluded=grant.operation()==R8Product.Operation.COMPILE&&directExcluded.contains(stage);
            if(excluded){Operation inactive=journal.open(stage,null,"worker-inactive-"+stage.name(),List.of(admission),List.of());journal.skip(inactive,admission,"Direct compile does not request this stage");continue;}
            if(failed==null)throw new AicException("E_ARTIFACT_CONFLICT","Successful direct compile has a missing required occurrence: "+stage);
            if(stage.ordinal()<=failed.operation().stage().ordinal())throw new AicException("E_ARTIFACT_CONFLICT","Missing earlier worker occurrence: "+stage);
            Operation inactive=journal.open(stage,null,"worker-pending-"+stage.name(),List.of(failed.latestStageRef()),
                    List.of(journal.dependency(failed.operation(),DependencyUse.RUN_LEVEL,failed.latestStageRef())));
            journal.leaveNotRun(inactive,failed.latestStageRef(),"Required earlier stage did not succeed");
        }
    }

    /** The worker retains the exact staged success result while still measured.
     * Only the independent supervisor can authorize and execute its publication. */
    private static ContentRef preparePublication(Prepared prepared,ContentRef staged,ContentRef admission){
        R8EvidenceStore store=prepared.store();R8StageJournal journal=prepared.journal();
        store.verifyPresent(staged);
        Map<String,Object> request=store.readJson(prepared.request());
        List<Object> profiles=List.of(request.get("target_profile"),request.get("format_profile"),
                request.get("semantic_profile"),request.get("resource_profile"),request.get("optimization_profile"));
        ContentRef result=store.putJson("staged-compile-result",PUBLIC_SCHEMA,"CommandResponse",Json.obj(
                "schema","AIC.CommandResponse/2","command","compile","status","COMPILED","exit_code",0,
                "scope",Json.obj("requested_mode","COMPILE_ONLY","requested_emit_kind",R8EvidenceStore.known(prepared.intent().emittedKind().wire),
                        "satisfied",true,"failure_class","NONE","source_result_ref",absent().wire(),"verdict_set_ref",absent().wire(),
                        "native_exit",Json.obj("kind","NOT_APPLICABLE","reason","Compile never executes the target","observation_ref",absent().wire()),
                        "unresolved_conditions",List.of()),
                "diagnostics",List.of(),"artifacts",List.of(staged.wire()),"result_ref",absent().wire(),"profile_refs",profiles,"evidence_ref",absent().wire()));
        List<R8StageJournal.Dependency> predecessors=journal.snapshot().stages().stream()
                .map(v->journal.dependency(v.operation(),DependencyUse.TERMINAL_RESULT,v.latestStageRef())).toList();
        ContentRef protocol=store.references().stream().filter(r->"host-guard-protocol".equals(r.artifactId())).findFirst()
                .orElseThrow(()->new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual publication guard protocol unavailable"));
        List<ContentRef> commitProfiles=new ArrayList<>(prepared.profiles());commitProfiles.add(protocol);
        List<ContentRef> commitInputs=new ArrayList<>(List.of(prepared.request(),staged,result,prepared.authorization(),admission));commitInputs.addAll(commitProfiles);
        Operation commit=journal.open(R8Product.Stage.RESULT_COMMIT,null,"worker-result-commit",commitInputs,predecessors);
        journal.ready(commit,commitInputs,admission);
        journal.bind(commit,Role.RESULT,"STAGED_RUN_RESULT",result,List.of(prepared.request(),staged),commitProfiles);
        journal.bind(commit,Role.AUTHORIZATION,"COMMIT_GRANT",prepared.authorization(),List.of(prepared.request(),prepared.guard()),commitProfiles);
        R8EvidenceManifest.pinSelectedRevision(store,journal,commit,prepared.request(),absent());
        return result;
    }

    private static void refuseNativeStage(R8StageJournal journal,String attempt,ContentRef admission,String code,String detail,Status status){
        var stages=journal.snapshot().stages();
        var remaining=List.of(R8Product.Stage.LOWER,R8Product.Stage.ENCODE,R8Product.Stage.OBJECT_WRITE,R8Product.Stage.LINK,R8Product.Stage.RESULT_COMMIT);
        R8Product.Stage stage=remaining.stream().filter(candidate->stages.stream().noneMatch(v->v.operation().stage()==candidate)).findFirst()
                .orElseThrow(()->new AicException("E_ARTIFACT_CONFLICT","Native failure has no unfinished build occurrence"));
        var previous=stages.stream().filter(v->v.status()==Status.PASS&&v.operation().stage().ordinal()<stage.ordinal())
                .max(java.util.Comparator.comparingInt(v->v.operation().stage().ordinal())).orElseThrow();
        Operation op=journal.open(stage,attempt,attempt+"-refused-"+stage.name(),List.of(previous.latestStageRef()),List.of(prior(journal,previous.operation())));
        journal.refuse(op,status,List.of(R8StageJournal.Diagnostic.simple(stage,code,"NATIVE_BUILD",R8StageJournal.Severity.ERROR,detail,admission,R8StageJournal.Effects.NO_EFFECT)),admission);
    }

    private static void execute(R8GuardWorker.Session worker,List<R8GuardChannel.Ref> imported)throws IOException{
        R8Policy.Grant grant=R8Policy.workerGrant(worker);R8Budget budget=new R8Budget(grant.profile());
        var scope=worker.scope();Map<String,Object> provider=Json.object(Json.parse(worker.readVerified(scope.providerProfile(),budget.profile().cap("per_file_bytes"))));
        var identity=R8EvidenceStore.RunIdentity.read(scope.identity());
        R8EvidenceStore store=R8EvidenceStore.guarded(identity,worker.metadataRoot(),worker,providerSource(provider,"run-origin"),budget.profile(),List.of());
        R8StageJournal journal=new R8StageJournal(store);Map<String,ContentRef> inputs=new LinkedHashMap<>();
        ContentRef guard=register(store,scope.workerBinding(),true),authorization=register(store,scope.authorization(),true),resources=register(store,scope.resourceProfile(),true);
        ContentRef target=register(store,providerSource(provider,"target-profile"),true),admission=register(store,providerSource(provider,"actual-worker-grant"),true);
        register(store,providerSource(provider,"host-guard-protocol"),true);
        for(R8GuardChannel.Ref actual:imported)inputs.put(actual.artifactId(),register(store,actual,false));
        for(Object value:Json.array(worker.launchPlan().get("input_refs"))){R8GuardChannel.Ref actual=R8GuardChannel.Ref.read(value);ContentRef ref=register(store,actual,actual.mediaType().equals("application/json"));inputs.putIfAbsent(actual.artifactId(),ref);}
        String attempt=identity.runId()+"-attempt-1";Status status=Status.BLOCKED;String code="E_ENFORCEMENT_UNAVAILABLE";String detail="Actual installed native compiler platform unavailable";
        ContentRef stagedResult=absent(),stagedOutput=absent(),publicationRequest=absent();List<ContentRef> publicationProfiles=List.of();
        try{
            if(grant.operation()==R8Product.Operation.COMPILE){
                R8SemanticDomains.Authorities authorities=new R8SemanticDomains.Authorities(authorization,null,null,null,null,
                        graph->new R8SemanticDomains.Registrations(List.of(),List.of(),List.of(),List.of(),List.of()));
                Prepared prepared=prepare(store,journal,grant,budget,inputs,guard,authorization,resources,target,admission,attempt,authorities);
                status=prepared.validation().result().status();
                if(status==Status.PASS){
                    try{
                        ContentRef providerProfile=register(store,scope.providerProfile(),true);
                        var material=R8NativeTargetInstallation.material(store,journal,prepared.validation(),prepared.intent(),guard,authorization,resources,providerProfile,target,attempt+"-target");
                        ContentRef basis=R8BuildProvenance.workerBasis(worker,prepared,material,attempt+"-build-identity");
                        var selected=material.bind(R8NativeLoaderRoot.authority());
                        var domains=prepared.validation().admitted(journal);
                        var platform=new R8InstalledNativePlatform(store,selected.installation(),prepared.validation().result().accepted(),domains,resources,attempt+"-installed-native");
                        var profiles=new R8NativeObjectPipeline.ObjectProfiles(selected.objectFormatProfile(),selected.objectFormat(),selected.abiProfile(),selected.abi(),selected.sdk(),absent(),absent(),Map.of());
                        var unit=nativeRoot(prepared,platform,basis,admission,admission,admission,profiles,attempt+"-object",attempt+"-native");
                        R8Product.ArtifactKind kind=prepared.intent().emittedKind();
                        Map<String,Object> resourceBody=store.readJson(resources);
                        Map<String,Object> resourceIdentity=R8ModuleResolver.profileRef(Json.text(resourceBody.get("id")),Json.text(resourceBody.get("version")),resources);
                        ContentRef staged;
                        if(kind==R8Product.ArtifactKind.STATIC_LIBRARY){
                            var archive=R8NativeStaticArchivePipeline.buildAndArchive(store,journal,domains.resolved(),List.of(unit),
                                    new R8NativeStaticArchivePipeline.BuildInputs(grant,target,unit.context().targetProfile(),resources,resourceIdentity,authorization,guard,basis,prepared.profiles(),attempt+"-archive",null,attempt+"-archive-build"),store::checkpointGuarded);
                            if(archive.status()!=Status.PASS){
                                var failed=journal.view(archive.operation());var diagnostic=failed.diagnostics().get(0);
                                throw new AicException(diagnostic.code(),diagnostic.message());
                            }
                            staged=archive.archive().archive();
                        }else{
                            var objects=R8NativeObjectPipeline.buildAll(store,journal,List.of(unit),store::checkpointGuarded);
                            require(objects.size()==1,"E_ARTIFACT_CONFLICT","Direct compile must retain its complete root object population");
                            if(kind==R8Product.ArtifactKind.OBJECT){
                                staged=objects.get(0).actual().emitted().objectRef();
                                Operation inactive=journal.open(R8Product.Stage.LINK,null,attempt+"-link-inactive",List.of(staged),List.of());
                                journal.skip(inactive,admission,"Object emission has no link stage");
                            }else{
                                var installed=R8InstalledNativeLinkInputs.read(store,grant,providerProfile,authorization,kind);
                                var launch=R8InstalledNativeLinkLaunch.prepare(store,worker,grant,target,providerProfile,attempt+"-native-link");
                                // A required separate signer must have its own installed, authorized producer.
                                require(grant.target()!=R8Product.Target.T_MA,
                                        "E_ENFORCEMENT_UNAVAILABLE","Actual separate native signing producer unavailable");
                                var linkInputs=new R8NativeLinkCoordinator.Inputs(grant,kind,target,unit.context().targetProfile(),
                                        resources,resourceIdentity,authorization,guard,basis,prepared.profiles(),installed.startupObjects(),
                                        installed.startupOrder(),installed.sdk(),installed.loader(),providerProfile,launch.linker(),launch.version(),
                                        launch.options(),launch.destination(),launch.mapDestination(),launch.logicalBase(),launch.maximumBytes(),
                                        installed.dependencies(),launch.launch(),null,launch.startDeadline(),launch.terminalDeadline(),attempt+"-native-link");
                                var linked=R8NativeLinkCoordinator.linkBuilt(store,journal,new R8NativeProcessClient(worker,store),
                                        domains.resolved(),List.of(unit),objects,linkInputs,store::checkpointGuarded);
                                if(linked.status()!=Status.PASS){
                                    var failed=journal.view(linked.operation());var diagnostic=failed.diagnostics().get(0);
                                    throw new AicException(diagnostic.code(),diagnostic.message());
                                }
                                require(linked.linked()!=null&&linked.linked().artifact().present(),"E_ARTIFACT_CONFLICT","Successful native link has no final linked artifact");
                                staged=linked.linked().artifact();
                            }
                        }
                        stagedResult=preparePublication(prepared,staged,admission);
                        stagedOutput=staged;publicationRequest=prepared.request();publicationProfiles=prepared.profiles();
                        code="NONE";detail="Native "+kind+" bytes retained for independent authorized publication";status=Status.PASS;
                    }catch(AicException failure){
                        code=failure.code();detail=failure.getMessage();
                        var failed=journal.snapshot().stages().stream().filter(v->v.status().terminal()&&v.status()!=Status.PASS&&v.status()!=Status.NOT_APPLICABLE).findFirst().orElse(null);
                        if(failed!=null)status=failed.status();
                        else{
                            status=code.equals("E_ENFORCEMENT_UNAVAILABLE")?Status.BLOCKED:Status.REJECTED;
                            refuseNativeStage(journal,attempt,admission,code,detail,status);
                        }
                    }
                }
                else if(!prepared.validation().result().diagnostics().isEmpty()){var diagnostic=prepared.validation().result().diagnostics().get(0);code=diagnostic.code();detail=diagnostic.message();}
            }else detail="Actual integrated worker operation unavailable for "+grant.operation();
        }catch(AicException failure){code=failure.code();detail=failure.getMessage();status=code.equals("E_ENFORCEMENT_UNAVAILABLE")?Status.BLOCKED:Status.REJECTED;
            for(var view:journal.snapshot().stages())if(view.status()==Status.READY||view.status()==Status.RUNNING){
                var diagnostic=R8StageJournal.Diagnostic.simple(view.operation().stage(),code,"GUARDED_COMPILE",R8StageJournal.Severity.ERROR,detail,admission,R8StageJournal.Effects.NO_EFFECT);
                if(view.status()==Status.READY)journal.refuse(view.operation(),status,List.of(diagnostic),admission);
                else journal.finishWithBindings(view.operation(),status,List.of(),List.of(diagnostic),admission);
            }
        }
        closeUnstarted(journal,grant,admission,code,detail,status);
        R8StageJournal.JournalSnapshot snapshot=journal.snapshot();
        require(snapshot.complete()&&!snapshot.poisoned(),"E_ENFORCEMENT_UNAVAILABLE","Actual worker stage evidence incomplete");
        List<Map<String,Object>> typed=new ArrayList<>();
        if(status==Status.PASS)for(ContentRef content:store.references()){
            R8EvidenceStore.TypedSchema type=store.typedSchema(content);
            if(type!=null)typed.add(Json.obj("ref",store.guardRef(content).wire(),"asset",type.asset(),"definition",type.def()));
        }
        ContentRef terminal=register(store,worker.produceMetadata("worker-terminal-payload",Json.canonicalBytes(Json.obj("kind","AICompilerGuardedWorkerTerminal","identity",identity.wire(),"operation",grant.operation().name(),"status",status.name(),"code",code,"message",detail,"stage_refs",snapshot.stageRefs().stream().map(ContentRef::wire).toList(),"event_refs",snapshot.eventRefs().stream().map(ContentRef::wire).toList(),"binding_refs",snapshot.bindingRefs().stream().map(ContentRef::wire).toList(),"artifact_refs",snapshot.artifactRefs().stream().map(ContentRef::wire).toList(),
                "publication",status==Status.PASS?Json.obj("request_ref",publicationRequest.wire(),"staged_result_ref",stagedResult.wire(),"output_ref",stagedOutput.wire(),"profile_refs",publicationProfiles.stream().map(ContentRef::wire).toList(),"typed_refs",typed):null),budget.profile().cap("per_file_bytes"))),true);
        worker.done(store.guardRef(terminal),null,snapshot.stages().stream().map(view->store.guardRef(view.latestStageRef())).toList());
    }
}
