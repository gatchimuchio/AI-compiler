package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8Product.ArtifactKind;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/** Drives one ordinary resolved native build through the guarded executable or shared-image link. */
final class R8NativeLinkCoordinator {
    private R8NativeLinkCoordinator() {}

    /** The actual host admission supplies the launch for the frozen command, never an alternative command. */
    @FunctionalInterface interface LaunchProducer {
        Launch prepare(R8NativeLinkPipeline.Prepared command, R8StageJournal.Operation operation);
    }
    record Launch(R8NativeProcessClient.LaunchAdmission admission,long startDeadline,long terminalDeadline) {
        Launch {
            Objects.requireNonNull(admission);
            require(terminalDeadline-startDeadline>=0,"Native link terminal precedes its start deadline");
        }
    }
    record Inputs(R8Policy.Grant grant,ArtifactKind kind,ContentRef target,Map<String,Object> targetProfile,
                  ContentRef resources,Map<String,Object> resourceIdentity,ContentRef authorization,ContentRef guard,
                  ContentRef buildBasis,List<ContentRef> profiles,
                  List<R8NativeLinkBindings.RuntimeRegistration> startupObjects,
                  R8NativeLinkPreparation.StartupOrder startupOrder,R8NativeLinkPreparation.Sdk sdk,
                  R8NativeLinkPreparation.Loader loader,ContentRef providerProfile,
                  R8HostProviders.ApprovedProgram linker,R8NativeToolQualification.ProbeGrant version,
                  R8NativeToolQualification.ProbeGrant options,Path destination,Path mapDestination,
                  long logicalBase,long maximumBytes,List<R8NativeDependencyClosure.LockedImage> dependencies,
                  LaunchProducer launch,R8NativeLinkPipeline.SigningFactory signing,
                  long startDeadline,long terminalDeadline,String prefix) {
        Inputs {
            for(Object value:List.of(grant,kind,target,targetProfile,resources,resourceIdentity,authorization,guard,
                    buildBasis,startupOrder,sdk,loader,providerProfile,linker,version,options,
                    destination,mapDestination,launch,prefix))Objects.requireNonNull(value);
            targetProfile=Map.copyOf(targetProfile);resourceIdentity=Map.copyOf(resourceIdentity);
            profiles=List.copyOf(profiles);startupObjects=List.copyOf(startupObjects);dependencies=List.copyOf(dependencies);
            require((kind==ArtifactKind.EXE||kind==ArtifactKind.SHARED_LIBRARY)&&!prefix.isBlank()
                    &&maximumBytes>0&&terminalDeadline-startDeadline>=0,"Invalid ordinary native link scope");
        }
    }
    record Result(List<R8NativeObjectPipeline.Written> objects,R8StageJournal.Operation operation,
                  R8StageJournal.Status status,ContentRef stageRecord,R8NativeLinkPipeline.Result linked,
                  R8NativeToolQualification.Qualification qualification) {
        Result { objects=List.copyOf(objects); }
    }
    /** A RUN retains the link result even when execution cannot be admitted. */
    record ExecutableRun(Result link,R8NativeRunCoordinator.Result execution) {}
    record ExecutableRuns(Result link,List<R8NativeRunCoordinator.Result> executions) {
        ExecutableRuns { executions=List.copyOf(executions); }
    }

    private record ConsumerInput(R8StageJournal.Operation operation,ContentRef artifact,String dependencyKind){}

    static ExecutableRun buildAndRunExecutable(R8EvidenceStore store,R8StageJournal journal,R8NativeProcessClient client,
            R8ModuleResolver.ResolvedGraph resolved,List<R8NativeObjectPipeline.BuildUnit> units,Inputs link,
            R8NativeRunCoordinator.Inputs run,R8SymbolJson.Checkpoint check) {
        require(link.kind()==ArtifactKind.EXE&&link.grant()==run.grant()
                &&run.grant().operation()==R8Product.Operation.RUN,
                "An ordinary executable RUN must retain the same link and execution grant");
        var result=buildAndLink(store,journal,client,resolved,units,link,check);
        if(result.status()!=R8StageJournal.Status.PASS)return new ExecutableRun(result,null);
        return new ExecutableRun(result,R8NativeRunCoordinator.runExecutable(store,journal,client,result,run,check));
    }

    static ExecutableRuns buildAndRunExecutable(R8EvidenceStore store,R8StageJournal journal,R8NativeProcessClient client,
            R8ModuleResolver.ResolvedGraph resolved,List<R8NativeObjectPipeline.BuildUnit> units,Inputs link,
            List<R8NativeRunCoordinator.Inputs> runs,R8SymbolJson.Checkpoint check) {
        require(link.kind()==ArtifactKind.EXE&&!runs.isEmpty()&&link.grant().operation()==R8Product.Operation.RUN
                &&runs.stream().allMatch(run->run.grant()==link.grant())
                &&runs.stream().map(R8NativeRunCoordinator.Inputs::operationId).distinct().count()==runs.size(),
                "Executable RUN cases must retain the same grant and separate execution occurrences");
        Result result=buildAndLink(store,journal,client,resolved,units,link,check);
        List<R8NativeRunCoordinator.Result> executions=new ArrayList<>();
        if(result.status()==R8StageJournal.Status.PASS)for(var run:runs){
            check.check();var execution=R8NativeRunCoordinator.runExecutable(store,journal,client,result,run,check);
            executions.add(execution);
            if(execution.status()==R8StageJournal.Status.UNKNOWN)break;
        }
        return new ExecutableRuns(result,executions);
    }

    static ExecutableRuns buildAndRunExecutable(R8EvidenceStore store,R8StageJournal journal,R8NativeProcessClient client,
            R8ModuleResolver.ResolvedGraph resolved,List<R8NativeObjectPipeline.BuildUnit> units,Inputs link,
            R8RequestScope.Matched matched,R8IntentPlanner.Plan plan,R8RequestOracle.Report oracle,R8GuardWorker.Session worker,
            Map<R8EffectBroker.EffectKey,R8EffectBroker.Usage> effects,ContentRef permission,String prefix,R8SymbolJson.Checkpoint check){
        require(matched.grant()==link.grant(),"Actual executable link differs from matched operation grant");
        var runs=R8InstalledNativeRunLaunch.prepare(store,journal,worker,matched,plan,oracle,effects,permission,prefix,check);
        return buildAndRunExecutable(store,journal,client,resolved,units,link,runs,check);
    }

    static ExecutableRun buildAndRunObjectConsumer(R8EvidenceStore store,R8StageJournal journal,R8NativeProcessClient client,
            R8NativeObjectPipeline.Written original,R8ModuleResolver.ResolvedGraph caller,List<R8NativeObjectPipeline.BuildUnit> units,
            Inputs link,R8NativeRunCoordinator.Inputs run,R8SymbolJson.Checkpoint check){
        ContentRef artifact=original.actual().emitted().objectRef();
        require(artifact.equals(journal.requireOutput(original.operation(),R8StageJournal.Role.OBJECT,"ACTUAL_OBJECT_BYTES")),"Actual original object writer output differs");
        Result result=buildConsumer(store,journal,client,caller,units,link,run,new ConsumerInput(original.operation(),artifact,"OBJECT"),check);
        return new ExecutableRun(result,result.status()==R8StageJournal.Status.PASS?R8NativeRunCoordinator.runObject(store,journal,client,result,original,run,check):null);
    }

    static ExecutableRun buildAndRunStaticConsumer(R8EvidenceStore store,R8StageJournal journal,R8NativeProcessClient client,
            R8NativeStaticArchivePipeline.BuildResult original,R8ModuleResolver.ResolvedGraph caller,List<R8NativeObjectPipeline.BuildUnit> units,
            Inputs link,R8NativeRunCoordinator.Inputs run,R8SymbolJson.Checkpoint check){
        require(original.status()==R8StageJournal.Status.PASS&&original.archive()!=null,"Actual requested archive producer failed");ContentRef artifact=original.archive().archive();
        require(artifact.equals(journal.requireOutput(original.operation(),R8StageJournal.Role.LINK_OUTPUT,"ACTUAL_EXE_STATIC_SHARED")),"Actual original archive writer output differs");
        Result result=buildConsumer(store,journal,client,caller,units,link,run,new ConsumerInput(original.operation(),artifact,"STATIC"),check);
        return new ExecutableRun(result,result.status()==R8StageJournal.Status.PASS?R8NativeRunCoordinator.runStaticLibrary(store,journal,client,result,original,run,check):null);
    }

    static ExecutableRun buildAndRunSharedConsumer(R8EvidenceStore store,R8StageJournal journal,R8NativeProcessClient client,
            Result original,R8ModuleResolver.ResolvedGraph caller,List<R8NativeObjectPipeline.BuildUnit> units,
            Inputs link,R8NativeRunCoordinator.Inputs run,R8SymbolJson.Checkpoint check){
        require(original.status()==R8StageJournal.Status.PASS&&original.linked()!=null,"Actual requested shared producer failed");ContentRef artifact=original.linked().artifact();
        require(artifact.equals(journal.requireOutput(original.operation(),R8StageJournal.Role.LINK_OUTPUT,"ACTUAL_EXE_STATIC_SHARED")),"Actual original shared library producer output differs");
        Result result=buildConsumer(store,journal,client,caller,units,link,run,new ConsumerInput(original.operation(),artifact,"SHARED"),check);
        return new ExecutableRun(result,result.status()==R8StageJournal.Status.PASS?R8NativeRunCoordinator.runSharedLibrary(store,journal,client,result,original,run,check):null);
    }

    private static Result buildConsumer(R8EvidenceStore store,R8StageJournal journal,R8NativeProcessClient client,R8ModuleResolver.ResolvedGraph resolved,
            List<R8NativeObjectPipeline.BuildUnit> units,Inputs link,R8NativeRunCoordinator.Inputs run,ConsumerInput original,R8SymbolJson.Checkpoint check){
        require(link.kind()==ArtifactKind.EXE&&link.grant()==run.grant()&&run.grant().operation()==R8Product.Operation.RUN,"Independent consumer must use the same actual RUN authorization");
        validateScope(store,resolved,units,link,check);
        require(journal.view(original.operation()).status()==R8StageJournal.Status.PASS&&units.stream().allMatch(unit->Objects.equals(unit.attempt(),original.operation().attemptId())),"Independent caller source differs from the completed original attempt");
        require(resolved.resolution().dependencies().stream().filter(dep->"NATIVE_ARTIFACT".equals(dep.identityKind())&&original.artifact().equals(dep.artifact())
                &&original.dependencyKind().equals(R8TypedCore.text(dep.declaration().syntax(),"kind"))).count()==1,"Independent caller does not declare the exact original artifact dependency");
        var objects=R8NativeObjectPipeline.buildAll(store,journal,units,check);
        return linkBuilt(store,journal,client,resolved,units,objects,link,original,check);
    }
    private static void require(boolean value,String detail) {
        if(!value)throw new AicException("E_LINK",detail);
    }
    static R8StageJournal.Diagnostic diagnostic(String code,String detail,ContentRef cause,
                                                         R8StageJournal.Effects effects) {
        return R8StageJournal.Diagnostic.simple(R8Product.Stage.LINK,code,"NATIVE_LINK",
                R8StageJournal.Severity.ERROR,detail==null?"Native link unavailable":detail,cause,effects);
    }
    static ContentRef close(R8StageJournal journal,R8StageJournal.Operation operation,
                                     R8StageJournal.Status status,List<R8StageJournal.Diagnostic> diagnostics,
                                     ContentRef resource) {
        var current=journal.view(operation).status();
        if(current==R8StageJournal.Status.RUNNING) {
            if(status==R8StageJournal.Status.UNKNOWN&&diagnostics.stream().noneMatch(d->
                    d.effects()==R8StageJournal.Effects.UNKNOWN||d.effects()==R8StageJournal.Effects.PARTIAL)) {
                var incomplete=new ArrayList<>(diagnostics);
                incomplete.add(diagnostic("E_ENFORCEMENT_UNAVAILABLE","Native link evidence remains incomplete",
                        journal.view(operation).latestStageRef(),R8StageJournal.Effects.PARTIAL));
                diagnostics=incomplete;
            }
            return journal.finishWithBindings(operation,status,List.of(),diagnostics,resource);
        }
        require(current==R8StageJournal.Status.NOT_RUN||current==R8StageJournal.Status.READY,
                "Native link occurrence already terminal");
        return journal.refuse(operation,status,diagnostics,resource);
    }
    /**
     * Select the complete actual object population, qualify the installed linker, freeze and authorize
     * the exact command, then close the same LINK occurrence with its actual result.
     */
    static Result buildAndLink(R8EvidenceStore store,R8StageJournal journal,R8NativeProcessClient client,
                               R8ModuleResolver.ResolvedGraph resolved,List<R8NativeObjectPipeline.BuildUnit> units,
                               Inputs in,R8SymbolJson.Checkpoint check) {
        validateScope(store,resolved,units,in,check);
        var objects=R8NativeObjectPipeline.buildAll(store,journal,units,check);
        return linkBuilt(store,journal,client,resolved,units,objects,in,check);
    }

    private static void validateScope(R8EvidenceStore store,R8ModuleResolver.ResolvedGraph resolved,
                                      List<R8NativeObjectPipeline.BuildUnit> units,Inputs in,R8SymbolJson.Checkpoint check) {
        check.check();store.checkpointGuarded();
        var grant=in.grant();var target=resolved.resolution().root().graph().target();
        require(target==grant.target()&&!units.isEmpty(),"Actual resolved native build target differs from grant");
        store.requireGuardedAdmission(in.guard(),in.authorization(),in.resources());
        R8RequestScope.validateProfile(store,in.targetProfile(),R8RequestScope.ProfileKind.TARGET,in.target(),grant);
        for(var unit:units)require(unit.context().actualPlatform().compilerInstallation().resolved()==resolved,
                "Native build unit belongs to a different resolved graph");
    }

    static Result linkBuilt(R8EvidenceStore store,R8StageJournal journal,R8NativeProcessClient client,
                            R8ModuleResolver.ResolvedGraph resolved,List<R8NativeObjectPipeline.BuildUnit> units,
                            List<R8NativeObjectPipeline.Written> objects,Inputs in,R8SymbolJson.Checkpoint check) {
        return linkBuilt(store,journal,client,resolved,units,objects,in,null,check);
    }

    private static Result linkBuilt(R8EvidenceStore store,R8StageJournal journal,R8NativeProcessClient client,
                            R8ModuleResolver.ResolvedGraph resolved,List<R8NativeObjectPipeline.BuildUnit> units,
                            List<R8NativeObjectPipeline.Written> objects,Inputs in,ConsumerInput original,R8SymbolJson.Checkpoint check) {
        validateScope(store,resolved,units,in,check);
        var grant=in.grant();var budget=grant.profile();var target=resolved.resolution().root().graph().target();
        require(objects.size()==units.size(),"Native link requires the complete written object population");
        String attempt=units.get(0).attempt();
        for(var unit:units) {
            require(attempt.equals(unit.attempt())&&objects.stream().filter(object->
                    object.encoded().lower().context()==unit.context()
                    &&attempt.equals(object.operation().attemptId())
                    &&journal.view(object.operation()).status()==R8StageJournal.Status.PASS).count()==1,
                    "Native link requires one successful object occurrence per build unit in the same attempt");
        }
        ContentRef registry=R8NativeObjectPipeline.registry(store,objects,resolved,budget,in.prefix()+"-registry",check);
        var selected=R8NativeLinkStaging.select(store,journal,resolved,objects,in.startupObjects(),in.logicalBase(),
                in.maximumBytes(),budget,in.prefix()+"-selection",check);
        List<R8NativeDependencyClosure.LockedImage> dependencies=R8NativeDependencyClosure.installedAndResolved(store,target,resolved,in.dependencies(),budget,check);
        List<R8StageJournal.Dependency> predecessors=new ArrayList<>();
        var admittedInputs=new java.util.LinkedHashSet<ContentRef>();
        admittedInputs.addAll(List.of(selected.staging().selection(),registry,in.target(),in.resources(),in.authorization(),in.guard(),in.buildBasis()));
        admittedInputs.addAll(in.profiles());
        for(var object:objects) {
            predecessors.add(journal.dependency(object.operation(),R8StageJournal.DependencyUse.PRIOR_STAGE,
                    ContentRef.notCreated("Actual completed native object in this link attempt")));
            admittedInputs.add(object.actual().emitted().objectRef());
        }
        if(original!=null){
            predecessors.add(journal.dependency(original.operation(),R8StageJournal.DependencyUse.PRIOR_STAGE,original.artifact()));
            admittedInputs.add(original.artifact());
        }
        return linkSelected(store,journal,client,objects,in,target,attempt,registry,selected,dependencies,predecessors,List.copyOf(admittedInputs),check);
    }

    /** Link the actual separately encoded consumer object against the independently retained original artifact. */
    static Result linkIndependent(R8EvidenceStore store,R8StageJournal journal,R8NativeProcessClient client,
            R8ModuleResolver.ResolvedGraph resolved,List<R8NativeObjectPipeline.Written> originalObjects,
            R8NativeConsumerSource.Admitted original,R8NativeConsumerCaller.Built caller,Inputs in,R8SymbolJson.Checkpoint check) {
        check.check();store.checkpointGuarded();var grant=in.grant();var budget=grant.profile();var target=grant.target();
        String attempt=original.operation().attemptId();
        require(in.kind()==ArtifactKind.EXE&&grant.operation()==R8Product.Operation.RUN
                &&resolved.resolution().root().graph().target()==target&&original.original().equals(caller.original())
                &&journal.view(original.operation()).status()==R8StageJournal.Status.PASS&&!originalObjects.isEmpty(),
                "Actual independent original native caller source differs");
        store.requireGuardedAdmission(in.guard(),in.authorization(),in.resources());
        R8RequestScope.validateProfile(store,in.targetProfile(),R8RequestScope.ProfileKind.TARGET,in.target(),grant);
        for(var object:originalObjects)require(attempt.equals(object.operation().attemptId())&&journal.view(object.operation()).status()==R8StageJournal.Status.PASS
                &&object.encoded().lower().context().actualPlatform().compilerInstallation().resolved()==resolved,
                "Independent native consumer original object population differs from completed attempt");
        var base=R8NativeLinkBindings.bind(store,target,resolved,originalObjects.stream().map(R8NativeObjectPipeline.Written::actual).toList(),
                in.startupObjects(),budget,in.prefix()+"-original-bindings",check);
        var consumerUnit=bindConsumerStackProbe(store,base,caller);
        var locks=new java.util.LinkedHashMap<>(base.dependencies());
        require(locks.putIfAbsent(original.dependency().id(),original.dependency())==null,"Duplicate independent native consumer dependency");
        var artifacts=new ArrayList<>(base.nativeArtifacts());artifacts.add(original.artifact());
        if(original.importLibrary()!=null){
            require(original.importDependency()!=null&&original.artifact().role().equals("LOADER_IMAGE")
                    &&locks.putIfAbsent(original.importDependency().id(),original.importDependency())==null,
                    "Actual PE consumer import library lacks its unique derived dependency binding");
            artifacts.add(original.importLibrary());
        }else if(target==R8Product.Target.T_WX||target==R8Product.Target.T_WA){
            require(original.kind()!=ArtifactKind.SHARED_LIBRARY,"Actual PE shared consumer lacks a product-derived import library");
        }
        Map<String,Object> binding=new java.util.LinkedHashMap<>(store.readJson(base.evidence()));
        binding.put("kind","ACTUAL_NATIVE_CONSUMER_LINK_BINDINGS");
        binding.put("actual_original_binding_ref",base.evidence().wire());binding.put("actual_consumer_caller_ref",caller.source().wire());
        binding.put("actual_consumer_source",original.artifact().wire());binding.put("actual_consumer_stack_probe_contract_ref",caller.stackProbeContract().wire());
        if(original.importLibrary()!=null)binding.put("actual_consumer_import_library_id",original.importLibrary().id());
        binding.put("locked_native_artifacts",artifacts.stream().map(R8NativeLinkBindings.LockedArtifact::wire).toList());
        if(caller.stackProbe()!=null){var linkage=consumerUnit.linkage().get(caller.stackProbe().id());require(linkage!=null&&linkage.dependencyId()!=null,"Actual independent consumer stack-probe dependency linkage unavailable");
            binding.put("actual_consumer_stack_probe",Json.obj("symbol_id",caller.stackProbe().id(),"symbol_name",caller.stackProbe().name(),"dependency_id",linkage.dependencyId(),"dependency_ref",caller.stackProbe().dependency().wire(),"signature_ref",caller.stackProbe().signature().wire()));}
        var dependencyRows=new ArrayList<>(Json.array(binding.get("dependency_locks")));
        dependencyRows.add(Json.obj("id",original.dependency().id(),"version",original.dependency().version(),"artifact_ref",original.original().wire(),
                "dependency_lock_ref",original.lock().wire(),"actual_resolution_ref",original.resolution().wire(),"abi_sha256",original.dependency().abiSha256(),
                "verified_object_providers",original.dependency().verifiedObjectProviders()));
        if(original.importLibrary()!=null)dependencyRows.add(Json.obj("id",original.importDependency().id(),"version",original.importDependency().version(),
                "artifact_ref",original.importLibrary().artifact().wire(),"dependency_lock_ref",original.importLibrary().dependencyLock().wire(),
                "actual_resolution_ref",original.importLibrary().resolution().wire(),"abi_sha256",original.importDependency().abiSha256(),
                "verified_object_providers",original.importDependency().verifiedObjectProviders(),"derived_from_loader_id",original.artifact().id()));
        binding.put("dependency_locks",dependencyRows);
        ContentRef bindingRef=store.putBytes(in.prefix()+"-consumer-bindings","application/json",Json.canonicalBytes(binding,budget.cap("per_file_bytes"),Math.toIntExact(budget.cap("parse_depth")),check::check));
        var bound=new R8NativeLinkBindings.Bound(Map.of(consumerUnit.id(),consumerUnit),locks,List.of(),artifacts,bindingRef);
        var plan=new R8StaticLinker.Request(target,List.of(new R8StaticLinker.ObjectInput(consumerUnit)),List.of(),false,in.logicalBase(),in.maximumBytes(),List.of(),locks);
        var selection=R8StaticLinker.resolve(plan,check);
        ContentRef selectionRef=store.putBytes(in.prefix()+"-consumer-selection","application/json",Json.canonicalBytes(selection.wire(),budget.cap("per_file_bytes"),Math.toIntExact(budget.cap("parse_depth")),check::check));
        var staged=R8NativeLinkStaging.retain(store,selection,selectionRef,List.of(caller.staging()),budget,in.prefix()+"-consumer-staged",check);
        var selected=new R8NativeLinkStaging.Selection(bound,staged,List.of());
        ContentRef registry=R8NativeObjectPipeline.registry(store,originalObjects,resolved,budget,in.prefix()+"-registry",check);
        var dependencies=new ArrayList<>(R8NativeDependencyClosure.installedAndResolved(store,target,resolved,in.dependencies(),budget,check));
        if(original.image()!=null){
            var repeated=dependencies.stream().filter(dependency->dependency.loaderName().equals(original.image().loaderName())).toList();
            require(repeated.isEmpty()||repeated.size()==1&&repeated.get(0).equals(original.image()),"Actual shared consumer loader identity conflicts with another acquired image");
            if(repeated.isEmpty())dependencies.add(original.image());
        }
        var predecessors=new ArrayList<R8StageJournal.Dependency>();var admittedInputs=new java.util.LinkedHashSet<ContentRef>();
        admittedInputs.addAll(List.of(selectionRef,registry,in.target(),in.resources(),in.authorization(),in.guard(),in.buildBasis(),bindingRef,
                caller.object(),caller.source(),caller.abiPlan(),caller.machine(),caller.frame(),caller.format(),caller.sourceMap(),caller.stackProbeContract(),
                original.original(),original.record(),original.lock(),original.resolution()));admittedInputs.addAll(in.profiles());
        for(var object:originalObjects){
            if(!object.operation().equals(original.operation()))predecessors.add(journal.dependency(object.operation(),R8StageJournal.DependencyUse.PRIOR_STAGE,
                    ContentRef.notCreated("Actual completed original native object")));
            admittedInputs.add(object.actual().emitted().objectRef());
        }
        predecessors.add(journal.dependency(original.operation(),R8StageJournal.DependencyUse.PRIOR_STAGE,original.original()));
        return linkSelected(store,journal,client,originalObjects,in,target,attempt,registry,selected,List.copyOf(dependencies),predecessors,List.copyOf(admittedInputs),check);
    }

    private static R8StaticLinker.ObjectUnit bindConsumerStackProbe(R8EvidenceStore store,R8NativeLinkBindings.Bound base,R8NativeConsumerCaller.Built caller){
        R8StaticLinker.ObjectUnit unit=caller.unit();R8NativeSectionProducer.SymbolSpec probe=caller.stackProbe();if(probe==null)return unit;
        store.verifyPresent(caller.stackProbeContract());Map<String,Object> contract=store.readJson(caller.stackProbeContract());
        require("AIC.NativeStackProbeBinding/1".equals(contract.get("schema"))&&unit.plan().target().id.equals(contract.get("target_id"))
                &&probe.id().equals(contract.get("symbol_id"))&&probe.signature().wire().equals(contract.get("signature_ref"))
                &&probe.dependency().wire().equals(contract.get("dependency_ref"))&&probe.abiProfile().equals(contract.get("abi_profile"))
                &&"NOT_RUN".equals(contract.get("runtime_invocation")),"Actual consumer stack-probe contract differs from its installed symbol");
        List<R8NativeLinkBindings.LockedArtifact> providers=base.nativeArtifacts().stream()
                .filter(item->item.artifact().equals(probe.dependency())&&Set.of("CRT","RUNTIME_OBJECT","IMPORT_LIBRARY","LOCKED_LIBRARY","ARCHIVE").contains(item.role())).toList();
        require(providers.size()==1,"Actual consumer stack-probe symbol lacks one exact admitted target SDK/runtime library");
        R8NativeLinkBindings.LockedArtifact provider=providers.get(0);R8StaticLinker.DependencyLock dependency=base.dependencies().get(provider.id());
        require(dependency!=null&&dependency.sha256().equals(probe.dependency().sha256())
                &&dependency.abiSha256().equals(probe.abiProfile().get("sha256"))
                &&provider.dependencyLock().present()&&provider.resolution().present(),
                "Actual consumer stack-probe dependency lock, ABI, or acquisition differs from the installed target symbol");
        Map<String,R8StaticLinker.Linkage> linkage=new java.util.LinkedHashMap<>(unit.linkage());
        require(linkage.putIfAbsent(probe.id(),new R8StaticLinker.Linkage(dependency.version(),dependency.abiSha256(),probe.signature().sha256(),true,false,dependency.id()))==null,
                "Actual consumer stack-probe symbol has duplicate ABI linkage");
        return new R8StaticLinker.ObjectUnit(unit.id(),unit.plan(),unit.object(),linkage);
    }

    private static Result linkSelected(R8EvidenceStore store,R8StageJournal journal,R8NativeProcessClient client,
            List<R8NativeObjectPipeline.Written> objects,Inputs in,R8Product.Target target,String attempt,ContentRef registry,
            R8NativeLinkStaging.Selection selected,List<R8NativeDependencyClosure.LockedImage> dependencies,List<R8StageJournal.Dependency> predecessors,
            List<ContentRef> inputs,R8SymbolJson.Checkpoint check){
        var grant=in.grant();var budget=grant.profile();
        var op=journal.open(R8Product.Stage.LINK,attempt,in.prefix()+"-link-stage",inputs,predecessors);
        R8NativeToolQualification.Qualification qualification=null;
        try {
            journal.ready(op,inputs,in.resources());
            var host=R8NativeLinkPreparation.hostInputs(store,grant,in.providerProfile());
            qualification=R8NativeToolQualification.qualify(store,journal,op,client,host,in.linker(),in.target(),
                    in.version(),in.options(),in.prefix()+"-qualification",check);
            if(qualification.state()!=R8NativeToolQualification.State.QUALIFIED) {
                var status=switch(qualification.state()) {
                    case BLOCKED -> R8StageJournal.Status.BLOCKED;
                    case FAILED -> R8StageJournal.Status.FAIL;
                    default -> R8StageJournal.Status.UNKNOWN;
                };
                var effects=status==R8StageJournal.Status.UNKNOWN?R8StageJournal.Effects.UNKNOWN:
                        qualification.observations().isEmpty()?R8StageJournal.Effects.NO_EFFECT:R8StageJournal.Effects.OBSERVED;
                var terminal=close(journal,op,status,List.of(diagnostic(status==R8StageJournal.Status.FAIL?"E_LINK":
                        "E_ENFORCEMENT_UNAVAILABLE",qualification.diagnostic(),qualification.cause(),effects)),in.resources());
                return new Result(objects,op,status,terminal,null,qualification);
            }
            var prepared=R8NativeLinkPipeline.prepare(store,selected,target,in.kind(),qualification.witness(),
                    in.startupOrder(),in.sdk(),in.loader(),registry,in.targetProfile(),in.resourceIdentity(),
                    in.resources(),in.authorization(),in.guard(),in.destination(),in.mapDestination(),budget,
                    in.prefix(),check);
            Launch launch=Objects.requireNonNull(in.launch().prepare(prepared,op));
            var admitted=R8NativeLinkPipeline.admit(store,journal,op,client,prepared,grant,in.target(),in.resources(),
                    launch.admission(),in.prefix());
            long start=Math.min(in.startDeadline(),launch.startDeadline()),end=Math.min(in.terminalDeadline(),launch.terminalDeadline());
            if(start-System.nanoTime()<=0)throw new AicException("E_DEADLINE","Native link start deadline expired");
            var linked=R8NativeLinkPipeline.execute(store,journal,op,client,admitted,dependencies,in.buildBasis(),
                    in.profiles(),budget,in.prefix(),start,end,check,in.signing());
            var terminal=close(journal,op,linked.status(),linked.diagnostics(),in.resources());
            return new Result(objects,op,linked.status(),terminal,linked,qualification);
        } catch(RuntimeException failure) {
            var view=journal.view(op);
            if(view.status()!=R8StageJournal.Status.READY&&view.status()!=R8StageJournal.Status.NOT_RUN
                    &&view.status()!=R8StageJournal.Status.RUNNING)throw failure;
            boolean started=view.status()==R8StageJournal.Status.RUNNING;
            String code=failure instanceof AicException a?a.code():"E_ENFORCEMENT_UNAVAILABLE";
            var status=started?R8StageJournal.Status.UNKNOWN:code.equals("E_DEADLINE")?R8StageJournal.Status.TIMEOUT:
                    R8StageJournal.Status.BLOCKED;
            var effects=started?R8StageJournal.Effects.UNKNOWN:R8StageJournal.Effects.NO_EFFECT;
            var terminal=close(journal,op,status,List.of(diagnostic(code,failure.getMessage(),view.latestStageRef(),effects)),in.resources());
            return new Result(objects,op,status,terminal,null,qualification);
        }
    }
}
