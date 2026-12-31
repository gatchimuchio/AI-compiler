package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8Product.ArtifactKind;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;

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
        List<ContentRef> inputs=List.copyOf(admittedInputs);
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
