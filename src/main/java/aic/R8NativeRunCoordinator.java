package aic;

import aic.R8EvidenceStore.ContentRef;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;

/** Drives the exact completed executable link into its separately admitted native execution. */
final class R8NativeRunCoordinator {
    private R8NativeRunCoordinator() {}

    record Launch(R8NativeRunnerPreparation.Scope scope,R8NativeProcessClient.LaunchAdmission admission,
                  long startDeadline,long terminalDeadline) {
        Launch {
            Objects.requireNonNull(scope);Objects.requireNonNull(admission);
            require(terminalDeadline-startDeadline>=0,"Native execution terminal precedes its start deadline");
        }
    }
    @FunctionalInterface interface LaunchProducer {
        R8NativeExecutableLaunch.Settings prepare(R8StageJournal.Operation operation,R8NativeLinkCoordinator.Result linked,ContentRef input);
    }
    record Inputs(R8Policy.Grant grant,ContentRef resources,ContentRef input,List<ContentRef> profiles,
                  LaunchProducer launch,long startDeadline,long terminalDeadline,String prefix,String operationId) {
        Inputs {
            for(Object value:List.of(grant,resources,input,launch,prefix,operationId))Objects.requireNonNull(value);
            profiles=List.copyOf(profiles);
            require(!prefix.isBlank()&&!operationId.isBlank()&&terminalDeadline-startDeadline>=0,"Invalid native execution scope");
        }
        Inputs(R8Policy.Grant grant,ContentRef resources,ContentRef input,List<ContentRef> profiles,
               R8NativeExecutableLaunch.Settings launch,long startDeadline,long terminalDeadline,String prefix) {
            this(grant,resources,input,profiles,(operation,linked,selected)->launch,startDeadline,terminalDeadline,prefix,prefix+"-execute-stage");
        }
    }
    record Result(R8StageJournal.Operation operation,R8StageJournal.Status status,ContentRef stageRecord,
                  R8NativeRunPipeline.Result observed) {}

    private static void require(boolean condition,String detail) {
        if(!condition)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",detail);
    }

    static Result runExecutable(R8EvidenceStore store,R8StageJournal journal,R8NativeProcessClient client,
            R8NativeLinkCoordinator.Result linked,Inputs in,R8SymbolJson.Checkpoint check) {
        return runLinked(store,journal,client,linked,null,null,in,check);
    }

    /** Execute an independently linked native caller that consumes the exact selected shared library. */
    static Result runSharedLibrary(R8EvidenceStore store,R8StageJournal journal,R8NativeProcessClient client,
            R8NativeLinkCoordinator.Result caller,R8NativeLinkCoordinator.Result shared,Inputs in,R8SymbolJson.Checkpoint check){
        return runLinked(store,journal,client,caller,Objects.requireNonNull(shared),null,in,check);
    }

    private record Relocatable(R8Product.ArtifactKind kind,ContentRef artifact,ContentRef sourceRecord,
                               R8StageJournal.Operation operation){}

    /** Link consumers execute the caller image while retaining the actual OBJECT result as their original artifact. */
    static Result runObject(R8EvidenceStore store,R8StageJournal journal,R8NativeProcessClient client,
            R8NativeLinkCoordinator.Result caller,R8NativeObjectPipeline.Written original,Inputs in,R8SymbolJson.Checkpoint check){
        require(original!=null,"Actual requested object occurrence unavailable");
        ContentRef object=original.actual().emitted().objectRef(),format=original.actual().emitted().formatRef();
        require(journal.view(original.operation()).status()==R8StageJournal.Status.PASS
                &&object.equals(journal.requireOutput(original.operation(),R8StageJournal.Role.OBJECT,"ACTUAL_OBJECT_BYTES"))
                &&format.equals(journal.requireOutput(original.operation(),R8StageJournal.Role.RELOCATION,"OBJECT_RECORDS")),"Actual requested object writer result differs");
        return runLinked(store,journal,client,caller,null,new Relocatable(R8Product.ArtifactKind.OBJECT,object,format,original.operation()),in,check);
    }

    /** Retain the original archive, its member-preservation record and the independently linked caller. */
    static Result runStaticLibrary(R8EvidenceStore store,R8StageJournal journal,R8NativeProcessClient client,
            R8NativeLinkCoordinator.Result caller,R8NativeStaticArchivePipeline.BuildResult original,Inputs in,R8SymbolJson.Checkpoint check){
        require(original!=null&&original.status()==R8StageJournal.Status.PASS&&original.archive()!=null
                &&journal.view(original.operation()).status()==R8StageJournal.Status.PASS,"Actual requested archive writer result unavailable");
        ContentRef artifact=original.archive().archive(),detail=journal.requireOutput(original.operation(),R8StageJournal.Role.LINK_OUTPUT,"TOOL_STDOUT_STDERR_STATUS");
        require(artifact.equals(journal.requireOutput(original.operation(),R8StageJournal.Role.LINK_OUTPUT,"ACTUAL_EXE_STATIC_SHARED")),"Actual requested original archive differs");
        return runLinked(store,journal,client,caller,null,new Relocatable(R8Product.ArtifactKind.STATIC_LIBRARY,artifact,detail,original.operation()),in,check);
    }

    private static Result runLinked(R8EvidenceStore store,R8StageJournal journal,R8NativeProcessClient client,
            R8NativeLinkCoordinator.Result linked,R8NativeLinkCoordinator.Result shared,Relocatable relocatable,Inputs in,R8SymbolJson.Checkpoint check) {
        check.check();store.checkpointGuarded();
        var grant=in.grant();
        require(grant.operation()==R8Product.Operation.RUN,"An ordinary RUN grant is required for this executable");
        grant.require(R8Policy.Action.EXECUTE);grant.require(R8Policy.Action.WRITE_STAGING);
        require(linked.status()==R8StageJournal.Status.PASS&&linked.linked()!=null
                &&linked.linked().status()==R8StageJournal.Status.PASS
                &&journal.view(linked.operation()).status()==R8StageJournal.Status.PASS,
                "Actual successful native LINK is required before EXECUTE");
        ContentRef image=linked.linked().artifact();
        require(image.present()&&image.equals(journal.requireOutput(linked.operation(),R8StageJournal.Role.LINK_OUTPUT,
                "ACTUAL_EXE_STATIC_SHARED")),"Native execution must use the exact completed linked image");
        var linkRecord=store.readJson(linked.linked().linkRecord());
        var linkPlan=store.readJson(ContentRef.read(linkRecord.get("plan_ref")));
        require("EXE".equals(linkPlan.get("artifact_kind"))
                &&grant.target().id.equals(Json.object(linkPlan.get("target_profile")).get("id")),
                "Native execution requires the exact executable target");
        if(shared!=null){
            require(shared!=linked&&shared.status()==R8StageJournal.Status.PASS&&shared.linked()!=null
                    &&shared.linked().status()==R8StageJournal.Status.PASS&&journal.view(shared.operation()).status()==R8StageJournal.Status.PASS
                    &&Objects.equals(linked.operation().attemptId(),shared.operation().attemptId())
                    &&shared.linked().artifact().equals(journal.requireOutput(shared.operation(),R8StageJournal.Role.LINK_OUTPUT,"ACTUAL_EXE_STATIC_SHARED")),
                    "Shared-library consumer requires a separately completed exact library link in the same attempt");
        }
        if(relocatable!=null)require(shared==null&&!linked.operation().equals(relocatable.operation())
                &&Objects.equals(linked.operation().attemptId(),relocatable.operation().attemptId())
                &&!image.equals(relocatable.artifact()),"Actual relocatable consumer must use a distinct link and the same attempt");
        store.verifyPresent(image);store.verifyPresent(in.input());store.verifyPresent(in.resources());
        for(ContentRef profile:in.profiles())store.verifyPresent(profile);
        var predecessors=new java.util.ArrayList<>(List.of(journal.dependency(linked.operation(),R8StageJournal.DependencyUse.PRIOR_STAGE,
                ContentRef.notCreated("Actual completed native link in this attempt"))));
        var inputs=new LinkedHashSet<ContentRef>(List.of(image,linked.linked().linkRecord(),in.input(),in.resources()));
        if(shared!=null){
            predecessors.add(journal.dependency(shared.operation(),R8StageJournal.DependencyUse.PRIOR_STAGE,ContentRef.notCreated("Actual completed shared link in this attempt")));
            inputs.add(shared.linked().artifact());inputs.add(shared.linked().linkRecord());
        }
        if(relocatable!=null){
            store.verifyPresent(relocatable.artifact());store.verifyPresent(relocatable.sourceRecord());
            predecessors.add(journal.dependency(relocatable.operation(),R8StageJournal.DependencyUse.PRIOR_STAGE,ContentRef.notCreated("Actual requested object or archive produced in this attempt")));
            inputs.add(relocatable.artifact());inputs.add(relocatable.sourceRecord());inputs.add(journal.view(relocatable.operation()).latestStageRef());
        }
        inputs.addAll(in.profiles());
        var operation=journal.open(R8Product.Stage.EXECUTE,linked.operation().attemptId(),in.operationId(),
                List.copyOf(inputs),predecessors);
        try {
            Launch launch=new R8NativeExecutableLaunch(store,grant,in.launch().prepare(operation,linked,in.input()),check).prepare(operation,image,in.input());
            var scope=launch.scope();
            require(in.resources().equals(scope.resourceProfile()),"Native execution resource scope differs");
            inputs.addAll(List.of(scope.target(),scope.providerProfile(),scope.authorization(),scope.guard(),
                    scope.abiWitnessPlan(),scope.inputBinding()));
            List<ContentRef> dependencies=R8NativeRunnerPreparation.executableDependencies(store,linked.linked(),grant.target());
            R8Product.ArtifactKind kind=shared==null?R8Product.ArtifactKind.EXE:R8Product.ArtifactKind.SHARED_LIBRARY;
            ContentRef artifact=shared==null?image:shared.linked().artifact();
            ContentRef consumer=ContentRef.notCreated("Direct executable requires no independent consumer");
            if(shared!=null){
                consumer=R8NativeRunnerPreparation.bindSharedConsumer(store,grant.target(),linked.linked(),shared.linked(),scope.abiWitnessPlan(),
                        in.prefix()+"-shared-consumer",check,grant.profile());
                ContentRef library=shared.linked().artifact();inputs.add(consumer);dependencies=dependencies.stream().filter(ref->!ref.equals(library)).toList();
            }
            if(relocatable!=null){
                kind=relocatable.kind();artifact=relocatable.artifact();
                consumer=R8NativeRunnerPreparation.bindRelocatableConsumer(store,grant.target(),linked.linked(),kind,artifact,
                        journal.view(relocatable.operation()).latestStageRef(),relocatable.sourceRecord(),scope.abiWitnessPlan(),in.prefix()+"-relocatable-consumer",check,grant.profile());
                inputs.add(consumer);
            }
            inputs.addAll(dependencies);
            List<ContentRef> admitted=List.copyOf(inputs);
            R8NativeLinkCommand.artifactProfile(grant.target(),kind);
            journal.ready(operation,admitted,in.resources());
            var prepared=R8NativeRunnerPreparation.prepare(store,journal,operation,client,grant,kind,
                    artifact,image,linked.linked(),consumer,
                    dependencies,in.input(),scope,launch.admission(),in.prefix(),check);
            long start=Math.min(in.startDeadline(),launch.startDeadline()),end=Math.min(in.terminalDeadline(),launch.terminalDeadline());
            if(start-System.nanoTime()<=0)throw new AicException("E_DEADLINE","Native execution start deadline expired");
            var result=R8NativeRunPipeline.execute(store,journal,operation,client,prepared,admitted,in.prefix(),start,end,check);
            ContentRef terminal=close(journal,operation,result.status(),result.diagnostics(),in.resources());
            return new Result(operation,result.status(),terminal,result);
        } catch(RuntimeException failure) {
            var view=journal.view(operation);
            boolean started=view.status()==R8StageJournal.Status.RUNNING;
            if(!started&&view.status()!=R8StageJournal.Status.READY&&view.status()!=R8StageJournal.Status.NOT_RUN)throw failure;
            String code=failure instanceof AicException a?a.code():"E_ENFORCEMENT_UNAVAILABLE";
            var status=started?R8StageJournal.Status.UNKNOWN:code.equals("E_DEADLINE")?R8StageJournal.Status.TIMEOUT:R8StageJournal.Status.BLOCKED;
            var diagnostic=R8StageJournal.Diagnostic.simple(R8Product.Stage.EXECUTE,code,"NATIVE_EXECUTION",
                    R8StageJournal.Severity.ERROR,Objects.toString(failure.getMessage(),code),view.latestStageRef(),
                    started?R8StageJournal.Effects.UNKNOWN:R8StageJournal.Effects.NO_EFFECT);
            ContentRef terminal=close(journal,operation,status,List.of(diagnostic),in.resources());
            return new Result(operation,status,terminal,null);
        }
    }

    private static ContentRef close(R8StageJournal journal,R8StageJournal.Operation operation,R8StageJournal.Status status,
            List<R8StageJournal.Diagnostic> diagnostics,ContentRef resource) {
        if(journal.view(operation).status()==R8StageJournal.Status.RUNNING)
            return journal.finishWithBindings(operation,status,List.of(),diagnostics,resource);
        require(status!=R8StageJournal.Status.PASS,"Native execution has no observed start");
        return journal.refuse(operation,status,diagnostics,resource);
    }
}
