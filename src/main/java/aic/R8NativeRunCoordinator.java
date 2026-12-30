package aic;

import aic.R8EvidenceStore.ContentRef;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;

/** Drives the exact completed executable link into its separately admitted native execution. */
final class R8NativeRunCoordinator {
    private R8NativeRunCoordinator() {}

    @FunctionalInterface interface LaunchProducer {
        Launch prepare(R8StageJournal.Operation operation,ContentRef executable,ContentRef input);
    }
    record Launch(R8NativeRunnerPreparation.Scope scope,R8NativeProcessClient.LaunchAdmission admission,
                  long startDeadline,long terminalDeadline) {
        Launch {
            Objects.requireNonNull(scope);Objects.requireNonNull(admission);
            require(terminalDeadline-startDeadline>=0,"Native execution terminal precedes its start deadline");
        }
    }
    record Inputs(R8Policy.Grant grant,ContentRef resources,ContentRef input,List<ContentRef> profiles,
                  LaunchProducer launch,long startDeadline,long terminalDeadline,String prefix) {
        Inputs {
            for(Object value:List.of(grant,resources,input,launch,prefix))Objects.requireNonNull(value);
            profiles=List.copyOf(profiles);
            require(!prefix.isBlank()&&terminalDeadline-startDeadline>=0,"Invalid native execution scope");
        }
    }
    record Result(R8StageJournal.Operation operation,R8StageJournal.Status status,ContentRef stageRecord,
                  R8NativeRunPipeline.Result observed) {}

    private static void require(boolean condition,String detail) {
        if(!condition)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",detail);
    }

    static Result runExecutable(R8EvidenceStore store,R8StageJournal journal,R8NativeProcessClient client,
            R8NativeLinkCoordinator.Result linked,Inputs in,R8SymbolJson.Checkpoint check) {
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
                "Direct native execution requires the exact executable target, not a library");
        store.verifyPresent(image);store.verifyPresent(in.input());store.verifyPresent(in.resources());
        for(ContentRef profile:in.profiles())store.verifyPresent(profile);
        var predecessors=List.of(journal.dependency(linked.operation(),R8StageJournal.DependencyUse.PRIOR_STAGE,
                ContentRef.notCreated("Actual completed native link in this attempt")));
        var inputs=new LinkedHashSet<ContentRef>(List.of(image,linked.linked().linkRecord(),in.input(),in.resources()));
        inputs.addAll(in.profiles());
        var operation=journal.open(R8Product.Stage.EXECUTE,linked.operation().attemptId(),in.prefix()+"-execute-stage",
                List.copyOf(inputs),predecessors);
        try {
            Launch launch=Objects.requireNonNull(in.launch().prepare(operation,image,in.input()));
            var scope=launch.scope();
            require(in.resources().equals(scope.resourceProfile()),"Native execution resource scope differs");
            inputs.addAll(List.of(scope.target(),scope.providerProfile(),scope.authorization(),scope.guard(),
                    scope.abiWitnessPlan(),scope.inputBinding()));
            List<ContentRef> admitted=List.copyOf(inputs);
            journal.ready(operation,admitted,in.resources());
            var prepared=R8NativeRunnerPreparation.prepare(store,journal,operation,client,grant,R8Product.ArtifactKind.EXE,
                    image,image,linked.linked(),ContentRef.notCreated("Direct executable requires no independent consumer"),
                    List.of(),in.input(),scope,launch.admission(),in.prefix(),check);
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
