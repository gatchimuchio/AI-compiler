package aic;

import aic.R8EvidenceStore.ContentRef;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/** EXECUTE records measured native observation. D16 independently determines the requested semantic verdict. */
final class R8NativeRunPipeline {
    interface WitnessProducer {
        /** Actual guarded loader, native runner/ABI and OS proof acquisition for this exact process and admission. */
        R8NativeRunObservation.Witness observe(ContentRef admission,R8NativeProcessClient.Result process,long deadline);
    }
    record Result(R8StageJournal.Status status,ContentRef nativeObservation,ContentRef stdout,ContentRef stderr,
                  ContentRef effectTrace,ContentRef guardObservation,List<R8StageJournal.Diagnostic> diagnostics){
        Result{diagnostics=List.copyOf(diagnostics);}
    }
    private R8NativeRunPipeline(){ }
    private static AicException unavailable(String reason){return new AicException("E_ENFORCEMENT_UNAVAILABLE",reason);}
    static Result execute(R8EvidenceStore store,R8StageJournal journal,R8StageJournal.Operation operation,R8NativeProcessClient client,
                          R8NativeRunnerPreparation.Prepared prepared,
                          List<ContentRef> profiles,String prefix,long startDeadline,long terminalDeadline,R8SymbolJson.Checkpoint check){
        java.util.Objects.requireNonNull(prepared);
        R8NativeProcessClient.Plan action=prepared.action();ContentRef admission=prepared.admission();
        WitnessProducer witnesses=prepared.witnesses();String stdoutSlot=prepared.stdoutSlot(),stderrSlot=prepared.stderrSlot();
        check.check();store.checkpointGuarded();if(operation.stage()!=R8Product.Stage.EXECUTE||!List.of(R8StageJournal.Status.READY,R8StageJournal.Status.RUNNING).contains(journal.view(operation).status()))throw unavailable("Actual admitted native EXECUTE stage required");
        if(!List.of(R8EffectBroker.Operation.EXECUTE,R8EffectBroker.Operation.VERIFY).contains(action.operation())||!action.operationId().equals(operation.id())||!java.util.Objects.equals(action.attemptId(),operation.attemptId())||!admission.equals(action.payload()))throw unavailable("Actual native execution action differs from admitted stage");
        store.verifyPresent(admission);for(ContentRef ref:profiles)store.verifyPresent(ref);
        R8NativeProcessClient.Result process=client.execute(action,prefix+"-process",startDeadline,terminalDeadline,(plan,actualAction,start)->journal.recordNativeStart(operation,actualAction,plan.reservation(),start));
        R8NativeToolQualification.recordEvents(journal,operation,process);check.check();
        List<R8StageJournal.Diagnostic> diagnostics=new ArrayList<>();ContentRef missing=ContentRef.notCreated("Actual native witness not observed");
        R8NativeRunObservation.Witness observed;
        if(process.effect()==R8GuardChannel.Effect.PROVED_UNSTARTED||process.effect()==R8GuardChannel.Effect.UNKNOWN)observed=new R8NativeRunObservation.Witness(missing,missing,missing,missing,missing,missing);
        else observed=witnesses.observe(admission,process,terminalDeadline);
        R8NativeRunObservation.Result result=R8NativeRunObservation.retain(store,prefix+"-native-observation",admission,process,observed,stdoutSlot,stderrSlot,List.of());
        R8StageJournal.Status status=switch(result.exitKind()){
            case "BLOCKED"->R8StageJournal.Status.BLOCKED;case "TIMEOUT"->R8StageJournal.Status.TIMEOUT;case "LIMIT"->R8StageJournal.Status.FAIL;
            default->result.actualNativeEvidenceComplete()?R8StageJournal.Status.PASS:R8StageJournal.Status.UNKNOWN;
        };
        if(status!=R8StageJournal.Status.PASS){String code=status==R8StageJournal.Status.TIMEOUT?"E_DEADLINE":status==R8StageJournal.Status.FAIL?"E_LIMIT":"E_ENFORCEMENT_UNAVAILABLE";
            diagnostics.add(R8StageJournal.Diagnostic.simple(R8Product.Stage.EXECUTE,code,"NATIVE_EXECUTION",R8StageJournal.Severity.ERROR,"Actual native observation state: "+result.exitKind(),result.observation(),status==R8StageJournal.Status.BLOCKED?R8StageJournal.Effects.NO_EFFECT:R8StageJournal.Effects.UNKNOWN));}
        Map<String,Object> record=store.readJson(result.observation());ContentRef stdout=ContentRef.read(record.get("stdout_ref")),stderr=ContentRef.read(record.get("stderr_ref"));
        ContentRef effectTrace=process.settlement().present()?process.settlement():process.terminal();
        if(journal.view(operation).status()==R8StageJournal.Status.RUNNING){
            if(stdout.present())journal.bind(operation,R8StageJournal.Role.STDOUT,"ACTUAL_BYTES",stdout,List.of(admission,process.actualOutputRecord()),profiles);
            if(stderr.present())journal.bind(operation,R8StageJournal.Role.STDERR,"ACTUAL_BYTES",stderr,List.of(admission,process.actualOutputRecord()),profiles);
            journal.bind(operation,R8StageJournal.Role.EXIT,"CODE_SIGNAL_UNKNOWN",result.observation(),List.of(admission,process.terminal(),process.settlement()).stream().filter(ContentRef::present).toList(),profiles);
            journal.bind(operation,R8StageJournal.Role.EFFECTS,"ACTUAL_GUARD_TRACE",effectTrace,process.settlement().present()?List.of(admission,process.terminal()):List.of(admission,process.action()),profiles);
            journal.bind(operation,R8StageJournal.Role.RESOURCE_LEDGER,"EXECUTION_GUARD_OBSERVATION",process.terminal(),List.of(admission,process.action()),profiles);
        }
        return new Result(status,result.observation(),stdout,stderr,effectTrace,process.terminal(),diagnostics);
    }
}
