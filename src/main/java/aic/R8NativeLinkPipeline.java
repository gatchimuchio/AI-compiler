package aic;

import aic.R8EvidenceStore.ContentRef;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/** The ordinary guarded LINK stage for executable and shared images. */
final class R8NativeLinkPipeline {
    record Result(R8StageJournal.Status status,ContentRef linkRecord,ContentRef artifact,ContentRef structure,
                  ContentRef contributions,ContentRef buildRecord,List<R8StageJournal.Diagnostic> diagnostics){
        Result{diagnostics=List.copyOf(diagnostics);}
    }
    private R8NativeLinkPipeline(){ }
    private static ContentRef absent(String reason){return ContentRef.notCreated(reason);}
    private static void require(boolean condition,String reason){if(!condition)throw new AicException("E_LINK",reason);}
    private static ContentRef retain(R8EvidenceStore store,R8Budget.Profile budget,String id,Object value){return store.putBytes(id,"application/json",Json.canonicalBytes(value,budget.cap("per_file_bytes")));}
    static Result execute(R8EvidenceStore store,R8StageJournal journal,R8StageJournal.Operation operation,R8NativeProcessClient client,
                          R8NativeProcessClient.Plan action,R8NativeLinkCommand.Command command,ContentRef linkPlan,R8NativeLinkStaging.Result staging,
                          List<R8NativeDependencyClosure.LockedImage> allowedDependencies,ContentRef buildBasis,List<ContentRef> profiles,
                          R8Budget.Profile budget,String prefix,long startDeadline,long terminalDeadline,R8SymbolJson.Checkpoint check){
        check.check();store.checkpointGuarded();R8StageJournal.StageView view=journal.view(operation);
        require(operation.stage()==R8Product.Stage.LINK&&view.status()==R8StageJournal.Status.RUNNING,"Actual running LINK operation required");
        require(action.operation()==R8EffectBroker.Operation.LINK&&operation.id().equals(action.operationId())&&java.util.Objects.equals(operation.attemptId(),action.attemptId())&&linkPlan.equals(action.payload()),"Native link action differs from actual stage and frozen link plan");
        store.verifyPresent(view.latestStageRef());store.verifyPresent(staging.selection());store.verifyPresent(buildBasis);for(ContentRef profile:profiles)store.verifyPresent(profile);
        R8NativeProcessClient.Result process=client.execute(action,prefix+"-process",startDeadline,terminalDeadline);
        ContentRef invocation=absent("No actual native tool invocation"),structure=absent("Linked structure unvalidated"),contribution=absent("Linked contribution unvalidated"),image=absent("No validated native linked artifact"),build=absent("Native build record unavailable");
        R8StageJournal.Status status;List<R8StageJournal.Diagnostic> diagnostics=new ArrayList<>();
        if(process.effect()==R8GuardChannel.Effect.PROVED_UNSTARTED){status=R8StageJournal.Status.BLOCKED;diagnostics.add(diagnostic("E_ENFORCEMENT_UNAVAILABLE","Actual native link process was proved unstarted",process.terminal(),R8StageJournal.Effects.NO_EFFECT));}
        else if(process.effect()!=R8GuardChannel.Effect.COMPLETED){status=R8StageJournal.Status.UNKNOWN;diagnostics.add(diagnostic("E_ENFORCEMENT_UNAVAILABLE","Actual native link did not reach complete observation",process.terminal(),R8StageJournal.Effects.PARTIAL));}
        else{
            try{
                var validated=R8NativeLinkObservation.inspect(store,command,linkPlan,process,allowedDependencies,view.latestStageRef(),budget,prefix,check);invocation=validated.invocation();structure=validated.observation();
                Map<String,Object> linked=R8NativeLinkContribution.observe(store,staging,command,validated.image(),structure,validated.map(),budget.cap("per_file_bytes"),check);
                contribution=retain(store,budget,prefix+"-link-contributions",linked);
                Map<String,Object> closure=store.readJson(validated.dependencies());
                boolean importsBound=Json.array(closure.get("explicit_import_matches")).stream().map(Json::object)
                        .filter(row->validated.image().artifactId().equals(row.get("source")))
                        .allMatch(row->List.of("MATCHED_LOCKED_EXPORT","MATCHED_LOCKED_EXPORT_CANDIDATE","REQUIRES_FORWARDED_OR_RESOLVER_OBSERVATION").contains(row.get("state")));
                if("OBSERVED".equals(linked.get("state"))&&importsBound){image=validated.image();status=R8StageJournal.Status.PASS;}
                else{status=R8StageJournal.Status.UNKNOWN;diagnostics.add(diagnostic("E_LINK","Actual linked contribution, relocation or approved import binding remains unestablished",contribution,R8StageJournal.Effects.OBSERVED));}
            }catch(AicException failure){
                status=switch(failure.code()){case "E_DEADLINE"->R8StageJournal.Status.TIMEOUT;case "E_ENFORCEMENT_UNAVAILABLE"->R8StageJournal.Status.UNKNOWN;default->R8StageJournal.Status.FAIL;};
                diagnostics.add(diagnostic(failure.code(),failure.getMessage(),process.terminal(),R8StageJournal.Effects.OBSERVED));
            }
        }
        Map<String,Object> actualTerminal=store.readJson(process.terminal());
        if(!invocation.present()&&"AIC.NativeProcessTerminal/1".equals(actualTerminal.get("schema"))&&Boolean.TRUE.equals(actualTerminal.get("started")))
            invocation=R8NativeLinkObservation.retainInvocation(store,command,process,view.latestStageRef(),budget,prefix+"-failed");
        ContentRef record=store.putJson(prefix+"-link-record",R8NativeLinkCommand.SCHEMA,"LinkRecord",Json.obj("schema","AIC.LinkRecord/2","identity",store.identity().wire(),"plan_ref",linkPlan.wire(),"link_invocation_ref",invocation.wire(),"output_ref",image.wire(),"validated_structure_ref",structure.wire(),"relocation_resolution_ref",contribution.wire(),"state",status.name(),"diagnostics",diagnostics.stream().map(R8StageJournal.Diagnostic::wire).toList()));
        ContentRef detail=retain(store,budget,prefix+"-link-operation",Json.obj("kind","OS_NATIVE_LINKER","actual_link_record_ref",record.wire(),"actual_terminal_ref",process.terminal().wire(),"actual_settlement_ref",process.settlement().wire(),"actual_output_record_ref",process.actualOutputRecord().wire(),"tool_invocation_ref",invocation.wire(),"raw_observed_output_refs",process.outputs().values().stream().map(ContentRef::wire).toList(),"actual_command_receipts",process.commandReceipts().stream().map(ContentRef::wire).toList()));
        journal.bind(operation,R8StageJournal.Role.LINK_OUTPUT,"TOOL_STDOUT_STDERR_STATUS",detail,List.of(linkPlan,record,process.terminal(),process.settlement()),profiles);
        if(status==R8StageJournal.Status.PASS){
            build=R8BuildProvenance.retainNativeLink(store,prefix+"-build-record",buildBasis,operation,record,invocation,List.of(image,structure,contribution,detail));
            journal.bind(operation,R8StageJournal.Role.LINK_OUTPUT,"ACTUAL_EXE_STATIC_SHARED",image,List.of(linkPlan,record,structure,contribution,staging.selection()),profiles);
            journal.bind(operation,R8StageJournal.Role.BUILD_RECORD,"ACTUAL_PROVENANCE",build,List.of(image,record,detail,structure,contribution,buildBasis),profiles);
        }
        return new Result(status,record,image,structure,contribution,build,diagnostics);
    }
    private static R8StageJournal.Diagnostic diagnostic(String code,String detail,ContentRef cause,R8StageJournal.Effects effects){return R8StageJournal.Diagnostic.simple(R8Product.Stage.LINK,code,"NATIVE_LINK",R8StageJournal.Severity.ERROR,detail==null?"Actual native link observation unavailable":detail,cause,effects);}
}
