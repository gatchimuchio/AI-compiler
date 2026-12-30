package aic;

import aic.R8EvidenceStore.ContentRef;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/** Worker-side native action client. Every external effect uses the exact private supervisor protocol. */
final class R8NativeProcessClient {
    private static final String PROTOCOL="DP20_RevisedProviderProtocol.schema.json";
    record LaunchAdmission(R8HostProviders.Launch launch,List<R8EffectBroker.RootNeed> roots,
            List<R8NativeProcessBrokerProvider.Output> outputs,Map<String,Long> globalCounters,
            Map<R8EffectBroker.EffectKey,R8EffectBroker.Usage> effects,List<String> controls,
            ContentRef separatePermission,java.time.Instant expiry){
        LaunchAdmission{Objects.requireNonNull(launch);Objects.requireNonNull(separatePermission);Objects.requireNonNull(expiry);
            roots=List.copyOf(roots);outputs=List.copyOf(outputs);globalCounters=Map.copyOf(globalCounters);
            effects=Map.copyOf(effects);controls=List.copyOf(controls);}
    }
    record Plan(String operationId,String actorId,String attemptId,R8EffectBroker.Operation operation,ContentRef payload,
                ContentRef target,ContentRef reservation,ContentRef permission,List<ContentRef> roots,List<String> controls,Instant expires){
        Plan{for(Object value:List.of(operationId,actorId,operation,payload,target,reservation,permission,expires))Objects.requireNonNull(value);roots=List.copyOf(roots);controls=List.copyOf(controls);if(!Set.of(R8EffectBroker.Operation.LINK,R8EffectBroker.Operation.SIGN,R8EffectBroker.Operation.EXECUTE,R8EffectBroker.Operation.VERIFY).contains(operation))throw invalid("Unsupported native process action");}
    }
    record Result(ContentRef action,ContentRef reservation,ContentRef lease,ContentRef start,ContentRef terminal,ContentRef settlement,
                  ContentRef actualOutputRecord,Map<String,ContentRef> outputs,R8GuardChannel.Effect effect,List<ContentRef> commandReceipts){
        Result{outputs=Map.copyOf(outputs);commandReceipts=List.copyOf(commandReceipts);}
    }
    @FunctionalInterface interface StartObserver {void observed(Plan plan,ContentRef action,ContentRef start);}
    private final R8GuardWorker.Session worker;private final R8EvidenceStore store;
    R8NativeProcessClient(R8GuardWorker.Session worker,R8EvidenceStore store){this.worker=Objects.requireNonNull(worker);this.store=Objects.requireNonNull(store);}
    String physicalActorId(){return worker.physicalActorId();}
    static List<ContentRef> scopedRoots(R8EvidenceStore store,R8Policy.Grant grant,List<R8EffectBroker.RootNeed> roots){
        List<ContentRef> result=new ArrayList<>();Set<R8GuardChannel.Ref> seen=new java.util.HashSet<>();
        for(var need:roots){grant.requireRoot(need.access(),need.path(),need.existing());
            if(seen.add(need.scope())){
                ContentRef ref=store.references().stream().filter(ContentRef::present)
                        .filter(r->r.artifactId().equals(need.scope().artifactId())&&store.guardRef(r).equals(need.scope()))
                        .findFirst().orElseThrow(()->invalid("Actual native root scope is not registered"));
                store.verifyPresent(ref);result.add(ref);
            }
        }
        return List.copyOf(result);
    }
    private static AicException invalid(String reason){return new AicException("E_ENFORCEMENT_UNAVAILABLE",reason);}
    private static void require(boolean condition,String reason){if(!condition)throw invalid(reason);}
    private static void same(Object expected,Object actual,String what){require(Objects.equals(expected,actual),"Actual native "+what+" differs");}
    private Map<String,Object> guard(ContentRef ref){store.verifyPresent(ref);return store.guardRef(ref).wire();}
    private ContentRef register(Object ref,boolean metadata,String definition){
        R8GuardChannel.Ref actual=R8GuardChannel.Ref.read(ref);
        for(ContentRef prior:store.references())if(prior.present()&&prior.artifactId().equals(actual.artifactId())){same(store.guardRef(prior),actual,"artifact identity");store.verifyPresent(prior);return prior;}
        return store.registerGuarded(actual,metadata,definition==null?null:new R8EvidenceStore.TypedSchema(PROTOCOL,definition));
    }
    private ContentRef receipt(R8GuardChannel.Response response,List<ContentRef> receipts){
        require("KNOWN".equals(response.receipt().get("state")),"Actual native command receipt unavailable");ContentRef ref=register(response.receipt().get("value"),true,null);receipts.add(ref);return ref;
    }
    private ContentRef action(Plan plan,String prefix){
        R8GuardChannel.Scope scope=worker.scope();same(store.identity().wire(),scope.identity(),"worker run identity");
        Map<String,Object> document=Json.obj("schema","AIC.GuardedActionPlan/1","identity",scope.identity(),"attempt_id",plan.attemptId()==null?R8GuardChannel.na("Run-level native operation"):R8GuardChannel.known(plan.attemptId()),"operation_id",plan.operationId(),"actor_id",plan.actorId(),"binding_ref",scope.workerBinding().wire(),"operation_kind",plan.operation().name(),"authorization_ref",scope.authorization().wire(),"effect_permission_ref",plan.permission().present()?R8GuardChannel.known(guard(plan.permission())):R8GuardChannel.na("No separate native service effect permission"),"resource_profile_ref",scope.resourceProfile().wire(),"typed_payload_ref",guard(plan.payload()),"target_or_service_ref",guard(plan.target()),"resource_reservation_plan_ref",guard(plan.reservation()),"root_scope_refs",plan.roots().stream().map(this::guard).toList(),"required_control_ids",plan.controls(),"expires_at",plan.expires().toString());
        return store.putJson(prefix+"-action",PROTOCOL,"ActionPlan",document);
    }
    ContentRef propose(String artifactId,String parentStageOperation,R8HostProviders.Launch launch,List<R8EffectBroker.RootNeed> roots,
                       List<R8NativeProcessBrokerProvider.Output> outputs,Map<String,Long> counters,Map<R8EffectBroker.EffectKey,R8EffectBroker.Usage> effects){
        Map<String,Object> limits=new LinkedHashMap<>();counters.forEach((field,amount)->limits.put(field,Long.toString(amount)));
        List<Map<String,Object>> rootNeeds=roots.stream().map(root->Json.obj("scope_ref",root.scope().wire(),"access",root.access().name(),"path",root.path().toString(),"existing",root.existing())).toList();
        List<Map<String,Object>> outputSlots=outputs.stream().map(slot->Json.obj("slot",slot.slot(),"artifact_id",slot.artifactId(),"media_type",slot.mediaType(),"extent",Long.toString(slot.extent()),"writes",Long.toString(slot.writes()),"entries",Long.toString(slot.entries()))).toList();
        List<Map<String,Object>> effectBounds=effects.entrySet().stream().map(e->Json.obj("effect_id",e.getKey().effectId(),"service_id",e.getKey().serviceId(),"resource_id",e.getKey().resourceId(),"uses",Long.toString(e.getValue().uses()),"bytes",Long.toString(e.getValue().bytes()))).toList();
        return store.putNativeLaunchProposal(artifactId,Json.obj("schema","AIC.NativeLaunchProposal/1","identity",store.identity().wire(),"parent_stage_operation_id",parentStageOperation,"launch",R8GuardLauncher.nativeLaunchProposal(launch),"root_needs",rootNeeds,"outputs",outputSlots,"counter_bounds",limits,"effect_bounds",effectBounds));
    }
    private void verifyLease(Plan plan,ContentRef action,ContentRef reservation,ContentRef lease){
        Map<String,Object> actual=store.readJson(lease);same(plan.actorId(),actual.get("actor_id"),"lease actor");same(plan.operationId(),actual.get("operation_id"),"lease operation");same(guard(action),actual.get("action_plan_ref"),"lease action");same(guard(reservation),actual.get("reservation_ref"),"lease reservation");same(worker.scope().workerBinding().wire(),actual.get("binding_ref"),"lease binding");
    }
    private ContentRef observe(Plan plan,ContentRef lease,String phase,String prefix,long deadline,List<ContentRef> receipts){
        ContentRef scope=store.putNativeObservationScope(prefix+"-scope-"+phase.toLowerCase(java.util.Locale.ROOT),plan.operationId(),lease,phase);
        R8GuardChannel.Response response=worker.request(R8GuardChannel.Command.OBSERVE,Json.obj("binding_ref",worker.scope().workerBinding().wire(),"operation_id",plan.operationId(),"observation_scope_ref",guard(scope)),deadline);
        receipt(response,receipts);return register(response.body().get("observation_ref"),true,null);
    }
    Result execute(Plan plan,String prefix,long startDeadline,long terminalDeadline){
        return execute(plan,prefix,startDeadline,terminalDeadline,(ignoredPlan,ignoredAction,ignoredStart)->{});
    }
    Result execute(Plan plan,String prefix,long startDeadline,long terminalDeadline,StartObserver startObserver){
        store.checkpointGuarded();List<ContentRef> receipts=new ArrayList<>();ContentRef action=action(plan,prefix);
        var reserved=worker.requestEffect(R8GuardChannel.Command.RESERVE_ACTION,Json.obj("action_plan_ref",guard(action)),startDeadline);receipt(reserved,receipts);
        require(reserved.outcome()==R8GuardChannel.Outcome.ACKNOWLEDGED,"Actual native effect reservation unavailable");
        ContentRef lease=register(reserved.body().get("lease_ref"),true,"EffectLease"),reservation=register(reserved.body().get("reservation_ref"),true,null);verifyLease(plan,action,reservation,lease);
        String leaseId=Json.text(store.readJson(lease).get("lease_id"));
        var started=worker.requestEffect(R8GuardChannel.Command.START_ACTION,Json.obj("lease_ref",guard(lease),"action_plan_ref",guard(action)),startDeadline);receipt(started,receipts);
        ContentRef start;
        if(started.outcome()==R8GuardChannel.Outcome.ACKNOWLEDGED){lease=register(started.body().get("lease_ref"),true,"EffectLease");verifyLease(plan,action,reservation,lease);start=register(started.body().get("start_or_intent_observation_ref"),true,null);}
        else{
            List<Object> evidence=Json.array(started.body().get("evidence_refs")),held=Json.array(started.body().get("retained_lease_refs"));
            require("NO_EFFECT".equals(started.body().get("effects_state"))&&evidence.size()==1&&held.size()==1,"Native effect activation outcome unknown");
            verifyLease(plan,action,reservation,register(held.get(0),true,"EffectLease"));start=register(evidence.get(0),true,null);
        }
        Map<String,Object> observedStart=store.readJson(start);same(leaseId,observedStart.get("lease_id"),"start lease");same(plan.operationId(),observedStart.get("operation_id"),"start operation");same(action.artifactId(),observedStart.get("action_id"),"start action");
        R8GuardChannel.Effect startedEffect=R8GuardChannel.Effect.valueOf(Json.text(observedStart.get("effect")));
        require(startedEffect==R8GuardChannel.Effect.START_OBSERVED||startedEffect==R8GuardChannel.Effect.PROVED_UNSTARTED,"Actual native start outcome unknown");
        if(startedEffect==R8GuardChannel.Effect.START_OBSERVED){
            try{startObserver.observed(plan,action,start);}
            catch(RuntimeException unavailable){try{worker.close();}catch(RuntimeException stop){unavailable.addSuppressed(stop);}throw unavailable;}
        }
        ContentRef terminal=observe(plan,lease,"TERMINAL",prefix,terminalDeadline,receipts);Map<String,Object> actualTerminal=store.readJson(terminal);same(leaseId,actualTerminal.get("lease_id"),"terminal lease");same(plan.operationId(),actualTerminal.get("operation_id"),"terminal operation");same(action.artifactId(),actualTerminal.get("action_id"),"terminal action");
        R8GuardChannel.Effect terminalEffect=R8GuardChannel.Effect.valueOf(Json.text(actualTerminal.get("effect")));
        if(startedEffect==R8GuardChannel.Effect.START_OBSERVED){
            if(terminalEffect==R8GuardChannel.Effect.UNKNOWN){
                try{var report=worker.requestEffect(R8GuardChannel.Command.REPORT_EFFECT,Json.obj("lease_ref",guard(lease),"effect_event_ref",guard(terminal),"observed_kind",terminalEffect.name()),terminalDeadline);if("KNOWN".equals(report.receipt().get("state")))receipt(report,receipts);}
                catch(RuntimeException unresolved){/* Keep the already observed actual UNKNOWN terminal and its outstanding lease; no second report or settlement. */}
                ContentRef unavailable=ContentRef.notCreated("Native effect settlement and ordinary output are unavailable after actual unknown terminal observation");
                return new Result(action,reservation,lease,start,terminal,unavailable,unavailable,Map.of(),terminalEffect,receipts);
            }
            var report=worker.requestEffect(R8GuardChannel.Command.REPORT_EFFECT,Json.obj("lease_ref",guard(lease),"effect_event_ref",guard(terminal),"observed_kind",terminalEffect.name()),terminalDeadline);
            receipt(report,receipts);require(report.outcome()==R8GuardChannel.Outcome.ACKNOWLEDGED,"Native terminal effect observation rejected");
            ContentRef actual=register(report.body().get("actual_observation_ref"),true,null);same(terminalEffect.name(),store.readJson(actual).get("effect"),"terminal effect kind");
        }else require(terminalEffect==R8GuardChannel.Effect.PROVED_UNSTARTED,"Native no-start proof differs");
        var settled=worker.requestEffect(R8GuardChannel.Command.SETTLE_ACTION,Json.obj("lease_ref",guard(lease),"settlement_evidence_ref",guard(terminal)),terminalDeadline);receipt(settled,receipts);require(settled.outcome()==R8GuardChannel.Outcome.ACKNOWLEDGED,"Native effect settlement unavailable");
        ContentRef settlement=register(settled.body().get("settlement_ref"),true,null);Map<String,Object> settledRow=store.readJson(settlement);same(leaseId,settledRow.get("lease_id"),"settled lease");
        require("SETTLED".equals(settledRow.get("state"))&&!Boolean.TRUE.equals(settledRow.get("unknown"))&&Boolean.TRUE.equals(Json.object(settledRow.get("unused_reservation_proved")).get("value")),"Native effect remains unsettled or unknown");
        same(terminalEffect.name(),Json.object(settledRow.get("terminal_effect")).get("value"),"settled terminal effect");
        ContentRef result=ContentRef.notCreated("No successful native output population");Map<String,ContentRef> outputs=new LinkedHashMap<>();
        if("AIC.NativeProcessTerminal/1".equals(actualTerminal.get("schema"))&&terminalEffect!=R8GuardChannel.Effect.PARTIAL){
            result=observe(plan,lease,"RESULT",prefix,terminalDeadline,receipts);Map<String,Object> row=store.readJson(result);same("AIC.NativeProcessResult/1",row.get("schema"),"native result record");same(leaseId,row.get("lease_id"),"result lease");same(guard(terminal),row.get("terminal_ref"),"result terminal evidence");
            for(Object entry:Json.array(row.get("outputs"))){Map<String,Object> output=Json.object(entry);require(outputs.putIfAbsent(Json.text(output.get("slot")),register(output.get("ref"),false,null))==null,"Repeated native output occurrence");}
        }
        return new Result(action,reservation,lease,start,terminal,settlement,result,outputs,terminalEffect,receipts);
    }
}
