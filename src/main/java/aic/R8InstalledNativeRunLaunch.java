package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8NativeProcessBrokerProvider.Output;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.stream.Collectors;

/** Materialize each independently fixed input only after the actual executable has been linked. */
final class R8InstalledNativeRunLaunch {
    private static final List<String> COUNTERS=List.of("stdout_bytes","stderr_bytes","io_bytes","total_artifact_bytes","filesystem_write_bytes");
    private static final Set<R8TypedCore.TypeKind> AGGREGATES=Set.of(R8TypedCore.TypeKind.VECTOR,R8TypedCore.TypeKind.RECORD,
            R8TypedCore.TypeKind.ARRAY,R8TypedCore.TypeKind.TUPLE,R8TypedCore.TypeKind.UNION,R8TypedCore.TypeKind.VARIANT);
    private R8InstalledNativeRunLaunch(){}

    static List<R8NativeRunCoordinator.Inputs> prepare(R8EvidenceStore store,R8StageJournal journal,R8GuardWorker.Session worker,
            R8RequestScope.Matched matched,R8IntentPlanner.Plan plan,R8RequestOracle.Report oracle,
            Map<R8EffectBroker.EffectKey,R8EffectBroker.Usage> effects,ContentRef permission,String prefix,R8SymbolJson.Checkpoint check){
        check.check();matched.requireCurrent(store);var grant=matched.grant();var bank=oracle.bank();
        grant.require(R8Policy.Action.EXECUTE);grant.require(R8Policy.Action.WRITE_STAGING);
        require(matched.phase()==R8RequestScope.Phase.CONFIRMED_OPERATION&&grant.operation()==R8Product.Operation.RUN
                &&plan.readyForAuthorization()&&plan.emittedKind()==R8Product.ArtifactKind.EXE
                &&matched.requestRef().equals(plan.requestEnvelope())&&matched.planRef().equals(plan.intentPlan())
                &&oracle.identity().equals(store.identity())&&oracle.context().rawRequest().equals(matched.rawRef())
                &&oracle.mode()!=R8RequestOracle.Mode.COMPILE_ONLY&&oracle.inputReadiness()==R8RequestOracle.Readiness.READY
                &&bank!=null&&bank.readiness()==R8RequestOracle.Readiness.READY&&!bank.entries().isEmpty(),"Actual confirmed executable plan and complete fixed input bank required");
        String logicalOperation=plan.operationIds().id(R8IntentPlanner.Kind.EXECUTE);
        var executeNode=plan.nodes().stream().filter(node->node.kind()==R8IntentPlanner.Kind.EXECUTE&&node.id().equals(logicalOperation)).findFirst()
                .orElseThrow(()->new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual executable intent node unavailable"));
        require(executeNode.disposition()==R8IntentPlanner.Disposition.READY_FOR_AUTHORIZATION,"Actual executable intent is not ready");
        var admission=plan.effectAdmissions().get(logicalOperation);
        Set<String> effectIds=effects.keySet().stream().map(R8EffectBroker.EffectKey::effectId).collect(Collectors.toUnmodifiableSet());
        require(admission==null?effectIds.isEmpty()&&"NOT_APPLICABLE".equals(executeNode.effects().get("state")):
                admission.identity().equals(store.identity())&&admission.requestRef().equals(plan.requestEnvelope())
                        &&logicalOperation.equals(admission.operationId())&&admission.effects().equals(effectIds),"Actual executable effect scope differs from confirmed plan");
        if(!effectIds.isEmpty()){
            require(bank.entries().size()==1&&permission.present(),"Multiple effectful cases require independently authorized physical operation identities");
            store.verifyPresent(permission);
            for(var effect:effects.entrySet()){
                var key=effect.getKey();var use=effect.getValue();var permit=grant.requireEffect(key.effectId(),key.serviceId(),logicalOperation,key.resourceId());
                require(use.uses()<=permit.maxUses()&&use.bytes()<=permit.maxBytes(),"Actual native effect reservation exceeds permission");
            }
        }
        store.verifyPresent(bank.ref());store.verifyPresent(bank.domain());if(admission!=null)store.verifyPresent(admission.evidence());
        ContentRef provider=register(store,worker.scope().providerProfile());store.requireGuardProviderProfile(provider);
        ContentRef host=register(store,worker.scope().hostProfile());
        var hostProfile=R8Product.current().host(grant.host());
        var hostIdentity=R8ModuleResolver.profileRef(grant.host().id,hostProfile.version(),host);
        var profiles=matched.profiles();var resource=store.readJson(profiles.resource());
        var resourceIdentity=R8ModuleResolver.profileRef(Json.text(resource.get("id")),Json.text(resource.get("version")),profiles.resource());
        Map<String,Object> execution=store.readJson(profiles.execution());
        require(!execution.containsKey("execution_kind")||"LOCAL_NATIVE".equals(execution.get("execution_kind")),"Actual local-native execution profile required");
        List<String> arguments=execution.containsKey("arguments")?Json.array(execution.get("arguments")).stream().map(Json::text).toList():List.of();
        Map<String,String> environment=new LinkedHashMap<>();
        if(execution.containsKey("environment"))Json.object(execution.get("environment")).forEach((key,value)->environment.put(key,Json.text(value)));
        List<Map<String,Object>> rows=Json.array(store.readJson(bank.ref()).get("entries")).stream().map(Json::object).toList();
        require(rows.size()==bank.entries().size(),"Fixed input bank population changed");
        List<R8NativeRunCoordinator.Inputs> result=new ArrayList<>();
        for(int ordinal=0;ordinal<rows.size();ordinal++){
            check.check();var input=bank.entries().get(ordinal);var row=rows.get(ordinal);
            require(input.inputId().equals(row.get("input_id"))&&input.entryId().equals(row.get("entry_id"))
                    &&input.signature().wire().equals(row.get("signature_ref"))&&input.origin().wire().equals(row.get("origin_ref"))
                    &&input.arguments().equals(row.get("arguments"))&&input.initialState().equals(row.get("initial_state_ref")),"Actual fixed input-bank row differs");
            String casePrefix=prefix+"-case-"+ordinal;
            ContentRef selected=store.putJson(casePrefix+"-selected-input","DP02_FinalRequestEnvelope.schema.json","InputBankEntry",row);
            List<ContentRef> bound=new ArrayList<>(profiles.admitted());bound.addAll(List.of(matched.recordRef(),matched.planRef(),bank.ref(),bank.domain(),host,provider));
            if(admission!=null)bound.add(admission.evidence());
            String operationId=rows.size()==1?logicalOperation:logicalOperation+"-input-"+Archive.sha256(Json.bytes(input.inputId()));
            var launch=(R8NativeRunCoordinator.LaunchProducer)(operation,linked,actualInput)->{
                require(selected.equals(actualInput)&&operation.id().equals(operationId),"Actual admitted case occurrence differs");
                List<R8NativeObjectPipeline.Lowered> roots=linked.objects().stream().map(w->w.encoded().lower())
                        .filter(lower->lower.startup()!=null&&lower.startup().selected()).toList();
                require(roots.size()==1,"Exactly one actual generated executable startup entry required");
                var lower=roots.get(0);var binding=lower.startup().binding();var entry=binding.call().actual().entry();
                var function=entry.function();var graph=lower.context().accepted().graph();
                require(entry.graph()==graph&&lower.context().resourceProfile().equals(profiles.resource())
                        &&grant.target()==graph.target(),"Actual linked executable entry scope differs");
                var values=R8NativeInputValues.readEntry(store,input,graph,function,grant.profile(),check);
                var material=R8NativeStartupBank.prepare(store,entry.ref(),selected,values,casePrefix+"-startup",grant.profile(),check);
                var image=linked.linked().artifact();Path executable=store.bundleRoot().resolve(R8EvidenceStore.relative(image.location())).normalize();
                ContentRef argumentPlan=R8NativeStartupBank.arguments(store,selected,material,executable,arguments,casePrefix+"-arguments",grant.profile(),check);
                var type=function.signature().resultType();String resultType=type==null||type.isVoid()?"void":type.id();
                boolean aggregate=type!=null&&AGGREGATES.contains(type.kind())||function.signature().parameters().stream().anyMatch(p->AGGREGATES.contains(p.type().kind()));
                var resultTypes=new java.util.LinkedHashMap<String,Object>();if(!resultType.equals("void"))R8NativeConsumerCaller.retainReturnType(graph,type,resultTypes,check);
                ContentRef abiPlan=R8NativeStartupBank.abiWitnessPlan(store,grant.target(),material,binding.physicalSignature(),resultType,aggregate,resultTypes,casePrefix+"-abi",grant.profile(),check);
                var actualProfiles=new R8NativeExecutableLaunch.Profiles(profiles.target(),lower.context().targetProfile(),hostIdentity,provider,
                        profiles.resource(),resourceIdentity,matched.authorizationRef(),matched.guardRef(),abiPlan);
                return settings(store,journal,worker,grant,operation,image,actualProfiles,argumentPlan,arguments,environment,effects,permission,casePrefix,
                        values.stream().map(R8NativeInputValues.EntryValue::protectedSource).filter(java.util.Objects::nonNull).toList());
            };
            result.add(new R8NativeRunCoordinator.Inputs(grant,profiles.resource(),selected,List.copyOf(bound),launch,worker.deadline(),worker.deadline(),casePrefix,operationId));
        }
        return List.copyOf(result);
    }

    private static ContentRef register(R8EvidenceStore store,R8GuardChannel.Ref actual){
        for(ContentRef prior:store.references())if(prior.artifactId().equals(actual.artifactId())){
            require(store.guardRef(prior).equals(actual),"Actual guard profile occurrence differs");return prior;
        }
        return store.registerGuarded(actual,true,null);
    }

    static R8NativeExecutableLaunch.Settings settings(R8EvidenceStore store,R8StageJournal journal,R8GuardWorker.Session worker,
            R8Policy.Grant grant,R8StageJournal.Operation operation,ContentRef image,R8NativeExecutableLaunch.Profiles profiles,
            ContentRef argumentPlan,List<String> arguments,Map<String,String> environment,
            Map<R8EffectBroker.EffectKey,R8EffectBroker.Usage> effects,ContentRef permission,String prefix){
        return settings(store,journal,worker,grant,operation,image,profiles,argumentPlan,arguments,environment,effects,permission,prefix,List.of());
    }
    private static R8NativeExecutableLaunch.Settings settings(R8EvidenceStore store,R8StageJournal journal,R8GuardWorker.Session worker,
            R8Policy.Grant grant,R8StageJournal.Operation operation,ContentRef image,R8NativeExecutableLaunch.Profiles profiles,
            ContentRef argumentPlan,List<String> arguments,Map<String,String> environment,
            Map<R8EffectBroker.EffectKey,R8EffectBroker.Usage> effects,ContentRef permission,String prefix,List<R8NativeEntryInput.Source> protectedInputs){
        var view=journal.view(operation);require(view.status()==R8StageJournal.Status.NOT_RUN,"Actual executable capacity must precede stage admission");
        ContentRef request=store.putNativeRunCapacityScope(prefix+"-capacity-request",operation.id(),view.latestStageRef());
        var response=worker.request(R8GuardChannel.Command.OBSERVE,Json.obj("binding_ref",worker.scope().workerBinding().wire(),
                "operation_id",operation.id(),"observation_scope_ref",store.guardRef(request).wire()),worker.deadline());
        ContentRef retained=register(store,R8GuardChannel.Ref.read(response.body().get("observation_ref")));var row=store.readJson(retained);
        require("AIC.NativeRunCapacity/1".equals(row.get("schema"))&&worker.scope().identity().equals(row.get("identity"))
                &&worker.scope().workerBinding().wire().equals(row.get("binding_ref"))&&operation.id().equals(row.get("operation_id"))
                &&store.guardRef(request).wire().equals(row.get("scope_ref"))&&store.guardRef(view.latestStageRef()).wire().equals(row.get("stage_ref")),"Actual executable capacity receipt differs");
        Path root=Path.of(Json.text(row.get("root")));require(worker.metadataRoot().equals(root)&&R8Policy.stableDirectoryIdentity(root).equals(row.get("root_identity")),"Actual executable root identity differs");
        Map<String,Object> remaining=Json.object(row.get("remaining"));require(remaining.keySet().equals(Set.copyOf(COUNTERS)),"Actual EXECUTE counter population differs");
        long serviceIo=0,serviceWrites=0;
        for(var entry:effects.entrySet()){
            String service=entry.getKey().serviceId();
            if(Set.of("io.stream.read","io.stream.write").contains(service))serviceIo=Math.addExact(serviceIo,entry.getValue().bytes());
            if("io.stream.write".equals(service))serviceWrites=Math.addExact(serviceWrites,entry.getValue().bytes());
        }
        List<R8EffectBroker.RootNeed> roots=new ArrayList<>();
        roots.add(new R8EffectBroker.RootNeed(worker.scope().authorization(),R8Policy.RootAccess.CREATE_PRIVATE,root,true));
        for(var source:protectedInputs){
            R8NativeEntryInput.validateRoot(source,grant);
            if(!"ROOT".equals(source.kind()))continue;
            require(!source.root().startsWith(root)&&!root.startsWith(source.root()),"Protected service root overlaps compiler evidence");
            var rootNeed=new R8EffectBroker.RootNeed(worker.scope().authorization(),source.rootAccess(),source.root(),true);
            if(!roots.contains(rootNeed))roots.add(rootNeed);
            for(var file:source.files()){
                var need=new R8EffectBroker.RootNeed(worker.scope().authorization(),file.access(),file.path(source.root()),file.existing());
                if(!roots.contains(need))roots.add(need);
            }
        }
        if(serviceIo>amount(remaining,"io_bytes")||serviceWrites>amount(remaining,"filesystem_write_bytes"))throw new AicException("E_LIMIT","Actual service effect byte bound exceeds remaining EXECUTE allowance");
        long stream=Math.min(grant.profile().cap("per_file_bytes"),grant.profile().cap("artifact_bytes"));
        long total=Math.min(amount(remaining,"io_bytes")-serviceIo,Math.min(amount(remaining,"total_artifact_bytes"),amount(remaining,"filesystem_write_bytes")-serviceWrites));
        long stdout=Math.min(stream,Math.min(amount(remaining,"stdout_bytes"),total/2));
        long stderr=Math.min(stream,Math.min(amount(remaining,"stderr_bytes"),total-stdout));
        require(stdout>0&&stderr>0&&amount(row,"file_entries_available")>=2,"Actual executable stream capacity unavailable");
        Output out=new Output(prefix+"-stdout",prefix+"-stdout","application/octet-stream",stdout,stdout,1);
        Output err=new Output(prefix+"-stderr",prefix+"-stderr","application/octet-stream",stderr,stderr,1);
        long streams=Math.addExact(stdout,stderr);
        Map<String,Long> counters=Map.of("stdout_bytes",stdout,"stderr_bytes",stderr,"io_bytes",Math.addExact(streams,serviceIo),"total_artifact_bytes",streams,"filesystem_write_bytes",Math.addExact(streams,serviceWrites));
        var inventory=R8ControlInventory.from(grant);
        var fields=new java.util.HashSet<>(Set.of("id","version","approval_ref","allowed_ops","filesystem_roots","authorization_expiry","process_tree_limit","child_count",
                "aggregate_stage_budgets","per_stage_wall","per_stage_cpu","per_stage_memory","artifact_bytes","total_artifact_bytes","filesystem_write_bytes","per_path_file_count",
                "total_file_count","stdout_bytes","stderr_bytes","io_bytes","native_cpu_time","native_memory","native_wall_time","native_heap","native_stack_depth","native_steps","native_threads"));
        if(!effects.isEmpty())fields.addAll(Set.of("network_in_bytes","network_out_bytes","network_request_count"));
        inventory.requireScope(fields,Set.of(R8Product.Stage.EXECUTE));
        List<String> controls=inventory.definitions().stream().filter(d->fields.contains(d.field())&&(!d.scope().startsWith("STAGE:")||d.scope().equals("STAGE:EXECUTE"))).map(R8ControlInventory.Definition::id).toList();
        R8MacGuard.HostIsolation mac=null;
        if(grant.host()==R8Product.Host.MACOS){var value=Json.object(row.get("mac_isolation"));Map<String,String> refs=new LinkedHashMap<>();
            Json.object(value.get("actual_evidence_refs")).forEach((key,ref)->refs.put(key,Json.text(ref)));
            mac=new R8MacGuard.HostIsolation(Json.text(value.get("os_version")),Json.text(value.get("sdk_identity")),root,Json.text(value.get("sandbox_sha256")),image.sha256(),refs);}
        return new R8NativeExecutableLaunch.Settings(profiles,root,root,arguments,argumentPlan,environment,roots,out,err,counters,effects,controls,permission,grant.expiry(),
                amount(row,"wall_ms"),amount(row,"cpu_ms"),amount(row,"rss_bytes"),Math.toIntExact(amount(row,"process_limit")),streams,mac,worker.deadline(),worker.deadline(),prefix);
    }
    private static long amount(Map<String,Object> row,String key){return R8Budget.unsigned(row.get(key));}
    private static void require(boolean condition,String reason){if(!condition)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",reason);}
}
