package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeGuardLowering.NativeContext;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import static aic.R8NativeGuardLowering.*;

/** Product-selected standard service recipe and typed private machine-plan construction. */
final class R8NativeServiceLowering {
    private static final String BINDINGS="DP15_FinalStandardServicePlanBindings.jsonl";
    private static final String RECIPES="DP15_FinalStandardServicePlanBindingsRecipes.jsonl";
    private static final String SCHEMA="DP12_FinalNativeServicePlan.schema.json";
    private static final String ENDPOINTS="DP15_FinalStandardServicePlanBindingsEndpoints.jsonl";
    private record Template(Map<String,Object> row,Map<String,Object> recipe,byte[] recipeBytes,List<Map<String,Object>> endpoints){}
    record SelectedRecipe(String serviceId,R8Product.Target target,String route,List<String> orderedSteps,
                          List<Map<String,Object>> allowedEndpointRows,ContentRef recipeRef){
        SelectedRecipe{orderedSteps=List.copyOf(orderedSteps);allowedEndpointRows=List.copyOf(allowedEndpointRows);}
    }
    record ForeignBoundary(R8ForeignBinding.Verified accepted,R8ForeignAuthority authority){ForeignBoundary{Objects.requireNonNull(accepted);Objects.requireNonNull(authority);}}
    /** Actual platform evidence and the two exact typed transition/settlement adapters; the product constructs the step graph. */
    record PlanMaterials(ContentRef transitionKernel,ContentRef transitionBound,List<String> inputIds,List<String> transitionResultIds,
                         ContentRef resultAssembler,ContentRef resultBound,ContentRef resourcePlan,ContentRef guardPlan,ContentRef observabilityPlan,
                         ContentRef continuationPlan,List<Map<String,Object>> explicitForeignEndpoints){
        PlanMaterials{for(Object value:List.of(transitionKernel,transitionBound,resultAssembler,resultBound,resourcePlan,guardPlan,observabilityPlan,continuationPlan))Objects.requireNonNull(value);inputIds=List.copyOf(inputIds);transitionResultIds=List.copyOf(transitionResultIds);explicitForeignEndpoints=explicitForeignEndpoints.stream().map(Map::copyOf).toList();}
    }
    static final String TRANSITION_STEP="service-transition",RESULT_STEP="service-result",RETURN_STEP="service-return",OUTCOME_ID="typed-effect-outcome",RESULT_STATUS="typed-result-status";
    /** Only the actual DI12/15 compiler-owned approved kernel symbols and typed-native adapters. */
    interface Construction {
        PlanMaterials materials(SelectedRecipe selected,R8ServiceDomain.Binding binding,R8NativeHelperPlans.Compiled helper);
        void verifyKernel(SelectedRecipe selected,Map<String,Object> step,ContentRef actualKernel);
        void verifyEndpoint(SelectedRecipe selected,Map<String,Object> endpoint,Map<String,Object> step);
        String kernelSymbol(SelectedRecipe selected,Map<String,Object> step);
        String endpointAdapterSymbol(SelectedRecipe selected,Map<String,Object> endpoint,Map<String,Object> step);
        R8NativeServiceTerminalReceipt.Snapshot captureTerminalSource(R8WordBuilder b,NativeContext context,SelectedRecipe selected,R8NativeProtectedCalls protectedCalls,R8NativeSelector.Admission original,ValueBank values,List<R8NativeValueLowering.Slot> sourceOperands,Label unavailable);
        void emitRegisteredKernel(R8WordBuilder b,NativeContext context,SelectedRecipe selected,Map<String,Object> step,R8NativeProtectedCalls protectedCalls,R8NativeSelector.Admission original,R8NativeServiceTerminalReceipt.Snapshot terminalSource,ValueBank values,List<R8NativeValueLowering.Slot> sourceOperands,List<Reg> arguments,List<Reg> results,Label unresolved);
        void emitRegisteredEndpoint(R8WordBuilder b,NativeContext context,SelectedRecipe selected,Map<String,Object> endpoint,Map<String,Object> step,R8NativeProtectedCalls protectedCalls,R8NativeSelector.Admission original,List<Reg> arguments,List<Reg> results,Label unresolved);
        void verifyObservation(SelectedRecipe selected,Map<String,Object> step);
        R8NativeSyncLowering.Runtime syncRuntime(SelectedRecipe selected,Map<String,Object> step,R8NativeSyncLowering.BoundProvider provider);
        R8NativeBoundaryScalar.Runtime scalarRuntime(SelectedRecipe selected,Map<String,Object> step,R8NativeBoundaryScalar.BoundProvider provider);
        R8NativeIdentityLowering.Runtime identityRuntime(SelectedRecipe selected,Map<String,Object> step,R8NativeIdentityLowering.BoundProvider provider);
        R8NativeExternalVector.Runtime vectorRuntime(SelectedRecipe selected,Map<String,Object> step,R8NativeExternalVector.BoundProvider provider);
        R8NativeCountedService.Runtime countedRuntime(SelectedRecipe selected,Map<String,Object> step,R8NativeCountedService.BoundProvider provider);
        R8NativeTlsLowering.Runtime tlsRuntime(SelectedRecipe selected,Map<String,Object> step,R8NativeTlsLowering.BoundProvider provider);
        R8NativeTimeEnvironmentLowering.Runtime timeEnvironmentRuntime(SelectedRecipe selected,Map<String,Object> step,R8NativeTimeEnvironmentLowering.BoundProvider provider);
        R8NativeActorServices.Runtime actorRuntime(SelectedRecipe selected,Map<String,Object> step,R8NativeActorServices.BoundProvider provider);
        R8NativeStreamControl.Runtime streamRuntime(SelectedRecipe selected,Map<String,Object> step,R8NativeStreamControl.BoundProvider provider);
        R8NativeMemoryService.Runtime memoryRuntime(SelectedRecipe selected,Map<String,Object> step,R8NativeMemoryService.BoundProvider provider);
        R8NativeFileBroker.Runtime fileRuntime(SelectedRecipe selected,Map<String,Object> step,R8NativeFileBroker.BoundProvider provider);
        R8NativeProcessBroker.Runtime processRuntime(SelectedRecipe selected,Map<String,Object> step,R8NativeProcessBroker.BoundProvider provider);
        R8NativeProcessInfoLowering.Runtime processInfoRuntime(SelectedRecipe selected,Map<String,Object> step,R8NativeProcessInfoLowering.BoundProvider provider);
        R8NativeNetworkBroker.Runtime networkRuntime(SelectedRecipe selected,Map<String,Object> step,R8NativeNetworkBroker.BoundProvider provider);
        R8NativeForeignService.Runtime foreignRuntime(SelectedRecipe selected,Map<String,Object> step,R8NativeForeignService.BoundProvider provider);
        R8NativeExternalRegionLowering.Runtime regionRuntime(SelectedRecipe selected,Map<String,Object> step,R8NativeExternalRegionLowering.BoundProvider provider);
    }
    record OriginalOperand(int ordinal,int piece,R8NativeValueLowering.Slot actual){
        OriginalOperand{if(ordinal<0||piece< -1||piece>=Objects.requireNonNull(actual).registers().size())throw invalid("Actual native service source occurrence geometry differs");}
        List<Reg> registers(){return piece<0?actual.registers():List.of(actual.registers().get(piece));}
    }
    record ValueBank(Map<String,List<Reg>> slots,Map<String,Outcome> outcomes,List<Reg> result,Map<String,OriginalOperand> originals){
        ValueBank{
            Map<String,List<Reg>> copy=new LinkedHashMap<>();slots.forEach((id,words)->copy.put(id,List.copyOf(words)));
            slots=Map.copyOf(copy);outcomes=Map.copyOf(outcomes);result=List.copyOf(result);originals=Map.copyOf(originals);
            for(var entry:originals.entrySet())if(!entry.getValue().registers().equals(slots.get(entry.getKey())))throw invalid("Actual service source occurrence register binding differs");
        }
        List<Reg> values(Object ids){
            List<Reg> result=new ArrayList<>();for(Object raw:Json.array(ids)){List<Reg> value=slots.get(Json.text(raw));if(value==null)throw invalid("Actual service plan value slot absent");result.addAll(value);}return List.copyOf(result);
        }
        OriginalOperand original(String id,List<R8NativeValueLowering.Slot> operands){
            OriginalOperand binding=originals.get(id);if(binding==null||binding.ordinal()>=operands.size()||operands.get(binding.ordinal())!=binding.actual()||!binding.registers().equals(slots.get(id)))throw invalid("Actual selected original source occurrence missing or differs");return binding;
        }
    }
    /** Produced by the actual effect/continuation observer, not by an inferred endpoint return code. */
    record Outcome(Reg status,List<Reg> words){Outcome{Objects.requireNonNull(status);words=List.copyOf(words);}}
    private record SyncKernel(R8NativeSyncLowering.BoundProvider provider,Map<String,String> roles,List<String> resultIds,List<String> endpointIds){}
    private record ScalarKernel(R8NativeBoundaryScalar.BoundProvider provider,Map<String,String> roles,List<String> resultIds){}
    private record IdentityKernel(R8NativeIdentityLowering.BoundProvider provider,Map<String,String> roles,List<String> resultIds,List<String> endpointIds){}
    private record VectorKernel(R8NativeExternalVector.BoundProvider provider,Map<String,String> roles,List<String> resultIds){}
    private record CountedKernel(R8NativeCountedService.BoundProvider provider,Map<String,String> roles,List<String> resultIds,List<String> endpointIds){}
    private record PayloadPiece(long offset,int width,List<R8LegalIR.PathStep> path){PayloadPiece{path=List.copyOf(path);}}
    private record TlsKernel(R8NativeTlsLowering.BoundProvider provider,Map<String,String> roles,List<String> resultIds,List<String> endpointIds,aic.R8TypedCore.Type normalType,List<PayloadPiece> normalPieces){}
    private record RegionKernel(R8NativeExternalRegionLowering.BoundProvider provider,Map<String,String> roles,List<String> resultIds){}
    private record StreamKernel(R8NativeStreamControl.BoundProvider provider,Map<String,String> roles,List<String> resultIds,List<String> endpointIds){}
    private record TimeEnvironmentKernel(R8NativeTimeEnvironmentLowering.BoundProvider provider,Map<String,String> roles,List<String> resultIds,List<String> endpointIds,R8TypedCore.Type normalType,List<PayloadPiece> normalPieces){}
    private record ActorKernel(R8NativeActorServices.BoundProvider provider,Map<String,String> roles,List<String> resultIds,List<String> endpointIds,List<String> orderedRoles,List<PayloadPiece> terminalPieces){ActorKernel{terminalPieces=List.copyOf(terminalPieces);}}
    private record MemoryKernel(R8NativeMemoryService.BoundProvider provider,Map<String,String> roles,List<String> resultIds,List<String> endpointIds){}
    private record ObservedResult(Reg completion,Reg observation,Reg errorCode,List<Reg> normal,List<Reg> partial){}
    @FunctionalInterface private interface ObservedTransition {
        ObservedResult emit(R8WordBuilder b,R8NativeManagedLowering.Environment environment,Map<String,R8NativeManagedLowering.ValueShape> inputs,R8NativeManagedLowering.ValueShape normal,R8NativeManagedLowering.ValueShape partial,Construction construction,SelectedRecipe selection,Map<String,Object> step);
    }
    private record ObservedKernel(ObservedTransition transition,Map<String,String> roles,List<String> resultIds,List<String> endpointIds,List<String> orderedRoles,R8TypedCore.Type normalType,List<PayloadPiece> normalPieces,R8TypedCore.Type partialType,List<PayloadPiece> partialPieces){}
    private record ForeignKernel(R8NativeForeignService.BoundProvider provider,Map<String,String> roles,List<String> resultIds,List<String> endpointIds,List<String> orderedRoles,R8TypedCore.Type normalType,List<PayloadPiece> normalPieces,R8TypedCore.Type partialType,List<PayloadPiece> partialPieces){}
    private record KernelBindings(Map<String,SyncKernel> sync,Map<String,ScalarKernel> scalar,Map<String,IdentityKernel> identity,Map<String,VectorKernel> vector,Map<String,CountedKernel> counted,Map<String,TlsKernel> tls,Map<String,RegionKernel> region,Map<String,StreamKernel> stream,Map<String,TimeEnvironmentKernel> timeEnvironment,Map<String,ActorKernel> actor,Map<String,MemoryKernel> memory,Map<String,ObservedKernel> brokers,Map<String,ForeignKernel> foreign){KernelBindings{sync=Map.copyOf(sync);scalar=Map.copyOf(scalar);identity=Map.copyOf(identity);vector=Map.copyOf(vector);counted=Map.copyOf(counted);tls=Map.copyOf(tls);region=Map.copyOf(region);stream=Map.copyOf(stream);timeEnvironment=Map.copyOf(timeEnvironment);actor=Map.copyOf(actor);memory=Map.copyOf(memory);brokers=Map.copyOf(brokers);foreign=Map.copyOf(foreign);}}
    private R8NativeServiceLowering(){}

    private static Map<String,Object> exact(String asset,String key,String value){
        return Json.object(Json.parse(R8Product.current().exactRowAsset(asset,key,value)));
    }
    private static String text(Map<String,Object> row,String key){return Json.text(row.get(key));}
    private static Map<String,Object> referenced(Map<String,Object> ref,String expectedPath,String key){
        if(!expectedPath.equals(text(ref,"path")))throw invalid("Frozen standard-service reference path differs");
        String id=text(ref,"id");byte[] bytes=R8Product.current().exactRowAsset(expectedPath,key,id);
        if(!Archive.sha256(bytes).equals(text(ref,"sha256_no_lf")))throw invalid("Frozen standard-service reference digest differs");
        return Json.object(Json.parse(bytes));
    }
    private static Template template(R8ServiceDomain.Binding binding,R8Product.Target target){
        String id=binding.serviceId();
        // A generic dispatcher binding already resolves the real concrete ServiceId in DI10.
        if(id.equals("service.call"))throw invalid("Dispatcher did not resolve an actual service binding");
        Map<String,Object> row=exact(BINDINGS,"id",id+"@"+target.id);
        if(!id.equals(text(row,"service_id"))||!target.id.equals(text(row,"target")))throw invalid("Exact service/target recipe selection differs");
        Map<String,Object> templateRef=Json.object(row.get("template_ref"));
        Map<String,Object> recipe=referenced(templateRef,RECIPES,"service_id");
        if(!id.equals(text(recipe,"service_id"))||!Objects.equals(recipe.get("route_kind"),row.get("route_kind"))||
                !Objects.equals(recipe.get("ordered_template_steps"),row.get("ordered_plan_steps")))throw invalid("Standard service recipe lineage differs");
        referenced(Json.object(row.get("service_registry_ref")),"DP10_FinalServiceRegistry.jsonl","service_id");
        referenced(Json.object(row.get("mir_construction_ref")),"DP12_FinalServiceMIRConstruction.jsonl","id");
        List<Map<String,Object>> endpoints=new ArrayList<>();
        for(Object raw:Json.array(row.get("native_endpoint_refs"))){
            Map<String,Object> endpoint=Json.object(raw);Map<String,Object> group=referenced(Json.object(endpoint.get("group_ref")),ENDPOINTS,"id");
            Map<String,Object> selected=new LinkedHashMap<>(endpoint);selected.put("verified_group",group);endpoints.add(Map.copyOf(selected));
        }
        return new Template(row,recipe,R8Product.current().exactRowAsset(RECIPES,"service_id",id),List.copyOf(endpoints));
    }
    private record ResultTags(int outcome,int continuation,int token){}
    private static ResultTags resultTags(R8NativeHelperPlans.Compiled helper,R8ServiceDomain.Binding service){
        var slots=helper.result().slots();if(slots.size()!=1||!slots.get(0).type().equals(service.resultType()))throw invalid("Exact typed EffectOutcome result slot required");int outcome=-1,continuation=-1,token=-1;var pieces=slots.get(0).pieces();
        for(int i=0;i<pieces.size();i++){var logical=pieces.get(i).piece();var path=logical.path();if(path.size()!=2)continue;String field=path.get(0).id();var leaf=path.get(1);if(leaf.kind().equals("VARIANT_TAG")){
            if(field.equals("outcome")){if(outcome>=0||logical.bitWidth()!=8)throw invalid("Exact EffectValue tag geometry differs");outcome=i;}
            else if(field.equals("continuation")){if(continuation>=0||logical.bitWidth()!=8)throw invalid("Exact Continuation tag geometry differs");continuation=i;}
        }else if(field.equals("continuation")&&leaf.id().equals("AVAILABLE")){if(token>=0||logical.bitWidth()!=64||!logical.type().equals(service.tokenType()))throw invalid("Exact Continuation effect token geometry differs");token=i;}}
        if(outcome<0||continuation<0||token<0)throw invalid("Exact EffectOutcome observation/continuation entries missing");return new ResultTags(outcome,continuation,token);
    }
    static final class BoundPlan {
        private final SelectedRecipe selection;private final R8ServiceDomain.Binding binding;
        private final Map<String,Object> plan;private final ContentRef ref;private final Construction construction;private final KernelBindings kernels;private final ResultTags tags;private final String transitionStatus;
        private BoundPlan(SelectedRecipe selection,R8ServiceDomain.Binding binding,Map<String,Object> plan,ContentRef ref,Construction construction,KernelBindings kernels,ResultTags tags,String transitionStatus){
            this.selection=selection;this.binding=binding;this.plan=Map.copyOf(plan);this.ref=ref;this.construction=construction;this.kernels=kernels;this.tags=tags;this.transitionStatus=transitionStatus;
        }
        ContentRef reference(){return ref;}
        SelectedRecipe selection(){return selection;}
        Map<String,Object> plan(){return plan;}
    }
    static BoundPlan construct(R8EvidenceStore store,R8Budget.Profile budget,String id,R8ServiceDomain.Binding binding,R8Product.Target target,
                               R8NativeHelperPlans.Compiled helper,R8NativeHelperPlans.RegistryBinding registry,R8LogicalLayout.Layouts layouts,Construction actual,ForeignBoundary foreign){
        Objects.requireNonNull(actual,"Product-owned native recipe construction required");if(binding.serviceId().equals("call.foreign")!=(foreign!=null))throw invalid("Exact accepted DP09 foreign boundary required only for declared foreign call");
        Template template=template(binding,target);store.verifyPresent(binding.ref());
        R8StandardServiceRoute.Descriptor descriptor=binding.serviceId().equals("call.foreign")?null:R8StandardServiceRoute.verify(store,budget,binding,target);
        ContentRef recipe=descriptor==null?store.putBytes(id+"-recipe","application/json",template.recipeBytes()):descriptor.reference();
        SelectedRecipe selected=new SelectedRecipe(binding.serviceId(),target,text(template.row(),"route_kind"),
                Json.array(template.recipe().get("ordered_template_steps")).stream().map(Json::text).toList(),template.endpoints(),recipe);
        var materials=Objects.requireNonNull(actual.materials(selected,binding,helper));
        Map<String,Object> wire=constructPlan(store,budget,id,selected,binding,helper,registry,descriptor,materials);
        R8Schema.ofAsset(SCHEMA).validate("NativeServicePlan",wire);
        if(!Objects.equals(wire.get("service_binding"),binding.document())||!Objects.equals(wire.get("selected_recipe_ref"),recipe.wire())||
                !Objects.equals(wire.get("helper_id"),helper.id())||!Objects.equals(wire.get("target_abi_ref"),registry.targetAbi())||
                !Objects.equals(wire.get("argument_layout_ref"),helper.args().ref().wire())||!Objects.equals(wire.get("result_layout_ref"),helper.result().ref().wire()))
            throw invalid("Generated native plan does not bind actual accepted service/recipe");
        if(descriptor!=null&&(!Objects.equals(wire.get("plan_id"),descriptor.profile().get("id"))||!Objects.equals(wire.get("endpoints"),descriptor.document().get("selected_endpoints"))))throw invalid("Native plan does not implement the exact sealed standard route descriptor");
        var kernels=validate(store,budget,selected,binding,helper,registry,layouts,wire,actual,foreign);
        ContentRef plan=store.putJson(id,SCHEMA,"NativeServicePlan",wire);
        return new BoundPlan(selected,binding,wire,plan,actual,kernels,resultTags(helper,binding),materials.transitionResultIds().get(0));
    }
    private static List<String> resultIds(R8NativeHelperPlans.Compiled helper){
        int pieces=0;for(var slot:helper.result().slots())pieces=Math.addExact(pieces,slot.pieces().size());var result=new ArrayList<String>();result.add(RESULT_STATUS);for(int i=0;i<pieces;i++)result.add("typed-result-"+i);return List.copyOf(result);
    }
    private static Map<String,Object> constructPlan(R8EvidenceStore store,R8Budget.Profile budget,String artifact,SelectedRecipe selected,R8ServiceDomain.Binding service,R8NativeHelperPlans.Compiled helper,R8NativeHelperPlans.RegistryBinding registry,R8StandardServiceRoute.Descriptor descriptor,PlanMaterials materials){
        for(ContentRef ref:List.of(materials.transitionKernel(),materials.transitionBound(),materials.resultAssembler(),materials.resultBound(),materials.resourcePlan(),materials.guardPlan(),materials.observabilityPlan(),materials.continuationPlan()))store.verifyPresent(ref);
        List<String> typed=resultIds(helper);Set<String> occupied=new LinkedHashSet<>(materials.inputIds());if(materials.transitionResultIds().isEmpty()||materials.transitionResultIds().stream().distinct().count()!=materials.transitionResultIds().size())throw invalid("Exact service transition result identities required");for(String id:materials.transitionResultIds())if(!occupied.add(id))throw invalid("Service transition reuses original source slot identity");for(String id:typed)if(!occupied.add(id))throw invalid("Typed service result overlaps an original or transition slot identity");
        if(descriptor!=null&&!materials.explicitForeignEndpoints().isEmpty())throw invalid("A standard service cannot introduce explicit foreign endpoints");
        List<Map<String,Object>> endpoints=descriptor==null?materials.explicitForeignEndpoints():Json.array(descriptor.document().get("selected_endpoints")).stream().map(Json::object).toList();String planId=descriptor==null?Json.text(Json.object(service.document().get("native_route")).get("id")):Json.text(descriptor.profile().get("id"));
        // The selected transition owns its internal observed branches and reservations. The next step constructs only its exact typed settlement.
        Map<String,Object> transition=Json.obj("kind","MANAGED_KERNEL","step_id",TRANSITION_STEP,"kernel_ref",materials.transitionKernel().wire(),"argument_value_refs",materials.inputIds(),"result_value_refs",materials.transitionResultIds(),"bound_ref",materials.transitionBound().wire());
        Map<String,Object> assembly=Json.obj("kind","NativeServiceResultKernel/1","service_id",selected.serviceId(),"target",selected.target().id,"selected_recipe_ref",selected.recipeRef().wire(),"service_binding_ref",service.ref().wire(),"step_id",RESULT_STEP,"transition_kernel_ref",materials.transitionKernel().wire(),"transition_result_ids",materials.transitionResultIds(),"result_ids",typed,"result_layout_ref",helper.result().ref().wire(),"result_type_id",service.resultType().id(),"complete_type_id",service.t(),"error_type_id",service.e(),"partial_type_id",service.p(),"effect_domain_id",service.d(),"actual_assembler_ref",materials.resultAssembler().wire(),"actual_bound_ref",materials.resultBound().wire(),"observation_plan_ref",materials.observabilityPlan().wire(),"continuation_plan_ref",materials.continuationPlan().wire());
        ContentRef assemblyRef=store.putBytes(artifact+"-typed-result-kernel","application/json",Json.canonicalBytes(assembly,budget.cap("per_file_bytes"),Math.toIntExact(budget.cap("parse_depth")),store::checkpointGuarded));
        Map<String,Object> result=Json.obj("kind","MANAGED_KERNEL","step_id",RESULT_STEP,"kernel_ref",assemblyRef.wire(),"argument_value_refs",materials.transitionResultIds(),"result_value_refs",typed,"bound_ref",materials.resultBound().wire());
        Map<String,Object> returned=Json.obj("kind","RETURN_OBSERVED","step_id",RETURN_STEP,"typed_outcome_id",OUTCOME_ID,"continuation_evidence_ref",materials.continuationPlan().wire());
        return Json.obj("schema","AIC.NativeServicePlan/1","plan_id",planId,"service_binding",service.document(),"selected_recipe_ref",selected.recipeRef().wire(),"helper_id",helper.id(),"target_abi_ref",registry.targetAbi(),"argument_layout_ref",helper.args().ref().wire(),"result_layout_ref",helper.result().ref().wire(),"resource_plan_ref",materials.resourcePlan().wire(),"guard_plan_ref",materials.guardPlan().wire(),"entry_block_id","service-entry","endpoints",endpoints,"blocks",List.of(Json.obj("id","service-entry","steps",List.of(transition,result,returned))),"observability_plan_ref",materials.observabilityPlan().wire(),"continuation_plan_ref",materials.continuationPlan().wire());
    }
    private static Map<String,Map<String,Object>> byId(Object rows,String key){
        Map<String,Map<String,Object>> map=new LinkedHashMap<>();
        for(Object raw:Json.array(rows)){Map<String,Object> row=Json.object(raw);String id=text(row,key);if(map.putIfAbsent(id,row)!=null)throw invalid("Repeated native plan identity "+id);}
        return map;
    }
    private static ContentRef present(R8EvidenceStore store,Map<String,Object> row,String key){
        ContentRef ref=ContentRef.read(row.get(key));store.verifyPresent(ref);return ref;
    }
    private static List<String> syncRoles(String service){return switch(service){
        case "mutex.lock"->List.of("resource","deadline","effect");case "condition.wait"->List.of("resource","related","deadline","effect");
        case "semaphore.acquire"->List.of("resource","count","deadline","effect");case "semaphore.release","semaphore.create"->List.of("resource","count","effect");
        case "once.run"->List.of("resource","initializer","effect");default->List.of("resource","effect");};}
    static ContentRef syncKernel(R8EvidenceStore store,R8Budget.Profile budget,String artifact,SelectedRecipe selection,String stepId,ContentRef provider,Map<String,String> roles,List<String> results,List<String> endpoints){
        if(!R8NativeSyncLowering.supportsService(selection.serviceId()))throw invalid("Selected service has no actual synchronization transition kernel");store.verifyPresent(provider);
        if(!roles.keySet().equals(Set.copyOf(syncRoles(selection.serviceId())))||results.size()!=(selection.serviceId().endsWith(".create")?4:3))throw invalid("Exact synchronization kernel slot roles required");
        if(endpoints.isEmpty()||endpoints.stream().distinct().count()!=endpoints.size())throw invalid("Exact synchronization kernel physical endpoint population required");
        var doc=Json.obj("kind","NativeSyncTransitionKernel/1","service_id",selection.serviceId(),"target",selection.target().id,"selected_recipe_ref",selection.recipeRef().wire(),"step_id",stepId,"provider_ref",provider.wire(),"argument_roles",roles,"result_ids",results,"endpoint_ids",endpoints);
        return store.putBytes(artifact,"application/json",Json.canonicalBytes(doc,budget.cap("per_file_bytes"),Math.toIntExact(budget.cap("parse_depth")),store::checkpointGuarded));
    }
    private static SyncKernel syncKernel(R8EvidenceStore store,SelectedRecipe selected,Map<String,Object> step,ContentRef kernel){
        if(!R8NativeSyncLowering.supportsService(selected.serviceId())||!"application/json".equals(kernel.mediaType()))return null;
        var doc=store.readJson(kernel);if(!"NativeSyncTransitionKernel/1".equals(doc.get("kind")))return null;
        if(!doc.keySet().equals(Set.of("kind","service_id","target","selected_recipe_ref","step_id","provider_ref","argument_roles","result_ids","endpoint_ids"))||!selected.serviceId().equals(doc.get("service_id"))||!selected.target().id.equals(doc.get("target"))||!selected.recipeRef().wire().equals(doc.get("selected_recipe_ref"))||!step.get("step_id").equals(doc.get("step_id")))throw invalid("Actual synchronization transition kernel selection differs");
        Map<String,String> roles=new LinkedHashMap<>();Json.object(doc.get("argument_roles")).forEach((role,slot)->roles.put(role,Json.text(slot)));List<String> order=syncRoles(selected.serviceId());
        if(!roles.keySet().equals(Set.copyOf(order))||!order.stream().map(roles::get).toList().equals(Json.array(step.get("argument_value_refs"))))throw invalid("Actual synchronization kernel arguments differ from the exact admitted roles");
        List<String> resultIds=Json.array(doc.get("result_ids")).stream().map(Json::text).toList();int resultCount=selected.serviceId().endsWith(".create")?4:3;if(resultIds.size()!=resultCount||resultIds.stream().distinct().count()!=resultCount||!resultIds.equals(Json.array(step.get("result_value_refs"))))throw invalid("Actual synchronization kernel output observation roles differ");
        List<String> endpoints=Json.array(doc.get("endpoint_ids")).stream().map(Json::text).toList();if(endpoints.isEmpty()||endpoints.stream().distinct().count()!=endpoints.size())throw invalid("Actual synchronization endpoint population differs");
        return new SyncKernel(R8NativeSyncLowering.bind(store,selected,ContentRef.read(doc.get("provider_ref"))),Map.copyOf(roles),resultIds,endpoints);
    }
    private static List<String> scalarRoles(String service,int parts){List<String> roles=new ArrayList<>(List.of("pointer","capability","token"));if(R8NativeBoundaryScalar.writes(service))for(int i=0;i<parts;i++)roles.add("input"+i);return List.copyOf(roles);}
    static ContentRef scalarKernel(R8EvidenceStore store,R8Budget.Profile budget,String artifact,SelectedRecipe selection,String stepId,ContentRef provider,Map<String,String> roles,List<String> results){
        if(!R8NativeBoundaryScalar.supports(selection.serviceId()))throw invalid("Selected service has no actual external scalar transition kernel");store.verifyPresent(provider);
        var doc=Json.obj("kind","NativeBoundaryScalarKernel/1","service_id",selection.serviceId(),"target",selection.target().id,"selected_recipe_ref",selection.recipeRef().wire(),"step_id",stepId,"provider_ref",provider.wire(),"argument_roles",roles,"result_ids",results);
        return store.putBytes(artifact,"application/json",Json.canonicalBytes(doc,budget.cap("per_file_bytes"),Math.toIntExact(budget.cap("parse_depth")),store::checkpointGuarded));
    }
    private static ScalarKernel scalarKernel(R8EvidenceStore store,SelectedRecipe selected,R8ServiceDomain.Binding service,R8NativeHelperPlans.RegistryBinding registry,R8LogicalLayout.Layouts layouts,Map<String,Object> step,ContentRef ref){
        if(!R8NativeBoundaryScalar.supports(selected.serviceId())||!"application/json".equals(ref.mediaType()))return null;var doc=store.readJson(ref);if(!"NativeBoundaryScalarKernel/1".equals(doc.get("kind")))return null;
        if(!doc.keySet().equals(Set.of("kind","service_id","target","selected_recipe_ref","step_id","provider_ref","argument_roles","result_ids"))||!selected.serviceId().equals(doc.get("service_id"))||!selected.target().id.equals(doc.get("target"))||!selected.recipeRef().wire().equals(doc.get("selected_recipe_ref"))||!step.get("step_id").equals(doc.get("step_id")))throw invalid("Actual external scalar transition selection differs");
        var pointer=service.argumentTypes().get(0);var scalar=service.context().graph().type(pointer.referentTypeId());int pieces=(R8NativeBoundaryScalar.width(scalar)+63)/64;
        var order=scalarRoles(selected.serviceId(),pieces);Map<String,String> roles=new LinkedHashMap<>();Json.object(doc.get("argument_roles")).forEach((role,slot)->roles.put(role,Json.text(slot)));
        if(!roles.keySet().equals(Set.copyOf(order))||!order.stream().map(roles::get).toList().equals(Json.array(step.get("argument_value_refs"))))throw invalid("Actual external scalar ordered argument roles differ");
        List<String> results=Json.array(doc.get("result_ids")).stream().map(Json::text).toList();int count=4+(R8NativeBoundaryScalar.writes(selected.serviceId())?0:pieces);
        if(results.size()!=count||results.stream().distinct().count()!=count||!results.equals(Json.array(step.get("result_value_refs"))))throw invalid("Actual external scalar result observation roles differ");
        var provider=R8NativeBoundaryScalar.bind(store,selected,ContentRef.read(doc.get("provider_ref")),scalar,layouts.get(scalar.id()).alignment().longValueExact(),registry.type(scalar.id()),registry.type(pointer.id()));
        return new ScalarKernel(provider,Map.copyOf(roles),results);
    }
    private static List<String> identityRoles(String service){return service.equals("thread.current")?List.of("capability","effect"):List.of("argument","capability","effect");}
    static ContentRef identityKernel(R8EvidenceStore store,R8Budget.Profile budget,String artifact,SelectedRecipe selection,String stepId,ContentRef provider,Map<String,String> roles,List<String> results,List<String> endpoints){
        if(!R8NativeIdentityLowering.supportsService(selection.serviceId()))throw invalid("Selected service has no actual identity kernel");store.verifyPresent(provider);
        var doc=Json.obj("kind","NativeIdentityKernel/1","service_id",selection.serviceId(),"target",selection.target().id,"selected_recipe_ref",selection.recipeRef().wire(),"step_id",stepId,"provider_ref",provider.wire(),"argument_roles",roles,"result_ids",results,"endpoint_ids",endpoints);
        return store.putBytes(artifact,"application/json",Json.canonicalBytes(doc,budget.cap("per_file_bytes"),Math.toIntExact(budget.cap("parse_depth")),store::checkpointGuarded));
    }
    private static IdentityKernel identityKernel(R8EvidenceStore store,R8Budget.Profile budget,SelectedRecipe selected,R8ServiceDomain.Binding service,Map<String,Object> step,ContentRef ref){
        if(!R8NativeIdentityLowering.supportsService(selected.serviceId())||!"application/json".equals(ref.mediaType()))return null;var doc=store.readJson(ref);if(!"NativeIdentityKernel/1".equals(doc.get("kind")))return null;
        if(!doc.keySet().equals(Set.of("kind","service_id","target","selected_recipe_ref","step_id","provider_ref","argument_roles","result_ids","endpoint_ids"))||!selected.serviceId().equals(doc.get("service_id"))||!selected.target().id.equals(doc.get("target"))||!selected.recipeRef().wire().equals(doc.get("selected_recipe_ref"))||!step.get("step_id").equals(doc.get("step_id")))throw invalid("Actual identity kernel selection differs");
        List<String> order=identityRoles(selected.serviceId());Map<String,String> roles=new LinkedHashMap<>();Json.object(doc.get("argument_roles")).forEach((role,slot)->roles.put(role,Json.text(slot)));
        if(!roles.keySet().equals(Set.copyOf(order))||!order.stream().map(roles::get).toList().equals(Json.array(step.get("argument_value_refs"))))throw invalid("Actual identity ordered argument roles differ");
        List<String> results=Json.array(doc.get("result_ids")).stream().map(Json::text).toList();int count=selected.serviceId().equals("thread.current")?8:9;
        if(results.size()!=count||results.stream().distinct().count()!=count||!results.equals(Json.array(step.get("result_value_refs"))))throw invalid("Actual identity result observation roles differ");
        List<String> endpoints=Json.array(doc.get("endpoint_ids")).stream().map(Json::text).toList();if(endpoints.stream().distinct().count()!=endpoints.size()||selected.serviceId().equals("thread.current")==endpoints.isEmpty())throw invalid("Actual identity native endpoint population differs");
        var provider=R8NativeIdentityLowering.bind(store,budget,selected,service,ContentRef.read(doc.get("provider_ref")));return new IdentityKernel(provider,Map.copyOf(roles),results,endpoints);
    }
    private static List<String> vectorRoles(R8NativeExternalVector.BoundProvider provider){String service=provider.recipe.serviceId();List<String> order=new ArrayList<>();order.add("base");if(R8NativeExternalVector.writes(service))order.add("value");if(R8NativeExternalVector.masked(service))order.add("mask");if(provider.merge)order.add("merge");order.addAll(List.of("capability","effect"));return List.copyOf(order);}
    static ContentRef vectorKernel(R8EvidenceStore store,R8Budget.Profile budget,String artifact,SelectedRecipe selection,String stepId,ContentRef provider,Map<String,String> roles,List<String> results){
        if(!R8NativeExternalVector.supports(selection.serviceId()))throw invalid("Selected service has no actual external vector kernel");store.verifyPresent(provider);
        var doc=Json.obj("kind","NativeExternalVectorKernel/1","service_id",selection.serviceId(),"target",selection.target().id,"selected_recipe_ref",selection.recipeRef().wire(),"step_id",stepId,"provider_ref",provider.wire(),"argument_roles",roles,"result_ids",results);
        return store.putBytes(artifact,"application/json",Json.canonicalBytes(doc,budget.cap("per_file_bytes"),Math.toIntExact(budget.cap("parse_depth")),store::checkpointGuarded));
    }
    private static VectorKernel vectorKernel(R8EvidenceStore store,SelectedRecipe selected,R8ServiceDomain.Binding service,R8LogicalLayout.Layouts layouts,Map<String,Object> step,ContentRef ref){
        if(!R8NativeExternalVector.supports(selected.serviceId())||!"application/json".equals(ref.mediaType()))return null;var doc=store.readJson(ref);if(!"NativeExternalVectorKernel/1".equals(doc.get("kind")))return null;
        if(!doc.keySet().equals(Set.of("kind","service_id","target","selected_recipe_ref","step_id","provider_ref","argument_roles","result_ids"))||!selected.serviceId().equals(doc.get("service_id"))||!selected.target().id.equals(doc.get("target"))||!selected.recipeRef().wire().equals(doc.get("selected_recipe_ref"))||!step.get("step_id").equals(doc.get("step_id")))throw invalid("Actual external vector transition selection differs");
        var provider=R8NativeExternalVector.bind(store,selected,service,ContentRef.read(doc.get("provider_ref")),layouts);List<String> order=vectorRoles(provider);Map<String,String> roles=new LinkedHashMap<>();Json.object(doc.get("argument_roles")).forEach((role,slot)->roles.put(role,Json.text(slot)));
        if(!roles.keySet().equals(Set.copyOf(order))||!order.stream().map(roles::get).toList().equals(Json.array(step.get("argument_value_refs"))))throw invalid("Actual external vector ordered argument roles differ");
        List<String> results=Json.array(doc.get("result_ids")).stream().map(Json::text).toList();int count=Math.addExact(4,R8NativeExternalVector.writes(selected.serviceId())?0:Math.multiplyExact(provider.count,provider.words));
        if(results.size()!=count||results.stream().distinct().count()!=count||!results.equals(Json.array(step.get("result_value_refs"))))throw invalid("Actual external vector result observation roles differ");return new VectorKernel(provider,Map.copyOf(roles),results);
    }
    private record KernelSpec(ContentRef provider,Map<String,String> roles,List<String> results,List<String> endpoints){}
    static ContentRef selectedKernel(R8EvidenceStore store,R8Budget.Profile budget,String artifact,String kind,SelectedRecipe selected,String stepId,ContentRef provider,Map<String,String> roles,List<String> results,List<String> endpoints){
        if(!Set.of("NativeCountedServiceKernel/1","NativeTlsKernel/1","NativeExternalRegionKernel/1","NativeStreamControlKernel/1","NativeTimeEnvironmentKernel/1","NativeActorServiceKernel/1","NativeMemoryServiceKernel/1","NativeObservedServiceKernel/1","NativeForeignServiceKernel/1").contains(kind))throw invalid("Unknown product-owned selected kernel kind");store.verifyPresent(provider);
        var doc=Json.obj("kind",kind,"service_id",selected.serviceId(),"target",selected.target().id,"selected_recipe_ref",selected.recipeRef().wire(),"step_id",stepId,"provider_ref",provider.wire(),"argument_roles",roles,"result_ids",results,"endpoint_ids",endpoints);
        return store.putBytes(artifact,"application/json",Json.canonicalBytes(doc,budget.cap("per_file_bytes"),Math.toIntExact(budget.cap("parse_depth")),store::checkpointGuarded));
    }
    private static KernelSpec selectedKernel(R8EvidenceStore store,SelectedRecipe selected,Map<String,Object> step,ContentRef ref,String kind,List<String> order,int outputCount){
        if(!"application/json".equals(ref.mediaType()))return null;Map<String,Object> doc=store.readJson(ref);if(!kind.equals(doc.get("kind")))return null;
        if(!doc.keySet().equals(Set.of("kind","service_id","target","selected_recipe_ref","step_id","provider_ref","argument_roles","result_ids","endpoint_ids"))||!selected.serviceId().equals(doc.get("service_id"))||!selected.target().id.equals(doc.get("target"))||!selected.recipeRef().wire().equals(doc.get("selected_recipe_ref"))||!step.get("step_id").equals(doc.get("step_id")))throw invalid("Actual selected kernel identity differs");
        Map<String,String> roles=new LinkedHashMap<>();Json.object(doc.get("argument_roles")).forEach((role,slot)->roles.put(role,Json.text(slot)));if(!roles.keySet().equals(Set.copyOf(order))||!order.stream().map(roles::get).toList().equals(Json.array(step.get("argument_value_refs"))))throw invalid("Actual selected kernel ordered source operand roles differ");
        List<String> outputs=Json.array(doc.get("result_ids")).stream().map(Json::text).toList(),endpoints=Json.array(doc.get("endpoint_ids")).stream().map(Json::text).toList();if(outputs.size()!=outputCount||outputs.stream().distinct().count()!=outputCount||!outputs.equals(Json.array(step.get("result_value_refs")))||endpoints.stream().distinct().count()!=endpoints.size())throw invalid("Actual selected kernel output or endpoint population differs");
        return new KernelSpec(ContentRef.read(doc.get("provider_ref")),Map.copyOf(roles),outputs,endpoints);
    }
    private static List<String> countedRoles(String service){if(service.equals("os.random.bytes"))return List.of("capability","length","effect");if(service.equals("io.console.write"))return List.of("capability","buffer","effect");return List.of("capability","buffer","length","effect");}
    private static CountedKernel countedKernel(R8EvidenceStore store,R8Budget.Profile budget,SelectedRecipe selected,R8ServiceDomain.Binding service,Map<String,Object> step,ContentRef ref){
        if(!R8NativeCountedService.supports(selected.serviceId()))return null;KernelSpec spec=selectedKernel(store,selected,step,ref,"NativeCountedServiceKernel/1",countedRoles(selected.serviceId()),7);if(spec==null)return null;
        var provider=R8NativeCountedService.bind(store,budget,selected,service,spec.provider());if(!spec.endpoints().equals(provider.endpoints.stream().map(e->text(e,"endpoint_id")).toList()))throw invalid("Actual counted service kernel endpoints differ");return new CountedKernel(provider,spec.roles(),spec.results(),spec.endpoints());
    }
    private static List<String> streamRoles(String service){return service.equals("io.stream.seek")?List.of("handle","offset","origin","effect"):List.of("handle","effect");}
    private static StreamKernel streamKernel(R8EvidenceStore store,R8Budget.Profile budget,SelectedRecipe selected,R8ServiceDomain.Binding service,Map<String,Object> step,ContentRef ref){
        if(!R8NativeStreamControl.supports(selected.serviceId()))return null;KernelSpec spec=selectedKernel(store,selected,step,ref,"NativeStreamControlKernel/1",streamRoles(selected.serviceId()),9);if(spec==null)return null;
        var provider=R8NativeStreamControl.bind(store,budget,selected,service,spec.provider());if(!spec.endpoints().equals(provider.endpoints.stream().map(e->text(e,"endpoint_id")).toList()))throw invalid("Actual stream control endpoints differ");
        return new StreamKernel(provider,spec.roles(),spec.results(),spec.endpoints());
    }
    private static List<String> timeEnvironmentRoles(String service){return List.of("capability",service.equals("os.time.now")?"clock":"name","effect");}
    private static TimeEnvironmentKernel timeEnvironmentKernel(R8EvidenceStore store,R8Budget.Profile budget,SelectedRecipe selected,R8ServiceDomain.Binding service,R8NativeHelperPlans.Compiled helper,R8LogicalLayout.Layouts layouts,Map<String,Object> step,ContentRef ref){
        if(!R8NativeTimeEnvironmentLowering.supportsService(selected.serviceId()))return null;List<PayloadPiece> pieces=normalPayload(helper,layouts,service);KernelSpec spec=selectedKernel(store,selected,step,ref,"NativeTimeEnvironmentKernel/1",timeEnvironmentRoles(selected.serviceId()),Math.addExact(3,pieces.size()));if(spec==null)return null;
        var provider=R8NativeTimeEnvironmentLowering.bind(store,budget,selected,service,spec.provider());if(spec.endpoints().isEmpty())throw invalid("Actual time/environment endpoint population missing");return new TimeEnvironmentKernel(provider,spec.roles(),spec.results(),spec.endpoints(),service.context().graph().type(service.t()),pieces);
    }
    private static List<String> actorRoles(String service,R8ServiceDomain.Binding binding){
        if(service.endsWith(".spawn")){
            if(binding.argumentTypes().isEmpty())throw invalid("Actual actor spawn entry missing");List<String> roles=new ArrayList<>(List.of("entry"));for(int i=1;i<binding.argumentTypes().size();i++)roles.add("arg"+(i-1));roles.addAll(List.of("capability","effect"));return List.copyOf(roles);
        }return switch(service){case "thread.join","task.await"->List.of("handle","deadline","effect");case "thread.detach"->List.of("handle","effect");case "task.cancel"->List.of("handle","reason","effect");default->throw invalid("Unknown actor transition roles");};
    }
    private static ActorKernel actorKernel(R8EvidenceStore store,R8Budget.Profile budget,SelectedRecipe selected,R8ServiceDomain.Binding service,R8NativeHelperPlans.Compiled helper,R8LogicalLayout.Layouts layouts,Map<String,Object> step,ContentRef ref){
        if(!R8NativeActorServices.supportsService(selected.serviceId()))return null;List<String> order=actorRoles(selected.serviceId(),service);boolean join=Set.of("thread.join","task.await").contains(selected.serviceId());List<PayloadPiece> terminal=join?partialPayload(helper,layouts,service):List.of();
        KernelSpec spec=selectedKernel(store,selected,step,ref,"NativeActorServiceKernel/1",order,Math.addExact(6,terminal.size()));if(spec==null)return null;
        var provider=R8NativeActorServices.bind(store,budget,selected,service,spec.provider());return new ActorKernel(provider,spec.roles(),spec.results(),spec.endpoints(),order,terminal);
    }
    private static List<String> memoryRoles(String service){return service.equals("memory.allocate")?List.of("size","alignment","capability","effect"):List.of("base","capability","effect");}
    private static MemoryKernel memoryKernel(R8EvidenceStore store,R8Budget.Profile budget,SelectedRecipe selected,R8ServiceDomain.Binding service,Map<String,Object> step,ContentRef ref){
        if(!R8NativeMemoryService.supportsService(selected.serviceId()))return null;KernelSpec spec=selectedKernel(store,selected,step,ref,"NativeMemoryServiceKernel/1",memoryRoles(selected.serviceId()),4);if(spec==null)return null;
        var provider=R8NativeMemoryService.bind(store,budget,selected,service,spec.provider());if(!spec.endpoints().equals(provider.endpoints.stream().map(e->text(e,"endpoint_id")).toList()))throw invalid("Actual managed-memory service endpoints differ");return new MemoryKernel(provider,spec.roles(),spec.results(),spec.endpoints());
    }
    private static boolean observedService(String service){return R8NativeFileBroker.supports(service)||R8NativeProcessBroker.supportsService(service)||R8NativeNetworkBroker.supportsService(service)||R8NativeProcessInfoLowering.supportsService(service);}
    private static List<String> observedRoles(String service){return switch(service){
        case "io.file.open"->List.of("root","path","mode","effect");case "io.file.delete","file.identity.observe"->List.of("root","path","effect");
        case "os.process.spawn"->List.of("capability","program","launch_context","effect");case "os.process.wait"->List.of("capability","deadline","effect");case "process.handle.close"->List.of("capability","effect");
        case "os.network.request"->List.of("capability","endpoint","request","effect");case "os.process.info"->List.of("capability","selector","effect");default->throw invalid("Unknown actual broker role");};}
    private static ObservedKernel observedKernel(R8EvidenceStore store,R8Budget.Profile budget,SelectedRecipe selected,R8ServiceDomain.Binding service,R8NativeHelperPlans.Compiled helper,R8LogicalLayout.Layouts layouts,Map<String,Object> step,ContentRef ref){
        if(!observedService(selected.serviceId()))return null;List<String> order=observedRoles(selected.serviceId());List<PayloadPiece> normal=normalPayload(helper,layouts,service),partial=partialPayload(helper,layouts,service);int count=Math.addExact(3,Math.addExact(normal.size(),partial.size()));KernelSpec spec=selectedKernel(store,selected,step,ref,"NativeObservedServiceKernel/1",order,count);if(spec==null)return null;
        ObservedTransition transition;String id=selected.serviceId();
        if(R8NativeFileBroker.supports(id)){
            var provider=R8NativeFileBroker.bind(store,budget,selected,service,spec.provider());transition=(b,environment,inputs,n,p,construction,selection,actualStep)->{
                var runtime=Objects.requireNonNull(construction.fileRuntime(selection,actualStep,provider));if(runtime.provider()!=provider)throw invalid("Actual file runtime provider differs");var result=R8NativeFileBroker.emit(b,runtime,new R8NativeFileBroker.Request(environment,inputs.get("root"),inputs.get("path"),inputs.get("mode"),inputs.get("effect"),n,p));return new ObservedResult(result.completion(),result.observation(),result.errorCode(),result.normal(),result.partial());};
        }else if(R8NativeProcessBroker.supportsService(id)){
            var provider=R8NativeProcessBroker.bind(store,budget,selected,service,spec.provider());transition=(b,environment,inputs,n,p,construction,selection,actualStep)->{
                var runtime=Objects.requireNonNull(construction.processRuntime(selection,actualStep,provider));if(runtime.provider()!=provider)throw invalid("Actual process runtime provider differs");var result=R8NativeProcessBroker.emit(b,runtime,new R8NativeProcessBroker.Request(environment,inputs.get("capability"),inputs.get("program"),inputs.get("launch_context"),inputs.get("deadline"),inputs.get("effect"),n,p));return new ObservedResult(result.completion(),result.observation(),result.errorCode(),result.normal(),result.partial());};
        }else if(R8NativeProcessInfoLowering.supportsService(id)){
            var provider=R8NativeProcessInfoLowering.bind(store,budget,selected,service,spec.provider());transition=(b,environment,inputs,n,p,construction,selection,actualStep)->{
                var runtime=Objects.requireNonNull(construction.processInfoRuntime(selection,actualStep,provider));if(runtime.provider()!=provider)throw invalid("Actual process-info runtime provider differs");var result=R8NativeProcessInfoLowering.emit(b,runtime,new R8NativeProcessInfoLowering.Request(environment,inputs.get("capability"),inputs.get("selector"),inputs.get("effect"),n,p));return new ObservedResult(result.completion(),result.observation(),result.errorCode(),result.normal(),result.partial());};
        }else{
            var provider=R8NativeNetworkBroker.bind(store,budget,selected,service,spec.provider());transition=(b,environment,inputs,n,p,construction,selection,actualStep)->{
                var runtime=Objects.requireNonNull(construction.networkRuntime(selection,actualStep,provider));if(runtime.provider()!=provider)throw invalid("Actual network runtime provider differs");var result=R8NativeNetworkBroker.emit(b,runtime,new R8NativeNetworkBroker.Request(environment,inputs.get("capability"),inputs.get("endpoint"),inputs.get("request"),inputs.get("effect"),n,p));return new ObservedResult(result.completion(),result.observation(),result.errorCode(),result.normal(),result.partial());};
        }
        return new ObservedKernel(transition,spec.roles(),spec.results(),spec.endpoints(),order,service.t().equals("void")?null:service.context().graph().type(service.t()),normal,service.p().equals("void")?null:service.context().graph().type(service.p()),partial);
    }
    private static List<String> foreignRoles(R8ServiceDomain.Binding service){var roles=new ArrayList<String>();for(int i=0;i<service.argumentTypes().size();i++)roles.add("arg"+i);roles.add("effect");roles.add("capability");return List.copyOf(roles);}
    private static ForeignKernel foreignKernel(R8EvidenceStore store,R8Budget.Profile budget,SelectedRecipe selected,R8ServiceDomain.Binding service,R8NativeHelperPlans.Compiled helper,R8LogicalLayout.Layouts layouts,Map<String,Object> step,ContentRef ref,ForeignBoundary boundary,Map<String,Map<String,Object>> endpoints){
        if(!R8NativeForeignService.supportsService(selected.serviceId()))return null;if(boundary==null)throw invalid("Exact accepted foreign boundary unavailable");List<String> order=foreignRoles(service);List<PayloadPiece> normal=normalPayload(helper,layouts,service),partial=partialPayload(helper,layouts,service);KernelSpec spec=selectedKernel(store,selected,step,ref,"NativeForeignServiceKernel/1",order,Math.addExact(3,Math.addExact(normal.size(),partial.size())));if(spec==null)return null;
        var provider=R8NativeForeignService.bind(store,budget,selected,service,spec.provider(),boundary.accepted(),boundary.authority());if(spec.endpoints().size()!=1||!endpoints.containsKey(spec.endpoints().get(0)))throw invalid("Foreign transition requires exactly one explicit registered endpoint");var endpoint=endpoints.get(spec.endpoints().get(0));String kind=text(endpoint,"kind");var proof=store.readJson(provider.reference);if(!selected.target().id.equals(Json.object(endpoint.get("target_profile")).get("id")))throw invalid("Foreign endpoint target differs from accepted target");
        if(provider.nativePlan==null){if(!kind.equals("APPROVED_GUARD_PROTOCOL"))throw invalid("Registered logical foreign service requires its typed guarded protocol");}
        else{String expected=Objects.equals(proof.get("unwind_mode"),"ADOPTED_BRIDGE")?"DP09_FOREIGN_BRIDGE":"APPROVED_NATIVE_API";if(!kind.equals(expected)||!Objects.equals(endpoint.get("native_symbol_or_protocol_id"),proof.get("actual_native_symbol"))||!Objects.equals(endpoint.get("native_signature_hash"),proof.get("actual_native_signature_hash"))||!selected.target().id.equals(Json.object(endpoint.get("target_profile")).get("id")))throw invalid("Exact registered foreign endpoint symbol/signature/target differs");}
        return new ForeignKernel(provider,spec.roles(),spec.results(),spec.endpoints(),order,service.t().equals("void")?null:service.context().graph().type(service.t()),normal,service.p().equals("NONE")||service.p().equals("void")?null:service.context().graph().type(service.p()),partial);
    }
    private static List<String> tlsRoles(String service){return switch(service){case "tls.address"->List.of("thread","effect");case "tls.load"->List.of("reference","effect");case "tls.store"->List.of("reference","value","effect");default->throw invalid("Unknown selected TLS role");};}
    private static List<PayloadPiece> normalPayload(R8NativeHelperPlans.Compiled helper,R8LogicalLayout.Layouts layouts,R8ServiceDomain.Binding service){
        return resultPayload(helper,layouts,service.t(),List.of("outcome","COMPLETED"));
    }
    private static List<PayloadPiece> partialPayload(R8NativeHelperPlans.Compiled helper,R8LogicalLayout.Layouts layouts,R8ServiceDomain.Binding service){
        return resultPayload(helper,layouts,service.p(),List.of("outcome","PARTIAL","observed"));
    }
    private static List<PayloadPiece> resultPayload(R8NativeHelperPlans.Compiled helper,R8LogicalLayout.Layouts layouts,String expectedType,List<String> pathIds){
        if(expectedType.equals("void")||expectedType.equals("NONE"))return List.of();if(helper.result().slots().size()!=1)throw invalid("Exact EffectOutcome result frame required");var slot=helper.result().slots().get(0);
        String type=slot.type().id();long base=0;for(String id:pathIds){var selected=layouts.get(type).slots().stream().filter(s->s.id().equals(id)).findFirst().orElseThrow(()->invalid("Exact adopted EffectOutcome payload layout missing: "+id));base=Math.addExact(base,selected.offset().longValueExact());type=selected.typeId();}
        if(!expectedType.equals(type))throw invalid("Exact adopted EffectOutcome payload type differs");List<PayloadPiece> pieces=new ArrayList<>();for(var p:slot.pieces()){
            var logical=p.piece();var path=logical.path();if(path.size()<pathIds.size()||!path.subList(0,pathIds.size()).stream().map(R8LegalIR.PathStep::id).toList().equals(pathIds))continue;
            long relative=Math.subtractExact(logical.byteOffset(),base);if(relative<0)throw invalid("EffectOutcome payload piece origin differs");pieces.add(new PayloadPiece(relative,logical.bitWidth(),path.subList(pathIds.size(),path.size())));
        }return List.copyOf(pieces);
    }
    private static R8NativeManagedLowering.ValueShape payloadShape(ValueBank values,List<String> ids,int start,R8TypedCore.Type type,List<PayloadPiece> pieces){
        if(type==null)return null;List<R8NativeManagedLowering.Piece> registers=new ArrayList<>();for(int i=0;i<pieces.size();i++){PayloadPiece p=pieces.get(i);registers.add(new R8NativeManagedLowering.Piece(one(values,ids.get(start+i)),Math.multiplyExact(p.offset(),8),p.width(),p.path()));}return new R8NativeManagedLowering.ValueShape(type,registers);
    }
    private static TlsKernel tlsKernel(R8EvidenceStore store,R8Budget.Profile budget,SelectedRecipe selected,R8ServiceDomain.Binding service,R8NativeHelperPlans.Compiled helper,R8LogicalLayout.Layouts layouts,Map<String,Object> step,ContentRef ref){
        if(!R8NativeTlsLowering.supportsService(selected.serviceId()))return null;List<PayloadPiece> pieces=normalPayload(helper,layouts,service);KernelSpec spec=selectedKernel(store,selected,step,ref,"NativeTlsKernel/1",tlsRoles(selected.serviceId()),Math.addExact(3,pieces.size()));if(spec==null)return null;
        var provider=R8NativeTlsLowering.bind(store,budget,selected,service,spec.provider());if(selected.serviceId().equals("tls.address")==spec.endpoints().isEmpty())throw invalid("Actual TLS access endpoint population differs");return new TlsKernel(provider,spec.roles(),spec.results(),spec.endpoints(),service.t().equals("void")?null:service.context().graph().type(service.t()),pieces);
    }
    private static List<String> regionRoles(String service){return service.equals("extern.region.register")?List.of("raw","size","alignment","capability","effect"):List.of("base","capability","effect");}
    private static RegionKernel regionKernel(R8EvidenceStore store,R8Budget.Profile budget,SelectedRecipe selected,R8ServiceDomain.Binding service,Map<String,Object> step,ContentRef ref){
        if(!R8NativeExternalRegionLowering.supportsService(selected.serviceId()))return null;KernelSpec spec=selectedKernel(store,selected,step,ref,"NativeExternalRegionKernel/1",regionRoles(selected.serviceId()),4);if(spec==null)return null;if(!spec.endpoints().isEmpty())throw invalid("Registered region kernel may not introduce a separate native endpoint");return new RegionKernel(R8NativeExternalRegionLowering.bind(store,budget,selected,service,spec.provider()),spec.roles(),spec.results());
    }
    private static void nested(SelectedRecipe selected,Map<String,Object> step,List<String> ids,Map<String,Map<String,Object>> endpoints,Set<String> nested,Construction actual){
        if(!new LinkedHashSet<>(ids).equals(endpoints.keySet()))throw invalid("Inline kernel must bind the exact selected endpoint population");for(String id:ids){if(!nested.add(id))throw invalid("Selected endpoint already bound");actual.verifyEndpoint(selected,endpoints.get(id),step);}
    }
    private static KernelBindings validate(R8EvidenceStore store,R8Budget.Profile budget,SelectedRecipe selected,R8ServiceDomain.Binding service,R8NativeHelperPlans.Compiled helper,R8NativeHelperPlans.RegistryBinding registry,R8LogicalLayout.Layouts layouts,Map<String,Object> wire,Construction actual,ForeignBoundary foreign){
        for(String key:List.of("argument_layout_ref","result_layout_ref","resource_plan_ref","guard_plan_ref","observability_plan_ref","continuation_plan_ref"))present(store,wire,key);
        Map<String,Map<String,Object>> endpoints=byId(wire.get("endpoints"),"endpoint_id"),blocks=byId(wire.get("blocks"),"id");
        String entry=text(wire,"entry_block_id");if(!blocks.containsKey(entry))throw invalid("Native service entry block absent");
        Set<String> steps=new HashSet<>();Map<String,Integer> usedEndpoints=new LinkedHashMap<>();Map<String,List<String>> edges=new LinkedHashMap<>();Map<String,SyncKernel> syncKernels=new LinkedHashMap<>();Map<String,ScalarKernel> scalarKernels=new LinkedHashMap<>();Map<String,IdentityKernel> identityKernels=new LinkedHashMap<>();Map<String,VectorKernel> vectorKernels=new LinkedHashMap<>();Map<String,CountedKernel> countedKernels=new LinkedHashMap<>();Map<String,TlsKernel> tlsKernels=new LinkedHashMap<>();Map<String,RegionKernel> regionKernels=new LinkedHashMap<>();Map<String,StreamKernel> streamKernels=new LinkedHashMap<>();Map<String,TimeEnvironmentKernel> timeEnvironmentKernels=new LinkedHashMap<>();Map<String,ActorKernel> actorKernels=new LinkedHashMap<>();Map<String,MemoryKernel> memoryKernels=new LinkedHashMap<>();Map<String,ObservedKernel> observedKernels=new LinkedHashMap<>();Map<String,ForeignKernel> foreignKernels=new LinkedHashMap<>();Set<String> nestedEndpoints=new LinkedHashSet<>();
        for(var item:blocks.entrySet()){
            List<Object> body=Json.array(item.getValue().get("steps"));
            if(body.isEmpty())throw invalid("Native service plan has empty block");
            List<String> successors=new ArrayList<>();
            for(int i=0;i<body.size();i++){
                Map<String,Object> s=Json.object(body.get(i));String kind=text(s,"kind"),step=text(s,"step_id");
                if(!steps.add(step))throw invalid("Repeated native service step identity");
                boolean last=i==body.size()-1;
                switch(kind){
                    case "MANAGED_KERNEL"->{if(last)throw invalid("Managed native plan block falls through");ContentRef kernel=present(store,s,"kernel_ref");SyncKernel sync=syncKernel(store,selected,s,kernel);ScalarKernel scalar=scalarKernel(store,selected,service,registry,layouts,s,kernel);IdentityKernel identity=identityKernel(store,budget,selected,service,s,kernel);VectorKernel vector=vectorKernel(store,selected,service,layouts,s,kernel);CountedKernel counted=countedKernel(store,budget,selected,service,s,kernel);TlsKernel tls=tlsKernel(store,budget,selected,service,helper,layouts,s,kernel);RegionKernel region=regionKernel(store,budget,selected,service,s,kernel);StreamKernel stream=streamKernel(store,budget,selected,service,s,kernel);TimeEnvironmentKernel timeEnvironment=timeEnvironmentKernel(store,budget,selected,service,helper,layouts,s,kernel);ActorKernel actor=actorKernel(store,budget,selected,service,helper,layouts,s,kernel);MemoryKernel memory=memoryKernel(store,budget,selected,service,s,kernel);ObservedKernel broker=observedKernel(store,budget,selected,service,helper,layouts,s,kernel);ForeignKernel foreignKernel=foreignKernel(store,budget,selected,service,helper,layouts,s,kernel,foreign,endpoints);
                    if(sync==null&&scalar==null&&identity==null&&vector==null&&counted==null&&tls==null&&region==null&&stream==null&&timeEnvironment==null&&actor==null&&memory==null&&broker==null&&foreignKernel==null){if(!RESULT_STEP.equals(step))throw invalid("Selected service transition lacks a product-owned typed kernel");actual.verifyKernel(selected,s,kernel);}else if(scalar!=null)scalarKernels.put(step,scalar);else if(vector!=null)vectorKernels.put(step,vector);else if(counted!=null){nested(selected,s,counted.endpointIds(),endpoints,nestedEndpoints,actual);countedKernels.put(step,counted);}else if(tls!=null){nested(selected,s,tls.endpointIds(),endpoints,nestedEndpoints,actual);tlsKernels.put(step,tls);}else if(stream!=null){nested(selected,s,stream.endpointIds(),endpoints,nestedEndpoints,actual);streamKernels.put(step,stream);}else if(timeEnvironment!=null){nested(selected,s,timeEnvironment.endpointIds(),endpoints,nestedEndpoints,actual);timeEnvironmentKernels.put(step,timeEnvironment);}else if(actor!=null){nested(selected,s,actor.endpointIds(),endpoints,nestedEndpoints,actual);actorKernels.put(step,actor);}else if(memory!=null){nested(selected,s,memory.endpointIds(),endpoints,nestedEndpoints,actual);memoryKernels.put(step,memory);}else if(broker!=null){nested(selected,s,broker.endpointIds(),endpoints,nestedEndpoints,actual);observedKernels.put(step,broker);}else if(foreignKernel!=null){nested(selected,s,foreignKernel.endpointIds(),endpoints,nestedEndpoints,actual);foreignKernels.put(step,foreignKernel);}else if(region!=null){if(!endpoints.isEmpty())throw invalid("External region logical effect kernel cannot introduce an unselected direct endpoint");regionKernels.put(step,region);}else if(identity!=null){
                        if(!new LinkedHashSet<>(identity.endpointIds()).equals(endpoints.keySet()))throw invalid("Identity kernel must own the exact approved endpoint population");for(String endpointId:identity.endpointIds()){if(!nestedEndpoints.add(endpointId))throw invalid("Identity endpoint is already bound");actual.verifyEndpoint(selected,endpoints.get(endpointId),s);}identityKernels.put(step,identity);
                    }else{
                        List<Map<String,Object>> actualBindings=new ArrayList<>();for(String endpointId:sync.endpointIds()){Map<String,Object> endpoint=endpoints.get(endpointId);if(endpoint==null||!nestedEndpoints.add(endpointId))throw invalid("Actual synchronization endpoint binding missing or reused");actualBindings.add(endpoint);actual.verifyEndpoint(selected,endpoint,s);}
                        if(!actualBindings.equals(sync.provider().proof.get("native_endpoints")))throw invalid("Synchronization provider does not bind the exact bounded native endpoint plans");syncKernels.put(step,sync);
                    }present(store,s,"bound_ref");}
                    case "NATIVE_ENDPOINT"->{
                        if(last)throw invalid("Native endpoint block falls through");String id=text(s,"endpoint_id");Map<String,Object> endpoint=endpoints.get(id);
                        if(endpoint==null)throw invalid("Native endpoint missing");
                        int planned=usedEndpoints.merge(id,1,Integer::sum);
                        if(java.math.BigInteger.valueOf(planned).compareTo(new java.math.BigInteger(text(endpoint,"max_native_starts")))>0)
                            throw invalid("Native endpoint starts exceed actual planned bound");
                        present(store,s,"call_or_protocol_plan_ref");present(store,s,"bound_ref");actual.verifyEndpoint(selected,endpoint,s);
                    }
                    case "BRANCH_OBSERVED"->{
                        if(!last)throw invalid("Observed native branch must terminate block");
                        present(store,s,"exact_observation_ref");actual.verifyObservation(selected,s);
                        successors.add(text(s,"true_block_id"));successors.add(text(s,"false_block_id"));
                    }
                    case "RETURN_OBSERVED"->{if(!last)throw invalid("Native observation return must terminate block");present(store,s,"continuation_evidence_ref");actual.verifyObservation(selected,s);}
                    default->throw invalid("Unknown native service step");
                }
            }
            for(String successor:successors)if(!blocks.containsKey(successor))throw invalid("Native service branch target absent");
            edges.put(item.getKey(),List.copyOf(successors));
        }
        Set<String> boundEndpoints=new LinkedHashSet<>(usedEndpoints.keySet());for(String nested:nestedEndpoints)if(!boundEndpoints.add(nested))throw invalid("Nested synchronization endpoint cannot be started again by the outer plan");
        if(!boundEndpoints.equals(endpoints.keySet()))throw invalid("Unused or unbound native endpoint");
        Set<String> seen=new LinkedHashSet<>(),active=new HashSet<>();visit(entry,edges,seen,active);
        if(!seen.equals(blocks.keySet()))throw invalid("Native service plan contains unreachable blocks");
        if(R8NativeSyncLowering.supportsService(selected.serviceId())&&syncKernels.size()!=1)throw invalid("Exactly one actual product-owned synchronization transition is required");
        if(R8NativeBoundaryScalar.supports(selected.serviceId())&&scalarKernels.size()!=1)throw invalid("Exactly one actual product-owned external scalar transition is required");
        if(R8NativeIdentityLowering.supportsService(selected.serviceId())&&identityKernels.size()!=1)throw invalid("Exactly one actual product-owned identity transition is required");
        if(R8NativeExternalVector.supports(selected.serviceId())&&vectorKernels.size()!=1)throw invalid("Exactly one actual product-owned external vector transition is required");
        if(R8NativeCountedService.supports(selected.serviceId())&&countedKernels.size()!=1)throw invalid("Exactly one actual product-owned counted service transition is required");
        if(R8NativeTlsLowering.supportsService(selected.serviceId())&&tlsKernels.size()!=1)throw invalid("Exactly one actual product-owned TLS transition is required");
        if(R8NativeExternalRegionLowering.supportsService(selected.serviceId())&&regionKernels.size()!=1)throw invalid("Exactly one actual product-owned external region transition is required");
        if(R8NativeStreamControl.supports(selected.serviceId())&&streamKernels.size()!=1)throw invalid("Exactly one actual product-owned stream control transition is required");
        if(R8NativeTimeEnvironmentLowering.supportsService(selected.serviceId())&&timeEnvironmentKernels.size()!=1)throw invalid("Exactly one actual product-owned time/environment transition is required");
        if(R8NativeActorServices.supportsService(selected.serviceId())&&actorKernels.size()!=1)throw invalid("Exactly one actual product-owned actor service transition is required");
        if(R8NativeMemoryService.supportsService(selected.serviceId())&&memoryKernels.size()!=1)throw invalid("Exactly one actual product-owned managed memory transition is required");
        if(observedService(selected.serviceId())&&observedKernels.size()!=1)throw invalid("Exactly one actual product-owned observed service transition required");
        if(R8NativeForeignService.supportsService(selected.serviceId())&&foreignKernels.size()!=1)throw invalid("Exactly one actual registered foreign transition required");
        return new KernelBindings(syncKernels,scalarKernels,identityKernels,vectorKernels,countedKernels,tlsKernels,regionKernels,streamKernels,timeEnvironmentKernels,actorKernels,memoryKernels,observedKernels,foreignKernels);
    }
    private static void visit(String id,Map<String,List<String>> edges,Set<String> seen,Set<String> active){
        if(active.contains(id))throw invalid("Native service plan loops must be internal bounded admitted kernels, not unbounded action graph retries");
        if(!seen.add(id))return;active.add(id);for(String next:edges.get(id))visit(next,edges,seen,active);active.remove(id);
    }
    private static Reg one(ValueBank values,String id){if(id==null)return null;List<Reg> registers=values.slots().get(id);if(registers==null||registers.size()!=1)throw invalid("Exact scalar synchronization kernel slot unavailable "+id);return registers.get(0);}
    private static void emitSync(R8WordBuilder b,NativeContext context,R8NativeActorLowering.ActorScope actor,List<R8NativeValueLowering.Slot> operands,BoundPlan actual,Map<String,Object> step,SyncKernel kernel,ValueBank values,R8NativeManagedLowering.Environment environment,R8NativeProtectedCalls calls,R8NativeSelector.Admission originalAdmission){
        R8NativeSyncLowering.Runtime runtime=Objects.requireNonNull(actual.construction.syncRuntime(actual.selection,step,kernel.provider()));
        if(runtime.provider()!=kernel.provider())throw invalid("Actual synchronization runtime does not use the admitted provider");
        var roles=kernel.roles();Reg resource=one(values,roles.get("resource")),effect=one(values,roles.get("effect")),related=one(values,roles.get("related")),count=one(values,roles.get("count")),initializer=one(values,roles.get("initializer"));
        requireOriginal(values,roles.get("resource"),operands,actual.binding.authorityType(),resource);requireOriginal(values,roles.get("effect"),operands,actual.binding.tokenType(),effect);
        if(related!=null){var source=originalSlot(values,roles.get("related"),operands);if(source.type().kind()!=aic.R8TypedCore.TypeKind.CAPABILITY_HANDLE||source.type().equals(actual.binding.authorityType())||!source.registers().equals(List.of(related)))throw invalid("Synchronization related capability differs from exact source operand");}
        if(count!=null){var source=originalSlot(values,roles.get("count"),operands);if(source.type().kind()!=aic.R8TypedCore.TypeKind.INT||source.type().width()!=64||source.type().signed()||!source.registers().equals(List.of(count)))throw invalid("Synchronization count differs from exact u64 source operand");}
        if(initializer!=null){var source=originalSlot(values,roles.get("initializer"),operands);if(source.type().kind()!=aic.R8TypedCore.TypeKind.FUNCTION_REF||!source.registers().equals(List.of(initializer)))throw invalid("Synchronization initializer differs from exact source function reference");}
        if(roles.containsKey("deadline"))originalSlot(values,roles.get("deadline"),operands);
        var request=new R8NativeSyncLowering.Request(context,actor.actor(),actor.generation(),resource,related,one(values,roles.get("deadline")),count,initializer,effect,operands);
        var result=R8NativeSyncLowering.emit(b,runtime,request,actual.selection.serviceId(),environment,calls,originalAdmission.operation().id());List<Reg> outputs=new ArrayList<>(List.of(result.status(),result.outcome(),result.eventId()));
        if(actual.selection.serviceId().endsWith(".create")){if(result.capability()==null)throw invalid("Actual created synchronization capability missing");outputs.add(result.capability());}
        for(int i=0;i<outputs.size();i++)b.move(one(values,kernel.resultIds().get(i)),outputs.get(i));
    }
    private static void requireOriginal(ValueBank values,String id,List<R8NativeValueLowering.Slot> operands,aic.R8TypedCore.Type type,Reg value){var source=originalSlot(values,id,operands);if(type==null||!source.type().equals(type)||!source.registers().equals(List.of(value)))throw invalid("Native service input differs from exact admitted source operand");}
    private static void emitScalar(R8WordBuilder b,NativeContext context,R8NativeActorLowering.ActorScope actor,List<R8NativeValueLowering.Slot> operands,BoundPlan actual,Map<String,Object> step,ScalarKernel kernel,ValueBank values){
        var runtime=Objects.requireNonNull(actual.construction.scalarRuntime(actual.selection,step,kernel.provider()));if(runtime.provider()!=kernel.provider())throw invalid("Actual scalar runtime provider differs");
        Map<String,String> roles=kernel.roles();List<Reg> input=new ArrayList<>();if(R8NativeBoundaryScalar.writes(actual.selection.serviceId()))for(int i=0;i<(R8NativeBoundaryScalar.width(kernel.provider().type)+63)/64;i++)input.add(one(values,roles.get("input"+i)));
        Reg pointer=one(values,roles.get("pointer")),cap=one(values,roles.get("capability")),token=one(values,roles.get("token"));requireOriginal(values,roles.get("pointer"),operands,actual.binding.argumentTypes().get(0),pointer);requireOriginal(values,roles.get("capability"),operands,actual.binding.authorityType(),cap);requireOriginal(values,roles.get("token"),operands,actual.binding.tokenType(),token);
        if(!input.isEmpty()){OriginalOperand first=values.original(roles.get("input0"),operands);if(!first.actual().type().equals(kernel.provider().type)||!first.actual().registers().equals(input))throw invalid("Native scalar store pieces differ from actual source value");for(int i=0;i<input.size();i++){OriginalOperand part=values.original(roles.get("input"+i),operands);if(part.ordinal()!=first.ordinal()||part.piece()!=i)throw invalid("Native scalar store source occurrence pieces differ");}}
        var request=new R8NativeBoundaryScalar.Request(context,actor.actor(),actor.scope(),pointer,cap,token,input);
        var result=R8NativeBoundaryScalar.emit(b,runtime,request);List<Reg> outputs=new ArrayList<>(List.of(result.status(),result.outcome(),result.observation(),result.completed()));outputs.addAll(result.bits());
        for(int i=0;i<outputs.size();i++)b.move(one(values,kernel.resultIds().get(i)),outputs.get(i));
    }
    private static R8NativeValueLowering.Slot originalSlot(ValueBank values,String id,List<R8NativeValueLowering.Slot> operands){OriginalOperand actual=values.original(id,operands);if(actual.piece()!=-1)throw invalid("Whole-value service role cannot select an isolated register piece");return actual.actual();}
    private static void emitIdentity(R8WordBuilder b,R8NativeManagedLowering.Environment environment,List<R8NativeValueLowering.Slot> operands,BoundPlan actual,Map<String,Object> step,IdentityKernel kernel,ValueBank values){
        var runtime=Objects.requireNonNull(actual.construction.identityRuntime(actual.selection,step,kernel.provider()));if(runtime.provider()!=kernel.provider())throw invalid("Actual identity runtime provider differs");
        boolean thread=actual.selection.serviceId().equals("thread.current");if(operands.size()!=(thread?2:3))throw invalid("Actual identity source operand population differs");Map<String,String> roles=kernel.roles();
        var argument=sourceByRole(values,roles.get("argument"),operands);var cap=sourceByRole(values,roles.get("capability"),operands);var token=sourceByRole(values,roles.get("effect"),operands);
        var result=R8NativeIdentityLowering.emit(b,runtime,new R8NativeIdentityLowering.Request(environment,cap,token,argument),actual.selection.serviceId());List<Reg> outputs=new ArrayList<>(List.of(result.completion(),result.observation(),result.errorCode(),result.runDescriptor(),result.runLength()));
        if(!thread)outputs.add(result.scopeKind());outputs.addAll(List.of(result.identityDescriptor(),result.identityLength(),result.generation()));
        for(int i=0;i<outputs.size();i++)b.move(one(values,kernel.resultIds().get(i)),outputs.get(i));
    }
    private static void emitVector(R8WordBuilder b,R8NativeManagedLowering.Environment environment,List<R8NativeValueLowering.Slot> operands,BoundPlan actual,Map<String,Object> step,VectorKernel kernel,ValueBank values){
        var runtime=Objects.requireNonNull(actual.construction.vectorRuntime(actual.selection,step,kernel.provider()));if(runtime.provider()!=kernel.provider())throw invalid("Actual external vector runtime provider differs");
        List<String> order=vectorRoles(kernel.provider());if(operands.size()!=order.size())throw invalid("Actual external vector source operand population differs");Map<String,R8NativeManagedLowering.ValueShape> inputs=new LinkedHashMap<>();
        for(String role:order)inputs.put(role,sourceByRole(values,kernel.roles().get(role),operands));
        var request=new R8NativeExternalVector.Request(environment,inputs.get("base"),inputs.get("value"),inputs.get("mask"),inputs.get("merge"),inputs.get("capability"),inputs.get("effect"));
        var result=R8NativeExternalVector.emit(b,runtime,request);List<Reg> outputs=new ArrayList<>(List.of(result.status(),result.outcome(),result.observation(),result.completed()));outputs.addAll(result.words());
        for(int i=0;i<outputs.size();i++)b.move(one(values,kernel.resultIds().get(i)),outputs.get(i));
    }
    private static R8NativeManagedLowering.ValueShape sourceByRole(ValueBank values,String id,List<R8NativeValueLowering.Slot> operands){return id==null?null:originalSlot(values,id,operands).managed();}
    private static void emitCounted(R8WordBuilder b,R8NativeManagedLowering.Environment environment,List<R8NativeValueLowering.Slot> operands,BoundPlan actual,Map<String,Object> step,CountedKernel kernel,ValueBank values){
        var runtime=Objects.requireNonNull(actual.construction.countedRuntime(actual.selection,step,kernel.provider()));if(runtime.provider()!=kernel.provider())throw invalid("Actual counted service runtime provider differs");Map<String,String> roles=kernel.roles();if(operands.size()!=roles.size())throw invalid("Actual counted service source operand population differs");
        var cap=sourceByRole(values,roles.get("capability"),operands);var token=sourceByRole(values,roles.get("effect"),operands);var buffer=sourceByRole(values,roles.get("buffer"),operands);var length=sourceByRole(values,roles.get("length"),operands);
        var result=R8NativeCountedService.emit(b,runtime,new R8NativeCountedService.Request(environment,cap,token,buffer,length));List<Reg> outputs=List.of(result.status(),result.outcome(),result.observation(),result.count(),result.descriptor(),result.length(),result.payloadKind());for(int i=0;i<outputs.size();i++)b.move(one(values,kernel.resultIds().get(i)),outputs.get(i));
    }
    private static void emitStream(R8WordBuilder b,R8NativeManagedLowering.Environment environment,List<R8NativeValueLowering.Slot> operands,BoundPlan actual,Map<String,Object> step,StreamKernel kernel,ValueBank values){
        var runtime=Objects.requireNonNull(actual.construction.streamRuntime(actual.selection,step,kernel.provider()));if(runtime.provider()!=kernel.provider())throw invalid("Actual stream control runtime provider differs");List<String> order=streamRoles(actual.selection.serviceId());if(operands.size()!=order.size())throw invalid("Actual stream control source operand population differs");
        Map<String,R8NativeManagedLowering.ValueShape> inputs=new LinkedHashMap<>();for(String role:order)inputs.put(role,sourceByRole(values,kernel.roles().get(role),operands));
        var result=R8NativeStreamControl.emit(b,runtime,new R8NativeStreamControl.Request(environment,inputs.get("handle"),inputs.get("effect"),inputs.get("offset"),inputs.get("origin")));
        List<Reg> outputs=List.of(result.completion(),result.observation(),result.errorCode(),result.positionKnown(),result.position(),result.flushState(),result.deliveredKnown(),result.delivered(),result.closeState());
        for(int i=0;i<outputs.size();i++)b.move(one(values,kernel.resultIds().get(i)),outputs.get(i));
    }
    private static void emitTimeEnvironment(R8WordBuilder b,R8NativeManagedLowering.Environment environment,List<R8NativeValueLowering.Slot> operands,BoundPlan actual,Map<String,Object> step,TimeEnvironmentKernel kernel,ValueBank values){
        var runtime=Objects.requireNonNull(actual.construction.timeEnvironmentRuntime(actual.selection,step,kernel.provider()));if(runtime.provider()!=kernel.provider())throw invalid("Actual time/environment runtime provider differs");List<String> order=timeEnvironmentRoles(actual.selection.serviceId());if(operands.size()!=order.size())throw invalid("Actual time/environment source operand population differs");
        var capability=sourceByRole(values,kernel.roles().get(order.get(0)),operands);var argument=sourceByRole(values,kernel.roles().get(order.get(1)),operands);var effect=sourceByRole(values,kernel.roles().get(order.get(2)),operands);
        List<R8NativeManagedLowering.Piece> pieces=new ArrayList<>();for(int i=0;i<kernel.normalPieces().size();i++){PayloadPiece piece=kernel.normalPieces().get(i);pieces.add(new R8NativeManagedLowering.Piece(one(values,kernel.resultIds().get(i+3)),Math.multiplyExact(piece.offset(),8),piece.width(),piece.path()));}var normal=new R8NativeManagedLowering.ValueShape(kernel.normalType(),pieces);
        var result=R8NativeTimeEnvironmentLowering.emit(b,runtime,new R8NativeTimeEnvironmentLowering.Request(environment,capability,argument,effect,normal));List<Reg> outputs=new ArrayList<>(List.of(result.completion(),result.observation(),result.errorCode()));outputs.addAll(result.payload());if(outputs.size()!=kernel.resultIds().size())throw invalid("Actual time/environment result payload geometry differs");for(int i=0;i<outputs.size();i++)b.move(one(values,kernel.resultIds().get(i)),outputs.get(i));
    }
    private static void emitActor(R8WordBuilder b,R8NativeManagedLowering.Environment environment,List<R8NativeValueLowering.Slot> operands,BoundPlan actual,Map<String,Object> step,ActorKernel kernel,ValueBank values,R8NativeSelector.Admission originalAdmission,R8NativeHelperPlans helperPlans,R8NativeProtectedCalls calls){
        var runtime=Objects.requireNonNull(actual.construction.actorRuntime(actual.selection,step,kernel.provider()));if(runtime.provider()!=kernel.provider())throw invalid("Actual actor service runtime provider differs");List<String> order=kernel.orderedRoles();if(operands.size()!=order.size())throw invalid("Actual actor service original operand population differs");
        Map<String,R8NativeManagedLowering.ValueShape> inputs=new LinkedHashMap<>();List<R8NativeValueLowering.Slot> args=new ArrayList<>();for(String role:order){var slot=originalSlot(values,kernel.roles().get(role),operands);inputs.put(role,slot.managed());if(role.startsWith("arg"))args.add(slot);}
        var handle=inputs.get("handle");var terminalLayout=Set.of("thread.join","task.await").contains(actual.selection.serviceId())?helperPlans.actorTerminalFrameForHandle(Objects.requireNonNull(handle).type()):
                Set.of("thread.spawn","task.spawn").contains(actual.selection.serviceId())?helperPlans.actorTerminalFrameForEntry(Objects.requireNonNull(inputs.get("entry")).type()):null;
        if(!kernel.terminalPieces().isEmpty()){
            if(terminalLayout==null||terminalLayout.slots().size()!=1)throw invalid("Actual actor join terminal frame unavailable");var shape=terminalLayout.slots().get(0);
            if(!shape.type().id().equals(actual.binding.p())||shape.pieces().size()!=kernel.terminalPieces().size())throw invalid("Actual transferred actor terminal layout differs from admitted EffectOutcome payload");
            for(int i=0;i<shape.pieces().size();i++){var piece=shape.pieces().get(i).piece();PayloadPiece expected=kernel.terminalPieces().get(i);if(piece.byteOffset()!=expected.offset()||piece.bitWidth()!=expected.width()||!piece.path().equals(expected.path()))throw invalid("Actual transferred actor terminal piece geometry differs from admitted result");}
        }
        var request=new R8NativeActorServices.Request(environment,handle,inputs.get("entry"),args,inputs.get("capability"),inputs.get("effect"),inputs.get("deadline"),inputs.get("reason"),originalAdmission,terminalLayout);var result=R8NativeActorServices.emit(b,runtime,request,actual.selection.serviceId(),calls);
        List<Reg> outputs=new ArrayList<>(List.of(result.completion(),result.outcome(),result.observation(),result.error(),result.handle(),result.packet()));outputs.addAll(result.terminalWords());if(outputs.size()!=kernel.resultIds().size())throw invalid("Actual actor terminal transport register population differs");for(int i=0;i<outputs.size();i++)b.move(one(values,kernel.resultIds().get(i)),outputs.get(i));
    }
    private static void emitTls(R8WordBuilder b,R8NativeManagedLowering.Environment environment,List<R8NativeValueLowering.Slot> operands,BoundPlan actual,Map<String,Object> step,TlsKernel kernel,ValueBank values){
        var runtime=Objects.requireNonNull(actual.construction.tlsRuntime(actual.selection,step,kernel.provider()));if(runtime.provider()!=kernel.provider())throw invalid("Actual TLS runtime provider differs");List<String> order=tlsRoles(actual.selection.serviceId());if(operands.size()!=order.size())throw invalid("Actual TLS original source operand population differs");
        List<R8NativeManagedLowering.ValueShape> inputs=new ArrayList<>();for(String role:order)inputs.add(sourceByRole(values,kernel.roles().get(role),operands));
        R8NativeManagedLowering.ValueShape normal=null;if(kernel.normalType()!=null){List<R8NativeManagedLowering.Piece> pieces=new ArrayList<>();for(int i=0;i<kernel.normalPieces().size();i++){PayloadPiece p=kernel.normalPieces().get(i);pieces.add(new R8NativeManagedLowering.Piece(one(values,kernel.resultIds().get(i+3)),Math.multiplyExact(p.offset(),8),p.width(),p.path()));}normal=new R8NativeManagedLowering.ValueShape(kernel.normalType(),pieces);}
        var result=R8NativeTlsLowering.emit(b,runtime,new R8NativeTlsLowering.Request(environment,actual.binding.context().node().node(),inputs,normal));List<Reg> outputs=new ArrayList<>(List.of(result.completion(),result.observation(),result.errorCode()));outputs.addAll(result.payload());if(outputs.size()!=kernel.resultIds().size())throw invalid("Actual TLS result payload geometry differs");for(int i=0;i<outputs.size();i++)b.move(one(values,kernel.resultIds().get(i)),outputs.get(i));
    }
    private static void emitMemory(R8WordBuilder b,R8NativeManagedLowering.Environment environment,R8NativeArenaAllocator.Runtime arena,List<R8NativeValueLowering.Slot> operands,BoundPlan actual,Map<String,Object> step,MemoryKernel kernel,ValueBank values){
        var runtime=Objects.requireNonNull(actual.construction.memoryRuntime(actual.selection,step,kernel.provider()));if(runtime.provider()!=kernel.provider()||arena==null)throw invalid("Actual managed-memory service runtime/arena differs");List<String> order=memoryRoles(actual.selection.serviceId());if(operands.size()!=order.size())throw invalid("Actual managed-memory service source operand population differs");
        Map<String,R8NativeManagedLowering.ValueShape> inputs=new LinkedHashMap<>();for(String role:order)inputs.put(role,sourceByRole(values,kernel.roles().get(role),operands));var request=new R8NativeMemoryService.Request(environment,arena,inputs.get("base"),inputs.get("size"),inputs.get("alignment"),inputs.get("capability"),inputs.get("effect"));
        var result=R8NativeMemoryService.emit(b,runtime,request,actual.selection.serviceId());List<Reg> outputs=List.of(result.completion(),result.observation(),result.errorCode(),result.referenceDescriptor());for(int i=0;i<outputs.size();i++)b.move(one(values,kernel.resultIds().get(i)),outputs.get(i));
    }
    private static void emitObserved(R8WordBuilder b,R8NativeManagedLowering.Environment environment,List<R8NativeValueLowering.Slot> operands,BoundPlan actual,Map<String,Object> step,ObservedKernel kernel,ValueBank values){
        if(operands.size()!=kernel.orderedRoles().size())throw invalid("Actual observed service source operand population differs");Map<String,R8NativeManagedLowering.ValueShape> inputs=new LinkedHashMap<>();for(String role:kernel.orderedRoles())inputs.put(role,sourceByRole(values,kernel.roles().get(role),operands));
        var normal=payloadShape(values,kernel.resultIds(),3,kernel.normalType(),kernel.normalPieces());var partial=payloadShape(values,kernel.resultIds(),Math.addExact(3,kernel.normalPieces().size()),kernel.partialType(),kernel.partialPieces());
        var result=kernel.transition().emit(b,environment,inputs,normal,partial,actual.construction,actual.selection,step);List<Reg> output=new ArrayList<>(List.of(result.completion(),result.observation(),result.errorCode()));output.addAll(result.normal());output.addAll(result.partial());if(output.size()!=kernel.resultIds().size())throw invalid("Actual observed service result payload population differs");for(int i=0;i<output.size();i++)b.move(one(values,kernel.resultIds().get(i)),output.get(i));
    }
    private static void emitForeign(R8WordBuilder b,R8NativeManagedLowering.Environment environment,List<R8NativeValueLowering.Slot> operands,BoundPlan actual,Map<String,Object> step,ForeignKernel kernel,ValueBank values){
        var runtime=Objects.requireNonNull(actual.construction.foreignRuntime(actual.selection,step,kernel.provider()));if(runtime.provider()!=kernel.provider())throw invalid("Actual foreign runtime provider differs");var order=kernel.orderedRoles();if(operands.size()!=order.size())throw invalid("Actual foreign original operand population differs");List<R8NativeValueLowering.Slot> arguments=new ArrayList<>();R8NativeManagedLowering.ValueShape capability=null,token=null;
        for(String role:order){var operand=originalSlot(values,kernel.roles().get(role),operands);var shape=operand.managed();if(role.startsWith("arg"))arguments.add(operand);else if(role.equals("capability"))capability=shape;else if(role.equals("effect"))token=shape;}
        var normal=payloadShape(values,kernel.resultIds(),3,kernel.normalType(),kernel.normalPieces());var partial=payloadShape(values,kernel.resultIds(),Math.addExact(3,kernel.normalPieces().size()),kernel.partialType(),kernel.partialPieces());var result=R8NativeForeignService.emit(b,runtime,new R8NativeForeignService.Request(environment,arguments,Objects.requireNonNull(capability),Objects.requireNonNull(token),normal,partial));
        List<Reg> outputs=new ArrayList<>(List.of(result.completion(),result.observation(),result.errorCode()));outputs.addAll(result.normal());outputs.addAll(result.partial());if(outputs.size()!=kernel.resultIds().size())throw invalid("Actual foreign observed result payload differs");for(int i=0;i<outputs.size();i++)b.move(one(values,kernel.resultIds().get(i)),outputs.get(i));
    }
    private static void verifyAssembledOutcome(R8WordBuilder b,R8NativeManagedLowering.Environment environment,BoundPlan actual,ValueBank values,Outcome outcome,Label unresolved){
        ResultTags shape=actual.tags;Reg tag=outcome.words().get(shape.outcome()),continuation=outcome.words().get(shape.continuation()),token=outcome.words().get(shape.token()),transition=one(values,actual.transitionStatus);
        atMost(b,tag,b.literal(4),unresolved);atMost(b,continuation,b.literal(1),unresolved);Label known=b.label("service-known-typed-outcome"),verifiedTag=b.label("service-typed-tag-verified"),available=b.label("service-continuation-available"),lockedUnknown=b.label("service-continuation-mismatch"),checked=b.label("service-continuation-checked");
        b.branchZero(eq(b,tag,b.literal(4)),known);constant(b,continuation,1,unresolved);b.jump(verifiedTag);
        b.mark(known);String id=actual.selection.serviceId();if(observedService(id)||R8NativeStreamControl.supports(id)||R8NativeForeignService.supportsService(id))equal(b,tag,transition,unresolved);else require(b,not(b,eq(b,transition,b.literal(2))),unresolved);
        b.mark(verifiedTag);b.branchZero(continuation,available);b.jump(checked);b.mark(available);nonzero(b,token,unresolved);Reg directory=directory(b,environment.context(),unresolved),gate=directoryLock(b,directory);acquire(b,gate);
        Reg descriptor=valueDescriptor(b,directory,token,"effect_token",environment.index(b,actual.binding.tokenType()),lockedUnknown),payload=fixedPayload(b,directory,descriptor,"EFFECT_TOKEN_PAYLOAD",lockedUnknown);equal(b,field(b,descriptor,"DescriptorHeader","owner_actor_id"),environment.actor(),lockedUnknown);equal(b,field(b,descriptor,"DescriptorHeader","scope_id"),environment.scope(),lockedUnknown);nonzero(b,field(b,payload,"EffectTokenPayload","domain"),lockedUnknown);release(b,gate);b.jump(checked);
        b.mark(lockedUnknown);release(b,gate);b.jump(unresolved);b.mark(checked);
    }
    private static void emitRegion(R8WordBuilder b,R8NativeManagedLowering.Environment environment,R8NativeArenaAllocator.Runtime arena,List<R8NativeValueLowering.Slot> operands,BoundPlan actual,Map<String,Object> step,RegionKernel kernel,ValueBank values){
        var runtime=Objects.requireNonNull(actual.construction.regionRuntime(actual.selection,step,kernel.provider()));if(runtime.provider()!=kernel.provider()||arena==null)throw invalid("Actual external region runtime/arena provider differs");List<String> order=regionRoles(actual.selection.serviceId());if(operands.size()!=order.size())throw invalid("Actual external region original source operand population differs");Map<String,R8NativeManagedLowering.ValueShape> inputs=new LinkedHashMap<>();for(String role:order)inputs.put(role,sourceByRole(values,kernel.roles().get(role),operands));
        var request=new R8NativeExternalRegionLowering.Request(environment,arena,inputs.getOrDefault("raw",inputs.get("base")),inputs.get("size"),inputs.get("alignment"),inputs.get("capability"),inputs.get("effect"));
        var result=R8NativeExternalRegionLowering.emit(b,runtime,request,actual.selection.serviceId());List<Reg> outputs=List.of(result.completion(),result.observation(),result.errorCode(),result.referenceDescriptor());for(int i=0;i<outputs.size();i++)b.move(one(values,kernel.resultIds().get(i)),outputs.get(i));
    }
    static Reg emit(R8WordBuilder b,NativeContext context,R8NativeActorLowering.ActorScope actor,R8NativeManagedLowering.Environment environment,R8NativeArenaAllocator.Runtime arena,List<R8NativeValueLowering.Slot> operands,BoundPlan actual,ValueBank values,R8NativeSelector.Admission originalAdmission,R8NativeHelperPlans helperPlans,R8NativeProtectedCalls calls){
        if(actual.selection.target()!=b.target())throw invalid("Native service machine target differs");
        Map<String,Map<String,Object>> blocks=byId(actual.plan.get("blocks"),"id"),endpoints=byId(actual.plan.get("endpoints"),"endpoint_id");
        Map<String,Label> labels=new LinkedHashMap<>();blocks.keySet().forEach(id->labels.put(id,b.label("service-"+id)));
        Reg returned=b.fresh("observed-service-status");Label done=b.label("service-observation-ready"),adapterUnresolved=b.label("registered-service-adapter-unresolved"),sourceUnavailable=b.label("registered-service-source-unavailable");
        R8NativeServiceTerminalReceipt.Snapshot terminalSource=actual.construction.captureTerminalSource(b,context,actual.selection,calls,originalAdmission,values,operands,sourceUnavailable);
        b.jump(labels.get(text(actual.plan,"entry_block_id")));
        for(var item:blocks.entrySet()){
            b.mark(labels.get(item.getKey()));
            for(Object raw:Json.array(item.getValue().get("steps"))){
                Map<String,Object> s=Json.object(raw);switch(text(s,"kind")){
                    case "MANAGED_KERNEL"->{String stepId=text(s,"step_id");SyncKernel sync=actual.kernels.sync().get(stepId);ScalarKernel scalar=actual.kernels.scalar().get(stepId);IdentityKernel identity=actual.kernels.identity().get(stepId);VectorKernel vector=actual.kernels.vector().get(stepId);CountedKernel counted=actual.kernels.counted().get(stepId);TlsKernel tls=actual.kernels.tls().get(stepId);RegionKernel region=actual.kernels.region().get(stepId);StreamKernel stream=actual.kernels.stream().get(stepId);TimeEnvironmentKernel timeEnvironment=actual.kernels.timeEnvironment().get(stepId);ActorKernel actorKernel=actual.kernels.actor().get(stepId);MemoryKernel memory=actual.kernels.memory().get(stepId);ObservedKernel broker=actual.kernels.brokers().get(stepId);ForeignKernel foreign=actual.kernels.foreign().get(stepId);if(sync!=null)emitSync(b,context,actor,operands,actual,s,sync,values,environment,calls,originalAdmission);else if(scalar!=null)emitScalar(b,context,actor,operands,actual,s,scalar,values);else if(identity!=null)emitIdentity(b,environment,operands,actual,s,identity,values);else if(vector!=null)emitVector(b,environment,operands,actual,s,vector,values);else if(counted!=null)emitCounted(b,environment,operands,actual,s,counted,values);else if(tls!=null)emitTls(b,environment,operands,actual,s,tls,values);else if(region!=null)emitRegion(b,environment,arena,operands,actual,s,region,values);else if(stream!=null)emitStream(b,environment,operands,actual,s,stream,values);else if(timeEnvironment!=null)emitTimeEnvironment(b,environment,operands,actual,s,timeEnvironment,values);else if(actorKernel!=null)emitActor(b,environment,operands,actual,s,actorKernel,values,originalAdmission,helperPlans,calls);else if(memory!=null)emitMemory(b,environment,arena,operands,actual,s,memory,values);else if(broker!=null)emitObserved(b,environment,operands,actual,s,broker,values);else if(foreign!=null)emitForeign(b,environment,operands,actual,s,foreign,values);else actual.construction.emitRegisteredKernel(b,context,actual.selection,s,calls,originalAdmission,terminalSource,values,operands,values.values(s.get("argument_value_refs")),values.values(s.get("result_value_refs")),adapterUnresolved);}
                    case "NATIVE_ENDPOINT"->{
                        Map<String,Object> endpoint=endpoints.get(text(s,"endpoint_id"));
                        actual.construction.emitRegisteredEndpoint(b,context,actual.selection,endpoint,s,calls,originalAdmission,values.values(s.get("argument_value_refs")),values.values(s.get("result_value_refs")),adapterUnresolved);
                    }
                    case "BRANCH_OBSERVED"->{
                        List<Reg> condition=values.slots().get(text(s,"condition_value_id"));if(condition==null||condition.size()!=1)throw invalid("Actual observed native branch value absent");
                        Label unknown=b.label("service-observation-unknown");atMost(b,condition.get(0),b.literal(1),unknown);
                        b.branchZero(condition.get(0),labels.get(text(s,"false_block_id")));b.jump(labels.get(text(s,"true_block_id")));
                        b.mark(unknown);b.literal(returned,2);b.jump(done);
                    }
                    case "RETURN_OBSERVED"->{
                        Outcome outcome=values.outcomes().get(text(s,"typed_outcome_id"));
                        if(outcome==null||outcome.words().size()!=values.result().size()||!outcome.status().equals(one(values,RESULT_STATUS)))throw invalid("Actual typed continuation observation missing");
                        for(int i=0;i<outcome.words().size();i++)if(!outcome.words().get(i).equals(one(values,"typed-result-"+i)))throw invalid("Returned typed result does not originate from its exact observed settlement slot");
                        Label completed=b.label("service-completed"),trap=b.label("service-trapped"),blocked=b.label("service-blocked");
                        b.branchZero(outcome.status(),completed);b.branchZero(eq(b,outcome.status(),b.literal(1)),blocked);b.literal(returned,1);b.jump(done);
                        b.mark(blocked);b.branchZero(eq(b,outcome.status(),b.literal(3)),trap);b.literal(returned,3);b.jump(done);
                        b.mark(trap);b.literal(returned,2);b.jump(done);b.mark(completed);Label unresolved=b.label("service-result-evidence-mismatch");verifyAssembledOutcome(b,environment,actual,values,outcome,unresolved);
                        for(int i=0;i<values.result().size();i++)b.move(values.result().get(i),outcome.words().get(i));b.literal(returned,0);b.jump(done);b.mark(unresolved);b.literal(returned,2);b.jump(done);
                    }
                    default->throw invalid("Nonvalidated native service plan opcode");
                }
            }
        }
        b.mark(adapterUnresolved);b.literal(returned,2);b.jump(done);b.mark(sourceUnavailable);b.literal(returned,3);b.jump(done);b.mark(done);return returned;
    }
}
