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
    /** Only the actual DI12/15 compiler-owned approved kernel symbols and typed-native adapters. */
    interface Construction {
        Map<String,Object> plan(SelectedRecipe selected,R8ServiceDomain.Binding binding);
        void verifyKernel(SelectedRecipe selected,Map<String,Object> step,ContentRef actualKernel);
        void verifyEndpoint(SelectedRecipe selected,Map<String,Object> endpoint,Map<String,Object> step);
        String kernelSymbol(SelectedRecipe selected,Map<String,Object> step);
        String endpointAdapterSymbol(SelectedRecipe selected,Map<String,Object> endpoint,Map<String,Object> step);
        void verifyObservation(SelectedRecipe selected,Map<String,Object> step);
        R8NativeSyncLowering.Runtime syncRuntime(SelectedRecipe selected,Map<String,Object> step,R8NativeSyncLowering.BoundProvider provider);
        R8NativeBoundaryScalar.Runtime scalarRuntime(SelectedRecipe selected,Map<String,Object> step,R8NativeBoundaryScalar.BoundProvider provider);
        R8NativeIdentityLowering.Runtime identityRuntime(SelectedRecipe selected,Map<String,Object> step,R8NativeIdentityLowering.BoundProvider provider);
    }
    record ValueBank(Map<String,List<Reg>> slots,Map<String,Outcome> outcomes,List<Reg> result){
        ValueBank{
            Map<String,List<Reg>> copy=new LinkedHashMap<>();slots.forEach((id,words)->copy.put(id,List.copyOf(words)));
            slots=Map.copyOf(copy);outcomes=Map.copyOf(outcomes);result=List.copyOf(result);
        }
        List<Reg> values(Object ids){
            List<Reg> result=new ArrayList<>();for(Object raw:Json.array(ids)){List<Reg> value=slots.get(Json.text(raw));if(value==null)throw invalid("Actual service plan value slot absent");result.addAll(value);}return List.copyOf(result);
        }
    }
    /** Produced by the actual effect/continuation observer, not by an inferred endpoint return code. */
    record Outcome(Reg status,List<Reg> words){Outcome{Objects.requireNonNull(status);words=List.copyOf(words);}}
    private record SyncKernel(R8NativeSyncLowering.BoundProvider provider,Map<String,String> roles,List<String> resultIds,List<String> endpointIds){}
    private record ScalarKernel(R8NativeBoundaryScalar.BoundProvider provider,Map<String,String> roles,List<String> resultIds){}
    private record IdentityKernel(R8NativeIdentityLowering.BoundProvider provider,Map<String,String> roles,List<String> resultIds,List<String> endpointIds){}
    private record KernelBindings(Map<String,SyncKernel> sync,Map<String,ScalarKernel> scalar,Map<String,IdentityKernel> identity){KernelBindings{sync=Map.copyOf(sync);scalar=Map.copyOf(scalar);identity=Map.copyOf(identity);}}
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
    static final class BoundPlan {
        private final SelectedRecipe selection;private final R8ServiceDomain.Binding binding;
        private final Map<String,Object> plan;private final ContentRef ref;private final Construction construction;private final KernelBindings kernels;
        private BoundPlan(SelectedRecipe selection,R8ServiceDomain.Binding binding,Map<String,Object> plan,ContentRef ref,Construction construction,KernelBindings kernels){
            this.selection=selection;this.binding=binding;this.plan=Map.copyOf(plan);this.ref=ref;this.construction=construction;this.kernels=kernels;
        }
        ContentRef reference(){return ref;}
        SelectedRecipe selection(){return selection;}
    }
    static BoundPlan construct(R8EvidenceStore store,R8Budget.Profile budget,String id,R8ServiceDomain.Binding binding,R8Product.Target target,
                               R8NativeHelperPlans.Compiled helper,R8NativeHelperPlans.RegistryBinding registry,R8LogicalLayout.Layouts layouts,Construction actual){
        Objects.requireNonNull(actual,"Product-owned native recipe construction required");
        Template template=template(binding,target);store.verifyPresent(binding.ref());
        R8StandardServiceRoute.Descriptor descriptor=binding.serviceId().equals("call.foreign")?null:R8StandardServiceRoute.verify(store,budget,binding,target);
        ContentRef recipe=descriptor==null?store.putBytes(id+"-recipe","application/json",template.recipeBytes()):descriptor.reference();
        SelectedRecipe selected=new SelectedRecipe(binding.serviceId(),target,text(template.row(),"route_kind"),
                Json.array(template.recipe().get("ordered_template_steps")).stream().map(Json::text).toList(),template.endpoints(),recipe);
        Map<String,Object> wire=actual.plan(selected,binding);
        R8Schema.ofAsset(SCHEMA).validate("NativeServicePlan",wire);
        if(!Objects.equals(wire.get("service_binding"),binding.document())||!Objects.equals(wire.get("selected_recipe_ref"),recipe.wire())||
                !Objects.equals(wire.get("helper_id"),helper.id())||!Objects.equals(wire.get("target_abi_ref"),registry.targetAbi())||
                !Objects.equals(wire.get("argument_layout_ref"),helper.args().ref().wire())||!Objects.equals(wire.get("result_layout_ref"),helper.result().ref().wire()))
            throw invalid("Generated native plan does not bind actual accepted service/recipe");
        if(descriptor!=null&&(!Objects.equals(wire.get("plan_id"),descriptor.profile().get("id"))||!Objects.equals(wire.get("endpoints"),descriptor.document().get("selected_endpoints"))))throw invalid("Native plan does not implement the exact sealed standard route descriptor");
        var kernels=validate(store,budget,selected,binding,registry,layouts,wire,actual);
        ContentRef plan=store.putJson(id,SCHEMA,"NativeServicePlan",wire);
        return new BoundPlan(selected,binding,wire,plan,actual,kernels);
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
    private static KernelBindings validate(R8EvidenceStore store,R8Budget.Profile budget,SelectedRecipe selected,R8ServiceDomain.Binding service,R8NativeHelperPlans.RegistryBinding registry,R8LogicalLayout.Layouts layouts,Map<String,Object> wire,Construction actual){
        for(String key:List.of("argument_layout_ref","result_layout_ref","resource_plan_ref","guard_plan_ref","observability_plan_ref","continuation_plan_ref"))present(store,wire,key);
        Map<String,Map<String,Object>> endpoints=byId(wire.get("endpoints"),"endpoint_id"),blocks=byId(wire.get("blocks"),"id");
        String entry=text(wire,"entry_block_id");if(!blocks.containsKey(entry))throw invalid("Native service entry block absent");
        Set<String> steps=new HashSet<>();Map<String,Integer> usedEndpoints=new LinkedHashMap<>();Map<String,List<String>> edges=new LinkedHashMap<>();Map<String,SyncKernel> syncKernels=new LinkedHashMap<>();Map<String,ScalarKernel> scalarKernels=new LinkedHashMap<>();Map<String,IdentityKernel> identityKernels=new LinkedHashMap<>();Set<String> nestedEndpoints=new LinkedHashSet<>();
        for(var item:blocks.entrySet()){
            List<Object> body=Json.array(item.getValue().get("steps"));
            if(body.isEmpty())throw invalid("Native service plan has empty block");
            List<String> successors=new ArrayList<>();
            for(int i=0;i<body.size();i++){
                Map<String,Object> s=Json.object(body.get(i));String kind=text(s,"kind"),step=text(s,"step_id");
                if(!steps.add(step))throw invalid("Repeated native service step identity");
                boolean last=i==body.size()-1;
                switch(kind){
                    case "MANAGED_KERNEL"->{if(last)throw invalid("Managed native plan block falls through");ContentRef kernel=present(store,s,"kernel_ref");SyncKernel sync=syncKernel(store,selected,s,kernel);ScalarKernel scalar=scalarKernel(store,selected,service,registry,layouts,s,kernel);IdentityKernel identity=identityKernel(store,budget,selected,service,s,kernel);if(sync==null&&scalar==null&&identity==null)actual.verifyKernel(selected,s,kernel);else if(scalar!=null)scalarKernels.put(step,scalar);else if(identity!=null){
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
        return new KernelBindings(syncKernels,scalarKernels,identityKernels);
    }
    private static void visit(String id,Map<String,List<String>> edges,Set<String> seen,Set<String> active){
        if(active.contains(id))throw invalid("Native service plan loops must be internal bounded admitted kernels, not unbounded action graph retries");
        if(!seen.add(id))return;active.add(id);for(String next:edges.get(id))visit(next,edges,seen,active);active.remove(id);
    }
    private static Reg one(ValueBank values,String id){if(id==null)return null;List<Reg> registers=values.slots().get(id);if(registers==null||registers.size()!=1)throw invalid("Exact scalar synchronization kernel slot unavailable "+id);return registers.get(0);}
    private static void emitSync(R8WordBuilder b,NativeContext context,R8NativeActorLowering.ActorScope actor,List<R8NativeValueLowering.Slot> operands,BoundPlan actual,Map<String,Object> step,SyncKernel kernel,ValueBank values){
        R8NativeSyncLowering.Runtime runtime=Objects.requireNonNull(actual.construction.syncRuntime(actual.selection,step,kernel.provider()));
        if(runtime.provider()!=kernel.provider())throw invalid("Actual synchronization runtime does not use the admitted provider");
        var roles=kernel.roles();Reg resource=one(values,roles.get("resource")),effect=one(values,roles.get("effect")),related=one(values,roles.get("related")),count=one(values,roles.get("count")),initializer=one(values,roles.get("initializer"));
        requireOriginal(operands,actual.binding.authorityType(),resource);requireOriginal(operands,actual.binding.tokenType(),effect);
        if(related!=null&&operands.stream().noneMatch(s->s.type().kind()==aic.R8TypedCore.TypeKind.CAPABILITY_HANDLE&&s.registers().equals(List.of(related))&&!s.type().equals(actual.binding.authorityType())))throw invalid("Synchronization related capability differs from exact source operand");
        if(count!=null&&operands.stream().noneMatch(s->s.type().kind()==aic.R8TypedCore.TypeKind.INT&&s.type().width()==64&&!s.type().signed()&&s.registers().equals(List.of(count))))throw invalid("Synchronization count differs from exact u64 source operand");
        if(initializer!=null&&operands.stream().noneMatch(s->s.type().kind()==aic.R8TypedCore.TypeKind.FUNCTION_REF&&s.registers().equals(List.of(initializer))))throw invalid("Synchronization initializer differs from exact source function reference");
        var request=new R8NativeSyncLowering.Request(context,actor.actor(),actor.generation(),resource,related,one(values,roles.get("deadline")),count,initializer,effect,operands);
        var result=R8NativeSyncLowering.emit(b,runtime,request,actual.selection.serviceId());List<Reg> outputs=new ArrayList<>(List.of(result.status(),result.outcome(),result.eventId()));
        if(actual.selection.serviceId().endsWith(".create")){if(result.capability()==null)throw invalid("Actual created synchronization capability missing");outputs.add(result.capability());}
        for(int i=0;i<outputs.size();i++)b.move(one(values,kernel.resultIds().get(i)),outputs.get(i));
    }
    private static void requireOriginal(List<R8NativeValueLowering.Slot> operands,aic.R8TypedCore.Type type,Reg value){if(type==null||operands.stream().noneMatch(s->s.type().equals(type)&&s.registers().equals(List.of(value))))throw invalid("Native service input differs from exact admitted source operand");}
    private static void emitScalar(R8WordBuilder b,NativeContext context,R8NativeActorLowering.ActorScope actor,List<R8NativeValueLowering.Slot> operands,BoundPlan actual,Map<String,Object> step,ScalarKernel kernel,ValueBank values){
        var runtime=Objects.requireNonNull(actual.construction.scalarRuntime(actual.selection,step,kernel.provider()));if(runtime.provider()!=kernel.provider())throw invalid("Actual scalar runtime provider differs");
        Map<String,String> roles=kernel.roles();List<Reg> input=new ArrayList<>();if(R8NativeBoundaryScalar.writes(actual.selection.serviceId()))for(int i=0;i<(R8NativeBoundaryScalar.width(kernel.provider().type)+63)/64;i++)input.add(one(values,roles.get("input"+i)));
        Reg pointer=one(values,roles.get("pointer")),cap=one(values,roles.get("capability")),token=one(values,roles.get("token"));requireOriginal(operands,actual.binding.argumentTypes().get(0),pointer);requireOriginal(operands,actual.binding.authorityType(),cap);requireOriginal(operands,actual.binding.tokenType(),token);
        if(!input.isEmpty()&&operands.stream().noneMatch(s->s.type().equals(kernel.provider().type)&&s.registers().equals(input)))throw invalid("Native scalar store pieces differ from actual source value");
        var request=new R8NativeBoundaryScalar.Request(context,actor.actor(),actor.scope(),pointer,cap,token,input);
        var result=R8NativeBoundaryScalar.emit(b,runtime,request);List<Reg> outputs=new ArrayList<>(List.of(result.status(),result.outcome(),result.observation(),result.completed()));outputs.addAll(result.bits());
        for(int i=0;i<outputs.size();i++)b.move(one(values,kernel.resultIds().get(i)),outputs.get(i));
    }
    private static R8NativeManagedLowering.ValueShape actualIdentitySlot(ValueBank values,String id,R8NativeValueLowering.Slot slot){if(!slot.registers().equals(values.slots().get(id)))throw invalid("Identity kernel slot differs from exact admitted original operand");return slot.managed();}
    private static void emitIdentity(R8WordBuilder b,R8NativeManagedLowering.Environment environment,List<R8NativeValueLowering.Slot> operands,BoundPlan actual,Map<String,Object> step,IdentityKernel kernel,ValueBank values){
        var runtime=Objects.requireNonNull(actual.construction.identityRuntime(actual.selection,step,kernel.provider()));if(runtime.provider()!=kernel.provider())throw invalid("Actual identity runtime provider differs");
        boolean thread=actual.selection.serviceId().equals("thread.current");if(operands.size()!=(thread?2:3))throw invalid("Actual identity source operand population differs");Map<String,String> roles=kernel.roles();
        var argument=thread?null:actualIdentitySlot(values,roles.get("argument"),operands.get(0));var cap=actualIdentitySlot(values,roles.get("capability"),operands.get(operands.size()-2));var token=actualIdentitySlot(values,roles.get("effect"),operands.get(operands.size()-1));
        var result=R8NativeIdentityLowering.emit(b,runtime,new R8NativeIdentityLowering.Request(environment,cap,token,argument),actual.selection.serviceId());List<Reg> outputs=new ArrayList<>(List.of(result.completion(),result.observation(),result.errorCode(),result.runDescriptor(),result.runLength()));
        if(!thread)outputs.add(result.scopeKind());outputs.addAll(List.of(result.identityDescriptor(),result.identityLength(),result.generation()));
        for(int i=0;i<outputs.size();i++)b.move(one(values,kernel.resultIds().get(i)),outputs.get(i));
    }
    static Reg emit(R8WordBuilder b,NativeContext context,R8NativeActorLowering.ActorScope actor,R8NativeManagedLowering.Environment environment,List<R8NativeValueLowering.Slot> operands,BoundPlan actual,ValueBank values){
        if(actual.selection.target()!=b.target())throw invalid("Native service machine target differs");
        Map<String,Map<String,Object>> blocks=byId(actual.plan.get("blocks"),"id"),endpoints=byId(actual.plan.get("endpoints"),"endpoint_id");
        Map<String,Label> labels=new LinkedHashMap<>();blocks.keySet().forEach(id->labels.put(id,b.label("service-"+id)));
        Reg returned=b.fresh("observed-service-status");Label done=b.label("service-observation-ready");
        b.jump(labels.get(text(actual.plan,"entry_block_id")));
        for(var item:blocks.entrySet()){
            b.mark(labels.get(item.getKey()));
            for(Object raw:Json.array(item.getValue().get("steps"))){
                Map<String,Object> s=Json.object(raw);switch(text(s,"kind")){
                    case "MANAGED_KERNEL"->{String stepId=text(s,"step_id");SyncKernel sync=actual.kernels.sync().get(stepId);ScalarKernel scalar=actual.kernels.scalar().get(stepId);IdentityKernel identity=actual.kernels.identity().get(stepId);if(sync!=null)emitSync(b,context,actor,operands,actual,s,sync,values);else if(scalar!=null)emitScalar(b,context,actor,operands,actual,s,scalar,values);else if(identity!=null)emitIdentity(b,environment,operands,actual,s,identity,values);else b.callHelper(actual.construction.kernelSymbol(actual.selection,s),values.values(s.get("argument_value_refs")),values.values(s.get("result_value_refs")));}
                    case "NATIVE_ENDPOINT"->{
                        Map<String,Object> endpoint=endpoints.get(text(s,"endpoint_id"));
                        b.callHelper(actual.construction.endpointAdapterSymbol(actual.selection,endpoint,s),values.values(s.get("argument_value_refs")),values.values(s.get("result_value_refs")));
                    }
                    case "BRANCH_OBSERVED"->{
                        List<Reg> condition=values.slots().get(text(s,"condition_value_id"));if(condition==null||condition.size()!=1)throw invalid("Actual observed native branch value absent");
                        Label unknown=b.label("service-observation-unknown");atMost(b,condition.get(0),b.literal(1),unknown);
                        b.branchZero(condition.get(0),labels.get(text(s,"false_block_id")));b.jump(labels.get(text(s,"true_block_id")));
                        b.mark(unknown);b.literal(returned,2);b.jump(done);
                    }
                    case "RETURN_OBSERVED"->{
                        Outcome outcome=values.outcomes().get(text(s,"typed_outcome_id"));
                        if(outcome==null||outcome.words().size()!=values.result().size())throw invalid("Actual typed continuation observation missing");
                        Label completed=b.label("service-completed"),trap=b.label("service-trapped"),blocked=b.label("service-blocked");
                        b.branchZero(outcome.status(),completed);b.branchZero(eq(b,outcome.status(),b.literal(1)),blocked);b.literal(returned,1);b.jump(done);
                        b.mark(blocked);b.branchZero(eq(b,outcome.status(),b.literal(3)),trap);b.literal(returned,3);b.jump(done);
                        b.mark(trap);b.literal(returned,2);b.jump(done);b.mark(completed);
                        for(int i=0;i<values.result().size();i++)b.move(values.result().get(i),outcome.words().get(i));b.literal(returned,0);b.jump(done);
                    }
                    default->throw invalid("Nonvalidated native service plan opcode");
                }
            }
        }
        b.mark(done);return returned;
    }
}
