package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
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
        private final Map<String,Object> plan;private final ContentRef ref;private final Construction construction;
        private BoundPlan(SelectedRecipe selection,R8ServiceDomain.Binding binding,Map<String,Object> plan,ContentRef ref,Construction construction){
            this.selection=selection;this.binding=binding;this.plan=Map.copyOf(plan);this.ref=ref;this.construction=construction;
        }
        ContentRef reference(){return ref;}
        SelectedRecipe selection(){return selection;}
    }
    static BoundPlan construct(R8EvidenceStore store,R8Budget.Profile budget,String id,R8ServiceDomain.Binding binding,R8Product.Target target,
                               R8NativeHelperPlans.Compiled helper,Map<String,Object> targetAbi,Construction actual){
        Objects.requireNonNull(actual,"Product-owned native recipe construction required");
        Template template=template(binding,target);store.verifyPresent(binding.ref());
        R8StandardServiceRoute.Descriptor descriptor=binding.serviceId().equals("call.foreign")?null:R8StandardServiceRoute.verify(store,budget,binding,target);
        ContentRef recipe=descriptor==null?store.putBytes(id+"-recipe","application/json",template.recipeBytes()):descriptor.reference();
        SelectedRecipe selected=new SelectedRecipe(binding.serviceId(),target,text(template.row(),"route_kind"),
                Json.array(template.recipe().get("ordered_template_steps")).stream().map(Json::text).toList(),template.endpoints(),recipe);
        Map<String,Object> wire=actual.plan(selected,binding);
        R8Schema.ofAsset(SCHEMA).validate("NativeServicePlan",wire);
        if(!Objects.equals(wire.get("service_binding"),binding.document())||!Objects.equals(wire.get("selected_recipe_ref"),recipe.wire())||
                !Objects.equals(wire.get("helper_id"),helper.id())||!Objects.equals(wire.get("target_abi_ref"),targetAbi)||
                !Objects.equals(wire.get("argument_layout_ref"),helper.args().ref().wire())||!Objects.equals(wire.get("result_layout_ref"),helper.result().ref().wire()))
            throw invalid("Generated native plan does not bind actual accepted service/recipe");
        if(descriptor!=null&&(!Objects.equals(wire.get("plan_id"),descriptor.profile().get("id"))||!Objects.equals(wire.get("endpoints"),descriptor.document().get("selected_endpoints"))))throw invalid("Native plan does not implement the exact sealed standard route descriptor");
        validate(store,selected,wire,actual);
        ContentRef plan=store.putJson(id,SCHEMA,"NativeServicePlan",wire);
        return new BoundPlan(selected,binding,wire,plan,actual);
    }
    private static Map<String,Map<String,Object>> byId(Object rows,String key){
        Map<String,Map<String,Object>> map=new LinkedHashMap<>();
        for(Object raw:Json.array(rows)){Map<String,Object> row=Json.object(raw);String id=text(row,key);if(map.putIfAbsent(id,row)!=null)throw invalid("Repeated native plan identity "+id);}
        return map;
    }
    private static ContentRef present(R8EvidenceStore store,Map<String,Object> row,String key){
        ContentRef ref=ContentRef.read(row.get(key));store.verifyPresent(ref);return ref;
    }
    private static void validate(R8EvidenceStore store,SelectedRecipe selected,Map<String,Object> wire,Construction actual){
        for(String key:List.of("argument_layout_ref","result_layout_ref","resource_plan_ref","guard_plan_ref","observability_plan_ref","continuation_plan_ref"))present(store,wire,key);
        Map<String,Map<String,Object>> endpoints=byId(wire.get("endpoints"),"endpoint_id"),blocks=byId(wire.get("blocks"),"id");
        String entry=text(wire,"entry_block_id");if(!blocks.containsKey(entry))throw invalid("Native service entry block absent");
        Set<String> steps=new HashSet<>();Map<String,Integer> usedEndpoints=new LinkedHashMap<>();Map<String,List<String>> edges=new LinkedHashMap<>();
        for(var item:blocks.entrySet()){
            List<Object> body=Json.array(item.getValue().get("steps"));
            if(body.isEmpty())throw invalid("Native service plan has empty block");
            List<String> successors=new ArrayList<>();
            for(int i=0;i<body.size();i++){
                Map<String,Object> s=Json.object(body.get(i));String kind=text(s,"kind"),step=text(s,"step_id");
                if(!steps.add(step))throw invalid("Repeated native service step identity");
                boolean last=i==body.size()-1;
                switch(kind){
                    case "MANAGED_KERNEL"->{if(last)throw invalid("Managed native plan block falls through");actual.verifyKernel(selected,s,present(store,s,"kernel_ref"));present(store,s,"bound_ref");}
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
        if(!usedEndpoints.keySet().equals(endpoints.keySet()))throw invalid("Unused or unbound native endpoint");
        Set<String> seen=new LinkedHashSet<>(),active=new HashSet<>();visit(entry,edges,seen,active);
        if(!seen.equals(blocks.keySet()))throw invalid("Native service plan contains unreachable blocks");
    }
    private static void visit(String id,Map<String,List<String>> edges,Set<String> seen,Set<String> active){
        if(active.contains(id))throw invalid("Native service plan loops must be internal bounded admitted kernels, not unbounded action graph retries");
        if(!seen.add(id))return;active.add(id);for(String next:edges.get(id))visit(next,edges,seen,active);active.remove(id);
    }
    static Reg emit(R8WordBuilder b,BoundPlan actual,ValueBank values){
        if(actual.selection.target()!=b.target())throw invalid("Native service machine target differs");
        Map<String,Map<String,Object>> blocks=byId(actual.plan.get("blocks"),"id"),endpoints=byId(actual.plan.get("endpoints"),"endpoint_id");
        Map<String,Label> labels=new LinkedHashMap<>();blocks.keySet().forEach(id->labels.put(id,b.label("service-"+id)));
        Reg returned=b.fresh("observed-service-status");Label done=b.label("service-observation-ready");
        b.jump(labels.get(text(actual.plan,"entry_block_id")));
        for(var item:blocks.entrySet()){
            b.mark(labels.get(item.getKey()));
            for(Object raw:Json.array(item.getValue().get("steps"))){
                Map<String,Object> s=Json.object(raw);switch(text(s,"kind")){
                    case "MANAGED_KERNEL"->b.callHelper(actual.construction.kernelSymbol(actual.selection,s),values.values(s.get("argument_value_refs")),values.values(s.get("result_value_refs")));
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
