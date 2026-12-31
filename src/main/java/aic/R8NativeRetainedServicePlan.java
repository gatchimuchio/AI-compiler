package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8GuardChannel.Ref;
import java.util.*;
import java.util.function.Consumer;
import java.util.function.Function;

/** The supervisor's immutable per-occurrence selection, independently read from linked compiler evidence. */
record R8NativeRetainedServicePlan(Ref plan,Ref helper,Ref provider,Ref runtimeRegistration,Ref observer,Ref layout,
                                  Ref installation,Map<String,Ref> pinned,Ref guard,long countUnit,
                                  boolean normalProjection,boolean partialProjection,Callback callback){
    R8NativeRetainedServicePlan{pinned=Map.copyOf(pinned);}
    record Frame(Ref layout,long bytes,long alignment,long bitmapBytes){
        Frame{require(bytes>=64&&alignment>0&&(alignment&(alignment-1))==0&&bitmapBytes>=0,"Actual retained callback frame geometry differs");}
    }
    record Callback(String symbolId,String symbolName,Ref registration,Ref transport,Ref immutablePlan,Frame arguments,Frame result){}

    static R8NativeRetainedServicePlan read(Map<String,Object> site,Map<String,Object> operation,Map<String,Ref> module,
            R8Product.Target target,Function<ContentRef,Map<String,Object>> read,Consumer<Ref> verify){
        String service=Json.text(site.get("service_id"));
        ContentRef helper=content(site,"source_helper_ref",verify),plan=content(site,"native_service_plan_ref",verify);
        require(Json.array(operation.get("helper_plan_refs")).contains(helper.wire()),"Actual retained service helper differs from legal operation");
        Map<String,Object> h=read.apply(helper),p=read.apply(plan);
        same(h,"schema","AIC.HelperCallPlan/1");same(h,"source",operation.get("source"));same(h,"helper_algorithm_ref",operation.get("algorithm_ref"));
        R8Schema.ofAsset("DP12_FinalNativeServicePlan.schema.json").validate("NativeServicePlan",p);
        same(p,"helper_id",h.get("helper_id"));same(p,"target_abi_ref",h.get("target_abi_ref"));same(p,"argument_layout_ref",h.get("args_layout_ref"));same(p,"result_layout_ref",h.get("result_layout_ref"));
        Map<String,Object> serviceBinding=Json.object(p.get("service_binding"));same(serviceBinding,"service_id",service);same(serviceBinding,"target",target.id);
        ContentRef recipe=content(p,"selected_recipe_ref",verify);Map<String,Object> route=read.apply(recipe);
        if(service.equals("call.foreign")){
            require(Archive.sha256(R8Product.current().exactRowAsset("DP15_FinalStandardServicePlanBindingsRecipes.jsonl","service_id",service)).equals(recipe.sha256()),"Actual foreign service recipe differs from frozen row");
        }else verifyRoute(route,recipe,p,serviceBinding,operation,service,target,verify);

        List<Object> blocks=Json.array(p.get("blocks"));require(blocks.size()==1,"Actual native service block population differs");
        Map<String,Object> block=Json.object(blocks.get(0));same(block,"id",p.get("entry_block_id"));
        List<Object> steps=Json.array(block.get("steps"));require(steps.size()==3,"Actual native service step population differs");
        Map<String,Object> first=Json.object(steps.get(0)),second=Json.object(steps.get(1)),last=Json.object(steps.get(2));
        same(first,"kind","MANAGED_KERNEL");same(first,"step_id",R8NativeServiceLowering.TRANSITION_STEP);
        same(second,"kind","MANAGED_KERNEL");same(second,"step_id",R8NativeServiceLowering.RESULT_STEP);
        same(last,"kind","RETURN_OBSERVED");same(last,"step_id",R8NativeServiceLowering.RETURN_STEP);same(last,"continuation_evidence_ref",p.get("continuation_plan_ref"));
        ContentRef transition=content(first,"kernel_ref",verify),bound=content(first,"bound_ref",verify),result=content(second,"kernel_ref",verify);
        Map<String,Object> t=read.apply(bound),k=read.apply(result),transitionKernel=read.apply(transition);
        same(t,"kind","NATIVE_SERVICE_TRANSITION_BOUND");same(t,"state","COMPILE_PLAN");same(t,"runtime_transition","NOT_RUN");same(t,"actual_kernel_ref",transition.wire());same(t,"actual_source",operation.get("source"));same(t,"operation_id",site.get("operation_id"));same(t,"helper_ref",helper.wire());same(t,"selected_route_ref",recipe.wire());
        ContentRef provider=content(t,"actual_provider_ref",verify),binding=content(t,"service_binding_ref",verify),runtime=content(t,"actual_runtime_registration_ref",verify);
        require(read.apply(binding).equals(serviceBinding),"Actual retained service binding document differs");
        same(transitionKernel,"service_id",service);same(transitionKernel,"target",target.id);same(transitionKernel,"selected_recipe_ref",recipe.wire());same(transitionKernel,"provider_ref",provider.wire());
        same(t,"typed_ir_ref",wire(module.get("typed_ir_ref")));same(t,"actual_resource_plan_ref",p.get("resource_plan_ref"));same(t,"actual_guard_plan_ref",p.get("guard_plan_ref"));
        Map<String,Object> registered=read.apply(runtime);same(registered,"schema","AIC.NativeServiceRuntimeRegistration/1");same(registered,"state","REGISTERED");same(registered,"service_id",service);same(registered,"target",target.id);same(registered,"provider_ref",provider.wire());same(registered,"selected_route_ref",recipe.wire());same(registered,"service_binding_ref",binding.wire());same(registered,"runtime_profile_ref",wire(module.get("runtime_profile_ref")));same(registered,"guard_binding_ref",wire(module.get("guard_ref")));same(registered,"authorization_ref",wire(module.get("authorization_ref")));
        same(k,"kind","NativeServiceResultKernel/1");same(k,"service_id",service);same(k,"target",target.id);same(k,"selected_recipe_ref",recipe.wire());same(k,"service_binding_ref",binding.wire());same(k,"transition_kernel_ref",transition.wire());same(k,"actual_bound_ref",second.get("bound_ref"));same(k,"result_layout_ref",p.get("result_layout_ref"));same(k,"observation_plan_ref",p.get("observability_plan_ref"));same(k,"continuation_plan_ref",p.get("continuation_plan_ref"));
        Map<String,Object> assembler=read.apply(content(k,"actual_assembler_ref",verify));
        same(assembler,"kind","NATIVE_PRODUCT_SERVICE_RESULT_ASSEMBLY");same(assembler,"state","COMPILE_PLAN");same(assembler,"source_helper_ref",helper.wire());same(assembler,"service_binding_ref",binding.wire());same(assembler,"selected_route_ref",recipe.wire());same(assembler,"typed_ir_ref",wire(module.get("typed_ir_ref")));same(assembler,"actual_result_layout_ref",p.get("result_layout_ref"));
        ContentRef observer=content(assembler,"actual_terminal_observer_registration_ref",verify);Map<String,Object> o=read.apply(observer);same(o,"actual_provider_ref",provider.wire());
        ContentRef layout=content(o,"terminal_layout_ref",verify);Map<String,Object> l=read.apply(layout);String transport=R8Product.DP15_SERVICE_TERMINAL_TRANSPORT_SUPPLEMENT_SHA256;
        same(o,"adopted_transport_sha256",transport);same(l,"adopted_transport_sha256",transport);same(l,"kind","NATIVE_SERVICE_TERMINAL_LAYOUT");same(l,"state","COMPILE_PLAN");same(l,"runtime_receipt","NOT_RUN");same(l,"typed_ir_ref",wire(module.get("typed_ir_ref")));same(l,"service_binding_ref",binding.wire());same(l,"selected_route_ref",recipe.wire());same(l,"source_helper_ref",helper.wire());
        same(l,"detail_code",Integer.toString(R8NativeServiceTerminalGeometry.profile(service).code()));
        var identity=Json.object(o.get("terminal_provider_identity"));ContentRef installation=content(identity,"installation_ref",verify);var pinned=new LinkedHashMap<String,ContentRef>();
        for(var item:identity.entrySet())if(!item.getKey().equals("installation_ref"))pinned.put(item.getKey(),ContentRef.read(item.getValue()));
        new R8NativeServiceTerminalRegistry.Provider(installation,pinned);
        for(var pin:pinned.values())if(pin.present())verify.accept(guarded(pin));
        require(binding.equals(pinned.get("service_binding_ref"))&&recipe.equals(pinned.get("selected_recipe_ref"))&&h.get("signature_ref").equals(pinned.get("helper_signature_ref").wire())&&module.get("target_profile_ref").equals(guarded(pinned.get("target_profile_ref")))&&module.get("guard_ref").equals(guarded(pinned.get("guard_binding_ref")))&&module.get("runtime_profile_ref").equals(guarded(pinned.get("runtime_profile_ref"))),"Actual terminal provider pinned service lineage differs");
        ContentRef count=pinned.get("adopted_count_unit_ref"),layoutCount=ContentRef.read(l.get("count_specialization_ref"));require(count.present()==layoutCount.present()&&(!count.present()||count.equals(layoutCount)),"Actual retained terminal count specialization differs");long unit=R8Budget.unsigned(l.get("count_unit_code"));long ordinary=R8NativeServiceTerminalGeometry.countUnit(service).code();
        require(unit==(count.present()?13:ordinary)&&(!count.present()||ordinary==0||ordinary==13),"Actual retained terminal count contract differs");
        for(String field:List.of("request_frame_ref","control_frame_ref","evidence_frame_ref"))content(l,field,verify);
        for(String field:List.of("resource_plan_ref","guard_plan_ref","observability_plan_ref","continuation_plan_ref"))content(p,field,verify);
        Map<String,Ref> actualPins=new LinkedHashMap<>();pinned.forEach((key,value)->{if(value.present())actualPins.put(key,guarded(value));});
        Callback callback=callback(read.apply(pinned.get("endpoint_registry_ref")),t,binding,recipe,helper,module,read,verify);
        boolean normal=ContentRef.read(Json.object(l.get("normal_projection")).get("frame_ref")).present(),partial=ContentRef.read(Json.object(l.get("partial_projection")).get("frame_ref")).present();
        return new R8NativeRetainedServicePlan(guarded(plan),guarded(helper),guarded(provider),guarded(runtime),guarded(observer),guarded(layout),guarded(installation),actualPins,module.get("guard_ref"),unit,normal,partial,callback);
    }

    private static Callback callback(Map<String,Object> endpoints,Map<String,Object> bound,ContentRef binding,ContentRef recipe,ContentRef helper,Map<String,Ref> module,Function<ContentRef,Map<String,Object>> read,Consumer<Ref> verify){
        if(endpoints.get("callbacks")==null)return null;
        same(endpoints,"service_binding_ref",binding.wire());same(endpoints,"source_helper_ref",helper.wire());
        var selected=Json.array(endpoints.get("callbacks"));require(selected.size()==1,"Actual installed Linux source requires its exact single registered callback");var row=Json.object(selected.get(0));
        ContentRef registration=content(row,"actual_callback_registration_ref",verify),transport=content(row,"actual_transport_ref",verify),immutable=content(row,"immutable_plan_ref",verify),argument=content(row,"argument_layout_ref",verify),result=content(row,"result_layout_ref",verify);
        var s=read.apply(registration);same(s,"schema","AIC.NativeRegisteredServiceSymbol/1");same(s,"state","REGISTERED");same(s,"role","ENDPOINT_ADAPTER");same(s,"selected_route_ref",recipe.wire());same(s,"service_binding_ref",binding.wire());same(s,"helper_ref",helper.wire());same(s,"symbol_id",row.get("callback_symbol_id"));same(s,"native_name",row.get("callback_symbol_name"));content(s,"actual_definition_ref",verify);content(s,"signature_ref",verify);
        boolean selectedAdapter=false;for(Object ref:Json.array(bound.get("endpoint_registration_refs"))){ContentRef registered=ContentRef.read(ref);verify.accept(guarded(registered));var endpoint=read.apply(registered);if(registration.wire().equals(endpoint.get("actual_adapter_registration_ref")))selectedAdapter=true;}
        require(selectedAdapter,"Actual retained callback is not a selected endpoint adapter");
        var t=read.apply(transport);same(t,"schema","AIC.NativeServiceAdapterTransport/1");same(t,"state","REGISTERED");same(t,"private_abi","DP09-PRIVATE-CALL");same(t,"service_binding_ref",binding.wire());same(t,"source_helper_ref",helper.wire());same(t,"callable_registration_ref",registration.wire());same(t,"immutable_plan_ref",immutable.wire());same(t,"argument_layout_ref",argument.wire());same(t,"result_layout_ref",result.wire());same(t,"runtime_profile_ref",wire(module.get("runtime_profile_ref")));content(t,"guard_plan_ref",verify);
        require(immutable.sizeBytes()==R8NativeHelperPlans.PLAN_BYTES&&"application/octet-stream".equals(immutable.mediaType()),"Actual retained callback immutable HelperPlan geometry differs");
        String symbol=Json.text(s.get("symbol_id")),name=Json.text(s.get("native_name"));require(symbol.startsWith("native-service-callback-")&&name.startsWith("aic_d20_service_callback_"),"Actual Linux service callback symbol identity differs");
        return new Callback(symbol,name,guarded(registration),guarded(transport),guarded(immutable),frame(argument,read),frame(result,read));
    }
    private static Frame frame(ContentRef ref,Function<ContentRef,Map<String,Object>> read){var doc=read.apply(ref);same(doc,"schema","AIC.ValueFrameLayout/1");require(doc.get("private_completion_packet")==null,"Actual Linux callback frame contains unrelated private-completion envelope");return new Frame(guarded(ref),R8Budget.unsigned(doc.get("total_bytes")),R8Budget.unsigned(doc.get("alignment_bytes")),R8Budget.unsigned(doc.get("init_bitmap_bytes")));}

    private static void verifyRoute(Map<String,Object> route,ContentRef ref,Map<String,Object> plan,Map<String,Object> binding,Map<String,Object> op,String service,R8Product.Target target,Consumer<Ref> verify){
        same(route,"kind","StandardServiceRouteDescriptor");same(route,"version","1");same(route,"service_id",service);same(route,"target",target.id);same(route,"entry_opcode",op.get("op_id"));
        var source=Json.object(op.get("source"));var function=Json.array(source.get("function_scope"));require(function.size()==1,"Actual retained service function unavailable");
        same(route,"site",R8ServiceDomain.bindingIdentity(Json.text(source.get("module_id")),Json.text(function.get(0)),Json.text(source.get("original_id")),service));
        var row=exact(route,"binding_row","DP15_FinalStandardServicePlanBindings.jsonl","id",service+"@"+target.id);
        var recipe=exact(route,"recipe","DP15_FinalStandardServicePlanBindingsRecipes.jsonl","service_id",service);
        exact(route,"plan_rule","DP15_FinalStandardServicePlanBindingsContract.jsonl","id","STD-PLAN-SUPPLY");
        same(route,"route_kind",row.get("route_kind"));same(recipe,"route_kind",row.get("route_kind"));same(recipe,"ordered_template_steps",row.get("ordered_plan_steps"));same(route,"native_layout",row.get("native_layout_ref"));same(route,"selected_endpoints",plan.get("endpoints"));
        Map<String,Object> profiles=Json.object(route.get("profile_bindings"));require(profiles.keySet().equals(Set.of("signature","abi","resource","authorization","scope_policy","owner_policy","lifetime_policy","effect_order","observability","idempotency")),"Actual retained service profile population differs");profiles.forEach((name,value)->same(binding,name,value));
        for(Object item:Json.array(route.get("environment_refs")))verify.accept(guarded(ContentRef.read(item)));
        var body=new LinkedHashMap<>(route);body.remove("id");String id="standard-service-"+Archive.sha256(Json.canonicalBytes(body,ref.sizeBytes()));same(route,"id",id);same(plan,"plan_id",id);same(binding,"native_route",Json.obj("id",id,"version","1","sha256",ref.sha256()));
    }
    private static Map<String,Object> exact(Map<String,Object> route,String field,String asset,String key,String id){byte[] raw=R8Product.current().exactRowAsset(asset,key,id);same(route,field,Json.obj("path",asset,"id",id,"sha256_no_lf",Archive.sha256(raw)));return Json.object(Json.parse(raw));}
    private static Map<String,Object> wire(Ref r){return ContentRef.present(r.artifactId(),r.mediaType(),r.sizeBytes(),r.sha256(),r.location()).wire();}
    private static ContentRef content(Map<String,Object> map,String field,Consumer<Ref> verify){ContentRef ref=ContentRef.read(map.get(field));verify.accept(guarded(ref));return ref;}
    private static Ref guarded(ContentRef c){require(c.present(),"Actual retained service reference unavailable");return new Ref(c.artifactId(),c.sha256(),c.sizeBytes(),c.mediaType(),c.location());}
    private static void same(Map<String,Object> source,String key,Object value){require(Objects.equals(source.get(key),value),"Actual retained service plan lineage differs: "+key);}
    private static void require(boolean value,String detail){if(!value)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",detail);}
}
