package aic;

import aic.R8EvidenceStore.ContentRef;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/** Compiler-owned, noncircular standard-service route identity. */
final class R8StandardServiceRoute {
    private static final String BINDINGS="DP15_FinalStandardServicePlanBindings.jsonl",RECIPES="DP15_FinalStandardServicePlanBindingsRecipes.jsonl";
    private static final String CONTRACT="DP15_FinalStandardServicePlanBindingsContract.jsonl";
    private static final String RULE="STD-PLAN-SUPPLY";
    private static final Set<String> PROFILES=Set.of("signature","abi","resource","authorization","scope_policy","owner_policy","lifetime_policy","effect_order","observability","idempotency");
    record Descriptor(ContentRef reference,Map<String,Object> profile,Map<String,Object> document){Descriptor{profile=Map.copyOf(profile);document=Map.copyOf(document);}}
    private R8StandardServiceRoute(){}
    private static AicException invalid(String explanation){return new AicException("E_ARTIFACT_CONFLICT",explanation);}
    private static Map<String,Object> row(String asset,String key,String id){return Json.object(Json.parse(R8Product.current().exactRowAsset(asset,key,id)));}
    private static Map<String,Object> canonicalRef(String path,String key,String id){byte[] bytes=R8Product.current().exactRowAsset(path,key,id);return Json.obj("path",path,"id",id,"sha256_no_lf",Archive.sha256(bytes));}
    private static Map<String,Object> body(R8EvidenceStore store,R8ServiceDomain.Request request,Map<String,Object> service,R8Product.Target target,List<Map<String,Object>> endpoints,List<ContentRef> environment){
        String id=Json.text(service.get("service_id"));if(id.equals("service.call")||id.equals("call.foreign"))throw invalid("An exact standard-service identity is required");
        if(!id.equals(request.serviceId())||!target.id.equals(service.get("target"))||target!=request.context().graph().target())throw invalid("Standard service descriptor source/target differs");
        var context=request.context();String site=R8ServiceDomain.bindingIdentity(context.graph().moduleId(),context.function().id(),context.node().node().id(),id);
        Map<String,Object> selected=row(BINDINGS,"id",id+"@"+target.id),recipe=row(RECIPES,"service_id",id);String route=Json.text(selected.get("route_kind"));
        if(!route.equals(recipe.get("route_kind"))||!Objects.equals(selected.get("ordered_plan_steps"),recipe.get("ordered_template_steps")))throw invalid("Adopted service template/route differs");
        Map<String,Object> profiles=new LinkedHashMap<>();for(String field:PROFILES.stream().sorted().toList()){
            var value=Json.object(service.get(field));R8Schema.ofAsset("DP02_FinalRequestEnvelope.schema.json").validate("ProfileRef",value);profiles.put(field,value);
        }
        Set<String> actualEnvironment=new LinkedHashSet<>();for(ContentRef ref:environment){store.verifyPresent(ref);actualEnvironment.add(ref.sha256());}
        Set<String> expectedSymbols=new LinkedHashSet<>();for(Object value:Json.array(selected.get("native_endpoint_refs")))expectedSymbols.add(Json.text(Json.object(value).get("symbol")));
        Set<String> endpointIds=new LinkedHashSet<>(),actualSymbols=new LinkedHashSet<>();List<Object> actualEndpoints=new ArrayList<>();boolean owningProtocol=false;
        for(Map<String,Object> endpoint:endpoints){
            R8Schema.ofAsset("DP12_FinalNativeServicePlan.schema.json").validate("NativeEndpoint",endpoint);
            String endpointId=Json.text(endpoint.get("endpoint_id")),kind=Json.text(endpoint.get("kind"));if(!endpointIds.add(endpointId))throw invalid("Duplicate actual native endpoint identity");
            if(!target.id.equals(Json.object(endpoint.get("target_profile")).get("id")))throw invalid("Standard service endpoint target differs");
            switch(kind){
                case "APPROVED_NATIVE_API"->{String symbol=Json.text(endpoint.get("native_symbol_or_protocol_id"));if(route.equals("D20_BROKER")||route.equals("MANAGED_KERNEL")||route.equals("DP15_TLS_RECIPE")||!expectedSymbols.contains(symbol))throw invalid("Native symbol not selected by exact standard service recipe");actualSymbols.add(symbol);}
                case "APPROVED_GUARD_PROTOCOL"->{if(!route.equals("D20_BROKER")&&!route.equals("OWNED_STREAM_ROUTE"))throw invalid("Guard protocol cannot replace the exact selected target or managed service route");owningProtocol=true;}
                case "DP15_TLS_RECIPE"->{if(!route.equals("DP15_TLS_RECIPE"))throw invalid("TLS recipe does not belong to this service route");}
                default->throw invalid("Nonstandard foreign endpoint in mandatory standard service descriptor");
            }
            for(Object raw:endpoint.values())if(raw instanceof Map<?,?> map){Map<String,Object> value=Json.object(map);
                if(value.containsKey("availability"))store.verifyPresent(ContentRef.read(value));
                else if(value.keySet().equals(Set.of("id","version","sha256"))&&!actualEnvironment.contains(Json.text(value.get("sha256"))))throw invalid("Native endpoint profile lacks actual environment evidence");
            }
            actualEndpoints.add(endpoint);
        }
        if(Set.of("TARGET_NATIVE","MANAGED_WITH_NATIVE_REAPER","MANAGED_WITH_RUNTIME_GATE").contains(route)&&!actualSymbols.equals(expectedSymbols))throw invalid("Selected native service endpoint population differs from frozen target recipe");
        if(route.equals("OWNED_STREAM_ROUTE")&&!owningProtocol&&!actualSymbols.equals(expectedSymbols))throw invalid("Owned native stream route lacks exact selected native endpoint population");
        if(Set.of("MANAGED_KERNEL","MANAGED_BOUNDARY_KERNEL","BOUNDARY_MODE_DISPATCH","EXACT_PROCESS_INFO_BINDING").contains(route)&&!actualEndpoints.isEmpty())throw invalid("Exact managed or specialized service route cannot introduce an unselected native endpoint");
        if(route.equals("D20_BROKER")&&(actualEndpoints.isEmpty()||endpoints.stream().anyMatch(e->!e.get("kind").equals("APPROVED_GUARD_PROTOCOL"))))throw invalid("Broker-owned route needs actual typed guard protocol endpoints");
        if(route.equals("DP15_TLS_RECIPE")&&(actualEndpoints.size()!=1||!endpoints.get(0).get("kind").equals("DP15_TLS_RECIPE")))throw invalid("Exactly selected TLS address recipe required");
        return Json.obj("kind","StandardServiceRouteDescriptor","version","1","service_id",id,"target",target.id,"site",site,"entry_opcode",context.node().node().opId(),"route_kind",route,
                "binding_row",canonicalRef(BINDINGS,"id",id+"@"+target.id),"recipe",canonicalRef(RECIPES,"service_id",id),"plan_rule",canonicalRef(CONTRACT,"id",RULE),
                "native_layout",selected.get("native_layout_ref"),"profile_bindings",profiles,"environment_refs",environment.stream().map(ContentRef::wire).toList(),"selected_endpoints",actualEndpoints);
    }
    private static byte[] canonical(R8EvidenceStore store,R8Budget.Profile budget,Map<String,Object> value){return Json.canonicalBytes(value,budget.cap("per_file_bytes"),Math.toIntExact(budget.cap("parse_depth")),store::checkpointGuarded);}
    private static Map<String,Object> document(R8EvidenceStore store,R8Budget.Profile budget,Map<String,Object> body){
        String identity="standard-service-"+Archive.sha256(canonical(store,budget,body));Map<String,Object> result=new LinkedHashMap<>(body);result.put("id",identity);return result;
    }
    static Descriptor create(R8EvidenceStore store,R8Budget.Profile budget,String artifact,R8ServiceDomain.Request request,Map<String,Object> service,R8Product.Target target,List<Map<String,Object>> endpoints,List<ContentRef> environment){
        var doc=document(store,budget,body(store,request,service,target,List.copyOf(endpoints),List.copyOf(environment)));ContentRef ref=store.putBytes(artifact,"application/json",canonical(store,budget,doc));
        return new Descriptor(ref,Json.obj("id",doc.get("id"),"version","1","sha256",ref.sha256()),doc);
    }
    static Descriptor verify(R8EvidenceStore store,R8Budget.Profile budget,R8ServiceDomain.Binding binding,R8Product.Target target){
        Map<String,Object> profile=Json.object(binding.document().get("native_route"));String digest=Json.text(profile.get("sha256"));
        List<ContentRef> matching=binding.parents().stream().filter(ref->ref.present()&&digest.equals(ref.sha256())).distinct().toList();if(matching.isEmpty())throw invalid("Actual product-generated standard route descriptor missing");
        ContentRef ref=matching.get(0);Map<String,Object> doc=store.readJson(ref);if(!"StandardServiceRouteDescriptor".equals(doc.get("kind")))throw invalid("Native route is not the selected product-generated descriptor");
        List<Map<String,Object>> endpoints=Json.array(doc.get("selected_endpoints")).stream().map(Json::object).toList();List<ContentRef> environment=Json.array(doc.get("environment_refs")).stream().map(ContentRef::read).toList();
        Map<String,Object> expected=document(store,budget,body(store,binding.request(),binding.document(),target,endpoints,environment));
        if(!expected.equals(doc)||!Objects.equals(profile,Json.obj("id",doc.get("id"),"version","1","sha256",ref.sha256()))||!Archive.sha256(canonical(store,budget,doc)).equals(ref.sha256()))throw invalid("Standard service route differs from exact adopted template, profiles or actual endpoint bindings");
        return new Descriptor(ref,profile,doc);
    }
}
