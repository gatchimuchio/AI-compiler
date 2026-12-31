package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8GuardChannel.Ref;

import java.util.*;
import java.util.function.Function;

/** Independently read the exact retained compiler population selected by the guarded native link.
 * No live Java compiler graph survives into the independently launched supervisor. */
final class R8NativeStartupSources {
    record ServiceSite(long numericId,R8ModuleResolver.ModuleKey module,String operation,String service,Ref attributes,R8NativeRetainedServicePlan plan){}
    record ModuleSource(R8ModuleResolver.ModuleKey module,Ref source,Ref legal,Map<String,Ref> inputs){ModuleSource{inputs=Map.copyOf(inputs);}}
    record Anchor(String objectId,String symbolId){String key(){return objectId+"/"+symbolId;}}
    record Retained(Ref registry,Ref catalog,Ref graph,List<ModuleSource> modules,Map<Long,ServiceSite> services,List<Anchor> loaderAnchors,List<R8LinuxGlobalStorage.Source> globals){
        Retained{modules=List.copyOf(modules);services=Map.copyOf(services);loaderAnchors=List.copyOf(loaderAnchors);globals=List.copyOf(globals);}
    }
    private static final List<String> INPUTS=List.of("typed_ir_ref","validation_ref","legal_ir_ref","layout_map_ref","helper_map_ref","source_map_ref","charge_map_ref","semantic_site_catalog_ref","native_registry_ref","resolved_graph_ref","runtime_profile_ref","target_profile_ref","abi_profile_ref","guard_ref","authorization_ref","resource_profile_ref","actual_loader_contract_ref","actual_root_provider_ref","actual_receipt_provider_ref","actual_target_page_ref","actual_installed_target_runtime_ref");

    static Retained read(R8ProtectedNativeManagedPlan.Binding binding,R8GuardSupervisor supervisor,R8SymbolJson.Checkpoint check){
        Map<String,Object> payload=supervisor.readNativeAdmissionContent(binding.plan().payload());Ref runner=guarded(payload.get("runner_ref"));Map<String,Object> actualRunner=supervisor.readNativeAdmissionContent(runner);
        Function<ContentRef,Map<String,Object>> read=ref->supervisor.readNativeAdmissionContent(guarded(ref));
        var linked=R8NativeRunnerPreparation.validateLinkEvidence(Json.object(actualRunner.get("native_link_evidence")),ContentRef.read(payload.get("executable_or_loader_ref")),binding.grant().target(),binding.plan().identity(),read);
        Map<String,Anchor> anchors=new LinkedHashMap<>();anchors(linked,read,anchors);
        if("SHARED_LIBRARY_CONSUMER".equals(payload.get("artifact_kind"))){
            var consumer=supervisor.readNativeAdmissionContent(guarded(payload.get("consumer_ref")));
            linked=R8NativeRunnerPreparation.validateSharedConsumer(consumer,linked,ContentRef.read(payload.get("artifact_ref")),ContentRef.read(actualRunner.get("abi_witness_plan_ref")),binding.grant().target(),binding.plan().identity(),read);
            anchors(linked,read,anchors);
        }
        require(!anchors.isEmpty(),"Actual qualified linked loader anchor population unavailable");return read(linked,read,ref->supervisor.verifyNativeAdmissionReference(ref),binding.grant().target(),List.copyOf(anchors.values()),check);
    }

    private static void anchors(R8NativeRunnerPreparation.LinkedImage image,Function<ContentRef,Map<String,Object>> read,Map<String,Anchor> anchors){
        Map<String,Object> contribution=read.apply(image.contribution());require("NATIVE_LINK_CONTRIBUTION_OBSERVATION".equals(contribution.get("kind"))&&image.original().wire().equals(contribution.get("image_ref")),"Actual linked loader anchor contribution differs");
        for(Object raw:Json.array(contribution.get("runtime_loader_admissions"))){var row=Json.object(raw);Anchor anchor=new Anchor(Json.text(row.get("object_id")),Json.text(row.get("symbol_id")));require("OBSERVED".equals(row.get("state"))&&"NOT_RUN".equals(row.get("loader_publication"))&&Long.toString(R8NativeLoaderRoot.BYTES).equals(row.get("size_bytes"))&&Archive.sha256(new byte[R8NativeLoaderRoot.BYTES]).equals(row.get("empty_template_sha256"))&&anchors.putIfAbsent(anchor.key(),anchor)==null,"Actual linked loader anchor missing, ambiguous or unresolved");}
    }

    private static Retained read(R8NativeRunnerPreparation.LinkedImage linked,Function<ContentRef,Map<String,Object>> read,java.util.function.Consumer<Ref> verify,R8Product.Target target,List<Anchor> anchors,R8SymbolJson.Checkpoint check){
        ContentRef registryRef=linked.runtimeRegistry();Map<String,Object> contribution=read.apply(linked.contribution());List<R8LinuxGlobalStorage.Source> globals=new ArrayList<>();
        Map<String,Object> registry=read.apply(registryRef);require("ACTUAL_NATIVE_COMPILED_REGISTRY_POPULATION".equals(registry.get("kind"))&&"COMPILE_PLAN".equals(registry.get("state")),"Actual linked startup registry unavailable");
        Ref graph=guarded(registry.get("resolved_graph_ref")),catalog=null;verify.accept(graph);Map<R8ModuleResolver.ModuleKey,ModuleSource> modules=new LinkedHashMap<>();Map<Long,ServiceSite> services=new LinkedHashMap<>();
        for(Object raw:Json.array(registry.get("modules"))){
            check.check();Map<String,Object> module=Json.object(raw);var key=key(module.get("module"));ContentRef source=ContentRef.read(module.get("runtime_startup_source_ref"));Map<String,Object> material=read.apply(source);Map<String,Ref> inputs=new LinkedHashMap<>();
            require("NATIVE_RUNTIME_STARTUP_COMPILE_SOURCE".equals(material.get("kind"))&&"COMPILE_PLAN".equals(material.get("state"))&&"NOT_RUN".equals(material.get("runtime_registration"))&&key.equals(key(material.get("module_key")))&&graph.equals(guarded(material.get("resolved_graph_ref")))&&Objects.equals(module.get("typed_ir_ref"),material.get("typed_ir_ref"))&&Objects.equals(module.get("registry_ref"),material.get("native_registry_ref"))&&Archive.sha256(R8Product.current().asset(R8ServiceRegistry.ASSET)).equals(material.get("service_registry_sha256")),"Actual module startup source differs from its linked registry");
            for(String input:INPUTS){Ref ref=guarded(material.get(input));verify.accept(ref);inputs.put(input,ref);}
            Ref selectedCatalog=inputs.get("semantic_site_catalog_ref");require(catalog==null||catalog.equals(selectedCatalog),"Actual linked runtime semantic catalogs differ");catalog=selectedCatalog;
            require(modules.putIfAbsent(key,new ModuleSource(key,guarded(source),inputs.get("legal_ir_ref"),inputs))==null,"Repeated actual linked startup module");
            Map<String,Object> legal=read.apply(ContentRef.read(material.get("legal_ir_ref")));require("AIC.LegalIR/1".equals(legal.get("schema"))&&target.id.equals(Json.object(legal.get("target_profile")).get("id"))&&Objects.equals(legal.get("source_ir_ref"),material.get("typed_ir_ref"))&&Objects.equals(legal.get("layout_map_ref"),material.get("layout_map_ref"))&&Objects.equals(legal.get("helper_call_plan_ref"),material.get("helper_map_ref"))&&Objects.equals(legal.get("source_map_ref"),material.get("source_map_ref")),"Actual retained legal module differs from selected startup source");
            Map<String,Map<String,Object>> operations=new LinkedHashMap<>();for(Object item:Json.array(legal.get("operations"))){var op=Json.object(item);require(operations.putIfAbsent(Json.text(op.get("operation_id")),op)==null,"Repeated actual retained legal operation");}
            Map<String,Map<String,Object>> declaredGlobals=new LinkedHashMap<>();for(var op:operations.values())if("global.declare".equals(op.get("op_id"))){String global=Json.text(Json.object(op.get("source")).get("original_id"));require(declaredGlobals.putIfAbsent(global,op)==null,"Repeated actual legal global declaration");}
            List<Object> globalRefs=material.containsKey("static_global_refs")?Json.array(material.get("static_global_refs")):List.of();
            for(Object rawGlobal:globalRefs){ContentRef ref=ContentRef.read(rawGlobal);verify.accept(guarded(ref));Map<String,Object> global=read.apply(ref);String id=Json.text(global.get("global_id"));var declaration=declaredGlobals.remove(id);require(declaration!=null,"Actual emitted global lacks exact legal declaration");globals.add(R8LinuxGlobalStorage.retained(key,material,ref,global,declaration,linked.image(),linked.contribution(),Json.text(module.get("object_id")),contribution,read,verify));}
            require(declaredGlobals.isEmpty(),"Actual retained static global population incomplete");
            Map<String,ServiceSite> selected=new LinkedHashMap<>();for(Object item:Json.array(material.get("service_sites"))){var row=Json.object(item);String operation=Json.text(row.get("operation_id"));Map<String,Object> op=operations.get(operation);Ref attributes=guarded(row.get("exact_attributes_ref"));long id=R8Budget.unsigned(row.get("numeric_id"));String service=Json.text(row.get("service_id"));
                require(id>0&&op!=null&&Objects.equals(op.get("source"),row.get("source"))&&attributes.equals(guarded(op.get("exact_attributes_ref")))&&!Json.array(op.get("charge_sites")).isEmpty()&&service.equals(selectedService(op,read)),"Actual service source site differs from retained legal operation");
                var plan=R8NativeRetainedServicePlan.read(row,op,inputs,target,read,verify);
                ServiceSite site=new ServiceSite(id,key,operation,service,attributes,plan);require(selected.putIfAbsent(operation,site)==null&&services.putIfAbsent(id,site)==null,"Repeated actual retained service source site");}
            for(var op:operations.values())if(!Json.array(op.get("charge_sites")).isEmpty()&&selectedService(op,read)!=null)require(selected.containsKey(Json.text(op.get("operation_id"))),"Actual legal service source absent from startup source");
        }
        require(!modules.isEmpty()&&catalog!=null,"Actual linked startup module population empty");Map<String,Object> semantic=read.apply(content(catalog));require("NativeSemanticSiteCatalog".equals(semantic.get("kind"))&&graph.equals(guarded(semantic.get("resolved_graph_ref"))),"Actual retained semantic catalog scope differs");
        Set<R8ModuleResolver.ModuleKey> expected=new HashSet<>();for(Object raw:Json.array(semantic.get("actual_modules"))){var row=Json.object(raw);var k=key(row.get("module_key"));ModuleSource module=modules.get(k);require(module!=null&&expected.add(k)&&module.legal().equals(guarded(row.get("actual_legal_ir_ref")))&&module.inputs().get("charge_map_ref").equals(guarded(row.get("actual_charge_map_ref"))),"Actual retained semantic module population differs");}
        require(expected.equals(modules.keySet()),"Actual linked startup semantic modules incomplete");Set<Long> ids=new HashSet<>();Set<Long> seenServices=new HashSet<>();for(Object raw:Json.array(semantic.get("sites"))){var row=Json.object(raw);long id=R8Budget.unsigned(row.get("numeric_id"));var module=modules.get(key(row.get("module_key")));require(id>0&&ids.add(id)&&module!=null&&module.legal().equals(guarded(row.get("actual_legal_ir_ref"))),"Actual retained semantic site identity differs");ServiceSite site=services.get(id);if(site!=null){require(site.module().equals(module.module())&&site.operation().equals(row.get("operation_id")),"Actual retained service site numeric identity differs");seenServices.add(id);}}
        require(seenServices.equals(services.keySet()),"Actual startup service site absent from semantic catalog");return new Retained(guarded(registryRef),catalog,graph,new ArrayList<>(modules.values()),services,anchors,globals);
    }
    private static String selectedService(Map<String,Object> operation,Function<ContentRef,Map<String,Object>> read){
        String op=Json.text(operation.get("op_id"));if(!R8ServiceRegistry.rows().containsKey(op))return null;
        var attributes=read.apply(ContentRef.read(operation.get("exact_attributes_ref")));require(Objects.equals(attributes.get("source"),operation.get("source")),"Actual retained operation attributes differ");var syntax=Json.object(attributes.get("source_syntax"));
        if(Set.of("vector.load","vector.store","vector.masked_load","vector.masked_store").contains(op)&&"MANAGED".equals(Json.object(syntax.get("attrs")).get("boundary_mode")))return null;
        if(op.equals("service.call")){op=Json.text(Json.object(Json.array(syntax.get("operands")).get(0)).get("id"));var row=R8ServiceRegistry.row(op);require(!Set.of("service.call","call.foreign").contains(op)&&!"DEDICATED_EXTERNAL_BOUNDARY".equals(row.get("entry_kind")),"Actual generic service selection is forbidden");}
        return op;
    }
    private static R8ModuleResolver.ModuleKey key(Object value){var row=Json.object(value);return new R8ModuleResolver.ModuleKey(Json.text(row.get("module_id")),Json.text(row.get("module_version")),Json.text(row.get("semantic_version")),Json.text(row.get("source_sha256")));}
    private static ContentRef content(Ref ref){return ContentRef.present(ref.artifactId(),ref.mediaType(),ref.sizeBytes(),ref.sha256(),ref.location());}
    private static Ref guarded(Object raw){return guarded(ContentRef.read(raw));}
    private static Ref guarded(ContentRef ref){require(ref.present(),"Actual retained startup source reference missing");return new Ref(ref.artifactId(),ref.sha256(),ref.sizeBytes(),ref.mediaType(),ref.location());}
    private static void require(boolean valid,String reason){if(!valid)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",reason);}
}
