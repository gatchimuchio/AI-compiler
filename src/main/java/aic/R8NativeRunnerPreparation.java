package aic;

import aic.R8EffectBroker.EffectKey;
import aic.R8EffectBroker.RootNeed;
import aic.R8EffectBroker.Usage;
import aic.R8EvidenceStore.ContentRef;
import aic.R8NativeProcessBrokerProvider.Output;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Instant;
import java.util.*;
import java.util.function.Function;

/** Actual worker-side admission of one declared native consumer and guarded input occurrence. */
final class R8NativeRunnerPreparation {
    private R8NativeRunnerPreparation(){}
    record Scope(ContentRef target,Map<String,Object> targetProfile,Map<String,Object> hostProfile,ContentRef providerProfile,
                 ContentRef resourceProfile,Map<String,Object> resourceIdentity,ContentRef authorization,ContentRef guard,
                 ContentRef abiWitnessPlan,ContentRef inputBinding){
        Scope{for(Object value:List.of(target,targetProfile,hostProfile,providerProfile,resourceProfile,resourceIdentity,authorization,guard,abiWitnessPlan,inputBinding))Objects.requireNonNull(value);targetProfile=Map.copyOf(targetProfile);hostProfile=Map.copyOf(hostProfile);resourceIdentity=Map.copyOf(resourceIdentity);}
    }
    record Prepared(ContentRef admission,R8NativeProcessClient.Plan action,String stdoutSlot,String stderrSlot,R8NativeRunWitnessProducer witnesses){
        Prepared{for(Object value:List.of(admission,action,stdoutSlot,stderrSlot,witnesses))Objects.requireNonNull(value);
            require(admission.equals(action.payload())&&!stdoutSlot.equals(stderrSlot),"Actual prepared native execution bindings differ");}
    }

    /** Bind the executable actually selected for this launch to its completed link and optional SIGN. */
    static Map<String,Object> linkEvidence(R8NativeLinkPipeline.Result linked,ContentRef executable,
            R8Product.Target target,Object identity,Function<ContentRef,Map<String,Object>> read){
        return imageEvidence(linked,executable,target,R8Product.ArtifactKind.EXE,identity,read);
    }

    static Map<String,Object> imageEvidence(R8NativeLinkPipeline.Result linked,ContentRef executable,
            R8Product.Target target,R8Product.ArtifactKind kind,Object identity,Function<ContentRef,Map<String,Object>> read){
        require(linked.status()==R8StageJournal.Status.PASS&&executable.equals(linked.artifact())
                &&linked.linkRecord().present()&&linked.contributions().present()&&linked.originalLinkedArtifact().present(),
                "Actual completed native link for the selected executable is unavailable");
        Map<String,Object> evidence=Json.obj("link_record_ref",linked.linkRecord().wire(),
                "contribution_ref",linked.contributions().wire(),"original_image_ref",linked.originalLinkedArtifact().wire(),
                "sign_record_ref",linked.signRecord().wire(),"final_executable_ref",executable.wire(),
                "final_structure_ref",linked.structure().wire());
        validateImageEvidence(evidence,executable,target,kind,identity,read);
        return evidence;
    }

    record LinkedImage(ContentRef original,ContentRef image,ContentRef structure,ContentRef contribution,
                       ContentRef runtimeRegistry,ContentRef dependencyClosure,List<ContentRef> dependencies){
        LinkedImage{dependencies=List.copyOf(dependencies);}
    }

    /** Recheck the same evidence at the protected admission boundary using independently retained bytes. */
    static LinkedImage validateLinkEvidence(Map<String,Object> evidence,ContentRef executable,R8Product.Target target,
            Object identity,Function<ContentRef,Map<String,Object>> read){
        return validateImageEvidence(evidence,executable,target,R8Product.ArtifactKind.EXE,identity,read);
    }

    static LinkedImage validateImageEvidence(Map<String,Object> evidence,ContentRef executable,R8Product.Target target,
            R8Product.ArtifactKind kind,Object identity,Function<ContentRef,Map<String,Object>> read){
        require(kind==R8Product.ArtifactKind.EXE||kind==R8Product.ArtifactKind.SHARED_LIBRARY,"Actual linked native image kind required");
        ContentRef linkRef=ContentRef.read(evidence.get("link_record_ref")),contributionRef=ContentRef.read(evidence.get("contribution_ref"));
        ContentRef original=ContentRef.read(evidence.get("original_image_ref")),signRef=ContentRef.read(evidence.get("sign_record_ref"));
        require(linkRef.present()&&contributionRef.present()&&original.present()&&executable.present()
                &&executable.equals(ContentRef.read(evidence.get("final_executable_ref"))),"Actual native link evidence references differ");
        Map<String,Object> link=read.apply(linkRef),contribution=read.apply(contributionRef);
        require("AIC.LinkRecord/2".equals(link.get("schema"))&&"PASS".equals(link.get("state"))
                &&identity.equals(link.get("identity"))&&original.equals(ContentRef.read(link.get("output_ref")))
                &&contributionRef.equals(ContentRef.read(link.get("relocation_resolution_ref")))
                &&"NATIVE_LINK_CONTRIBUTION_OBSERVATION".equals(contribution.get("kind"))
                &&"OBSERVED".equals(contribution.get("state"))&&target.id.equals(contribution.get("target"))
                &&original.equals(ContentRef.read(contribution.get("image_ref"))),"Actual native linked image and contribution differ");
        ContentRef planRef=ContentRef.read(link.get("plan_ref"));
        require(planRef.present(),"Actual executable link plan unavailable");
        Map<String,Object> plan=read.apply(planRef);
        require("AIC.LinkPlan/2".equals(plan.get("schema"))&&identity.equals(plan.get("identity"))
                &&kind.name().equals(plan.get("artifact_kind"))&&target.id.equals(Json.object(plan.get("target_profile")).get("id")),
                "Actual native image link target or kind differs");
        ContentRef originalStructure=ContentRef.read(link.get("validated_structure_ref"));
        require(originalStructure.present()&&originalStructure.equals(ContentRef.read(contribution.get("actual_image_observation_ref"))),
                "Actual link contribution and validated image observation differ");
        Map<String,Object> structure=read.apply(originalStructure);
        require("NativeLinkedImageObservation".equals(structure.get("kind"))&&original.wire().equals(structure.get("image_ref"))
                &&planRef.wire().equals(structure.get("link_plan_ref"))
                &&R8NativeLinkCommand.artifactProfile(target,kind).equals(structure.get("target_artifact_profile")),
                "Actual linked structure does not bind the selected image, link plan, and exact target artifact profile");
        validateObservation(Json.object(structure.get("actual_observation")),original,target,kind);
        ContentRef closureRef=ContentRef.read(structure.get("actual_dependency_closure_ref"));
        Map<String,Object> closure=read.apply(closureRef);
        require("NativeDependencyClosure".equals(closure.get("kind"))&&target.id.equals(closure.get("target"))
                &&original.wire().equals(closure.get("root_image_ref")),"Actual link dependency closure differs from selected image");
        List<ContentRef> dependencies=new ArrayList<>();Set<String> loaderNames=new HashSet<>();
        Map<String,List<String>> discovered=new LinkedHashMap<>();
        for(Object raw:Json.array(closure.get("actual_dependencies"))){
            Map<String,Object> dependency=Json.object(raw);
            ContentRef image=ContentRef.read(dependency.get("actual_image_ref"));
            ContentRef lock=ContentRef.read(dependency.get("dependency_lock_ref"));
            Map<String,Object> lockRow=read.apply(lock),acquisition=read.apply(ContentRef.read(dependency.get("actual_acquisition_ref")));
            String loader=Json.text(dependency.get("loader_name"));
            if(target==R8Product.Target.T_WX||target==R8Product.Target.T_WA)loader=loader.toLowerCase(Locale.ROOT);
            Map<String,Object> source=R8NativeLinkBindings.verifyResolution(image,lock,lockRow,acquisition,target,identity,read);
            require(!loader.isBlank()&&loaderNames.add(loader)&&image.present()&&!dependencies.contains(image)&&"FILE".equals(source.get("kind")),
                    "Actual transitive native dependency lacks exact lock and acquisition");
            Map<String,Object> observed=Json.object(dependency.get("actual_native_observation"));
            require(target.id.equals(observed.get("target"))&&image.sha256().equals(observed.get("image_sha256"))
                    &&image.sizeBytes()==R8Budget.unsigned(observed.get("image_bytes")),"Actual dependency observation differs from locked bytes");
            discovered.put(loader,Json.array(observed.get("dependencies")).stream().map(Json::text).toList());
            dependencies.add(image);
        }
        Set<String> reachable=new HashSet<>();ArrayDeque<String> pending=new ArrayDeque<>(Json.array(Json.object(structure.get("actual_observation")).get("dependencies")).stream().map(Json::text).toList());
        while(!pending.isEmpty()){
            String key=pending.removeFirst();if(target==R8Product.Target.T_WX||target==R8Product.Target.T_WA)key=key.toLowerCase(Locale.ROOT);
            if(!reachable.add(key))continue;
            List<String> children=discovered.get(key);require(children!=null,"Actual transitive native dependency closure is incomplete");pending.addAll(children);
        }
        require(reachable.equals(discovered.keySet()),"Actual native dependency closure includes an unrelated image");
        // The host loader is qualified independently of the dependent libraries. It too can
        // have an executable mapping and must be present in the authorized population.
        List<Object> sdkLoader=Json.array(plan.get("sdk_and_loader_refs"));
        require(sdkLoader.size()==2,"Actual native SDK and loader identity population differs");
        Map<String,Object> loaderIdentity=read.apply(ContentRef.read(sdkLoader.get(1)));
        ContentRef loaderImage=ContentRef.read(loaderIdentity.get("actual_file_ref"));
        require("ACTUAL_NATIVE_LOADER_IDENTITY".equals(loaderIdentity.get("kind"))&&target.id.equals(loaderIdentity.get("target"))
                &&loaderImage.present(),"Actual qualified native loader image unavailable");
        if(dependencies.stream().noneMatch(ref->ref.sha256().equals(loaderImage.sha256())&&ref.sizeBytes()==loaderImage.sizeBytes()))dependencies.add(loaderImage);
        ContentRef registry=ContentRef.read(plan.get("runtime_registry_ref"));
        require(registry.present(),"Actual native runtime registry unavailable");
        Map<String,Object> registryRow=read.apply(registry);
        require("ACTUAL_NATIVE_COMPILED_REGISTRY_POPULATION".equals(registryRow.get("kind"))&&"COMPILE_PLAN".equals(registryRow.get("state")),
                "Actual linked runtime registry differs");
        Map<String,ContentRef> stagedObjects=new HashMap<>();
        for(Object raw:Json.array(contribution.get("actual_staged_objects"))){
            Map<String,Object> object=Json.object(raw);
            require(stagedObjects.putIfAbsent(Json.text(object.get("object_id")),ContentRef.read(object.get("original_object_ref")))==null,
                    "Repeated actual staged image object identity");
        }
        Map<String,Object> selectedOrder=read.apply(ContentRef.read(plan.get("orders_and_symbols_ref")));
        Map<String,Object> group=read.apply(ContentRef.read(selectedOrder.get("actual_group_selection_ref")));
        require("SELECTED_NATIVE_OBJECT_ORDER_AND_SYMBOLS".equals(selectedOrder.get("kind"))&&"NATIVE_GROUP_SELECTION_RECORD".equals(group.get("kind")),
                "Actual native object selection evidence unavailable");
        Map<String,ContentRef> originalObjects=new HashMap<>();
        for(Object raw:Json.array(group.get("actual_objects"))){
            Map<String,Object> object=Json.object(raw);String objectId=Json.text(object.get("object_id"));
            ContentRef originalObject=ContentRef.read(object.get("original_object_ref"));
            require(originalObjects.putIfAbsent(objectId,originalObject)==null,"Repeated original native object identity");
            if("RETIRED".equals(object.get("state"))){
                Map<String,Object> proof=read.apply(ContentRef.read(object.get("provenance_ref")));
                require(!stagedObjects.containsKey(objectId)&&"RETIRED_COMPLETE_OBJECT".equals(proof.get("kind"))
                        &&objectId.equals(proof.get("object_id"))&&originalObject.wire().equals(proof.get("original_object_ref")),"Actual retired native object lacks exact selection evidence");
            }else require(originalObject.equals(stagedObjects.get(objectId)),"Actual original native object differs from its observed linked contribution");
        }
        Set<String> registryObjects=new HashSet<>();
        ContentRef sharedCatalog=null;
        for(Object raw:Json.array(registryRow.get("modules"))){
            Map<String,Object> module=Json.object(raw);String objectId=Json.text(module.get("object_id"));
            Map<String,Object> moduleRegistry=read.apply(ContentRef.read(module.get("registry_ref")));
            require(registryObjects.add(objectId)&&ContentRef.read(module.get("object_ref")).equals(originalObjects.get(objectId))
                    &&"NATIVE_COMPILED_IDENTITY_REGISTRY".equals(moduleRegistry.get("kind"))&&"COMPILE_PLAN".equals(moduleRegistry.get("state"))
                    &&Objects.equals(module.get("typed_ir_ref"),moduleRegistry.get("typed_ir_ref")),"Actual native runtime registry does not bind the linked object population");
            ContentRef startupRef=ContentRef.read(module.get("runtime_startup_source_ref"));require(startupRef.present(),"Actual linked runtime startup compilation source unavailable");
            Map<String,Object> startupSource=read.apply(startupRef);require("NATIVE_RUNTIME_STARTUP_COMPILE_SOURCE".equals(startupSource.get("kind"))&&"COMPILE_PLAN".equals(startupSource.get("state"))
                    &&Objects.equals(module.get("module"),startupSource.get("module_key"))&&Objects.equals(module.get("typed_ir_ref"),startupSource.get("typed_ir_ref"))
                    &&Objects.equals(module.get("registry_ref"),startupSource.get("native_registry_ref"))&&Objects.equals(registryRow.get("resolved_graph_ref"),startupSource.get("resolved_graph_ref"))
                    &&Objects.equals(moduleRegistry.get("runtime_profile_ref"),startupSource.get("runtime_profile_ref"))&&Objects.equals(moduleRegistry.get("target_abi_ref"),startupSource.get("abi_profile_ref"))
                    &&"NOT_RUN".equals(startupSource.get("runtime_registration"))&&Archive.sha256(R8Product.current().asset(R8ServiceRegistry.ASSET)).equals(startupSource.get("service_registry_sha256")),"Actual linked runtime startup source differs from its compiled module");
            ContentRef catalog=ContentRef.read(startupSource.get("semantic_site_catalog_ref"));require(catalog.present()&&(sharedCatalog==null||sharedCatalog.equals(catalog)),"Actual linked module runtime startup catalogs differ");sharedCatalog=catalog;
            Map<String,Object> sites=read.apply(catalog);require("NativeSemanticSiteCatalog".equals(sites.get("kind"))&&Objects.equals(sites.get("resolved_graph_ref"),registryRow.get("resolved_graph_ref"))&&Json.array(sites.get("actual_modules")).stream().map(Json::object).anyMatch(m->Objects.equals(m.get("module_key"),module.get("module"))&&Objects.equals(m.get("actual_legal_ir_ref"),startupSource.get("legal_ir_ref"))&&Objects.equals(m.get("actual_charge_map_ref"),startupSource.get("charge_map_ref"))),"Actual runtime startup source lacks exact legal population in semantic catalog");
        }
        require(!registryObjects.isEmpty(),"Actual native runtime registry has no linked modules");
        ContentRef finalStructure=ContentRef.read(evidence.get("final_structure_ref"));
        if(signRef.present()){
            Map<String,Object> sign=read.apply(signRef);
            require("ACTUAL_NATIVE_SIGN_RECORD".equals(sign.get("kind"))&&"PASS".equals(sign.get("state"))
                    &&identity.equals(sign.get("identity"))&&original.equals(ContentRef.read(sign.get("original_artifact_ref")))
                    &&executable.equals(ContentRef.read(sign.get("signed_artifact_ref")))
                    &&finalStructure.wire().equals(sign.get("validated_structure_ref")),"Actual signed executable differs from the linked image");
            Map<String,Object> signPlan=read.apply(ContentRef.read(sign.get("plan_ref")));
            require(R8NativeSigning.PLAN_SCHEMA.equals(signPlan.get("schema"))&&identity.equals(signPlan.get("identity"))
                    &&target.id.equals(signPlan.get("target_id"))&&kind.wire.equals(signPlan.get("artifact_kind"))
                    &&original.wire().equals(signPlan.get("original_artifact_ref"))&&originalStructure.wire().equals(signPlan.get("original_structure_ref")),
                    "Actual signing plan differs from selected linked native image");
            Map<String,Object> signedStructure=read.apply(finalStructure);
            ContentRef signatureRef=ContentRef.read(sign.get("signature_ref"));
            require("ACTUAL_SIGNED_NATIVE_IMAGE_STRUCTURE".equals(signedStructure.get("kind"))
                    &&executable.wire().equals(signedStructure.get("image_ref"))&&original.wire().equals(signedStructure.get("original_image_ref"))
                    &&originalStructure.wire().equals(signedStructure.get("original_structure_ref"))
                    &&signatureRef.wire().equals(signedStructure.get("embedded_signature_ref")),"Actual signed image structure and link source differ");
            validateObservation(Json.object(signedStructure.get("actual_observation")),executable,target,kind);
            Map<String,Object> signature=read.apply(signatureRef),trust=read.apply(ContentRef.read(sign.get("actual_os_trust_ref")));
            require("ACTUAL_EMBEDDED_CODE_SIGNATURE".equals(signature.get("kind"))&&executable.wire().equals(signature.get("image_ref"))
                    &&Boolean.TRUE.equals(Json.object(signature.get("signature")).get("structural_image_digest_verified"))
                    &&R8NativeSigning.TRUST_SCHEMA.equals(trust.get("schema"))&&executable.sha256().equals(trust.get("imageSha256"))
                    &&Boolean.TRUE.equals(trust.get("complete"))&&Set.of("VALID_AD_HOC","VALID_CERTIFICATE").contains(trust.get("decision")),
                    "Actual signed image signature or OS trust unavailable");
        }else require(original.equals(executable)&&originalStructure.equals(finalStructure),"Actual executable differs from the unsigned linked image");
        return new LinkedImage(original,executable,finalStructure,contributionRef,registry,closureRef,dependencies);
    }

    static List<ContentRef> executableDependencies(R8EvidenceStore store,R8NativeLinkPipeline.Result linked,R8Product.Target target){
        Map<String,Object> evidence=linkEvidence(linked,linked.artifact(),target,store.identity().wire(),store::readJson);
        LinkedImage image=validateLinkEvidence(evidence,linked.artifact(),target,store.identity().wire(),store::readJson);
        for(ContentRef dependency:image.dependencies())store.verifyPresent(dependency);
        return image.dependencies();
    }

    /** A separately linked caller and library must each retain their own observed link and image. */
    static ContentRef bindSharedConsumer(R8EvidenceStore store,R8Product.Target target,R8NativeLinkPipeline.Result caller,
            R8NativeLinkPipeline.Result shared,ContentRef abiPlan,String id,R8SymbolJson.Checkpoint check,R8Budget.Profile budget){
        check.check();store.verifyPresent(abiPlan);
        Map<String,Object> callerEvidence=linkEvidence(caller,caller.artifact(),target,store.identity().wire(),store::readJson);
        Map<String,Object> sharedEvidence=imageEvidence(shared,shared.artifact(),target,R8Product.ArtifactKind.SHARED_LIBRARY,store.identity().wire(),store::readJson);
        Map<String,Object> row=Json.obj("kind","ACTUAL_LINKED_SHARED_NATIVE_CONSUMER","artifact_kind","SHARED_LIBRARY_CONSUMER",
                "original_artifact_ref",shared.artifact().wire(),"executable_ref",caller.artifact().wire(),"abi_witness_plan_ref",abiPlan.wire(),
                "shared_link_evidence",sharedEvidence);
        validateSharedConsumer(row,validateLinkEvidence(callerEvidence,caller.artifact(),target,store.identity().wire(),store::readJson),
                shared.artifact(),abiPlan,target,store.identity().wire(),store::readJson);
        return evidence(store,budget,id,row,check);
    }

    static LinkedImage validateSharedConsumer(Map<String,Object> consumer,LinkedImage caller,ContentRef shared,ContentRef abiPlan,
            R8Product.Target target,Object identity,Function<ContentRef,Map<String,Object>> read){
        require("ACTUAL_LINKED_SHARED_NATIVE_CONSUMER".equals(consumer.get("kind"))&&"SHARED_LIBRARY_CONSUMER".equals(consumer.get("artifact_kind"))
                &&shared.wire().equals(consumer.get("original_artifact_ref"))&&caller.image().wire().equals(consumer.get("executable_ref"))
                &&abiPlan.wire().equals(consumer.get("abi_witness_plan_ref"))&&!caller.image().equals(shared),"Actual shared library consumer identities differ");
        LinkedImage selected=validateImageEvidence(Json.object(consumer.get("shared_link_evidence")),shared,target,R8Product.ArtifactKind.SHARED_LIBRARY,identity,read);
        require(caller.dependencies().contains(shared),"Actual independently linked consumer does not depend on this exact shared library occurrence");
        require(caller.dependencies().containsAll(selected.dependencies()),"Actual shared library transitive dependency population differs from the linked consumer");
        return selected;
    }

    static ContentRef bindRelocatableConsumer(R8EvidenceStore store,R8Product.Target target,R8NativeLinkPipeline.Result caller,
            R8Product.ArtifactKind kind,ContentRef original,ContentRef sourceStage,ContentRef sourceRecord,ContentRef abiPlan,
            String id,R8SymbolJson.Checkpoint check,R8Budget.Profile budget){
        Map<String,Object> link=linkEvidence(caller,caller.artifact(),target,store.identity().wire(),store::readJson);
        LinkedImage image=validateLinkEvidence(link,caller.artifact(),target,store.identity().wire(),store::readJson);
        Map<String,Object> row=Json.obj("kind","ACTUAL_LINKED_RELOCATABLE_NATIVE_CONSUMER","artifact_kind",consumerKind(kind),
                "original_artifact_ref",original.wire(),"executable_ref",image.image().wire(),"abi_witness_plan_ref",abiPlan.wire(),
                "original_stage_ref",sourceStage.wire(),"original_producer_record_ref",sourceRecord.wire());
        row.put("actual_consumer_link",relocatableConsumerLink(image,kind,original,sourceStage,sourceRecord,abiPlan,target,store.identity().wire(),store::readJson,store::readVerified,budget,check));
        return evidence(store,budget,id,row,check);
    }

    private static String consumerKind(R8Product.ArtifactKind kind){
        require(kind==R8Product.ArtifactKind.OBJECT||kind==R8Product.ArtifactKind.STATIC_LIBRARY,"Actual relocatable consumer artifact kind required");
        return kind==R8Product.ArtifactKind.OBJECT?"OBJECT_CONSUMER":"STATIC_LIBRARY_CONSUMER";
    }

    static void validateRelocatableConsumer(Map<String,Object> consumer,LinkedImage caller,R8Product.ArtifactKind kind,ContentRef original,ContentRef abiPlan,
            R8Product.Target target,Object identity,Function<ContentRef,Map<String,Object>> read,Function<ContentRef,byte[]> bytes,
            R8Budget.Profile budget,R8SymbolJson.Checkpoint check){
        require("ACTUAL_LINKED_RELOCATABLE_NATIVE_CONSUMER".equals(consumer.get("kind"))&&consumerKind(kind).equals(consumer.get("artifact_kind"))
                &&original.wire().equals(consumer.get("original_artifact_ref"))&&caller.image().wire().equals(consumer.get("executable_ref"))
                &&abiPlan.wire().equals(consumer.get("abi_witness_plan_ref"))&&!caller.image().equals(original),"Actual relocatable consumer identities differ");
        Map<String,Object> actual=relocatableConsumerLink(caller,kind,original,ContentRef.read(consumer.get("original_stage_ref")),
                ContentRef.read(consumer.get("original_producer_record_ref")),abiPlan,target,identity,read,bytes,budget,check);
        require(sameMetadata(actual,consumer.get("actual_consumer_link"),budget,check),"Actual consumer member and linked-call evidence differs from independently observed input and map");
    }

    /** Revalidate the original writer occurrence, actual caller link input and selected member/symbol coordinates. */
    private static Map<String,Object> relocatableConsumerLink(LinkedImage caller,R8Product.ArtifactKind kind,ContentRef original,
            ContentRef sourceStage,ContentRef sourceRecord,ContentRef abiPlan,R8Product.Target target,Object identity,
            Function<ContentRef,Map<String,Object>> read,Function<ContentRef,byte[]> bytes,R8Budget.Profile budget,R8SymbolJson.Checkpoint check){
        check.check();Map<String,Object> stage=read.apply(sourceStage);R8Schema.ofAsset("DP19_Evidence.draft.schema.json").validate("StageRecord",stage);
        require(identity.equals(stage.get("identity"))&&"PASS".equals(stage.get("status"))
                &&(kind==R8Product.ArtifactKind.OBJECT?"OBJECT_WRITE":"LINK").equals(stage.get("stage"))
                &&Json.array(stage.get("output_refs")).containsAll(List.of(original.wire(),sourceRecord.wire())),"Original artifact and producer record differ from the completed writer stage");
        byte[] source=exactBytes(original,bytes);Map<String,Object> producer=read.apply(sourceRecord);
        List<Map<String,Object>> members=List.of();
        if(kind==R8Product.ArtifactKind.OBJECT){
            R8Schema.ofAsset("DP14_FinalFormatRecords.r3.schema.json").validate("FormatRecord",producer);
            require(target.id.equals(Json.object(producer.get("target_profile")).get("id"))&&original.wire().equals(producer.get("output_artifact_ref")),"Original object format record differs");
            Map<String,Object> observation=read.apply(ContentRef.read(producer.get("validation_record_ref")));
            require(Boolean.TRUE.equals(observation.get("structural_match"))&&original.wire().equals(observation.get("object_ref"))
                    &&R8NativeLinkCommand.artifactProfile(target,R8Product.ArtifactKind.OBJECT).equals(observation.get("target_artifact_profile"))
                    &&sameMetadata(R8ObjectWriter.read(target,source,budget.cap("artifact_bytes"),check),observation.get("actual_observation"),budget,check),"Original native object observation changed");
        }else{
            require("INTERNAL_ARCHIVE".equals(producer.get("kind"))&&identity.equals(producer.get("identity"))&&original.wire().equals(producer.get("actual_archive_ref")),"Original archive writer occurrence differs");
            Map<String,Object> link=read.apply(ContentRef.read(producer.get("actual_link_record_ref")));R8Schema.ofAsset(R8NativeLinkCommand.SCHEMA).validate("LinkRecord",link);
            require("PASS".equals(link.get("state"))&&identity.equals(link.get("identity"))&&original.wire().equals(link.get("output_ref"))
                    &&producer.get("actual_structure_ref").equals(link.get("validated_structure_ref"))&&producer.get("actual_preservation_ref").equals(link.get("relocation_resolution_ref")),"Original archive link and byte preservation references differ");
            Map<String,Object> plan=read.apply(ContentRef.read(link.get("plan_ref"))),structure=read.apply(ContentRef.read(link.get("validated_structure_ref"))),preservation=read.apply(ContentRef.read(link.get("relocation_resolution_ref")));
            require("STATIC_LIBRARY".equals(plan.get("artifact_kind"))&&"INTERNAL_STATIC_ARCHIVE".equals(plan.get("mode"))&&target.id.equals(Json.object(plan.get("target_profile")).get("id"))
                    &&R8NativeLinkCommand.artifactProfile(target,R8Product.ArtifactKind.STATIC_LIBRARY).equals(structure.get("target_artifact_profile"))
                    &&original.wire().equals(structure.get("image_ref"))&&original.wire().equals(preservation.get("archive_ref"))&&Boolean.TRUE.equals(preservation.get("original_object_relocations_preserved")),"Actual archive plan and preservation evidence differ");
            Map<String,Object> archive=R8NativeArchive.read(target,source,budget.cap("artifact_bytes"),check);
            require(sameMetadata(archive,structure.get("actual_observation"),budget,check),"Actual original archive index or structure changed");
            List<Map<String,Object>> retained=Json.array(preservation.get("members")).stream().map(Json::object).toList();members=Json.array(archive.get("members")).stream().map(Json::object).toList();
            require(retained.size()==members.size()&&Json.array(plan.get("input_objects")).equals(retained.stream().map(r->r.get("original_object_ref")).toList()),"Original archive member order differs");
            for(int i=0;i<members.size();i++){
                check.check();Map<String,Object> member=members.get(i),expected=retained.get(i);ContentRef object=ContentRef.read(expected.get("original_object_ref"));
                long offset=R8Budget.unsigned(member.get("stored_payload_offset")),size=R8Budget.unsigned(expected.get("original_size"));
                require("OBJECT".equals(member.get("member_kind"))&&member.get("name").equals(expected.get("member_name"))
                        &&R8Budget.unsigned(member.get("header_offset"))==R8Budget.unsigned(expected.get("header_offset"))&&offset==R8Budget.unsigned(expected.get("payload_offset"))
                        &&R8Budget.unsigned(member.get("stored_payload_size"))==R8Budget.unsigned(expected.get("stored_size"))&&size<=R8Budget.unsigned(member.get("stored_payload_size"))&&size==object.sizeBytes()&&offset<=source.length-size
                        &&object.sha256().equals(expected.get("actual_member_sha256"))&&Arrays.equals(exactBytes(object,bytes),Arrays.copyOfRange(source,Math.toIntExact(offset),Math.toIntExact(offset+size))),"Original archive member bytes differ from completed object identity");
            }
        }
        Map<String,Object> contribution=read.apply(caller.contribution()),structure=read.apply(ContentRef.read(contribution.get("actual_image_observation_ref"))),plan=read.apply(ContentRef.read(structure.get("link_plan_ref")));
        require("EXE".equals(plan.get("artifact_kind"))&&identity.equals(plan.get("identity"))&&Json.array(plan.get("input_objects")).stream().filter(original.wire()::equals).count()==1,"Independent caller did not link the exact original artifact once");
        Map<String,Object> startup=read.apply(ContentRef.read(plan.get("startup_and_export_ref"))),order=read.apply(ContentRef.read(startup.get("actual_dependency_order_ref"))),qualification=read.apply(ContentRef.read(startup.get("actual_tool_qualification_ref")));
        List<R8NativeLinkCommand.Input> ordered=new ArrayList<>();for(Object raw:Json.array(order.get("actual_ordered_input_refs"))){Map<String,Object> input=Json.object(raw);ordered.add(new R8NativeLinkCommand.Input(Json.text(input.get("input_id")),Json.text(input.get("role")),ContentRef.read(input.get("artifact_ref")),Path.of(Json.text(input.get("argument_path"))),ContentRef.read(input.get("actual_path_binding_ref"))));}
        List<R8NativeLinkCommand.Input> matches=ordered.stream().filter(i->i.artifact().equals(original)).toList();require(matches.size()==1,"Independent caller lacks an exact original artifact argument");var input=matches.get(0);
        require((kind==R8Product.ArtifactKind.OBJECT?"OBJECT":"ARCHIVE").equals(input.role())&&Json.array(order.get("actual_declared_native_input_order")).contains(input.id()),"Actual consumer original input is not an explicit typed dependency of the caller");
        Set<String> generated=new HashSet<>();for(Object raw:Json.array(contribution.get("actual_staged_objects"))){Map<String,Object> row=Json.object(raw);require(generated.add(Json.text(row.get("object_id")))&&!original.wire().equals(row.get("original_object_ref")),"Original artifact was substituted by a recompiled caller object");}
        require(!generated.isEmpty()&&!generated.contains(input.id()),"Actual independent caller object population unavailable");
        Path destination=input.argumentPath().getParent().resolve(Json.text(plan.get("destination_slot"))).normalize();
        List<Map<String,Object>> observed=R8NativeLinkContribution.readRelocatableInputs(target,caller.original(),ContentRef.read(contribution.get("actual_link_map_ref")),destination,qualification,ordered,generated,bytes,budget,check);
        require(sameMetadata(observed,contribution.get("actual_relocatable_inputs"),budget,check),"Actual retained caller input/member map differs");
        List<Map<String,Object>> linked=observed.stream().filter(o->input.id().equals(o.get("input_id"))&&"OBSERVED".equals(o.get("state"))).toList();require(linked.size()==1,"Actual original artifact contribution is unobserved");Map<String,Object> selected=linked.get(0);
        if(kind==R8Product.ArtifactKind.STATIC_LIBRARY)require(!Json.array(selected.get("actual_selected_members")).isEmpty(),"No exact original archive member selection observed");
        Map<String,Object> abi=read.apply(abiPlan);ContentRef signature=ContentRef.read(abi.get("signature_ref"));exactBytes(signature,bytes);
        require(target.id.equals(abi.get("target_id"))&&R8Product.current().target(target).abi().equals(abi.get("abi")),"Actual independent caller ABI signature scope differs");
        Map<String,Object> orderSymbols=read.apply(ContentRef.read(plan.get("orders_and_symbols_ref")));List<Map<String,Object>> calls=new ArrayList<>();
        for(Object raw:Json.array(orderSymbols.get("original_internal_resolution"))){Map<String,Object> resolution=Json.object(raw);if(!"NATIVE_DEPENDENCY_REQUIRED".equals(resolution.get("state"))||!input.id().equals(resolution.get("dependency_id")))continue;
            Map<String,Object> external=Json.object(resolution.get("external_key"));if(!"FUNCTION".equals(external.get("kind"))||!signature.sha256().equals(external.get("signature_sha256")))continue;
            Map<String,Object> ref=Json.object(resolution.get("reference"));List<Map<String,Object>> nativeSymbols=Json.array(selected.get("actual_linked_symbols")).stream().map(Json::object).filter(s->external.get("native_name").equals(s.get("native_name"))).distinct().toList();if(nativeSymbols.size()!=1)continue;
            Map<String,Object> symbol=nativeSymbols.get(0);for(Object actual:Json.array(contribution.get("relocations"))){Map<String,Object> relocation=Json.object(actual);if("STATIC_FIELD_OBSERVED".equals(relocation.get("state"))&&ref.get("object_id").equals(relocation.get("object_id"))&&ref.get("symbol_id").equals(relocation.get("target_id"))&&symbol.get("linked_address").equals(relocation.get("actual_target_address")))calls.add(Json.obj("native_symbol",symbol,"actual_caller_relocation",relocation));}
        }
        require(!calls.isEmpty()&&calls.stream().map(c->Json.object(c.get("native_symbol")).get("native_name")).distinct().count()==1,"Independent caller has no unique observed native link to the original ABI signature");
        return Json.obj("consumer_link_plan_ref",structure.get("link_plan_ref"),"actual_original_input",selected,"actual_abi_signature_ref",signature.wire(),"actual_caller_symbol_links",calls);
    }

    private static byte[] exactBytes(ContentRef ref,Function<ContentRef,byte[]> bytes){byte[] actual=bytes.apply(ref);require(ref.present()&&ref.sizeBytes()==actual.length&&ref.sha256().equals(Archive.sha256(actual)),"Actual consumer input extent or hash differs");return actual;}
    private static boolean sameMetadata(Object a,Object b,R8Budget.Profile budget,R8SymbolJson.Checkpoint check){return Arrays.equals(Json.canonicalBytes(a,budget.cap("per_file_bytes"),Math.toIntExact(budget.cap("parse_depth")),check::check),Json.canonicalBytes(b,budget.cap("per_file_bytes"),Math.toIntExact(budget.cap("parse_depth")),check::check));}

    private static void validateObservation(Map<String,Object> observation,ContentRef image,R8Product.Target target,R8Product.ArtifactKind kind){
        require(target.id.equals(observation.get("target"))&&kind.wire.equals(observation.get("artifact_kind"))
                &&image.sha256().equals(observation.get("image_sha256"))&&image.sizeBytes()==R8Budget.unsigned(observation.get("image_bytes")),
                "Actual native structure does not describe selected image bytes");
    }

    /** Re-read every immutable private plan from the final image, including a separately signed image. */
    static void verifyRuntimeImage(LinkedImage linked,R8Product.Target target,R8Product.ArtifactKind kind,
            Function<ContentRef,Map<String,Object>> read,Function<ContentRef,byte[]> bytes,
            R8Budget.Profile budget,R8SymbolJson.Checkpoint check){
        long maximum=budget.cap("artifact_bytes"),metadataMaximum=budget.cap("per_file_bytes");
        int depth=Math.toIntExact(budget.cap("parse_depth"));
        byte[] actual=bytes.apply(linked.image());
        require(actual.length==linked.image().sizeBytes()&&Archive.sha256(actual).equals(linked.image().sha256()),"Actual runtime image bytes changed");
        Map<String,Object> image=R8NativeImageReader.read(target,kind,actual,maximum,check);
        Map<String,Object> finalStructure=read.apply(linked.structure());
        require(Arrays.equals(Json.canonicalMetadataBytes(image,metadataMaximum,depth,check::check),
                Json.canonicalMetadataBytes(finalStructure.get("actual_observation"),metadataMaximum,depth,check::check)),"Actual runtime image differs from retained final structure");
        if(!linked.original().equals(linked.image())){
            byte[] original=bytes.apply(linked.original());
            require(original.length==linked.original().sizeBytes()&&Archive.sha256(original).equals(linked.original().sha256()),"Actual unsigned source image changed");
            var compared=R8NativeSignatureReader.compare(target,kind,original,actual,maximum,check);
            Map<String,Object> signature=read.apply(ContentRef.read(finalStructure.get("embedded_signature_ref")));
            require(Arrays.equals(Json.canonicalMetadataBytes(compared.signature(),metadataMaximum,depth,check::check),
                    Json.canonicalMetadataBytes(signature.get("signature"),metadataMaximum,depth,check::check)),"Actual signed native image digest or signature observation differs");
        }
        Map<String,Object> contribution=read.apply(linked.contribution());
        for(Object raw:Json.array(contribution.get("immutable_private_call_plans"))){
            check.check();Map<String,Object> plan=Json.object(raw);
            require("READ_ONLY_BYTES_OBSERVED".equals(plan.get("state")),"Actual immutable private CallPlan link placement unavailable");
            ContentRef source=ContentRef.read(plan.get("plan_bytes_ref"));
            long offset=R8Budget.unsigned(plan.get("file_offset")),extent=R8Budget.unsigned(plan.get("size_bytes"));
            byte[] expected=bytes.apply(source);
            require(extent==R8NativeHelperPlans.CALL_PLAN_BYTES&&expected.length==extent&&offset<=actual.length-extent
                    &&source.sha256().equals(plan.get("actual_linked_sha256"))&&source.sha256().equals(Archive.sha256(expected)),
                    "Actual immutable private CallPlan extent or source differs");
            require(Arrays.equals(expected,Arrays.copyOfRange(actual,Math.toIntExact(offset),Math.toIntExact(offset+extent))),
                    "Actual final native image changed an immutable private CallPlan");
        }
    }

    /** Bind the exact retained input bytes to the admitted stdin path, before the native action. */
    static ContentRef bindStdin(R8EvidenceStore store,ContentRef input,R8HostProviders.Launch launch,R8Budget.Profile profile,String id,R8SymbolJson.Checkpoint check){
        store.checkpointGuarded();store.verifyPresent(input);Path actual=store.bundleRoot().resolve(R8EvidenceStore.relative(input.location())).normalize();require(actual.equals(launch.stdin()),"Actual stdin does not read the retained input occurrence");
        List<String> argv=new ArrayList<>(List.of(launch.executionPath().toString()));argv.addAll(launch.arguments());return evidence(store,profile,id,Json.obj("kind","ACTUAL_NATIVE_INPUT_BINDING","input_ref",input.wire(),"argv",argv,"stdin",R8EvidenceStore.known(actual.toString())),check);
    }

    /** A typed argument encoder must already have produced an exact source-linked argument plan. */
    static ContentRef bindArguments(R8EvidenceStore store,ContentRef input,R8HostProviders.Launch launch,ContentRef typedArgumentPlan,R8Budget.Profile profile,String id,R8SymbolJson.Checkpoint check){
        store.checkpointGuarded();store.verifyPresent(input);store.verifyPresent(typedArgumentPlan);require(launch.stdin()==null,"Argument-only consumer has an unadmitted stdin path");
        Map<String,Object> proof=store.readJson(typedArgumentPlan);List<String> argv=new ArrayList<>(List.of(launch.executionPath().toString()));argv.addAll(launch.arguments());
        require("ACTUAL_NATIVE_ARGUMENT_MATERIALIZATION".equals(proof.get("kind"))&&input.wire().equals(proof.get("input_ref"))&&argv.equals(proof.get("argv")),"Actual typed native argument materialization does not refer to the declared input and argument vector");
        return evidence(store,profile,id,Json.obj("kind","ACTUAL_NATIVE_INPUT_BINDING","input_ref",input.wire(),"argv",argv,"stdin",R8EvidenceStore.na("Actual consumer uses the admitted argument vector"),"typed_argument_plan_ref",typedArgumentPlan.wire()),check);
    }

    static Prepared prepare(R8EvidenceStore store,R8StageJournal journal,R8StageJournal.Operation operation,R8NativeProcessClient client,R8Policy.Grant grant,
                            R8Product.ArtifactKind kind,ContentRef artifact,ContentRef executable,R8NativeLinkPipeline.Result linked,ContentRef consumer,List<ContentRef> dependencies,
                            ContentRef input,Scope scope,R8NativeProcessClient.LaunchAdmission admitted,String prefix,R8SymbolJson.Checkpoint check){
        check.check();store.checkpointGuarded();require(operation.stage()==R8Product.Stage.EXECUTE&&journal.view(operation).status()==R8StageJournal.Status.READY,"Actual ready native EXECUTE operation required");
        R8Policy.Action permission=grant.operation()==R8Product.Operation.VERIFY?R8Policy.Action.VERIFY:R8Policy.Action.EXECUTE;grant.require(permission);grant.require(R8Policy.Action.WRITE_STAGING);
        store.requireGuardedAdmission(scope.guard(),scope.authorization(),scope.resourceProfile());store.requireGuardProviderProfile(scope.providerProfile());
        require(scope.authorization().sha256().equals(grant.authorizationDigest())&&scope.resourceProfile().sha256().equals(scope.resourceIdentity().get("sha256"))&&grant.target()!=null&&grant.target().id.equals(scope.targetProfile().get("id"))&&grant.host().id.equals(scope.hostProfile().get("id")),"Actual native run grant and profile identities differ");
        R8RequestScope.validateProfile(store,scope.targetProfile(),R8RequestScope.ProfileKind.TARGET,scope.target(),grant);
        for(ContentRef ref:List.of(artifact,executable,input,scope.abiWitnessPlan(),scope.inputBinding()))store.verifyPresent(ref);for(ContentRef dependency:dependencies)store.verifyPresent(dependency);
        Map<String,Object> provider=store.readJson(scope.providerProfile());require("AIC.GuardProviderProfile/1".equals(provider.get("schema"))&&grant.host().id.equals(provider.get("host_id")),"Actual guarded native runner host identity differs");
        R8HostProviders.Launch launch=admitted.launch();require(launch.kind()==R8HostProviders.LaunchKind.NATIVE_ARTIFACT&&launch.domain()==R8ExecutionGuard.Domain.NATIVE&&launch.runId().equals(store.identity().runId())&&launch.operationId().equals(operation.id())&&launch.processArchitecture().name().equals(provider.get("architecture")),"Exact native executable launch or target architecture differs");
        require(executable.sha256().equals(launch.executable().sha256())&&executable.sizeBytes()==launch.executable().sizeBytes()&&launch.executable().path().equals(launch.executionPath()),"Actual native executable occurrence differs from exact program pin");
        require(store.bundleRoot().resolve(R8EvidenceStore.relative(executable.location())).normalize().equals(launch.executionPath()),
                "Actual native execution must use the retained linked executable occurrence");
        require(Instant.now().isBefore(admitted.expiry())&&!admitted.expiry().isAfter(grant.expiry()),"Actual native execution authorization expired or outside approved scope");
        grant.requireRoot(permission==R8Policy.Action.VERIFY?R8Policy.RootAccess.READ_ONLY:R8Policy.RootAccess.CREATE_PRIVATE,launch.executable().path(),true);
        grant.requireRoot(R8Policy.RootAccess.CREATE_PRIVATE,launch.approvedRoot(),true);grant.requireRoot(R8Policy.RootAccess.CREATE_PRIVATE,launch.workingDirectory(),true);
        if(launch.stdin()!=null)grant.requireRoot(R8Policy.RootAccess.READ_ONLY,launch.stdin(),true);
        require(launch.workingDirectory().startsWith(launch.approvedRoot()),"Actual native work directory outside approved run root");
        List<String> argv=new ArrayList<>(List.of(launch.executionPath().toString()));argv.addAll(launch.arguments());
        Map<String,Object> inputBinding=store.readJson(scope.inputBinding());validateInputBinding(inputBinding,input,argv,launch.stdin());
        Map<String,Object> abi=store.readJson(scope.abiWitnessPlan());require(grant.target().id.equals(abi.get("target_id"))&&R8Product.current().target(grant.target()).abi().equals(abi.get("abi")),"Actual native ABI witness plan differs from selected target");store.verifyPresent(ContentRef.read(abi.get("signature_ref")));
        Map<String,String> environment=new LinkedHashMap<>();launch.environment().forEach((key,value)->environment.put(key,Archive.sha256(value.getBytes(StandardCharsets.UTF_8))));
        R8Policy.Root approved=grant.approvedRoot(R8Policy.RootAccess.CREATE_PRIVATE,launch.approvedRoot(),true);
        ContentRef workdir=evidence(store,grant.profile(),prefix+"-root",Json.obj("kind","ACTUAL_NATIVE_WORKDIR_ROOT","run_id",store.identity().runId(),"authorization_sha256",grant.authorizationDigest(),"approved_root",launch.approvedRoot().toString(),"approved_root_identity",R8Policy.stableDirectoryIdentity(launch.approvedRoot()),"grant_root_identity",approved.stableIdentity(),"working_directory",launch.workingDirectory().toString(),"working_directory_identity",R8Policy.stableDirectoryIdentity(launch.workingDirectory())),check);
        ContentRef env=evidence(store,grant.profile(),prefix+"-environment",Json.obj("kind","ACTUAL_NATIVE_AUTHORIZED_ENVIRONMENT","run_id",store.identity().runId(),"authorization_sha256",grant.authorizationDigest(),"value_sha256",environment),check);
        Map<String,Object> linkedEvidence=linkEvidence(linked,executable,grant.target(),store.identity().wire(),store::readJson);
        LinkedImage actualImage=validateLinkEvidence(linkedEvidence,executable,grant.target(),store.identity().wire(),store::readJson);
        List<ContentRef> actualDependencies=actualImage.dependencies();
        if(kind==R8Product.ArtifactKind.SHARED_LIBRARY){
            store.verifyPresent(consumer);
            LinkedImage shared=validateSharedConsumer(store.readJson(consumer),actualImage,artifact,scope.abiWitnessPlan(),
                    grant.target(),store.identity().wire(),store::readJson);
            verifyRuntimeImage(shared,grant.target(),kind,store::readJson,store::readVerified,grant.profile(),check);
            actualDependencies=actualDependencies.stream().filter(ref->!ref.equals(artifact)).toList();
        }
        if(kind==R8Product.ArtifactKind.OBJECT||kind==R8Product.ArtifactKind.STATIC_LIBRARY){
            store.verifyPresent(consumer);
            validateRelocatableConsumer(store.readJson(consumer),actualImage,kind,artifact,scope.abiWitnessPlan(),grant.target(),store.identity().wire(),
                    store::readJson,store::readVerified,grant.profile(),check);
        }
        require(new LinkedHashSet<>(dependencies).equals(new LinkedHashSet<>(actualDependencies))
                &&dependencies.size()==actualDependencies.size(),"Actual admitted dependency set differs from independently linked dependency closure");
        verifyRuntimeImage(actualImage,grant.target(),R8Product.ArtifactKind.EXE,store::readJson,store::readVerified,
                grant.profile(),check);
        Map<String,Object> artifactProfile=R8NativeLinkCommand.artifactProfile(grant.target(),kind);
        ContentRef runner=evidence(store,grant.profile(),prefix+"-runner",Json.obj("kind","ACTUAL_SCOPED_NATIVE_RUNNER","state","ADMITTED_PLAN","execution_kind","LOCAL_NATIVE","target_profile",scope.targetProfile(),"target_artifact_profile",artifactProfile,"host_profile",scope.hostProfile(),"actual_provider_profile_ref",scope.providerProfile().wire(),"actual_executable_ref",executable.wire(),"native_link_evidence",linkedEvidence,"input_binding_ref",scope.inputBinding().wire(),"abi_witness_plan_ref",scope.abiWitnessPlan().wire(),"program_path",launch.executionPath().toString()),check);
        ContentRef admission=R8NativeRunObservation.retainAdmission(store,prefix+"-admission",new R8NativeRunObservation.Admission(kind,grant.target(),scope.targetProfile(),scope.hostProfile(),runner,artifact,executable,consumer,dependencies,input,argv,env,workdir,scope.authorization(),scope.resourceIdentity(),scope.guard()));
        Set<String> effects=admitted.effects().keySet().stream().map(EffectKey::effectId).collect(java.util.stream.Collectors.toUnmodifiableSet());require(launch.effects().equals(effects),"Exact declared native service effect population differs from launch");
        List<ContentRef> rootRefs=R8NativeProcessClient.scopedRoots(store,grant,admitted.roots());
        Output stdout=stream(admitted.outputs(),launch.approvedRoot(),launch.stdout()),stderr=stream(admitted.outputs(),launch.approvedRoot(),launch.stderr());require(!stdout.slot().equals(stderr.slot()),"Native stdout/stderr must use distinct admitted output slots");
        ContentRef proposal=client.propose(prefix+"-launch-proposal",operation.id(),launch,admitted.roots(),admitted.outputs(),admitted.globalCounters(),admitted.effects());
        var action=new R8NativeProcessClient.Plan(operation.id(),client.physicalActorId(),operation.attemptId(),R8EffectBroker.Operation.valueOf(permission.name()),admission,scope.target(),proposal,admitted.separatePermission(),rootRefs,admitted.controls(),admitted.expiry());
        return new Prepared(admission,action,stdout.slot(),stderr.slot(),new R8NativeRunWitnessProducer(store,prefix+"-native-witness"));
    }

    /** Actual runner's declared input encoding must explicitly bind the input occurrence and delivery route. */
    static void validateInputBinding(Map<String,Object> binding,ContentRef input,List<String> argv,Path stdin){
        require("ACTUAL_NATIVE_INPUT_BINDING".equals(binding.get("kind"))&&input.wire().equals(binding.get("input_ref"))&&argv.equals(binding.get("argv")),"Actual native input occurrence or argument binding differs");
        Map<String,Object> pipe=Json.object(binding.get("stdin"));
        if(stdin==null)require("NOT_APPLICABLE".equals(pipe.get("state"))&&ContentRef.read(binding.get("typed_argument_plan_ref")).present(),"Argument-only native input requires actual typed argument materialization");
        else require("KNOWN".equals(pipe.get("state"))&&stdin.toString().equals(pipe.get("value")),"Actual native stdin path differs from declared input binding");
    }
    private static Output stream(List<Output> outputs,Path root,Path stream){List<Output> matches=outputs.stream().filter(output->root.resolve(output.slot()).normalize().equals(stream)).toList();require(matches.size()==1,"Exact guarded native stream output slot unavailable");return matches.get(0);}
    private static ContentRef evidence(R8EvidenceStore store,R8Budget.Profile budget,String id,Map<String,Object> row,R8SymbolJson.Checkpoint check){check.check();return store.putBytes(id,"application/json",Json.canonicalBytes(row,budget.cap("per_file_bytes"),Math.toIntExact(budget.cap("parse_depth")),check::check));}
    private static AicException invalid(String detail){return new AicException("E_ENFORCEMENT_UNAVAILABLE",detail);}
    private static void require(boolean actual,String detail){if(!actual)throw invalid(detail);}
}
