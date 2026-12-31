package aic;

import aic.R8EvidenceStore.ContentRef;
import java.io.IOException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Actual D19 build identity becomes a stage-specific typed BuildRecord only after outputs exist. */
final class R8BuildProvenance {
    private static final String SCHEMA=R8EvidenceStore.EVIDENCE_SCHEMA;
    private R8BuildProvenance(){ }

    private static AicException invalid(String message){return new AicException("E_ARTIFACT_CONFLICT",message);}
    private static void required(boolean condition,String message){if(!condition)throw invalid(message);}

    /** The authorized environment producer retains the exact observed identity before any build stage. */
    static ContentRef retainBasis(R8EvidenceStore store,String id,Map<String,Object> identity,R8Budget.Profile budget){
        Map<String,Object> actual=new LinkedHashMap<>(identity);
        R8Schema.ofAsset(SCHEMA).validate("BuildRecord",actual);
        required(actual.get("identity").equals(store.identity().wire())&&Json.array(actual.get("output_refs")).isEmpty(),"Build identity basis must refer to actual run before its outputs exist");
        verifyRefs(store,actual);
        return store.putBytes(id,"application/json",Json.canonicalBytes(actual,budget.cap("per_file_bytes")));
    }

    /** BuildRecord basis from the same-JAR worker and the exact installed target selected for this request. */
    static ContentRef workerBasis(R8GuardWorker.Session worker,R8GuardedCompilationWorker.Prepared prepared,
                                  R8NativeTargetInstallation.Material selected,String id)throws IOException{
        R8EvidenceStore store=prepared.store();var budget=prepared.budget().profile();
        store.checkpointGuarded();
        required(selected.intent()==prepared.intent()&&selected.grant()==prepared.grant(),
                "Build provenance installation is from another request");
        ContentRef jar=actual(store,R8GuardChannel.Ref.read(worker.launchPlan().get("compiler_jar_ref"))),
                java=actual(store,R8GuardChannel.Ref.read(worker.launchPlan().get("java_executable_ref"))),
                host=actual(store,worker.scope().hostProfile());
        Map<String,Object> build;
        ContentRef metadata;
        try(var input=R8BuildProvenance.class.getResourceAsStream("/aic/java-build.json")){
            required(input!=null,"The verified compiler JAR has no build metadata");
            byte[] bytes=input.readNBytes(65_537);required(bytes.length<=65_536,"Compiler build metadata exceeds its maximum extent");
            build=Json.object(Json.parse(bytes));required("17".equals(build.get("java_release")),"Compiler JAR release differs from Java 17");
            metadata=store.putBytes(id+"-compiler-metadata","application/json",bytes);
        }
        var sourceDirty=Json.object(build.get("source_dirty"));
        Object clean="KNOWN".equals(sourceDirty.get("state"))&&sourceDirty.get("value") instanceof Boolean dirty
                ?R8EvidenceStore.known(!dirty):R8EvidenceStore.unknown("Compiler source status was not recorded");
        ContentRef javac=ContentRef.notCreated("Build compiler binary is not retained");
        if(build.get("javac_fingerprint") instanceof List<?> fingerprint&&fingerprint.size()==2){
            var hash=Json.object(fingerprint.get(0));var extent=Json.object(fingerprint.get(1));
            if("KNOWN".equals(hash.get("state"))&&"KNOWN".equals(extent.get("state"))){
                var observed=new R8EvidenceStore.ObservedHash(Json.text(hash.get("value")),R8Budget.unsigned(extent.get("value")),
                        "application/octet-stream",store.guardRef(metadata));
                javac=ContentRef.hashOnly(id+"-javac",observed,"Build compiler digest retained in verified JAR metadata");
            }
        }
        var graph=selected.resolved();
        LinkedHashSet<ContentRef> sources=new LinkedHashSet<>();sources.add(metadata);
        for(var module:graph.resolution().modules()){sources.add(module.source());sources.add(module.canonical());}
        LinkedHashSet<ContentRef> dependencies=new LinkedHashSet<>();
        for(var dependency:graph.resolution().dependencies())dependencies.addAll(dependency.evidence());
        var request=store.readJson(prepared.request());var format=store.readJson(prepared.profiles().get(0));
        List<ContentRef> schemas=new ArrayList<>();
        for(String name:List.of("schema","single_codec_descriptor","opcode_slots","meaning_card_projection","meaning_encoding_contract")){
            Map<String,Object> pin=Json.object(format.get(name));String asset=Json.text(pin.get("path"));
            byte[] bytes=R8Product.current().asset(asset);
            required(Archive.sha256(bytes).equals(pin.get("sha256")),"Actual format design asset differs: "+asset);
            schemas.add(store.putBytes(id+"-"+name,"application/json",bytes));
        }
        schemas.add(prepared.profiles().get(0));schemas.add(prepared.profiles().get(1));
        List<ContentRef> isa=new ArrayList<>();
        for(String name:List.of("DP13_FinalTargetProfileBindings.jsonl","DP13_FinalFormRegistry.jsonl","DP13_FinalRelocationRegistry.jsonl"))
            isa.add(store.putBytes(id+"-"+name,"application/json",R8Product.current().asset(name)));
        var runtime=new ArrayList<>(List.of(selected.runtime(),selected.root(),selected.loader(),selected.receipt()));
        if(selected.sdk().present())runtime.add(selected.sdk());
        var unavailable=R8EvidenceStore.unknown("Build tool path or version not recorded");
        Object path=ProcessHandle.current().info().command().map(R8EvidenceStore::known).orElseGet(()->R8EvidenceStore.unknown("Actual worker executable path unavailable"));
        String version=System.getProperty("java.runtime.version");
        Map<String,Object> identity=Json.obj("schema","AIC.BuildRecord/2","identity",store.identity().wire(),
                "attempt_id",R8EvidenceStore.known(prepared.validation().operation().attemptId()),
                "compiler_commit",build.getOrDefault("source_commit",R8EvidenceStore.unknown("Compiler commit unavailable")),
                "source_tree_clean",clean,"dirty_diff_ref",ContentRef.notCreated("Build metadata does not retain an actual dirty diff").wire(),
                "compiler_jar",jar.wire(),"build_tool",Json.obj("name","javac","path",build.getOrDefault("javac_path",unavailable),
                        "version",build.getOrDefault("javac_version",unavailable),"binary",javac.wire()),
                "runtime_jdk",Json.obj("name","java","path",path,"version",version==null?unavailable:R8EvidenceStore.known(version),"binary",java.wire()),
                "host_profile_ref",host.wire(),"target_profile_ref",prepared.target().wire(),"isa_snapshot_refs",wires(isa),
                "abi_snapshot_refs",wires(List.of(selected.abi())),"format_snapshot_refs",wires(List.of(selected.objectFormat())),
                "schema_card_refs",wires(schemas),"runtime_refs",wires(runtime),"settings_ref",prepared.profiles().get(4).wire(),
                "format_version",R8EvidenceStore.known(Json.text(Json.object(request.get("format_profile")).get("version"))),
                "semantic_version",R8EvidenceStore.known(R8Product.SEMANTIC_VERSION),"ir_version",R8EvidenceStore.known("AIC.R8.TypedIR/1"),
                "codegen_version",R8EvidenceStore.known("AIC.LegalIR/1; AIC.MIR/1"),"encoder_version",R8EvidenceStore.known("AIC.EncoderOutput/1"),
                "writer_version",R8EvidenceStore.known("AIC.FormatRecord/3"),"linker_version",R8EvidenceStore.na("No external native linker has started"),
                "source_refs",wires(List.copyOf(sources)),"dependency_refs",wires(List.copyOf(dependencies)),
                "external_tools",R8EvidenceStore.na("No external build tool invocation has started"),"output_refs",List.of());
        return retainBasis(store,id,identity,budget);
    }

    private static List<Map<String,Object>> wires(List<ContentRef> refs){return refs.stream().map(ContentRef::wire).toList();}
    private static ContentRef actual(R8EvidenceStore store,R8GuardChannel.Ref ref){
        for(ContentRef existing:store.references())if(ref.artifactId().equals(existing.artifactId())){
            required(store.guardRef(existing).equals(ref),"Actual worker image or host identity conflicts with retained input");return existing;
        }
        return store.registerGuarded(ref,ref.mediaType().equals("application/json"),null);
    }

    static ContentRef retainStage(R8EvidenceStore store,String id,ContentRef basis,R8StageJournal.Operation operation,
                                  List<ContentRef> outputs,ContentRef stageDetail){
        store.verifyPresent(basis);store.verifyPresent(stageDetail);
        Map<String,Object> actual=new LinkedHashMap<>(store.readJson(basis));R8Schema.ofAsset(SCHEMA).validate("BuildRecord",actual);
        required(actual.get("identity").equals(store.identity().wire())&&Json.array(actual.get("output_refs")).isEmpty(),"Actual build identity basis is stale or already asserts outputs");
        verifyRefs(store,actual);
        required(Set.of(R8Product.Stage.LOWER,R8Product.Stage.ENCODE,R8Product.Stage.OBJECT_WRITE).contains(operation.stage())||operation.stage()==R8Product.Stage.LINK&&"INTERNAL_ARCHIVE".equals(store.readJson(stageDetail).get("kind")),"Internal direct-build or actual internal archive stage expected");
        Object attempt=operation.attemptId()==null?R8EvidenceStore.na("No model attempt for actual direct-build operation"):R8EvidenceStore.known(operation.attemptId());
        actual.put("attempt_id",attempt);
        actual.put("external_tools",R8EvidenceStore.na("Internal direct Java build stage has no external tool invocation"));
        LinkedHashSet<ContentRef> exact=new LinkedHashSet<>(outputs);required(exact.size()==outputs.size()&&exact.add(stageDetail),"Duplicate stage build output identity");
        for(ContentRef ref:exact)store.verifyPresent(ref);
        actual.put("output_refs",exact.stream().map(ContentRef::wire).toList());
        return store.putJson(id,SCHEMA,"BuildRecord",actual);
    }

    static ContentRef retainNativeLink(R8EvidenceStore store,String id,ContentRef basis,R8StageJournal.Operation operation,
                                       ContentRef linkRecord,ContentRef invocation,List<ContentRef> outputs){
        return retainNativeLink(store,id,basis,operation,linkRecord,invocation,null,null,outputs);
    }
    static ContentRef retainNativeLink(R8EvidenceStore store,String id,ContentRef basis,R8StageJournal.Operation operation,
                                       ContentRef linkRecord,ContentRef invocation,ContentRef signRecord,ContentRef signInvocation,List<ContentRef> outputs){
        required(operation.stage()==R8Product.Stage.LINK,"Actual native link build provenance requires LINK stage");
        Map<String,Object> actual=new LinkedHashMap<>(store.readJson(basis));R8Schema.ofAsset(SCHEMA).validate("BuildRecord",actual);
        required(actual.get("identity").equals(store.identity().wire())&&Json.array(actual.get("output_refs")).isEmpty(),"Actual build identity basis is stale or already asserts outputs");verifyRefs(store,actual);
        Map<String,Object> link=store.readJson(linkRecord);R8Schema.ofAsset(R8NativeLinkCommand.SCHEMA).validate("LinkRecord",link);
        required("PASS".equals(link.get("state"))&&link.get("identity").equals(store.identity().wire())&&invocation.wire().equals(link.get("link_invocation_ref")),"Actual native LinkRecord and tool invocation differ");
        Map<String,Object> tool=store.readJson(invocation);R8Schema.ofAsset(SCHEMA).validate("ToolInvocation",tool);verifyRefs(store,tool);
        ContentRef image=ContentRef.read(link.get("output_ref"));required(outputs.contains(image)&&Json.array(tool.get("output_refs")).contains(image.wire()),"Actual linked image absent from native tool output provenance");
        LinkedHashSet<ContentRef> exact=new LinkedHashSet<>(outputs);required(exact.size()==outputs.size()&&exact.add(linkRecord)&&exact.add(invocation),"Duplicate native stage build output identity");List<Map<String,Object>> tools=new java.util.ArrayList<>(List.of(tool));
        required((signRecord==null)==(signInvocation==null),"Actual native signing record and invocation must occur together");
        if(signRecord!=null){
            Map<String,Object> signed=store.readJson(signRecord),signTool=store.readJson(signInvocation);R8Schema.ofAsset(SCHEMA).validate("ToolInvocation",signTool);verifyRefs(store,signTool);verifyRefs(store,signed);
            required("ACTUAL_NATIVE_SIGN_RECORD".equals(signed.get("kind"))&&"PASS".equals(signed.get("state"))&&store.identity().wire().equals(signed.get("identity"))&&image.wire().equals(signed.get("original_artifact_ref")),"Actual signing provenance is not bound to the original successful linked image");
            ContentRef signedImage=ContentRef.read(signed.get("signed_artifact_ref"));required(signedImage.present()&&!signedImage.equals(image)&&outputs.contains(signedImage)&&Json.array(signTool.get("input_refs")).contains(image.wire())&&Json.array(signTool.get("output_refs")).contains(signedImage.wire()),"Actual signed image or original immutable signing input is absent from tool provenance");
            Map<String,Object> signPlan=store.readJson(ContentRef.read(signed.get("plan_ref")));required(R8NativeSigning.PLAN_SCHEMA.equals(signPlan.get("schema"))&&image.wire().equals(signPlan.get("original_artifact_ref"))&&link.get("validated_structure_ref").equals(signPlan.get("original_structure_ref")),"Actual signing plan is bound to another linked image or structure");
            required(!tool.get("invocation_id").equals(signTool.get("invocation_id"))&&exact.add(signRecord)&&exact.add(signInvocation),"Actual signing operation must be a separate actual tool invocation");tools.add(signTool);
        }
        for(ContentRef ref:exact)store.verifyPresent(ref);
        actual.put("attempt_id",operation.attemptId()==null?R8EvidenceStore.na("No model attempt for actual native build operation"):R8EvidenceStore.known(operation.attemptId()));
        actual.put("external_tools",R8EvidenceStore.known(List.copyOf(tools)));actual.put("output_refs",exact.stream().map(ContentRef::wire).toList());
        return store.putJson(id,SCHEMA,"BuildRecord",actual);
    }

    private static void verifyRefs(R8EvidenceStore store,Object node){
        if(node instanceof Map<?,?> map){
            if(map.containsKey("availability")){ContentRef ref=ContentRef.read(node);if(ref.present())store.verifyPresent(ref);return;}
            for(Object value:map.values())verifyRefs(store,value);
        }else if(node instanceof List<?> list)for(Object value:list)verifyRefs(store,value);
    }
}
