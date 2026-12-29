package aic;

import aic.R8EvidenceStore.ContentRef;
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
