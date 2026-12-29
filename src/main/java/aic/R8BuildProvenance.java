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

    private static void verifyRefs(R8EvidenceStore store,Object node){
        if(node instanceof Map<?,?> map){
            if(map.containsKey("availability")){ContentRef ref=ContentRef.read(node);if(ref.present())store.verifyPresent(ref);return;}
            for(Object value:map.values())verifyRefs(store,value);
        }else if(node instanceof List<?> list)for(Object value:list)verifyRefs(store,value);
    }
}
