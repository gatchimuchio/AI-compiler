package aic;

import aic.R8EvidenceStore.ContentRef;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Explicit source bundle intake shared by the controller, supervisor and guarded worker. */
final class R8SourceBundle {
    static final String INPUT_SELECTION="compile-source-acquisition";
    static final String SUPPLEMENT="controller-bundle-input-plan";
    static final String READY="bundle-input-plan.accepted.json";
    static final String SCHEMA="DP18_FinalPackagingArtifacts.schema.json";
    record Module(String id,ContentRef source,Map<String,Object> format){}
    record Bundle(String id,List<Module> modules,Map<String,Object> format,Map<String,Object> semantic,
                  ContentRef dependencyLock,ContentRef migrationPlan){
        Bundle{modules=List.copyOf(modules);format=Map.copyOf(format);semantic=Map.copyOf(semantic);}
        List<ContentRef> references(){
            Map<String,ContentRef> exact=new LinkedHashMap<>();
            for(Module module:modules)add(exact,module.source());
            if(dependencyLock!=null)add(exact,dependencyLock);
            if(migrationPlan!=null)add(exact,migrationPlan);
            return List.copyOf(exact.values());
        }
    }
    record Selection(String sourceId,String mode){
        Selection{require(!sourceId.isBlank()&&Set.of("symbol","bundle","auto").contains(mode),"Invalid compile source acquisition selection");}
        Map<String,Object> wire(){return Json.obj("kind","EXACT_COMPILE_SOURCE_ACQUISITION","source_id",sourceId,"mode",mode);}
        static Selection read(Object raw){
            Map<String,Object> row=Json.object(raw);
            require(row.keySet().equals(Set.of("kind","source_id","mode"))&&"EXACT_COMPILE_SOURCE_ACQUISITION".equals(row.get("kind")),"Invalid source acquisition selection");
            return new Selection(Json.text(row.get("source_id")),Json.text(row.get("mode")));
        }
    }
    private R8SourceBundle(){}

    static Bundle read(byte[] bytes,String mode){
        if(mode.equals("symbol"))return null;
        Map<String,Object> body;
        try{body=Json.object(Json.parse(bytes));}
        catch(AicException failure){if(mode.equals("auto"))return null;throw failure;}
        if(!"AIC.SourceBundle/1".equals(body.get("schema"))){
            require(mode.equals("auto"),"Explicit bundle does not have the adopted SourceBundle schema");return null;
        }
        R8Schema.ofAsset(SCHEMA).validate("SourceBundle",body);
        List<Module> modules=new ArrayList<>();Set<String> ids=new LinkedHashSet<>(),sources=new LinkedHashSet<>();
        for(Object value:Json.array(body.get("source_modules"))){
            Map<String,Object> row=Json.object(value);String id=Json.text(row.get("module_id"));
            ContentRef ref=ContentRef.read(row.get("source_ref"));require(ref.present(),"Bundle module source must be present");
            require(ids.add(id)&&sources.add(ref.artifactId()),"Duplicate module or source identity in explicit bundle");
            modules.add(new Module(id,ref,Json.object(row.get("format_profile"))));
        }
        Map<String,Object> lock=Json.object(body.get("dependency_lock_ref"));
        if("UNKNOWN".equals(lock.get("state")))throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Explicit bundle dependency scope is unknown");
        ContentRef dependency="KNOWN".equals(lock.get("state"))?ContentRef.read(lock.get("value")):null;
        ContentRef migration=body.containsKey("migration_plan_ref")?ContentRef.read(body.get("migration_plan_ref")):null;
        return new Bundle(Json.text(body.get("bundle_id")),modules,Json.object(body.get("format_profile")),Json.object(body.get("semantic_profile")),dependency,migration);
    }

    static List<R8GuardWorker.InputSlot> supplemental(Bundle bundle,List<R8GuardChannel.Ref> acquired,int initialCount){
        if(bundle==null)return List.of();
        Map<String,R8GuardChannel.Ref> known=new LinkedHashMap<>();
        for(R8GuardChannel.Ref ref:acquired)require(known.putIfAbsent(ref.artifactId(),ref)==null,"Duplicate initial import identity");
        List<R8GuardWorker.InputSlot> result=new ArrayList<>();
        for(ContentRef ref:bundle.references()){
            R8GuardChannel.Ref prior=known.get(ref.artifactId());
            if(prior!=null){require(matches(ref,prior),"Explicit bundle reference differs from acquired input");continue;}
            result.add(new R8GuardWorker.InputSlot(ref.artifactId(),"controller-import-"+(initialCount+result.size())+".data",ref.sizeBytes(),ref.sha256()));
        }
        return List.copyOf(result);
    }
    static boolean matches(ContentRef declared,R8GuardChannel.Ref actual){
        return declared.present()&&declared.artifactId().equals(actual.artifactId())&&declared.sha256().equals(actual.sha256())&&declared.sizeBytes()==actual.sizeBytes();
    }
    private static void add(Map<String,ContentRef> refs,ContentRef ref){
        require(ref.present(),"Explicit bundle input is unavailable");ContentRef previous=refs.putIfAbsent(ref.artifactId(),ref);
        require(previous==null||previous.equals(ref),"Conflicting explicit bundle input identity");
    }
    private static void require(boolean condition,String detail){if(!condition)throw new AicException("E_INPUT",detail);}
}
