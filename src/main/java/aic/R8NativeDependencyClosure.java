package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8Product.ArtifactKind;
import aic.R8Product.Target;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/** Binds actual linked loader dependencies to the exact approved and independently acquired images. */
final class R8NativeDependencyClosure {
    record LockedImage(String loaderName,ContentRef image,ContentRef dependencyLock,ContentRef acquisition){
        LockedImage{if(loaderName==null||loaderName.isBlank())throw invalid("Missing native loader identity");Objects.requireNonNull(image);Objects.requireNonNull(dependencyLock);Objects.requireNonNull(acquisition);}
        static LockedImage acquired(String loaderName,R8ModuleResolver.Dependency dependency){
            if(dependency.acquisition().kind()!=R8ModuleResolver.SourceKind.FILE)throw invalid("Native loader dependency must bind an actual file acquisition");
            return new LockedImage(loaderName,dependency.artifact(),dependency.lock(),dependency.proof());
        }
    }
    record Result(Map<String,Object> imageObservation,ContentRef evidence){ }
    private record Observed(LockedImage locked,Map<String,Object> image){ }
    private R8NativeDependencyClosure(){ }
    private static AicException invalid(String reason){return new AicException("E_LINK",reason);}
    private static void require(boolean condition,String reason){if(!condition)throw invalid(reason);}
    private static String name(Target target,String value){return switch(target){case T_WX,T_WA->value.toLowerCase(Locale.ROOT);default->value;};}
    private static String imageName(Target target,Map<String,Object> observation){
        Map<String,Object> loader=Json.object(observation.get("loader"));Object nativeName=switch(target){case T_LX,T_LA,T_LR->loader.get("soname");case T_WX,T_WA->loader.get("export_library");case T_MX,T_MA->loader.get("install_name");};
        return nativeName instanceof String value?value:null;
    }
    private static void verifyAcquisition(R8EvidenceStore store,LockedImage locked,Target target){
        store.verifyPresent(locked.image());Map<String,Object> lock=store.readJson(locked.dependencyLock()),resolution=store.readJson(locked.acquisition());
        Map<String,Object> actual=R8NativeLinkBindings.verifyResolution(locked.image(),locked.dependencyLock(),lock,resolution,target,store.identity().wire(),store::readJson);
        require("FILE".equals(actual.get("kind")),"Native dynamic dependency actual source kind differs from approval");
        for(String field:List.of("absolute_path","root_identity","file_identity"))require(actual.get(field) instanceof String value&&!value.isBlank(),"Native dynamic dependency lacks actual original file identity");
        store.verifyPresent(ContentRef.read(actual.get("proof_ref")));store.verifyPresent(ContentRef.read(resolution.get("authorization_ref")));
        // Match the native loader name to the approved original file identity or to an independently parsed install name below.
    }
    /** The complete candidate closure includes both independently installed and module-declared shared images. */
    static List<LockedImage> installedAndResolved(R8EvidenceStore store,Target target,R8ModuleResolver.ResolvedGraph resolved,
            List<LockedImage> installed,R8Budget.Profile budget,R8SymbolJson.Checkpoint check){
        require(resolved.resolution().root().graph().target()==target,"Actual native dependency graph target differs");
        Map<String,LockedImage> population=new LinkedHashMap<>();
        for(LockedImage image:installed){check.check();verifyAcquisition(store,image,target);merge(population,target,image);}
        for(R8ModuleResolver.Dependency dependency:resolved.resolution().dependencies()){
            check.check();if(!"NATIVE_ARTIFACT".equals(dependency.identityKind())||!"SHARED".equals(R8TypedCore.text(dependency.declaration().syntax(),"kind")))continue;
            ContentRef artifact=dependency.artifact();store.verifyPresent(artifact);
            Map<String,Object> observed=R8NativeImageReader.readDependency(target,store.readVerified(artifact),budget.cap("artifact_bytes"),check);
            String loader=imageName(target,observed);if(loader==null)loader=dependency.acquisition().path().getFileName().toString();
            LockedImage acquired=LockedImage.acquired(loader,dependency);verifyAcquisition(store,acquired,target);merge(population,target,acquired);
        }
        return List.copyOf(population.values());
    }
    private static void merge(Map<String,LockedImage> population,Target target,LockedImage item){
        LockedImage prior=population.putIfAbsent(name(target,item.loaderName()),item);
        require(prior==null||prior.equals(item),"Ambiguous approved native dependency name: "+item.loaderName());
    }
    static Result inspect(R8EvidenceStore store,Target target,ArtifactKind kind,ContentRef linked,List<LockedImage> lockedImages,
                          R8Budget.Profile budget,String evidenceId,R8SymbolJson.Checkpoint checkpoint){
        store.verifyPresent(linked);long maximum=budget.cap("artifact_bytes");
        Map<String,Object> image=R8NativeImageReader.read(target,kind,store.readVerified(linked),maximum,checkpoint);
        Map<String,LockedImage> locked=new LinkedHashMap<>();
        for(LockedImage item:lockedImages){checkpoint.check();verifyAcquisition(store,item,target);require(locked.putIfAbsent(name(target,item.loaderName()),item)==null,"Ambiguous approved native dependency name");}
        Map<String,Observed> acquired=new LinkedHashMap<>();ArrayDeque<String> pending=new ArrayDeque<>();
        for(Object item:Json.array(image.get("dependencies")))pending.add(Json.text(item));
        while(!pending.isEmpty()){
            checkpoint.check();String loaderName=pending.removeFirst(),key=name(target,loaderName);if(acquired.containsKey(key))continue;
            LockedImage item=locked.get(key);require(item!=null,"Native dependency is outside the exact approved transitive lock: "+loaderName);
            require(item.image().sizeBytes()<=maximum,"Native dependency exceeds adopted artifact extent");
            Map<String,Object> bytes=R8NativeImageReader.readDependency(target,store.readVerified(item.image()),maximum,checkpoint);
            String actualName=imageName(target,bytes);
            if(actualName==null){Map<String,Object> acquisition=Json.object(store.readJson(item.acquisition()).get("actual_acquisition"));actualName=java.nio.file.Path.of(Json.text(acquisition.get("absolute_path"))).getFileName().toString();}
            require(key.equals(name(target,actualName)),"Actual locked dependency native identity differs from requested loader name");
            acquired.put(key,new Observed(item,bytes));for(Object dependency:Json.array(bytes.get("dependencies")))pending.add(Json.text(dependency));
        }
        List<Map<String,Object>> actualDependencies=new ArrayList<>();
        for(Observed observation:acquired.values()){
            LockedImage item=observation.locked();actualDependencies.add(Json.obj("loader_name",item.loaderName(),"actual_image_ref",item.image().wire(),"dependency_lock_ref",item.dependencyLock().wire(),"actual_acquisition_ref",item.acquisition().wire(),"actual_native_observation",observation.image()));
        }
        // Resolve explicit provider/ordinal bindings directly against the approved provider's actual exports.
        List<Map<String,Object>> importMatches=new ArrayList<>();matchImports(target,linked.artifactId(),image,acquired,importMatches,checkpoint);
        for(Observed item:acquired.values())matchImports(target,item.locked().image().artifactId(),item.image(),acquired,importMatches,checkpoint);
        ContentRef evidence=store.putBytes(evidenceId,"application/json",Json.canonicalBytes(Json.obj("kind","NativeDependencyClosure","target",target.id,"root_image_ref",linked.wire(),"actual_dependencies",actualDependencies,"explicit_import_matches",importMatches,"unreferenced_lock_names",locked.keySet().stream().filter(key->!acquired.containsKey(key)).toList()),budget.cap("per_file_bytes"),Math.toIntExact(budget.cap("parse_depth")),checkpoint::check));
        return new Result(image,evidence);
    }
    private static void matchImports(Target target,String source,Map<String,Object> image,Map<String,Observed> acquired,List<Map<String,Object>> matches,R8SymbolJson.Checkpoint checkpoint){
        Set<String> direct=new LinkedHashSet<>();for(Object value:Json.array(image.get("dependencies")))direct.add(name(target,Json.text(value)));
        Map<String,Set<String>> providersByVersion=new LinkedHashMap<>();Object needs=Json.object(image.get("loader")).get("version_needs");
        Map<String,String> providerByVersionIndex=new LinkedHashMap<>();
        if(needs!=null)for(Object value:Json.array(needs)){Map<String,Object> need=Json.object(value);String actualProvider=name(target,Json.text(need.get("provider")));providersByVersion.computeIfAbsent(Json.text(need.get("name")),v->new LinkedHashSet<>()).add(actualProvider);require(providerByVersionIndex.putIfAbsent(Json.text(need.get("index")),actualProvider)==null,"Repeated actual ELF version-need identity");}
        for(Object value:Json.array(image.get("imports"))){
            checkpoint.check();Map<String,Object> imported=Json.object(value);String provider=imported.get("provider") instanceof String v?v:null;Object version=imported.get("version");
            String indexed=imported.get("version_index") instanceof String index?providerByVersionIndex.get(index):null;
            Set<String> candidates=provider==null?(indexed!=null?Set.of(indexed):version instanceof String v?providersByVersion.getOrDefault(v,Set.of()):Set.of()):Set.of(name(target,provider));
            boolean explicit=!candidates.isEmpty();
            if(!explicit&&(target==Target.T_LX||target==Target.T_LA||target==Target.T_LR)&&version==null)candidates=acquired.keySet();
            // ELF unversioned symbols and Mach special ordinals require the actual loader scope/selection evidence.
            if(candidates.isEmpty()){matches.add(Json.obj("source",source,"import",imported,"state","REQUIRES_LOADER_SELECTION_OBSERVATION"));continue;}
            List<Map<String,Object>> selected=new ArrayList<>();
            for(String key:candidates){require((!explicit||direct.contains(key))&&acquired.containsKey(key),"Native imported provider is outside the source dependency lock");Observed dependency=acquired.get(key);
                for(Object row:Json.array(dependency.image().get("exports"))){checkpoint.check();Map<String,Object> exported=Json.object(row);
                    Object ordinal=imported.get("ordinal");boolean pe=target==Target.T_WX||target==Target.T_WA;
                    boolean symbol=pe&&imported.get("name")==null&&ordinal!=null?ordinal.equals(exported.get("ordinal")):imported.get("name")!=null&&Objects.equals(imported.get("name"),exported.get("name"));
                    if(symbol&&(version==null||Objects.equals(version,exported.get("version"))))selected.add(Json.obj("provider",key,"export",exported,"actual_provider_ref",dependency.locked().image().wire()));
                }
            }
            boolean weak=Boolean.TRUE.equals(imported.get("weak"))||"2".equals(imported.get("binding"));
            require(!explicit||!selected.isEmpty()||weak,"Required native import lacks an actual matching locked export");
            String state=selected.isEmpty()?(weak?"REQUIRES_GUARDED_WEAK_ABSENCE_PROOF":"REQUIRES_LOADER_SELECTION_OBSERVATION"):selected.size()==1?(explicit?"MATCHED_LOCKED_EXPORT":"MATCHED_LOCKED_EXPORT_CANDIDATE"):"REQUIRES_LOADER_SELECTION_OBSERVATION";
            if(selected.stream().anyMatch(row->{Map<String,Object> export=Json.object(row.get("export"));return export.get("forwarder")!=null||export.get("provider")!=null||export.get("resolver")!=null;}))state="REQUIRES_FORWARDED_OR_RESOLVER_OBSERVATION";
            matches.add(Json.obj("source",source,"import",imported,"candidates",selected,"state",state));
        }
    }
}
