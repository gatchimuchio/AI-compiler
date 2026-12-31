package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8GuardChannel.Ref;
import aic.R8HostProviders.PinnedFile;
import aic.R8Product.ArtifactKind;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.*;

/** Native link inputs selected in the independently approved, exactly pinned SDK installation.
 * The supervisor acquires the actual files; the worker binds them to the run's content references. */
final class R8InstalledNativeLinkInputs {
    private static final String SOURCE="host-proof-SDK_IDENTITY", ACQUIRED="native-installed-link-acquisitions";
    private static final String PREFIX="native-installed-";
    private R8InstalledNativeLinkInputs(){}

    record Prepared(R8NativeLinkPreparation.StartupOrder startupOrder,R8NativeLinkPreparation.Sdk sdk,
                    R8NativeLinkPreparation.Loader loader,List<R8NativeLinkBindings.RuntimeRegistration> startupObjects,
                    List<R8NativeDependencyClosure.LockedImage> dependencies){
        Prepared{startupObjects=List.copyOf(startupObjects);dependencies=List.copyOf(dependencies);}
    }

    static List<Map<String,Object>> publish(R8HostProviders.Bound host,R8HostProviders.ProviderEvidence retain,
                                            PinnedFile approved,Object raw){
        Map<String,Object> selection=Json.object(raw),sdk=Json.object(selection.get("sdk")),loader=Json.object(selection.get("loader"));
        require(selection.keySet().equals(Set.of("sdk","loader","registrations","startup_orders")),"Malformed approved native link input selection");
        String target=host.grant.target().id;
        Path physical=Path.of(get(sdk,"physical_root")),execution=Path.of(get(sdk,"execution_root"));
        R8Policy.Root selectedRoot=host.grant.approvedRoot(R8Policy.RootAccess.READ_ONLY,physical,true);
        require(physical.isAbsolute()&&execution.isAbsolute()&&execution.normalize().equals(execution)&&Files.isDirectory(physical,LinkOption.NOFOLLOW_LINKS),"Actual SDK root unavailable");
        List<Map<String,Object>> refs=new ArrayList<>();
        Map<String,Object> files=new LinkedHashMap<>();
        PinnedFile version=pin(sdk.get("version_file"));
        require(version.path().startsWith(physical),"Approved SDK version file outside selected SDK");
        acquire(host,retain,refs,files,"sdk-version",version);
        for(Object value:Json.array(sdk.getOrDefault("stubs",List.of()))){
            Map<String,Object> stub=Json.object(value);PinnedFile file=pin(stub.get("file"));
            require(file.path().startsWith(physical),"Approved SDK stub outside selected SDK");
            acquire(host,retain,refs,files,"stub-"+id(stub),file);
        }
        acquire(host,retain,refs,files,"loader",pin(loader.get("file")));
        acquire(host,retain,refs,files,"loader-version",pin(loader.get("version_observation")));
        for(Object value:Json.array(selection.get("registrations"))){
            Map<String,Object> row=Json.object(value);String id=id(row);
            acquire(host,retain,refs,files,"registration-"+id,pin(row.get("file")));
        }
        R8Policy.verifyIdentity(selectedRoot);
        refs.add(retain.metadata(ACQUIRED,Json.obj("kind","ACTUAL_NATIVE_LINK_INSTALLATION_ACQUISITIONS","state","OBSERVED",
                "target_id",target,"authorization_sha256",host.grant.authorizationDigest(),"approved_sdk_sha256",approved.sha256(),
                "sdk_root",physical.toString(),"sdk_root_identity",selectedRoot.stableIdentity(),"files",files)));
        return List.copyOf(refs);
    }

    private static void acquire(R8HostProviders.Bound host,R8HostProviders.ProviderEvidence retain,List<Map<String,Object>> refs,
                                Map<String,Object> files,String key,PinnedFile file){
        require(!files.containsKey(key),"Duplicate approved native link input identity");
        host.grant.require(R8Policy.Action.READ_INPUT);
        R8Policy.Root root=host.grant.approvedRoot(R8Policy.RootAccess.READ_ONLY,file.path(),true);
        require(file.sizeBytes()<=host.grant.profile().cap("artifact_bytes"),"Approved native link input exceeds admitted extent");
        String identity=R8Policy.stableFileIdentity(file.path());
        var before=Archive.fileAttributes(file.path());
        Map<String,Object> ref=retain.pin(file,PREFIX+key);Ref actual=Ref.read(ref);
        var after=Archive.fileAttributes(file.path());
        require(actual.sha256().equals(file.sha256())&&actual.sizeBytes()==file.sizeBytes()&&
                identity.equals(R8Policy.stableFileIdentity(file.path()))&&before.size()==after.size()&&
                before.lastModifiedTime().equals(after.lastModifiedTime()),"Actual native link input changed during acquisition");
        R8Policy.verifyIdentity(root);
        refs.add(ref);files.put(key,Json.obj("actual_ref",ref,"absolute_path",file.path().toString(),
                "file_identity",identity,"root_identity",root.stableIdentity()));
    }

    static Prepared read(R8EvidenceStore store,R8Policy.Grant grant,ContentRef providerProfile,
                         ContentRef authorization,ArtifactKind kind){
        store.checkpointGuarded();store.requireGuardProviderProfile(providerProfile);store.verifyPresent(authorization);
        require(authorization.sha256().equals(grant.authorizationDigest()),"Installed native link input authorization differs");
        Map<String,Object> provider=store.readJson(providerProfile);
        ContentRef source=source(store,provider,SOURCE);ContentRef observations=source(store,provider,ACQUIRED);
        Map<String,Object> selected=Json.object(Json.object(store.readJson(source).get("native_target_installation")).get("native_link_inputs"));
        Map<String,Object> actual=store.readJson(observations);
        require("ACTUAL_NATIVE_LINK_INSTALLATION_ACQUISITIONS".equals(actual.get("kind"))&&"OBSERVED".equals(actual.get("state"))&&
                grant.target().id.equals(actual.get("target_id"))&&grant.authorizationDigest().equals(actual.get("authorization_sha256"))&&
                source.sha256().equals(actual.get("approved_sdk_sha256")),"Actual approved installation acquisition scope differs");
        Map<String,Object> sdk=Json.object(selected.get("sdk")),loader=Json.object(selected.get("loader"));
        require(Objects.equals(sdk.get("physical_root"),actual.get("sdk_root")),"Actual selected SDK root differs");
        var version=input(store,provider,observations,actual,"sdk-version",pin(sdk.get("version_file")),grant);
        List<R8NativeLinkPreparation.Stub> stubs=new ArrayList<>();
        for(Object value:Json.array(sdk.getOrDefault("stubs",List.of()))){
            Map<String,Object> stub=Json.object(value);String id=id(stub);
            stubs.add(new R8NativeLinkPreparation.Stub(id,get(stub,"install_name"),input(store,provider,observations,actual,"stub-"+id,pin(stub.get("file")),grant)));
        }
        var qualifiedSdk=new R8NativeLinkPreparation.Sdk(Path.of(get(sdk,"physical_root")),Path.of(get(sdk,"execution_root")),version,source,stubs);
        var image=input(store,provider,observations,actual,"loader",pin(loader.get("file")),grant);
        var loaderVersion=input(store,provider,observations,actual,"loader-version",pin(loader.get("version_observation")),grant);
        Map<String,Object> versionSource=store.readJson(loaderVersion.artifact());
        require("ACTUAL_NATIVE_LOADER_VERSION".equals(versionSource.get("kind"))&&"OBSERVED".equals(versionSource.get("state"))&&
                grant.target().id.equals(versionSource.get("target_id"))&&image.file().sha256().equals(versionSource.get("file_sha256"))&&
                get(loader,"native_path").equals(versionSource.get("native_path"))&&!get(versionSource,"version").isBlank(),
                "Independently approved loader version observation differs from actual loader");
        ContentRef versionObservation=put(store,grant,PREFIX+"loader-version-observation",Json.obj("kind","ACTUAL_NATIVE_LOADER_VERSION","state","OBSERVED",
                "actual_file_ref",image.artifact().wire(),"version",get(versionSource,"version"),"source_ref",loaderVersion.artifact().wire()));
        ContentRef loaderQualification=put(store,grant,PREFIX+"loader-qualification",Json.obj("kind","ADMITTED_NATIVE_LOADER","state","OBSERVED",
                "target_id",grant.target().id,"native_path",get(loader,"native_path"),"actual_file_ref",image.artifact().wire(),
                "actual_acquisition_ref",image.actualAcquisition().wire(),"version",get(versionSource,"version"),"version_observation_ref",versionObservation.wire()));
        var qualifiedLoader=new R8NativeLinkPreparation.Loader(get(loader,"native_path"),image,loaderQualification);

        ContentRef abi=source(store,provider,"native-target-abi");
        Map<String,Object> abiProfile=R8ModuleResolver.profileRef("DP09-ABI-"+grant.target().id,"1",abi);
        List<R8NativeLinkBindings.RuntimeRegistration> startup=new ArrayList<>();List<R8NativeDependencyClosure.LockedImage> dependencies=new ArrayList<>();
        Map<String,String> orderIds=new LinkedHashMap<>();
        for(var stub:stubs)require(orderIds.putIfAbsent(stub.id(),stub.id())==null,"Ambiguous installed native link identity");
        for(Object value:Json.array(selected.get("registrations"))){
            Map<String,Object> row=Json.object(value);String id=id(row),role=get(row,"role"),declared=get(row,"dependency_kind");
            require(Set.of("OBJECT","STATIC","SHARED").contains(declared)&&Set.of("CRT","RUNTIME_OBJECT","IMPORT_LIBRARY","LOCKED_LIBRARY","ARCHIVE","LOADER_IMAGE").contains(role),"Unknown approved native startup registration");
            var file=input(store,provider,observations,actual,"registration-"+id,pin(row.get("file")),grant);
            String resolutionId=PREFIX+id+"-resolution";
            require(orderIds.putIfAbsent(id,resolutionId)==null,"Duplicate installed native dependency identity");
            ContentRef meta=put(store,grant,PREFIX+id+"-metadata",Json.obj("kind","NativeDependencyMetadata","artifact_ref",file.artifact().wire(),"symbols",Json.array(row.get("symbols"))));
            String owner="installed-native-target-"+grant.target().id;
            ContentRef lock=put(store,grant,PREFIX+id+"-lock",Json.obj("kind","DependencyLock","owner_module_id",owner,"owner_module_version","1",
                    "dependency_id",resolutionId,"dependency_kind",declared,"identity",Json.obj("kind","NATIVE_ARTIFACT","release_version",get(row,"release_version")),
                    "content_ref",file.artifact().wire(),"abi_profile",abiProfile,"native_metadata_ref",meta.wire(),
                    "approved_sdk_source_ref",source.wire(),"approved_registration_id",id));
            ContentRef resolution=put(store,grant,resolutionId,Json.obj("kind","DependencyResolution","owner_module_id",owner,"owner_module_version","1",
                    "dependency_id",resolutionId,"lock_ref",lock.wire(),"approval_source_identity",source.sha256(),"authorization_ref",authorization.wire(),
                    "actual_acquisition",store.readJson(file.actualAcquisition()),"target_profile",Json.obj("id",grant.target().id),
                    "abi_profile",abiProfile,"native_metadata_ref",meta.wire()));
            startup.add(new R8NativeLinkBindings.RuntimeRegistration(role,file.artifact(),lock,resolution));
            if(row.get("loader_name") instanceof String name){
                require(declared.equals("SHARED"),"Native loader dependency must be an approved shared image");
                dependencies.add(new R8NativeDependencyClosure.LockedImage(name,file.artifact(),lock,resolution));
            }
        }
        List<Map<String,Object>> orders=Json.array(selected.get("startup_orders")).stream().map(Json::object)
                .filter(row->kind.name().equals(row.get("artifact_kind"))).toList();
        require(orders.size()==1,"Exactly one independently approved startup order required for selected artifact kind");
        Map<String,Object> order=orders.get(0);
        List<String> initial=order(order,"initial_crt",orderIds),runtime=order(order,"runtime_and_libraries",orderIds),last=order(order,"final_crt",orderIds);
        String entry=(String)order.get("entry"),name=(String)order.get("image_name");
        ContentRef approvedOrder=put(store,grant,PREFIX+"startup-order",Json.obj("kind","APPROVED_NATIVE_STARTUP_ORDER","state","ADMITTED",
                "target_id",grant.target().id,"artifact_kind",kind.name(),"authorization_sha256",grant.authorizationDigest(),"entry",entry,"image_name",name,
                "initial_crt",initial,"runtime_and_libraries",runtime,"final_crt",last,"approved_sdk_source_ref",source.wire()));
        return new Prepared(new R8NativeLinkPreparation.StartupOrder(entry,name,initial,runtime,last,approvedOrder),qualifiedSdk,qualifiedLoader,startup,dependencies);
    }

    private static List<String> order(Map<String,Object> row,String field,Map<String,String> ids){
        List<String> result=new ArrayList<>();for(Object value:Json.array(row.get(field))){
            String id=ids.get(Json.text(value));require(id!=null,"Approved startup order references absent installed native input");result.add(id);
        }return List.copyOf(result);
    }
    private static R8NativeLinkPreparation.PinnedInput input(R8EvidenceStore store,Map<String,Object> provider,ContentRef observations,
                                                            Map<String,Object> actual,String key,PinnedFile pin,R8Policy.Grant grant){
        Map<String,Object> captured=Json.object(Json.object(actual.get("files")).get(key));
        ContentRef artifact=source(store,provider,PREFIX+key);
        require(Ref.read(captured.get("actual_ref")).equals(store.guardRef(artifact))&&artifact.sha256().equals(pin.sha256())&&
                artifact.sizeBytes()==pin.sizeBytes()&&pin.path().toString().equals(captured.get("absolute_path")),"Guarded acquisition differs from exact approved file pin");
        ContentRef evidence=put(store,grant,PREFIX+key+"-acquisition",Json.obj("kind","FILE","content_ref",artifact.wire(),
                "absolute_path",pin.path().toString(),"file_identity",get(captured,"file_identity"),"root_identity",get(captured,"root_identity"),
                "proof_ref",observations.wire(),"installed_selection_key",key));
        return new R8NativeLinkPreparation.PinnedInput(pin,artifact,evidence);
    }

    static Map<String,Object> observedFile(R8EvidenceStore store,Map<String,Object> acquisition,ContentRef expected){
        if(!acquisition.containsKey("installed_selection_key"))return null;
        ContentRef proof=ContentRef.read(acquisition.get("proof_ref"));store.verifyPresent(proof);
        require(ACQUIRED.equals(proof.artifactId()),"Installed file acquisition proof differs");
        Map<String,Object> actual=store.readJson(proof);
        require("ACTUAL_NATIVE_LINK_INSTALLATION_ACQUISITIONS".equals(actual.get("kind"))&&"OBSERVED".equals(actual.get("state")),"Guarded file observation unavailable");
        Map<String,Object> captured=Json.object(Json.object(actual.get("files")).get(acquisition.get("installed_selection_key")));
        require(store.guardRef(expected).equals(Ref.read(captured.get("actual_ref")))&&expected.wire().equals(acquisition.get("content_ref"))&&
                List.of("absolute_path","file_identity","root_identity").stream().allMatch(key->Objects.equals(captured.get(key),acquisition.get(key))),
                "Guarded installation acquisition proof differs from actual retained input");
        return captured;
    }

    private static ContentRef source(R8EvidenceStore store,Map<String,Object> provider,String id){
        List<Ref> refs=Json.array(provider.get("source_evidence_refs")).stream().map(Ref::read).filter(ref->id.equals(ref.artifactId())).toList();
        require(refs.size()==1,"Actual guarded install source unavailable or ambiguous: "+id);
        Ref ref=refs.get(0);
        for(ContentRef previous:store.references())if(id.equals(previous.artifactId())){
            require(ref.equals(store.guardRef(previous)),"Guarded installation source identity differs");store.verifyPresent(previous);return previous;
        }
        return store.registerGuarded(ref,ref.mediaType().equals("application/json"),null);
    }
    private static ContentRef put(R8EvidenceStore store,R8Policy.Grant grant,String id,Object value){
        return store.putBytes(id,"application/json",Json.canonicalBytes(value,grant.profile().cap("per_file_bytes")));
    }
    private static PinnedFile pin(Object value){
        Map<String,Object> row=Json.object(value);require(row.keySet().equals(Set.of("path","sha256","size_bytes")),"Exact approved file pin required");
        return new PinnedFile(Path.of(get(row,"path")),get(row,"sha256"),R8Budget.unsigned(row.get("size_bytes")));
    }
    private static String id(Map<String,Object> value){
        String id=get(value,"id");require(id.matches("[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}"),"Invalid approved native input ID");return id;
    }
    private static String get(Map<String,Object> value,String key){return Json.text(value.get(key));}
    private static void require(boolean condition,String detail){if(!condition)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",detail);}
}
