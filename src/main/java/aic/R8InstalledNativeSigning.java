package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8GuardChannel.Ref;
import aic.R8Product.ArtifactKind;
import aic.R8Product.Target;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/** Selects the signer only from the actual independently approved SDK/tool installation. */
final class R8InstalledNativeSigning {
    private static final String SDK="host-proof-SDK_IDENTITY",PROFILE="native-signing-profile",
            BINARY="native-signing-binary",VERSION="native-signing-version",BINDING="native-signing-installation";
    private static final String SELECTION="native_signing_installation";

    private record Selected(List<ArtifactKind> kinds,Map<String,Object> profile,
                            R8HostProviders.ApprovedProgram program,R8HostProviders.PinnedFile version){}

    private R8InstalledNativeSigning(){}

    private static boolean image(ArtifactKind kind){return kind==ArtifactKind.EXE||kind==ArtifactKind.SHARED_LIBRARY;}
    private static boolean signingTarget(Target target){return Set.of(Target.T_WX,Target.T_WA,Target.T_MX,Target.T_MA).contains(target);}
    private static boolean mandatory(Target target){return target==Target.T_MA;}

    /** The ordinary request requires a separate SIGN action exactly when its target or approved selection requires it. */
    static boolean required(R8HostProviders.Installation installation,Target target,ArtifactKind kind){
        if(!image(kind)||!signingTarget(target))return false;
        Selected actual=selection(installation,target);
        return mandatory(target)||actual!=null&&actual.kinds().contains(kind);
    }

    private static Selected selection(R8HostProviders.Installation installation,Target target){
        R8HostProviders.PinnedFile sdk=installation.proofFiles().get(R8HostProviders.ProofRole.SDK_IDENTITY);
        if(sdk==null)return null;
        byte[] exact=R8GuardLauncher.readPinnedMetadata(sdk);Object parsed;
        try{parsed=Json.parse(exact);}catch(AicException nonJson){return null;}
        if(!(parsed instanceof Map<?,?>))return null;
        Object raw=Json.object(parsed).get(SELECTION);if(raw==null)return null;
        Map<String,Object> selected=Json.object(raw);
        require(selected.keySet().equals(Set.of("artifact_kinds","signer_profile","tool_version_observation")),"Malformed approved native signer installation");
        require(signingTarget(target),"Selected embedded signature installation is outside the target profile");
        Map<String,Object> profile=Json.object(selected.get("signer_profile"));R8NativeSigning.validateProfile(target,profile);
        require(installation.facts().sdkIdentity().equals(profile.get("sdk_identity")),"Signer SDK differs from approved host SDK identity");
        List<ArtifactKind> kinds=Json.array(selected.get("artifact_kinds")).stream().map(Json::text).map(ArtifactKind::from).toList();
        require(!kinds.isEmpty()&&kinds.stream().distinct().count()==kinds.size()&&kinds.stream().allMatch(R8InstalledNativeSigning::image),"Malformed signer artifact-kind selection");
        require(!mandatory(target)||kinds.containsAll(List.of(ArtifactKind.EXE,ArtifactKind.SHARED_LIBRARY)),"Apple silicon approved signing selection must cover both image kinds");
        List<R8HostProviders.ApprovedProgram> programs=installation.approvedPrograms().stream().filter(p->
                p.role()==R8HostProviders.ProgramRole.SIGN_TOOL&&p.executionPath().toString().equals(profile.get("tool_path"))
                        &&p.file().sha256().equals(profile.get("tool_sha256"))&&p.architecture()==installation.facts().nativeArchitecture()).toList();
        require(programs.size()==1,"Exactly one independently approved signer executable required");
        R8HostProviders.ApprovedProgram program=programs.get(0);
        require(program.file().path().equals(program.executionPath()),"Actual signer is not the approved native image path");
        Map<String,Object> versionPin=Json.object(selected.get("tool_version_observation"));
        require(versionPin.keySet().equals(Set.of("path","sha256","size_bytes")),"Malformed approved signer version observation pin");
        R8HostProviders.PinnedFile version=new R8HostProviders.PinnedFile(Path.of(Json.text(versionPin.get("path"))),Json.text(versionPin.get("sha256")),R8Budget.unsigned(versionPin.get("size_bytes")));
        return new Selected(kinds,profile,program,version);
    }

    private static void verifyVersion(Map<String,Object> profile,Map<String,Object> actual){
        require("ACTUAL_NATIVE_SIGNER_VERSION".equals(actual.get("kind"))&&"OBSERVED".equals(actual.get("state"))
                &&Objects.equals(profile.get("tool_path"),actual.get("tool_path"))&&Objects.equals(profile.get("tool_sha256"),actual.get("tool_sha256"))
                &&Objects.equals(profile.get("tool_version"),actual.get("version"))&&Objects.equals(profile.get("sdk_identity"),actual.get("sdk_identity")),
                "Approved signer version observation differs from the actual selected signer image and SDK");
    }

    /** Guard bootstrap retains the actual approved immutable installation, signer bytes and version occurrence. */
    static List<Map<String,Object>> publish(R8HostProviders.Bound host,R8HostProviders.ProviderEvidence retained){
        host.grant.require(R8Policy.Action.SIGN);host.grant.require(R8Policy.Action.LINK);host.grant.require(R8Policy.Action.READ_INPUT);
        var installation=host.prepared.install;Target target=host.grant.target();Selected selected=selection(installation,target);
        require(selected!=null,"Actual approved native signer installation is unavailable");
        require(target==Target.T_WX||target==Target.T_WA?host.grant.host()==R8Product.Host.WINDOWS:host.grant.host()==R8Product.Host.MACOS,
                "Native signature verifier must operate on its selected OS family");
        var program=selected.program();var sdk=installation.proofFiles().get(R8HostProviders.ProofRole.SDK_IDENTITY);
        host.grant.requireRoot(R8Policy.RootAccess.READ_ONLY,selected.version().path(),true);
        verifyVersion(selected.profile(),Json.object(Json.parse(R8GuardLauncher.readPinnedMetadata(selected.version()))));
        Map<String,Object> profile=retained.metadata(PROFILE,selected.profile());
        Map<String,Object> binary=retained.pin(program.file(),BINARY),version=retained.pin(selected.version(),VERSION);
        Map<String,Object> binding=retained.metadata(BINDING,Json.obj("kind","ACTUAL_NATIVE_SIGNER_INSTALLATION","state","ADMITTED",
                "provider_id",host.providerId(),"host_id",host.grant.host().id,"target_id",target.id,
                "authorization_sha256",host.grant.authorizationDigest(),"installation_sha256",host.prepared.installationDigest(),
                "sdk_sha256",sdk.sha256(),"artifact_kinds",selected.kinds().stream().map(k->k.wire).toList(),
                "signer_profile_ref",profile,"actual_binary_ref",binary,"actual_version_ref",version,
                "physical_path",program.file().path().toString(),"execution_path",program.executionPath().toString(),
                "sha256",program.file().sha256(),"size_bytes",Long.toString(program.file().sizeBytes()),
                "file_identity",R8Policy.stableFileIdentity(program.file().path()),"architecture",program.architecture().name()));
        return List.of(profile,binary,version,binding);
    }

    private static Ref source(Map<String,Object> provider,String id){
        List<Ref> refs=Json.array(provider.get("source_evidence_refs")).stream().map(Ref::read).filter(r->id.equals(r.artifactId())).toList();
        require(refs.size()==1,"Actual independently approved signer source unavailable: "+id);return refs.get(0);
    }

    private static boolean hasSource(Map<String,Object> provider,String id){
        return Json.array(provider.get("source_evidence_refs")).stream().map(Ref::read).anyMatch(r->id.equals(r.artifactId()));
    }

    private static ContentRef register(R8EvidenceStore store,Ref actual,boolean metadata){
        for(ContentRef previous:store.references())if(previous.artifactId().equals(actual.artifactId())){
            require(store.guardRef(previous).equals(actual),"Actual signer artifact identity differs");store.verifyPresent(previous);return previous;
        }
        return store.registerGuarded(actual,metadata,null);
    }

    private static R8HostProviders.ApprovedProgram program(Map<String,Object> binding){
        var file=new R8HostProviders.PinnedFile(Path.of(Json.text(binding.get("physical_path"))),Json.text(binding.get("sha256")),R8Budget.unsigned(binding.get("size_bytes")));
        return new R8HostProviders.ApprovedProgram(R8HostProviders.ProgramRole.SIGN_TOOL,file,Path.of(Json.text(binding.get("execution_path"))),R8HostProviders.Architecture.valueOf(Json.text(binding.get("architecture"))));
    }
    private static void requireBinding(Map<String,Object> binding,R8Policy.Grant grant,Map<String,Object> provider){
        require("ACTUAL_NATIVE_SIGNER_INSTALLATION".equals(binding.get("kind"))&&"ADMITTED".equals(binding.get("state"))
                &&grant.host().id.equals(binding.get("host_id"))&&grant.target().id.equals(binding.get("target_id"))
                &&grant.authorizationDigest().equals(binding.get("authorization_sha256"))&&Objects.equals(provider.get("provider_id"),binding.get("provider_id"))
                &&Objects.equals(provider.get("architecture"),binding.get("architecture")),"Actual signer installation binding differs from the admitted worker and target");
        require(source(provider,SDK).sha256().equals(binding.get("sdk_sha256"))&&source(provider,PROFILE).equals(Ref.read(binding.get("signer_profile_ref")))
                &&source(provider,BINARY).equals(Ref.read(binding.get("actual_binary_ref")))&&source(provider,VERSION).equals(Ref.read(binding.get("actual_version_ref"))),
                "Actual signer installation source population differs from approved provider evidence");
    }

    /** Ordinary worker consumes only the authenticated install selection and makes a distinct physical SIGN proposal. */
    static R8NativeLinkPipeline.SigningFactory prepare(R8EvidenceStore store,R8GuardWorker.Session worker,R8Policy.Grant grant,
            ContentRef target,ContentRef providerProfile,ArtifactKind kind,String prefix){
        store.checkpointGuarded();store.requireGuardProviderProfile(providerProfile);store.verifyPresent(target);
        if(!image(kind)||!signingTarget(grant.target()))return null;
        Map<String,Object> provider=store.readJson(providerProfile);
        if(!hasSource(provider,BINDING)){
            ContentRef sdk=register(store,source(provider,SDK),false);Object sdkContents;
            try{sdkContents=Json.parse(store.readVerified(sdk));}catch(AicException nonJson){sdkContents=null;}
            Object selected=sdkContents instanceof Map<?,?>?Json.object(sdkContents).get(SELECTION):null;
            boolean selectedKind=selected!=null&&Json.array(Json.object(selected).get("artifact_kinds")).contains(kind.wire);
            require(!mandatory(grant.target())&&!selectedKind&&!grant.permittedActions().contains(R8Policy.Action.SIGN),"Required approved native signing installation unavailable");return null;
        }
        ContentRef installation=register(store,source(provider,BINDING),true);Map<String,Object> binding=store.readJson(installation);
        requireBinding(binding,grant,provider);
        boolean required=Json.array(binding.get("artifact_kinds")).contains(kind.wire);
        require(!mandatory(grant.target())||required,"Required target signature is absent from actual signer artifact scope");
        if(!required)return null;
        grant.require(R8Policy.Action.SIGN);
        ContentRef profileRef=register(store,source(provider,PROFILE),true),binary=register(store,source(provider,BINARY),false),version=register(store,source(provider,VERSION),false);
        Map<String,Object> profile=store.readJson(profileRef);R8NativeSigning.validateProfile(grant.target(),profile);
        verifyVersion(profile,Json.object(Json.parse(store.readVerified(version))));
        R8HostProviders.ApprovedProgram signer=program(binding);
        require(binary.sha256().equals(signer.file().sha256())&&binary.sizeBytes()==signer.file().sizeBytes()&&profile.get("tool_sha256").equals(binary.sha256())
                &&profile.get("tool_path").equals(signer.executionPath().toString()),"Actual signer tool identity differs from independently approved installation");
        ContentRef tool=store.putJson(prefix+"-signer-tool",R8EvidenceStore.EVIDENCE_SCHEMA,"ToolIdentity",Json.obj(
                "name",profile.get("signer_kind"),"path",R8EvidenceStore.known(profile.get("tool_path")),
                "version",R8EvidenceStore.known(profile.get("tool_version")),"binary",binary.wire()));
        return (original,structure,linkRecord)->{
            store.checkpointGuarded();Map<String,Object> linked=store.readJson(linkRecord);
            require("PASS".equals(linked.get("state"))&&original.wire().equals(linked.get("output_ref"))&&structure.wire().equals(linked.get("validated_structure_ref")),"SIGN requires exact successful linked image and structure");
            Map<String,Object> invocation=store.readJson(ContentRef.read(linked.get("link_invocation_ref")));
            var stage=R8StageJournal.retainedView(store,ContentRef.read(invocation.get("stage_ref"))).operation();
            require(stage.stage()==R8Product.Stage.LINK&&stage.id().equals(invocation.get("invocation_id")),"Actual parent LINK operation unavailable for separate signer");
            String operation=prefix+"-sign-action";Path destination=worker.metadataRoot().resolve(prefix+"-signed-image");
            var admission=R8InstalledNativeLinkLaunch.signingAdmission(store,worker,grant,signer,profile,original,destination,stage.id(),operation,prefix+"-sign");
            ContentRef plan=R8NativeSigning.retainPlan(store,grant.profile(),prefix+"-sign-plan",grant.target(),kind,original,structure,profileRef,destination.getFileName().toString());
            var client=new R8NativeProcessClient(worker,store);
            ContentRef proposal=client.propose(prefix+"-sign-reservation",stage.id(),admission.launch(),admission.roots(),admission.outputs(),admission.globalCounters(),admission.effects());
            var action=new R8NativeProcessClient.Plan(operation,client.physicalActorId(),stage.attemptId(),R8EffectBroker.Operation.SIGN,plan,target,proposal,admission.separatePermission(),
                    R8NativeProcessClient.scopedRoots(store,grant,admission.roots()),admission.controls(),admission.expiry());
            return new R8NativeLinkPipeline.SignWork(plan,action,tool,destination,worker.deadline(),worker.deadline());
        };
    }

    /** Independent supervisor reacquires the exact approval and the physically pinned tool before accepting a proposal. */
    static void verifyApproved(R8GuardSupervisor guard,R8HostProviders.Bound host,Map<String,Object> plan,R8HostProviders.Launch launch){
        host.grant.require(R8Policy.Action.SIGN);
        var installation=host.prepared.install;Selected approved=selection(installation,host.grant.target());
        require(approved!=null&&approved.kinds().contains(ArtifactKind.from(Json.text(plan.get("artifact_kind")))),"Actual signer is outside approved artifact scope");
        Map<String,Object> provider=guard.readNativeAdmissionContent(guard.nativeAdmissionScope().providerProfile());
        Ref bindingRef=source(provider,BINDING),profileRef=source(provider,PROFILE),binaryRef=source(provider,BINARY),versionRef=source(provider,VERSION);
        Map<String,Object> binding=guard.readNativeAdmissionContent(bindingRef);requireBinding(binding,host.grant,provider);
        require(host.prepared.installationDigest().equals(binding.get("installation_sha256"))&&approved.kinds().stream().map(k->k.wire).toList().equals(binding.get("artifact_kinds")),"Actual signer installation differs from independent host approval");
        ContentRef profile=ContentRef.read(plan.get("signer_profile_ref"));
        require(profile.present()&&profileRef.equals(new Ref(profile.artifactId(),profile.sha256(),profile.sizeBytes(),profile.mediaType(),profile.location()))
                &&approved.profile().equals(guard.readNativeAdmissionContent(profileRef)),"Worker signer profile is not the exact actual independently approved provider occurrence");
        require(approved.program().equals(program(binding))&&approved.program().file().equals(launch.executable())&&approved.program().executionPath().equals(launch.executionPath())
                &&approved.program().architecture()==launch.processArchitecture()&&approved.program().file().sha256().equals(binaryRef.sha256())
                &&approved.program().file().sizeBytes()==binaryRef.sizeBytes()&&R8Policy.stableFileIdentity(approved.program().file().path()).equals(binding.get("file_identity")),"Actual signer binary or physical generation differs from approved installation");
        guard.verifyNativeAdmissionReference(binaryRef);guard.verifyNativeAdmissionReference(versionRef);
        require(approved.version().sha256().equals(versionRef.sha256())&&approved.version().sizeBytes()==versionRef.sizeBytes(),"Actual signer version observation differs from approved pin");
        host.grant.requireRoot(R8Policy.RootAccess.READ_ONLY,approved.version().path(),true);
        verifyVersion(approved.profile(),Json.object(Json.parse(R8GuardLauncher.readPinnedMetadata(approved.version()))));
        verifyVersion(approved.profile(),guard.readNativeAdmissionContent(versionRef));
    }

    private static void require(boolean condition,String detail){if(!condition)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",detail);}
}
