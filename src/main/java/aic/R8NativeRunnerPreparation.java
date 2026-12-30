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
    record LaunchAdmission(R8HostProviders.Launch launch,List<RootNeed> roots,List<Output> outputs,Map<String,Long> globalCounters,
                           Map<EffectKey,Usage> effects,List<String> controls,ContentRef separatePermission,Instant expiry){
        LaunchAdmission{Objects.requireNonNull(launch);Objects.requireNonNull(separatePermission);Objects.requireNonNull(expiry);roots=List.copyOf(roots);outputs=List.copyOf(outputs);globalCounters=Map.copyOf(globalCounters);effects=Map.copyOf(effects);controls=List.copyOf(controls);}
    }
    record Prepared(ContentRef admission,R8NativeProcessClient.Plan action,String stdoutSlot,String stderrSlot,R8NativeRunWitnessProducer witnesses){
        Prepared{for(Object value:List.of(admission,action,stdoutSlot,stderrSlot,witnesses))Objects.requireNonNull(value);
            require(admission.equals(action.payload())&&!stdoutSlot.equals(stderrSlot),"Actual prepared native execution bindings differ");}
    }

    /** Bind the executable actually selected for this launch to its completed link and optional SIGN. */
    static Map<String,Object> linkEvidence(R8NativeLinkPipeline.Result linked,ContentRef executable,
            R8Product.Target target,Object identity,Function<ContentRef,Map<String,Object>> read){
        require(linked.status()==R8StageJournal.Status.PASS&&executable.equals(linked.artifact())
                &&linked.linkRecord().present()&&linked.contributions().present()&&linked.originalLinkedArtifact().present(),
                "Actual completed native link for the selected executable is unavailable");
        Map<String,Object> evidence=Json.obj("link_record_ref",linked.linkRecord().wire(),
                "contribution_ref",linked.contributions().wire(),"original_image_ref",linked.originalLinkedArtifact().wire(),
                "sign_record_ref",linked.signRecord().wire(),"final_executable_ref",executable.wire());
        validateLinkEvidence(evidence,executable,target,identity,read);
        return evidence;
    }

    /** Recheck the same evidence at the protected admission boundary using independently retained bytes. */
    static void validateLinkEvidence(Map<String,Object> evidence,ContentRef executable,R8Product.Target target,
            Object identity,Function<ContentRef,Map<String,Object>> read){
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
        if(signRef.present()){
            Map<String,Object> sign=read.apply(signRef);
            require("ACTUAL_NATIVE_SIGN_RECORD".equals(sign.get("kind"))&&"PASS".equals(sign.get("state"))
                    &&identity.equals(sign.get("identity"))&&original.equals(ContentRef.read(sign.get("original_artifact_ref")))
                    &&executable.equals(ContentRef.read(sign.get("signed_artifact_ref"))),"Actual signed executable differs from the linked image");
        }else require(original.equals(executable),"Actual executable differs from the unsigned linked image");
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
                            ContentRef input,Scope scope,LaunchAdmission admitted,String prefix,R8SymbolJson.Checkpoint check){
        check.check();store.checkpointGuarded();require(operation.stage()==R8Product.Stage.EXECUTE&&journal.view(operation).status()==R8StageJournal.Status.READY,"Actual ready native EXECUTE operation required");
        R8Policy.Action permission=grant.operation()==R8Product.Operation.VERIFY?R8Policy.Action.VERIFY:R8Policy.Action.EXECUTE;grant.require(permission);grant.require(R8Policy.Action.WRITE_STAGING);
        store.requireGuardedAdmission(scope.guard(),scope.authorization(),scope.resourceProfile());store.requireGuardProviderProfile(scope.providerProfile());
        require(scope.authorization().sha256().equals(grant.authorizationDigest())&&scope.resourceProfile().sha256().equals(scope.resourceIdentity().get("sha256"))&&grant.target()!=null&&grant.target().id.equals(scope.targetProfile().get("id"))&&grant.host().id.equals(scope.hostProfile().get("id")),"Actual native run grant and profile identities differ");
        R8RequestScope.validateProfile(store,scope.targetProfile(),R8RequestScope.ProfileKind.TARGET,scope.target(),grant);
        for(ContentRef ref:List.of(artifact,executable,input,scope.abiWitnessPlan(),scope.inputBinding()))store.verifyPresent(ref);for(ContentRef dependency:dependencies)store.verifyPresent(dependency);
        Map<String,Object> provider=store.readJson(scope.providerProfile());require("AIC.GuardProviderProfile/1".equals(provider.get("schema"))&&grant.host().id.equals(provider.get("host_id")),"Actual guarded native runner host identity differs");
        R8HostProviders.Launch launch=admitted.launch();require(launch.kind()==R8HostProviders.LaunchKind.NATIVE_ARTIFACT&&launch.domain()==R8ExecutionGuard.Domain.NATIVE&&launch.runId().equals(store.identity().runId())&&launch.operationId().equals(operation.id())&&launch.processArchitecture().name().equals(provider.get("architecture")),"Exact native executable launch or target architecture differs");
        require(executable.sha256().equals(launch.executable().sha256())&&executable.sizeBytes()==launch.executable().sizeBytes()&&launch.executable().path().equals(launch.executionPath()),"Actual native executable occurrence differs from exact program pin");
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
        ContentRef workdir=evidence(store,grant.profile(),prefix+"-root",Json.obj("kind","ACTUAL_NATIVE_WORKDIR_ROOT","run_id",store.identity().runId(),"authorization_sha256",grant.authorizationDigest(),"approved_root",launch.approvedRoot().toString(),"approved_root_identity",R8Policy.stableFileIdentity(launch.approvedRoot()),"grant_root_identity",approved.stableIdentity(),"working_directory",launch.workingDirectory().toString(),"working_directory_identity",R8Policy.stableFileIdentity(launch.workingDirectory())),check);
        ContentRef env=evidence(store,grant.profile(),prefix+"-environment",Json.obj("kind","ACTUAL_NATIVE_AUTHORIZED_ENVIRONMENT","run_id",store.identity().runId(),"authorization_sha256",grant.authorizationDigest(),"value_sha256",environment),check);
        Map<String,Object> linkedEvidence=linkEvidence(linked,executable,grant.target(),store.identity().wire(),store::readJson);
        ContentRef runner=evidence(store,grant.profile(),prefix+"-runner",Json.obj("kind","ACTUAL_SCOPED_NATIVE_RUNNER","state","ADMITTED_PLAN","execution_kind","LOCAL_NATIVE","target_profile",scope.targetProfile(),"host_profile",scope.hostProfile(),"actual_provider_profile_ref",scope.providerProfile().wire(),"actual_executable_ref",executable.wire(),"native_link_evidence",linkedEvidence,"input_binding_ref",scope.inputBinding().wire(),"abi_witness_plan_ref",scope.abiWitnessPlan().wire(),"program_path",launch.executionPath().toString()),check);
        ContentRef admission=R8NativeRunObservation.retainAdmission(store,prefix+"-admission",new R8NativeRunObservation.Admission(kind,grant.target(),scope.targetProfile(),scope.hostProfile(),runner,artifact,executable,consumer,dependencies,input,argv,env,workdir,scope.authorization(),scope.resourceIdentity(),scope.guard()));
        Set<String> effects=admitted.effects().keySet().stream().map(EffectKey::effectId).collect(java.util.stream.Collectors.toUnmodifiableSet());require(launch.effects().equals(effects),"Exact declared native service effect population differs from launch");
        List<ContentRef> rootRefs=new ArrayList<>();Set<R8GuardChannel.Ref> seen=new HashSet<>();for(RootNeed need:admitted.roots()){
            grant.requireRoot(need.access(),need.path(),need.existing());if(seen.add(need.scope())){ContentRef ref=store.references().stream().filter(ContentRef::present).filter(r->r.artifactId().equals(need.scope().artifactId())&&store.guardRef(r).equals(need.scope())).findFirst().orElseThrow(()->invalid("Actual native root scope is not registered"));store.verifyPresent(ref);rootRefs.add(ref);}
        }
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
