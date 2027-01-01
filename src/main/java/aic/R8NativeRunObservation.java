package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8Product.ArtifactKind;
import aic.R8Product.Host;
import aic.R8Product.Target;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/** D15 actual native consumer admission and terminal evidence, without inferring OS exit causes from exit numbers. */
final class R8NativeRunObservation {
    private static final String SCHEMA=R8NativeLinkCommand.SCHEMA;
    record Admission(ArtifactKind kind,Target target,Map<String,Object> targetProfile,Map<String,Object> hostProfile,
                     ContentRef runner,ContentRef artifact,ContentRef executable,ContentRef consumer,List<ContentRef> approvedDependencies,
                     ContentRef input,List<String> argv,ContentRef environment,ContentRef root,ContentRef authorization,
                     Map<String,Object> resources,ContentRef guard){
        Admission{targetProfile=Map.copyOf(targetProfile);hostProfile=Map.copyOf(hostProfile);resources=Map.copyOf(resources);approvedDependencies=List.copyOf(approvedDependencies);argv=List.copyOf(argv);for(ContentRef ref:List.of(runner,artifact,executable,consumer,input,environment,root,authorization,guard))Objects.requireNonNull(ref);}
    }
    record Witness(ContentRef os,ContentRef cpu,ContentRef loadedObservation,ContentRef abi,ContentRef typedResult,ContentRef runtimeExit){
        Witness{for(ContentRef ref:List.of(os,cpu,loadedObservation,abi,typedResult,runtimeExit))Objects.requireNonNull(ref);}
    }
    record Result(ContentRef observation,String exitKind,boolean actualNativeEvidenceComplete){ }
    private R8NativeRunObservation(){ }
    private static AicException invalid(String reason){return new AicException("E_ENFORCEMENT_UNAVAILABLE",reason);}
    private static void require(boolean condition,String detail){if(!condition)throw invalid(detail);}
    private static void same(Object expected,Object actual,String detail){require(Objects.equals(expected,actual),detail);}
    private static String kind(ArtifactKind kind){return switch(kind){case EXE->"EXE";case OBJECT->"OBJECT_CONSUMER";case STATIC_LIBRARY->"STATIC_LIBRARY_CONSUMER";case SHARED_LIBRARY->"SHARED_LIBRARY_CONSUMER";};}
    private static Host host(Target target){return switch(target){case T_LX,T_LA,T_LR->Host.LINUX;case T_WX,T_WA->Host.WINDOWS;case T_MX,T_MA->Host.MACOS;};}
    static ContentRef retainAdmission(R8EvidenceStore store,String id,Admission admitted){
        for(ContentRef ref:List.of(admitted.runner(),admitted.artifact(),admitted.executable(),admitted.input(),admitted.root(),admitted.authorization(),admitted.guard()))store.verifyPresent(ref);
        for(ContentRef ref:admitted.approvedDependencies())store.verifyPresent(ref);
        require(new LinkedHashSet<>(admitted.approvedDependencies()).size()==admitted.approvedDependencies().size(),"Repeated admitted native dependency identity");
        if(admitted.environment().present())store.verifyPresent(admitted.environment());
        same(admitted.target().id,admitted.targetProfile().get("id"),"Exact native target profile differs");same(host(admitted.target()).id,admitted.hostProfile().get("id"),"Native run host does not equal target family");
        Map<String,Object> runner=store.readJson(admitted.runner());same(admitted.targetProfile(),runner.get("target_profile"),"Actual native runner target differs");same(R8NativeLinkCommand.artifactProfile(admitted.target(),admitted.kind()),runner.get("target_artifact_profile"),"Actual native runner artifact profile differs");same(admitted.hostProfile(),runner.get("host_profile"),"Actual native runner host differs");
        require(List.of("LOCAL_NATIVE","REMOTE_AUTHORIZED_NATIVE").contains(runner.get("execution_kind")),"Actual native runner is not qualified for the native target route");
        if(admitted.kind()==ArtifactKind.EXE){same(admitted.artifact(),admitted.executable(),"Direct executable admission substitutes a different artifact");require(!admitted.consumer().present(),"Direct executable requires no synthetic consumer");}
        else{
            store.verifyPresent(admitted.consumer());Map<String,Object> actual=store.readJson(admitted.consumer());same(admitted.artifact().wire(),actual.get("original_artifact_ref"),"Independent consumer has a different original input artifact");same(admitted.executable().wire(),actual.get("executable_ref"),"Independent consumer has a different actual executable");same(kind(admitted.kind()),actual.get("artifact_kind"),"Independent consumer artifact route differs");require(!admitted.artifact().equals(admitted.executable()),"Independent consumer cannot be the original object or library bytes");
        }
        require(!admitted.argv().isEmpty()&&admitted.argv().get(0)!=null&&!admitted.argv().get(0).isBlank(),"Native consumer requires an exact admitted command");
        Map<String,Object> wire=Json.obj("schema","AIC.NativeAdmission/2","identity",store.identity().wire(),"target_profile",admitted.targetProfile(),"host_profile",admitted.hostProfile(),"runner_ref",admitted.runner().wire(),"artifact_kind",kind(admitted.kind()),"artifact_ref",admitted.artifact().wire(),"executable_or_loader_ref",admitted.executable().wire(),"dependency_refs",admitted.approvedDependencies().stream().map(ContentRef::wire).toList(),"consumer_ref",admitted.consumer().wire(),"input_ref",admitted.input().wire(),"argv",admitted.argv(),"authorized_env_ref",admitted.environment().wire(),"workdir_root_ref",admitted.root().wire(),"authorization_ref",admitted.authorization().wire(),"resource_profile",admitted.resources(),"guard_proof_ref",admitted.guard().wire(),"admission_time",R8EvidenceStore.known(Instant.now().toString()));
        return store.putJson(id,SCHEMA,"RunAdmission",wire);
    }
    private static boolean verifyObservation(R8EvidenceStore store,ContentRef ref,ContentRef admission,ContentRef terminal,String expectedKind){
        if(!ref.present())return false;Map<String,Object> observation=store.readJson(ref);
        same(expectedKind,observation.get("kind"),"Actual native observation kind differs");same(admission.wire(),observation.get("admission_ref"),"Actual native observation admission differs");same(terminal.wire(),observation.get("actual_terminal_ref"),"Actual native observation terminal process differs");return Boolean.TRUE.equals(observation.get("complete"));
    }
    private static Map<String,Object> time(Object observed){return observed instanceof String value?R8EvidenceStore.known(Instant.parse(value).toString()):R8EvidenceStore.unknown("Actual observation time unavailable");}
    static Result retain(R8EvidenceStore store,String id,ContentRef admission,R8NativeProcessClient.Result actual,Witness witness,
                         String stdoutSlot,String stderrSlot,List<Map<String,Object>> diagnostics){
        Map<String,Object> admitted=store.readJson(admission);R8Schema.ofAsset(SCHEMA).validate("RunAdmission",admitted);same(store.identity().wire(),admitted.get("identity"),"Actual native admission run differs");
        Map<String,Object> action=store.readJson(actual.action()),terminal=store.readJson(actual.terminal());same(store.guardRef(admission).wire(),action.get("typed_payload_ref"),"Native process was not admitted for this exact native run");
        boolean processObserved="AIC.NativeProcessTerminal/1".equals(terminal.get("schema")),guardComplete=processObserved&&"COMPLETE".equals(terminal.get("guard_status"))&&actual.effect()==R8GuardChannel.Effect.COMPLETED;
        if(processObserved){same(admitted.get("argv"),terminal.get("actual_argv"),"Actual native consumer arguments differ");same(ContentRef.read(admitted.get("executable_or_loader_ref")).sha256(),terminal.get("actual_program_sha256"),"Actual native consumer executable differs");}
        ContentRef notCreated=ContentRef.notCreated("Actual native output evidence unavailable");ContentRef stdout=actual.outputs().getOrDefault(stdoutSlot,notCreated),stderr=actual.outputs().getOrDefault(stderrSlot,notCreated);
        if(stdout.present())store.verifyPresent(stdout);if(stderr.present())store.verifyPresent(stderr);
        boolean os=verifyObservation(store,witness.os(),admission,actual.terminal(),"ActualNativeOS"),cpu=verifyObservation(store,witness.cpu(),admission,actual.terminal(),"ActualNativeCPU"),abi=verifyObservation(store,witness.abi(),admission,actual.terminal(),"ActualNativeABI"),loaded=verifyObservation(store,witness.loadedObservation(),admission,actual.terminal(),"ActualNativeLoader");
        List<ContentRef> loadedRefs=new ArrayList<>();
        if(loaded){Map<String,Object> discovered=store.readJson(witness.loadedObservation());List<Object> approved=Json.array(admitted.get("dependency_refs"));for(Object value:Json.array(discovered.get("actual_loaded_dependency_refs"))){ContentRef ref=ContentRef.read(value);store.verifyPresent(ref);require(approved.contains(ref.wire())&&!loadedRefs.contains(ref),"Actual native loaded dependency is outside the authorized lock or repeated");loadedRefs.add(ref);}}
        boolean runtimeExit=verifyObservation(store,witness.runtimeExit(),admission,actual.terminal(),"ActualNativeRuntimeExit");
        if(witness.typedResult().present())store.verifyPresent(witness.typedResult());
        Map<String,Object> exit=exit(store,admission,terminal,actual.terminal(),actual.effect(),witness,runtimeExit,guardComplete);
        Map<String,Object> runner=store.readJson(ContentRef.read(admitted.get("runner_ref")));Object origin=runner.get("execution_kind");String mode=processObserved&&Boolean.TRUE.equals(terminal.get("started"))&&origin instanceof String text&&List.of("LOCAL_NATIVE","REMOTE_AUTHORIZED_NATIVE","VM","TRANSLATED","EMULATED","STATIC_INSPECTION").contains(text)?text:"STATIC_INSPECTION";
        Map<String,Object> vendor=cpu?R8EvidenceStore.known(Json.text(store.readJson(witness.cpu()).get("cpu_vendor"))):R8EvidenceStore.unknown("Actual CPU vendor unavailable");
        Map<String,Object> record=Json.obj("schema","AIC.NativeObservation/2","identity",store.identity().wire(),"target_profile",admitted.get("target_profile"),"actual_os_ref",witness.os().wire(),"actual_cpu_ref",witness.cpu().wire(),"cpu_vendor",vendor,"execution_kind",mode,"admission_ref",admission.wire(),"artifact_ref",admitted.get("artifact_ref"),"actual_loaded_dependency_refs",loadedRefs.stream().map(ContentRef::wire).toList(),"consumer_ref",admitted.get("consumer_ref"),"runner_ref",admitted.get("runner_ref"),"input_ref",admitted.get("input_ref"),"stdout_ref",stdout.wire(),"stderr_ref",stderr.wire(),"effect_trace_ref",actual.terminal().wire(),"resource_ledger_ref",actual.terminal().wire(),"abi_witness_ref",witness.abi().wire(),"start",time(terminal.get("started_observed_at")),"observed_end",time(terminal.get("observed_end_at")),"exit",exit,"diagnostics",diagnostics);
        ContentRef ref=store.putJson(id,SCHEMA,"NativeObservation",record);
        String exitKind=Json.text(exit.get("kind"));boolean typedNormal=!exitKind.equals("NORMAL_EXIT")||runtimeExit&&witness.typedResult().present();return new Result(ref,exitKind,guardComplete&&os&&cpu&&loaded&&abi&&typedNormal&&stdout.present()&&stderr.present()&&!List.of("UNKNOWN","BLOCKED","LIMIT","TIMEOUT").contains(exitKind));
    }
    private static Map<String,Object> exit(R8EvidenceStore store,ContentRef admission,Map<String,Object> terminal,ContentRef terminalRef,R8GuardChannel.Effect effect,Witness witness,boolean runtimeExit,boolean complete){
        String guard=Objects.toString(terminal.get("guard_status"),"");
        if(effect==R8GuardChannel.Effect.PROVED_UNSTARTED||guard.equals("BLOCKED"))return abnormal("BLOCKED","Actual native payload did not start",terminalRef);
        if(guard.equals("LIMIT_EXCEEDED"))return abnormal("LIMIT","Actual resource limit exceeded",terminalRef);
        if(guard.equals("TIMEOUT"))return abnormal("TIMEOUT","Actual elapsed deadline exceeded",terminalRef);
        if(!complete)return abnormal("UNKNOWN","Actual terminal effect or guard evidence incomplete",terminalRef);
        Object evidence=terminal.get("actual_evidence");Map<String,Object> source=evidence instanceof Map<?,?>?Json.object(evidence):Map.of();Object raw=source.get("terminal_exit");Map<String,Object> os=raw instanceof Map<?,?>?Json.object(raw):Map.of();
        if(runtimeExit){Map<String,Object> report=store.readJson(witness.runtimeExit());String type=Json.text(report.get("exit_kind"));
            if(type.equals("TRAP"))return Json.obj("kind","TRAP","trap_code",Json.text(report.get("trap_code")),"source_node",report.get("source_node") instanceof String node?R8EvidenceStore.known(node):R8EvidenceStore.unknown("Actual trap source node unavailable"),"evidence_ref",witness.runtimeExit().wire());
            if(type.equals("EXCEPTION"))return Json.obj("kind","EXCEPTION","native_code",R8EvidenceStore.known(Json.text(report.get("native_code"))),"evidence_ref",witness.runtimeExit().wire());
            if(type.equals("NORMAL_EXIT")&&witness.typedResult().present()){
                same(witness.typedResult().wire(),report.get("typed_result_ref"),"Actual native typed terminal result differs from runtime witness");
                boolean actualNormal="NORMAL_EXIT".equals(os.get("kind"));Object actualCode=os.get("native_status");
                if(!actualNormal&&!Set.of("NORMAL_EXIT","SIGNAL","EXCEPTION").contains(Objects.toString(os.get("kind"),""))
                        &&"NORMAL_EXIT".equals(report.get("os_exit_kind"))&&report.get("os_exit_evidence_ref")!=null){
                    ContentRef proof=ContentRef.read(report.get("os_exit_evidence_ref"));
                    if(proof.present()&&!proof.equals(terminalRef)){
                        Map<String,Object> observed=store.readJson(proof);
                        actualNormal="NATIVE_OS_TERMINATION".equals(observed.get("kind"))&&"NORMAL_EXIT".equals(observed.get("exit_kind"))
                                &&Boolean.TRUE.equals(observed.get("complete"))&&Boolean.TRUE.equals(observed.get("independent_os_observation"));
                        actualCode=observed.get("native_status");
                    }
                }
                if(actualNormal&&Boolean.TRUE.equals(report.get("normal_return_proved"))&&Objects.equals(report.get("native_code"),actualCode))return Json.obj("kind","NORMAL_EXIT","native_code",Json.text(report.get("native_code")),"typed_result_ref",witness.typedResult().wire());
            }
        }
        if("SIGNAL".equals(os.get("kind")))return Json.obj("kind","SIGNAL","signal",R8EvidenceStore.known(Json.text(os.get("native_status"))),"evidence_ref",terminalRef.wire());
        return abnormal("UNKNOWN","OS native exit category or typed return witness not fully established",terminalRef);
    }
    private static Map<String,Object> abnormal(String kind,String reason,ContentRef evidence){return Json.obj("kind",kind,"reason",reason,"evidence_ref",evidence.wire());}
}
