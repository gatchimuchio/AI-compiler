package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8NativeLinkCommand.Export;
import aic.R8NativeLinkCommand.Input;
import aic.R8NativeLinkCommand.Startup;
import aic.R8NativeLinkCommand.Tool;
import aic.R8Product.ArtifactKind;
import aic.R8Product.Target;
import aic.R8SymbolJson.Checkpoint;

import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.security.MessageDigest;
import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Actual, guarded D15 native linker pre-start inputs. Qualification observations are consumed, never synthesized by launching a tool here. */
final class R8NativeLinkPreparation {
    private static final String MEDIA="application/octet-stream";
    private static final LinkOption NOFOLLOW=LinkOption.NOFOLLOW_LINKS;
    private R8NativeLinkPreparation(){}

    /** Previously observed, settled effect and bounded actual output slots of a tool qualification probe. */
    record Probe(R8NativeProcessClient.Result actual,String stdoutSlot,String stderrSlot){
        Probe{Objects.requireNonNull(actual);identity(stdoutSlot);identity(stderrSlot);require(!stdoutSlot.equals(stderrSlot),"Native qualification output slots must be distinct");}
    }
    /** Value-only native input witness read from the actual scope's retained provider profile. */
    record HostInputs(R8Policy.Grant grant,ContentRef proof,String providerId,String installationDigest,Map<String,Object> approvalRecord,
                      String actualOsBuild,R8HostProviders.Architecture nativeArchitecture,Path workingRoot,Path linuxIsolationRoot,
                      Map<R8HostProviders.ApprovedProgram,FileObservation> programs,Map<R8HostProviders.ApprovedProgram,R8GuardChannel.Ref> binaries,R8HostProviders.PinnedFile sdkPin,FileObservation sdkObservation){
        HostInputs{Objects.requireNonNull(grant);Objects.requireNonNull(proof);identity(providerId);identity(installationDigest);approvalRecord=Map.copyOf(approvalRecord);identity(actualOsBuild);Objects.requireNonNull(nativeArchitecture);exactPath(workingRoot);if(linuxIsolationRoot!=null)exactPath(linuxIsolationRoot);programs=Map.copyOf(programs);binaries=Map.copyOf(binaries);require(programs.keySet().equals(binaries.keySet()),"Exact native linker binary witness population differs");Objects.requireNonNull(sdkPin);Objects.requireNonNull(sdkObservation);}
    }
    record ToolWitness(HostInputs host,R8HostProviders.ApprovedProgram program,ContentRef executableBytes,Probe versionProbe,Probe optionProbe){
        ToolWitness{Objects.requireNonNull(host);Objects.requireNonNull(program);Objects.requireNonNull(executableBytes);Objects.requireNonNull(versionProbe);Objects.requireNonNull(optionProbe);}
    }
    /** Exact acquired physical file and immutable source bytes from the actual approved acquisition. */
    record PinnedInput(R8HostProviders.PinnedFile file,ContentRef artifact,ContentRef actualAcquisition){
        PinnedInput{Objects.requireNonNull(file);Objects.requireNonNull(artifact);Objects.requireNonNull(actualAcquisition);}
    }
    record Stub(String id,String installName,PinnedInput file){Stub{identity(id);identity(installName);Objects.requireNonNull(file);}}
    record Sdk(Path physicalRoot,Path executionRoot,PinnedInput versionFile,ContentRef actualQualification,List<Stub> stubs){
        Sdk{exactPath(physicalRoot);exactPath(executionRoot);Objects.requireNonNull(versionFile);Objects.requireNonNull(actualQualification);stubs=List.copyOf(stubs);}
    }
    record Loader(String nativePath,PinnedInput file,ContentRef actualQualification){Loader{identity(nativePath);Objects.requireNonNull(file);Objects.requireNonNull(actualQualification);}}
    record StartupOrder(String entry,String imageName,List<String> initialCrt,List<String> runtimeAndLibraries,List<String> finalCrt,
                        ContentRef approvedOrder){
        StartupOrder{if(entry!=null)identity(entry);if(imageName!=null)identity(imageName);initialCrt=List.copyOf(initialCrt);runtimeAndLibraries=List.copyOf(runtimeAndLibraries);finalCrt=List.copyOf(finalCrt);Objects.requireNonNull(approvedOrder);}
    }
    record Prepared(Tool tool,Startup startup,List<Input> orderedInputs,ContentRef actualDependencyOrder,ContentRef preflight){
        Prepared{orderedInputs=List.copyOf(orderedInputs);}
    }
    private record FileObservation(Path path,String fileIdentity,String rootIdentity,long size,String sha256){
        Map<String,Object> wire(){return Json.obj("physical_path",path.toString(),"file_identity",fileIdentity,"root_identity",rootIdentity,"size_bytes",Long.toString(size),"sha256",sha256);}
    }
    private record QualifiedSdk(ContentRef identity,Path root,Map<String,Input> stubs,String libSystemId){}
    private record QualifiedLoader(ContentRef identity){}
    private record ActualExternal(R8NativeLinkBindings.LockedArtifact lock,FileObservation original,Input staged){}

    static HostInputs hostInputs(R8EvidenceStore store,R8Policy.Grant grant,ContentRef actualProviderProfile){
        store.checkpointGuarded();store.requireGuardProviderProfile(actualProviderProfile);Map<String,Object> provider=store.readJson(actualProviderProfile);
        require("AIC.GuardProviderProfile/1".equals(provider.get("schema"))&&grant.host().id.equals(provider.get("host_id")),"Actual guarded provider profile differs from native link host");
        R8GuardChannel.Ref reference=null;for(Object value:Json.array(provider.get("source_evidence_refs"))){R8GuardChannel.Ref candidate=R8GuardChannel.Ref.read(value);if(candidate.artifactId().equals("native-link-host-inputs")){require(reference==null,"Repeated native host input evidence");reference=candidate;}}
        fact(reference!=null,"Actual provider's approved native linker/SDK input snapshot unavailable");
        ContentRef proof=null;for(ContentRef existing:store.references())if(existing.present()&&existing.artifactId().equals(reference.artifactId())){require(reference.equals(store.guardRef(existing)),"Native host input reference differs from actual registered content");proof=existing;break;}
        if(proof==null)proof=store.registerGuarded(reference,true,null);
        Map<String,Object> raw=store.readJson(proof);fact("ACTUAL_NATIVE_LINK_HOST_INPUTS".equals(raw.get("kind"))&&"ADMITTED".equals(raw.get("state"))&&Objects.equals(provider.get("provider_id"),raw.get("provider_id"))&&grant.host().id.equals(raw.get("host_id"))&&grant.target().id.equals(raw.get("target_id"))&&grant.authorizationDigest().equals(raw.get("authorization_sha256"))&&Objects.equals(provider.get("actual_os_build"),raw.get("actual_os_build"))&&Objects.equals(provider.get("architecture"),raw.get("native_architecture")),"Actual native host input witness scope differs");
        var architecture=R8HostProviders.Architecture.valueOf(Json.text(raw.get("native_architecture")));Map<R8HostProviders.ApprovedProgram,FileObservation> programs=new LinkedHashMap<>();Map<R8HostProviders.ApprovedProgram,R8GuardChannel.Ref> binaries=new LinkedHashMap<>();
        for(Object value:Json.array(raw.get("programs"))){Map<String,Object> row=Json.object(value);R8HostProviders.PinnedFile pin=pin(row);var program=new R8HostProviders.ApprovedProgram(R8HostProviders.ProgramRole.valueOf(Json.text(row.get("role"))),pin,Path.of(Json.text(row.get("execution_path"))),R8HostProviders.Architecture.valueOf(Json.text(row.get("architecture"))));require(program.role()==R8HostProviders.ProgramRole.LINK_TOOL&&program.architecture()==architecture&&programs.putIfAbsent(program,observation(pin,row))==null,"Actual approved native program population differs");R8GuardChannel.Ref binary=R8GuardChannel.Ref.read(row.get("actual_binary_ref"));require(pin.sha256().equals(binary.sha256())&&pin.sizeBytes()==binary.sizeBytes()&&Json.array(provider.get("source_evidence_refs")).stream().map(R8GuardChannel.Ref::read).anyMatch(binary::equals),"Native linker binary is not the exact retained actual provider input");binaries.put(program,binary);}
        Map<String,Object> sdk=Json.object(raw.get("sdk_pin"));var sdkFile=pin(sdk);
        return new HostInputs(grant,proof,Json.text(raw.get("provider_id")),Json.text(raw.get("installation_sha256")),Json.object(raw.get("approval_record")),Json.text(raw.get("actual_os_build")),architecture,Path.of(Json.text(raw.get("working_root"))),raw.get("linux_isolation_root")==null?null:Path.of(Json.text(raw.get("linux_isolation_root"))),programs,binaries,sdkFile,observation(sdkFile,sdk));
    }
    static ContentRef linkerExecutable(R8EvidenceStore store,HostInputs host,R8HostProviders.ApprovedProgram selected){
        R8GuardChannel.Ref binary=host.binaries().get(selected);fact(binary!=null,"Actual retained approved linker executable unavailable");
        for(ContentRef prior:store.references())if(prior.present()&&prior.artifactId().equals(binary.artifactId())){require(binary.equals(store.guardRef(prior)),"Actual registered linker binary differs");store.verifyPresent(prior);return prior;}
        return store.registerGuarded(binary,false,null);
    }
    private static R8HostProviders.PinnedFile pin(Map<String,Object> value){return new R8HostProviders.PinnedFile(Path.of(Json.text(value.get("physical_path"))),Json.text(value.get("sha256")),R8Budget.unsigned(value.get("size_bytes")));}
    private static FileObservation observation(R8HostProviders.PinnedFile pin,Map<String,Object> value){return new FileObservation(pin.path(),Json.text(value.get("file_identity")),null,pin.sizeBytes(),pin.sha256());}

    static Prepared prepare(R8EvidenceStore store,Target target,ArtifactKind kind,R8NativeLinkStaging.Result staging,
                            R8NativeLinkBindings.Bound dependencies,ToolWitness witness,StartupOrder order,List<Export> selectedExports,Sdk sdk,Loader loader,
                            R8Budget.Profile budget,String prefix,Checkpoint check){
        check.check();store.checkpointGuarded();identity(prefix);require(kind==ArtifactKind.EXE||kind==ArtifactKind.SHARED_LIBRARY,"Native linker preparation requires EXE or shared library");
        List<Export> exports=kind==ArtifactKind.SHARED_LIBRARY?List.copyOf(selectedExports):List.of();
        R8Policy.Grant grant=witness.host().grant();require(grant.target()==target&&grant.profile()==budget,"Actual host grant target/resource profile differs from native linker preparation");store.verifyPresent(witness.host().proof());
        grant.require(R8Policy.Action.LINK);grant.require(R8Policy.Action.WRITE_STAGING);
        for(ContentRef ref:List.of(staging.selection(),staging.groupSelection(),staging.ordersAndSymbols(),staging.sections(),staging.relocations(),dependencies.evidence()))store.verifyPresent(ref);
        Tool tool=tool(store,target,witness,budget,prefix,check);
        QualifiedSdk sdkIdentity=sdk(store,target,witness.host(),sdk,budget,prefix,check);
        QualifiedLoader loaderIdentity=loader(store,target,witness.host(),loader,budget,prefix,check);

        Map<String,Input> generated=new LinkedHashMap<>();int ordinal=0;
        for(R8NativeLinkStaging.Staged object:staging.objects()){
            check.check();for(ContentRef ref:List.of(object.original(),object.object(),object.observation(),object.provenance()))store.verifyPresent(ref);
            require(object.plan().target()==target,"Actual staged native object target differs");
            Input input=retainedInput(store,grant,object.objectId(),"OBJECT",object.object(),prefix+"-input-"+ordinal++,budget,check);
            require(generated.putIfAbsent(input.id(),input)==null,"Duplicate staged native object identity");
        }
        Map<String,ActualExternal> external=new LinkedHashMap<>();
        for(R8NativeLinkBindings.LockedArtifact artifact:dependencies.nativeArtifacts()){
            check.check();for(ContentRef ref:List.of(artifact.artifact(),artifact.dependencyLock(),artifact.resolution()))store.verifyPresent(ref);
            Map<String,Object> resolution=store.readJson(artifact.resolution()),lock=store.readJson(artifact.dependencyLock());
            Map<String,Object> acquisition=R8NativeLinkBindings.verifyResolution(artifact.artifact(),artifact.dependencyLock(),lock,resolution,target,store.identity().wire(),store::readJson);
            Path original=Path.of(Json.text(acquisition.get("absolute_path")));exactPath(original);
            FileObservation observed=observeOriginal(store,grant,original,artifact.artifact(),acquisition,budget,check);
            require(observed.fileIdentity().equals(acquisition.get("file_identity"))&&observed.rootIdentity().equals(acquisition.get("root_identity")),"Current linker dependency file/root differs from actual D10 acquisition");
            require(artifact.artifact().wire().equals(acquisition.get("content_ref")),"Dependency actual acquired content differs");
            Input input=artifact.role().equals("LOADER_IMAGE")?null:retainedInput(store,grant,artifact.id(),artifact.role(),artifact.artifact(),prefix+"-input-"+ordinal++,budget,check);
            require(external.putIfAbsent(artifact.id(),new ActualExternal(artifact,observed,input))==null,"Duplicate actual locked dependency input identity");
        }
        verifyProductDerivedImportLibraries(store,target,external,budget,check);
        Map<String,Input> available=new LinkedHashMap<>();external.values().forEach(actual->{if(actual.staged()!=null)available.put(actual.staged().id(),actual.staged());});
        for(Input stub:sdkIdentity.stubs().values())require(available.putIfAbsent(stub.id(),stub)==null,"SDK stub identity collides with acquired dependency");
        Map<String,Object> binding=store.readJson(dependencies.evidence());
        Map<String,Object> declarations=store.readJson(ContentRef.read(binding.get("native_declaration_plan_ref")));
        List<String> declaredInputs=declaredNativeInputs(declarations,binding,order);
        List<Input> ordered=startupOrder(store,witness.host(),kind,target,order,staging,external,available,generated,declaredInputs,sdkIdentity.libSystemId(),check);
        Input exportFile=null;
        if(kind==ArtifactKind.SHARED_LIBRARY){
            identity(order.imageName());
            byte[] bytes=R8NativeLinkCommand.exportBytes(store,target,order.imageName(),exports);store.requirePayloadCapacity(prefix+"-export-map",MEDIA,bytes.length);
            ContentRef actual=store.putBytes(prefix+"-export-map",MEDIA,bytes);exportFile=retainedInput(store,grant,prefix+"-EXPORT_MAP","EXPORT_MAP",actual,prefix+"-export-map-path",budget,check);
        }else require(order.imageName()==null,"Executable startup has unexpected shared image identity");
        ContentRef dependencyOrder=evidence(store,budget,prefix+"-dependency-order",Json.obj("kind","ACTUAL_NATIVE_LINK_DEPENDENCY_ORDER","target",target.id,"artifact_kind",kind.name(),
                "actual_staged_selection_ref",staging.groupSelection().wire(),"actual_d10_binding_ref",dependencies.evidence().wire(),"actual_declared_native_input_order",declaredInputs,"actual_ordered_input_refs",ordered.stream().map(Input::wire).toList(),
                "actual_acquired_originals",external.values().stream().map(a->Json.obj("id",a.lock().id(),"role",a.lock().role(),"lock_ref",a.lock().dependencyLock().wire(),"resolution_ref",a.lock().resolution().wire(),"original_readback",a.original().wire())).toList(),
                "approved_startup_order_ref",order.approvedOrder().wire()),check);
        ContentRef startup=evidence(store,budget,prefix+"-startup-exports",Json.obj("kind","ACTUAL_NATIVE_STARTUP_AND_EXPORT","target",target.id,"artifact_kind",kind.name(),"entry",order.entry(),"image_name",order.imageName(),
                "initial_crt",order.initialCrt(),"runtime_and_libraries",order.runtimeAndLibraries(),"final_crt",order.finalCrt(),"actual_dependency_order_ref",dependencyOrder.wire(),
                "actual_sdk_identity_ref",sdkIdentity.identity().wire(),"actual_loader_identity_ref",loaderIdentity.identity().wire(),"actual_tool_identity_ref",tool.identity().wire(),"actual_tool_qualification_ref",tool.actualQualification().wire(),"exports",exports.stream().map(Export::wire).toList(),
                "export_file_ref",exportFile==null?ContentRef.notCreated("Executable has no export-control file").wire():exportFile.artifact().wire(),
                "export_file_path_binding_ref",exportFile==null?ContentRef.notCreated("Executable has no export-control file path binding").wire():exportFile.pathBinding().wire()),check);
        Startup actualStartup=new Startup(order.entry(),order.imageName(),sdkIdentity.root(),sdkIdentity.identity(),loaderIdentity.identity(),startup,exports,exportFile);
        ContentRef preflight=evidence(store,budget,prefix+"-preflight",Json.obj("kind","NATIVE_LINK_PRESTART_INPUT_ADMISSION","state","ADMITTED","target",target.id,"artifact_kind",kind.name(),"actual_tool_identity_ref",tool.identity().wire(),
                "actual_tool_qualification_ref",tool.actualQualification().wire(),"actual_dependency_order_ref",dependencyOrder.wire(),"actual_startup_and_export_ref",startup.wire(),
                "actual_group_selection_ref",staging.groupSelection().wire(),"native_link_started",false),check);
        return new Prepared(tool,actualStartup,ordered,dependencyOrder,preflight);
    }

    private static Tool tool(R8EvidenceStore store,Target target,ToolWitness witness,R8Budget.Profile budget,String prefix,Checkpoint check){
        var host=witness.host();var program=witness.program();
        require(program.role()==R8HostProviders.ProgramRole.LINK_TOOL&&host.programs().containsKey(program)&&program.architecture()==host.nativeArchitecture(),"Native linker is outside actual host-approved executable scope");
        Path physical=executionPhysical(host,program.executionPath());require(physical.equals(program.file().path()),"Approved linker execution path does not map to pinned physical file");
        store.verifyPresent(witness.executableBytes());require(witness.executableBytes().equals(linkerExecutable(store,host,program))&&witness.executableBytes().sha256().equals(program.file().sha256())&&witness.executableBytes().sizeBytes()==program.file().sizeBytes(),"Retained linker executable bytes differ from exact host-approved occurrence");
        // Program image was independently authorized by Prepared host control scope, including physical path and hash.
        FileObservation observed=host.programs().get(program);
        ContentRef installation=evidence(store,budget,prefix+"-tool-installation",Json.obj("kind","ACTUAL_HOST_LINKER_INSTALLATION","host",host.grant().host().id,"target",target.id,"host_approval",host.approvalRecord(),"installation_sha256",host.installationDigest(),"native_host_inputs_ref",host.proof().wire(),
                "actual_program",observed.wire(),"actual_executable_ref",witness.executableBytes().wire(),"execution_path",program.executionPath().toString(),"actual_host_build",host.actualOsBuild(),"actual_host_architecture",program.architecture().name()),check);
        String versionText=probe(store,host,program,witness.versionProbe(),versionArgs(target),budget,check);
        String version=version(target,versionText);String usage=probe(store,host,program,witness.optionProbe(),helpArgs(target),budget,check);
        String flag=elf(target)?"-Map=":windows(target)?"/MAP:":"-map",format=elf(target)?"GNU_LD_MAP/1":windows(target)?"MSVC_LINK_MAP/1":"LD64_MAP/1";
        require(hasMapOption(target,usage),"Actual installed linker usage observation lacks adopted link-map option");
        ContentRef identity=store.putJson(prefix+"-tool-identity",R8EvidenceStore.EVIDENCE_SCHEMA,"ToolIdentity",Json.obj("name",elf(target)?"GNU ld":windows(target)?"MSVC link":"Apple ld","path",R8EvidenceStore.known(program.executionPath().toString()),"version",R8EvidenceStore.known(version),"binary",witness.executableBytes().wire()));
        ContentRef qualification=evidence(store,budget,prefix+"-tool-qualification",Json.obj("kind","ADMITTED_NATIVE_LINKER","state","OBSERVED","target_id",target.id,"execution_path",program.executionPath().toString(),
                "actual_executable_ref",witness.executableBytes().wire(),"actual_installation_ref",installation.wire(),"actual_version",version,
                "version_terminal_ref",witness.versionProbe().actual().terminal().wire(),"version_output_record_ref",witness.versionProbe().actual().actualOutputRecord().wire(),
                "map_option_terminal_ref",witness.optionProbe().actual().terminal().wire(),"map_option_output_record_ref",witness.optionProbe().actual().actualOutputRecord().wire(),
                "actual_link_map_option",flag,"actual_link_map_format",format,"map_format_basis","ADOPTED_NATIVE_LINK_MAP_DECODER_FOR_ACTUAL_TOOL_FAMILY"),check);
        return new Tool(program.executionPath(),identity,witness.executableBytes(),qualification);
    }

    private static String probe(R8EvidenceStore store,HostInputs host,R8HostProviders.ApprovedProgram program,Probe probe,List<String> allowedArguments,R8Budget.Profile budget,Checkpoint check){
        var actual=probe.actual();for(ContentRef ref:List.of(actual.action(),actual.lease(),actual.start(),actual.terminal(),actual.settlement(),actual.actualOutputRecord()))store.verifyPresent(ref);
        Map<String,Object> terminal=store.readJson(actual.terminal()),settlement=store.readJson(actual.settlement()),outputs=store.readJson(actual.actualOutputRecord());
        require("AIC.NativeProcessTerminal/1".equals(terminal.get("schema"))&&"COMPLETE".equals(terminal.get("guard_status"))&&Boolean.TRUE.equals(terminal.get("started"))&&actual.effect()==R8GuardChannel.Effect.COMPLETED
                        &&terminal.get("observed_exit_code") instanceof Number&&"SETTLED".equals(settlement.get("state"))&&!Boolean.TRUE.equals(settlement.get("unknown"))
                        &&program.file().sha256().equals(terminal.get("actual_program_sha256"))&&host.providerId().equals(terminal.get("provider_id")),"Actual previously qualified linker process observation is missing, unknown, or refers to another program");
        List<String> argv=Json.array(terminal.get("actual_argv")).stream().map(Json::text).toList();require(argv.size()==2&&argv.get(0).equals(program.executionPath().toString())&&allowedArguments.contains(argv.get(1)),"Actual linker qualification invocation arguments differ from bounded version/help probe");
        require("AIC.NativeProcessResult/1".equals(outputs.get("schema"))&&Objects.equals(outputs.get("lease_id"),terminal.get("lease_id"))&&store.guardRef(actual.terminal()).wire().equals(outputs.get("terminal_ref")),"Tool qualification output record does not refer to actual terminal");
        StringBuilder text=new StringBuilder();
        for(String slot:List.of(probe.stdoutSlot(),probe.stderrSlot())){
            check.check();ContentRef ref=actual.outputs().get(slot);require(ref!=null,"Actual qualified linker stdout/stderr output unavailable");store.verifyPresent(ref);
            require(Json.array(outputs.get("outputs")).stream().map(Json::object).anyMatch(row->slot.equals(row.get("slot"))&&store.guardRef(ref).wire().equals(row.get("ref"))),"Tool output slot not bound to actual guarded observation");
            require(ref.sizeBytes()<=budget.cap("per_file_bytes"),"Actual linker qualification output exceeds bounded text extent");text.append(new String(store.readVerified(ref),StandardCharsets.UTF_8)).append('\n');
        }
        return text.toString();
    }
    static List<String> versionArgs(Target target){return elf(target)?List.of("--version"):windows(target)?List.of("/?"):List.of("-v","-version_details");}
    static List<String> helpArgs(Target target){return elf(target)?List.of("--help"):windows(target)?List.of("/?"):List.of("-help","--help");}
    static boolean hasMapOption(Target target,String usage){
        return elf(target)?Pattern.compile("(?m)(?:^|\\s)-Map(?:[=\\s]|$)").matcher(usage).find():windows(target)?Pattern.compile("(?im)(?:^|\\s)/MAP(?:[:\\[\\s]|$)").matcher(usage).find():Pattern.compile("(?m)(?:^|\\s)-map(?:\\s|$)").matcher(usage).find();
    }
    static String version(Target target,String text){
        String regex=elf(target)?"(?m)GNU ld(?:\\s+\\([^\\r\\n)]*\\))?\\s+([0-9]+(?:\\.[0-9]+)+[^\\s]*)":windows(target)?"(?im)Microsoft[^\\r\\n]*Linker Version\\s+(14\\.[0-9]+(?:\\.[0-9]+)+)":"(?m)PROGRAM:ld\\s+PROJECT:ld(?:64)?-([0-9]+(?:\\.[0-9]+)*)";
        Matcher match=Pattern.compile(regex).matcher(text);require(match.find(),"Actual observed linker version/family differs from adopted native toolchain");return match.group(1);
    }

    private static QualifiedSdk sdk(R8EvidenceStore store,Target target,HostInputs host,Sdk sdk,R8Budget.Profile budget,String prefix,Checkpoint check){
        fact(sdk!=null,"Actual selected SDK/sysroot identity unavailable");R8Policy.Grant grant=host.grant();grant.require(R8Policy.Action.READ_INPUT);
        require(sdk.physicalRoot().equals(executionPhysical(host,sdk.executionRoot())),"Actual SDK root and execution root binding differ");
        require(sdk.versionFile().file().path().startsWith(sdk.physicalRoot()),"SDK version file outside exact selected SDK directory");
        FileObservation version=observeAcquired(store,grant,sdk.versionFile(),budget,check);
        store.verifyPresent(sdk.actualQualification());R8HostProviders.PinnedFile approvedSdk=host.sdkPin();
        fact(approvedSdk!=null&&approvedSdk.sha256().equals(sdk.actualQualification().sha256())&&approvedSdk.sizeBytes()==sdk.actualQualification().sizeBytes(),"SDK qualification is not the exact host-approved SDK identity proof");
        FileObservation sdkProofReadback=host.sdkObservation();
        Map<String,Object> actual=store.readJson(sdk.actualQualification());String rootIdentity;
        if(actual.get("native_target_installation") instanceof Map<?,?>){
            Map<String,Object> selected=Json.object(actual.get("native_target_installation"));
            fact(target.id.equals(selected.get("target_id")),"Actual SDK target qualification differs");
            actual=Json.object(Json.object(selected.get("native_link_inputs")).get("sdk"));
            Map<String,Object> pin=Json.object(actual.get("version_file"));
            fact(sdk.versionFile().file().path().toString().equals(pin.get("path"))&&sdk.versionFile().artifact().sha256().equals(pin.get("sha256"))&&sdk.versionFile().artifact().sizeBytes()==R8Budget.unsigned(pin.get("size_bytes")),"Actual SDK version file differs from independent installation selection");
            Map<String,Object> acquisition=store.readJson(sdk.versionFile().actualAcquisition());
            fact(R8InstalledNativeLinkInputs.observedFile(store,acquisition,sdk.versionFile().artifact())!=null,"Actual supervisor SDK file acquisition unavailable");
            Map<String,Object> source=store.readJson(ContentRef.read(acquisition.get("proof_ref")));
            fact(sdk.physicalRoot().toString().equals(source.get("sdk_root")),"Actual acquired SDK root differs from approved SDK directory");rootIdentity=Json.text(source.get("sdk_root_identity"));
        }else{
            fact("ACTUAL_NATIVE_SDK_QUALIFICATION".equals(actual.get("kind"))&&"OBSERVED".equals(actual.get("state"))&&target.id.equals(actual.get("target_id"))&&sdk.versionFile().artifact().wire().equals(actual.get("version_file_ref")),"Actual selected SDK root/version qualification unavailable or mismatched");
            R8Policy.Root root=grant.approvedRoot(R8Policy.RootAccess.READ_ONLY,sdk.physicalRoot(),true);
            require(Files.isDirectory(sdk.physicalRoot(),NOFOLLOW),"Actual SDK directory unavailable");rootIdentity=root.stableIdentity();
        }
        fact(sdk.physicalRoot().toString().equals(actual.get("physical_root"))&&sdk.executionRoot().toString().equals(actual.get("execution_root")),"Actual selected SDK roots differ");
        String selectedVersion=Json.text(actual.get("sdk_version"));Map<String,Object> actualSettings=null;
        if(mach(target)){
            fact(selectedVersion.equals("15.5")&&"16.4".equals(actual.get("xcode_version")),"Actual Apple SDK/Xcode version differs from adopted profile");
            require(sdk.versionFile().file().path().getFileName().toString().equals("SDKSettings.json"),"Apple SDK requires actual SDKSettings.json identity");
            actualSettings=Json.object(Json.parse(store.readVerified(sdk.versionFile().artifact())));
            fact("15.5".equals(actualSettings.get("Version"))&&"macosx15.5".equals(actualSettings.get("CanonicalName")),"Actual SDKSettings.json version/canonical macOS identity differs");
        }else if(windows(target)){
            fact(selectedVersion.matches("10\\.0\\.26100\\.[0-9]+")&&"v143".equals(actual.get("toolset")),"Actual Windows SDK or MSVC toolset differs from adopted profile");
            require(sdk.stubs().isEmpty(),"Apple SDK text stubs cannot be substituted into Windows SDK inputs");
        }else{
            fact("ELF_SYSROOT".equals(actual.get("sdk_kind"))&&!selectedVersion.isBlank(),"Actual selected GNU target sysroot qualification unavailable");
            require(sdk.stubs().isEmpty(),"Apple SDK text stub cannot be substituted into ELF sysroot");
        }
        Map<String,Input> stubs=new LinkedHashMap<>();List<Map<String,Object>> observedStubs=new ArrayList<>();int i=0;
        for(Stub stub:sdk.stubs()){
            check.check();require(mach(target)&&stub.file().file().path().startsWith(sdk.physicalRoot())&&stub.file().file().path().getFileName().toString().endsWith(".tbd"),"Actual SDK text stub outside exact selected macOS SDK root");
            FileObservation read=observeAcquired(store,grant,stub.file(),budget,check);
            R8MachSdkStub.Observation observation=R8MachSdkStub.read(target,stub.installName(),store.readVerified(stub.file().artifact()),budget.cap("artifact_bytes"),check);
            Input input=retainedInput(store,grant,stub.id(),"SDK_STUB",stub.file().artifact(),prefix+"-sdk-stub-"+i++,budget,check);
            require(stubs.putIfAbsent(stub.id(),input)==null,"Duplicate actual SDK stub identity");
            observedStubs.add(Json.obj("id",stub.id(),"artifact_ref",stub.file().artifact().wire(),"actual_original_file",read.wire(),"actual_observation",observation.wire(),"input_binding_ref",input.pathBinding().wire()));
        }
        String libSystemId=null;
        if(mach(target)){
            List<Map<String,Object>> libSystem=observedStubs.stream().filter(row->"/usr/lib/libSystem.B.dylib".equals(Json.object(row.get("actual_observation")).get("actual_install_name"))).toList();
            fact(libSystem.size()==1,"Exact unique actual macOS libSystem SDK stub is unavailable");libSystemId=Json.text(libSystem.get(0).get("id"));
        }
        ContentRef identity=evidence(store,budget,prefix+"-sdk-identity",Json.obj("kind","ACTUAL_NATIVE_SDK_IDENTITY","target",target.id,"sdk_version",selectedVersion,"xcode_version",actual.get("xcode_version"),"toolset",actual.get("toolset"),"physical_root",sdk.physicalRoot().toString(),"execution_root",sdk.executionRoot().toString(),"actual_root_identity",rootIdentity,
                "actual_version_file",version.wire(),"actual_version_file_ref",sdk.versionFile().artifact().wire(),"actual_qualification_ref",sdk.actualQualification().wire(),"actual_qualification_file_readback",sdkProofReadback.wire(),"actual_sdk_settings",actualSettings,"actual_sdk_stubs",observedStubs),check);
        return new QualifiedSdk(identity,sdk.executionRoot(),stubs,libSystemId);
    }

    private static QualifiedLoader loader(R8EvidenceStore store,Target target,HostInputs host,Loader loader,R8Budget.Profile budget,String prefix,Checkpoint check){
        fact(loader!=null,"Actual pinned target loader identity unavailable");FileObservation observed=observeAcquired(store,host.grant(),loader.file(),budget,check);
        store.verifyPresent(loader.actualQualification());Map<String,Object> proof=store.readJson(loader.actualQualification());
        fact("ADMITTED_NATIVE_LOADER".equals(proof.get("kind"))&&"OBSERVED".equals(proof.get("state"))&&target.id.equals(proof.get("target_id"))&&loader.nativePath().equals(proof.get("native_path"))
                        &&loader.file().artifact().wire().equals(proof.get("actual_file_ref"))&&proof.get("version") instanceof String version&&!version.isBlank(),"Actual target loader qualification/version is unavailable or differs");
        fact(loader.file().actualAcquisition().wire().equals(proof.get("actual_acquisition_ref"))&&proof.get("version_observation_ref") instanceof Map<?,?>,"Actual loader qualification lacks exact acquisition or version observation");
        ContentRef loaderVersion=ContentRef.read(proof.get("version_observation_ref"));store.verifyPresent(loaderVersion);Map<String,Object> loaderVersionValue=store.readJson(loaderVersion);
        fact("ACTUAL_NATIVE_LOADER_VERSION".equals(loaderVersionValue.get("kind"))&&"OBSERVED".equals(loaderVersionValue.get("state"))&&loader.file().artifact().wire().equals(loaderVersionValue.get("actual_file_ref"))&&proof.get("version").equals(loaderVersionValue.get("version")),"Actual loader version does not refer to the same acquired image");
        store.verifyPresent(ContentRef.read(loaderVersionValue.get("source_ref")));
        byte[] bytes=store.readVerified(loader.file().artifact());String type;
        if(elf(target)){
            Map<String,Object> profile=R8NativeLinkCommand.artifactProfile(target,R8Product.ArtifactKind.EXE);
            require(loader.nativePath().equals(Json.object(profile.get("target_specific_args")).get("interpreter")),"Actual ELF interpreter path differs from adopted exact target");
            require(bytes.length>=64&&bytes[0]==0x7f&&bytes[1]=='E'&&bytes[2]=='L'&&bytes[3]=='F'&&bytes[4]==2&&bytes[5]==1&&u16(bytes,16)==3
                            &&u16(bytes,18)==(target==Target.T_LX?62:target==Target.T_LA?183:243),"Actual ELF loader file is not target ET_DYN");
            long flags=u32(bytes,48);require(target==Target.T_LR?(flags&6)==4&&(flags&~7L)==0:flags==0,"Actual ELF loader ABI/ISA flags differ");type="ELF64_ET_DYN_LOADER";
        }else if(windows(target)){
            String normalized=loader.nativePath().replace('\\','/');require(normalized.substring(normalized.lastIndexOf('/')+1).equalsIgnoreCase("ntdll.dll"),"Actual PE loader qualification must identify ntdll.dll");
            require(bytes.length>=64&&bytes[0]=='M'&&bytes[1]=='Z',"Actual Windows loader file is not PE");long pe=u32(bytes,60);
            require(pe<=bytes.length-26&&u32(bytes,(int)pe)==0x4550&&u16(bytes,(int)pe+4)==(target==Target.T_WX?0x8664:0xaa64)&&u16(bytes,(int)pe+24)==0x20b&&(u16(bytes,(int)pe+22)&0x2000)!=0,"Actual Windows loader PE target/class differs");type="PE32_PLUS_NTDLL";
        }else{
            require(loader.nativePath().equals("/usr/lib/dyld"),"Actual Mach loader path differs from adopted dyld");verifyDyld(target,bytes);type="MACH_O64_DYLINKER";
        }
        ContentRef identity=evidence(store,budget,prefix+"-loader-identity",Json.obj("kind","ACTUAL_NATIVE_LOADER_IDENTITY","target",target.id,"native_path",loader.nativePath(),"actual_file_ref",loader.file().artifact().wire(),"actual_file_observation",observed.wire(),"actual_loader_version",proof.get("version"),"actual_loader_version_ref",loaderVersion.wire(),"actual_binary_kind",type,"actual_qualification_ref",loader.actualQualification().wire(),"runtime_loaded_identity","REQUIRES_NATIVE_RUN_OBSERVATION"),check);
        return new QualifiedLoader(identity);
    }

    private static void verifyDyld(Target target,byte[] bytes){
        require(bytes.length>=32,"Actual Mach loader extent invalid");int cpu=target==Target.T_MX?0x01000007:0x0100000c;long offset=0,size=bytes.length;
        ByteBuffer big=ByteBuffer.wrap(bytes).order(ByteOrder.BIG_ENDIAN);int magic=big.getInt(0);
        if(magic==0xcafebabe||magic==0xcafebabf){
            int stride=magic==0xcafebabf?32:20;long count=Integer.toUnsignedLong(big.getInt(4));require(count>0&&count<=(bytes.length-8L)/stride,"Actual fat dyld slice table exceeds file");boolean found=false;List<long[]> extents=new ArrayList<>();
            for(int i=0;i<count;i++){
                int p=8+i*stride,actualCpu=big.getInt(p),sub=big.getInt(p+4)&0xffffff;long o=stride==32?big.getLong(p+8):Integer.toUnsignedLong(big.getInt(p+8)),s=stride==32?big.getLong(p+16):Integer.toUnsignedLong(big.getInt(p+12));
                long align=Integer.toUnsignedLong(big.getInt(p+(stride==32?24:16)));require(align<=31&&(stride!=32||big.getInt(p+28)==0)&&o>=8+count*stride&&s>=32&&o<=bytes.length-s&&o%(1L<<align)==0,"Actual fat dyld slice extent/alignment invalid");extents.add(new long[]{o,o+s});
                if(actualCpu==cpu&&sub==(target==Target.T_MX?3:0)){require(!found,"Ambiguous actual selected dyld architecture slice");found=true;offset=o;size=s;}
            }
            extents.sort(Comparator.comparingLong(r->r[0]));long end=8+count*stride;for(long[] extent:extents){require(extent[0]>=end,"Actual fat dyld slices overlap");end=extent[1];}
            require(found,"Actual fat dyld lacks selected native architecture (no arm64e substitution)");
        }
        int p=(int)offset;require(size>=32&&u32(bytes,p)==0xfeedfacfL&&u32(bytes,p+4)==Integer.toUnsignedLong(cpu)
                &&(u32(bytes,p+8)&0xffffff)==(target==Target.T_MX?3:0)&&u32(bytes,p+12)==7,"Actual Mach loader slice is not selected MH_DYLINKER");
    }

    /** Ordered module-declared native dependencies are distinct from the immutable installed CRT/runtime order. */
    static List<String> declaredNativeInputs(Map<String,Object> declarations,Map<String,Object> binding,StartupOrder order){
        require("NativeLinkDeclarationPlan".equals(declarations.get("kind"))&&Set.of("ACTUAL_D10_NATIVE_LINK_BINDINGS","ACTUAL_NATIVE_CONSUMER_LINK_BINDINGS").contains(binding.get("kind"))
                &&Objects.equals(Json.object(declarations.get("target_profile")).get("id"),binding.get("target")),"Actual native declaration/binding target differs");
        Set<String> installed=new HashSet<>();installed.addAll(order.initialCrt());installed.addAll(order.runtimeAndLibraries());installed.addAll(order.finalCrt());
        Map<String,Map<String,Object>> acquired=new LinkedHashMap<>();
        for(Object raw:Json.array(binding.get("locked_native_artifacts"))){Map<String,Object> row=Json.object(raw);require(acquired.putIfAbsent(Json.text(row.get("id")),row)==null,"Duplicate actual acquired native dependency");}
        Set<String> seen=new HashSet<>();List<String> result=new ArrayList<>();
        if("ACTUAL_NATIVE_CONSUMER_LINK_BINDINGS".equals(binding.get("kind"))){
            Map<String,Object> original=Json.object(binding.get("actual_consumer_source"));String id=Json.text(original.get("id"));
            require(acquired.containsKey(id)&&Objects.equals(acquired.get(id),original)&&!installed.contains(id)&&seen.add(id),"Actual same-run original consumer link input differs");
            if("LOADER_IMAGE".equals(original.get("role"))){
                String importId=Json.text(binding.get("actual_consumer_import_library_id"));Map<String,Object> imported=acquired.get(importId);
                require(Set.of(Target.T_WX.id,Target.T_WA.id).contains(binding.get("target"))&&imported!=null
                                &&"IMPORT_LIBRARY".equals(imported.get("role"))&&!installed.contains(importId)&&seen.add(importId)
                                &&Json.array(imported.get("loader_providers")).contains(id),
                        "Actual PE consumer loader image lacks its exact product-derived import-library link input");
                result.add(importId);
            }else result.add(id);
        }
        for(Object raw:Json.array(declarations.get("dependencies"))){Map<String,Object> row=Json.object(raw);if(!"NATIVE_ARTIFACT".equals(row.get("identity_kind")))continue;
            ContentRef resolution=ContentRef.read(row.get("resolution_ref"));String id=resolution.artifactId();Map<String,Object> actual=acquired.get(id);
            require(actual!=null&&seen.add(id)&&resolution.wire().equals(actual.get("actual_resolution_ref"))
                    &&row.get("artifact").equals(actual.get("artifact_ref")),"Native declared dependency differs from actual acquired lock or is duplicated");
            String role=Json.text(actual.get("role"));require(Set.of("OBJECT","ARCHIVE","LOCKED_LIBRARY","IMPORT_LIBRARY","LOADER_IMAGE","CRT","RUNTIME_OBJECT").contains(role),"Actual declared native dependency role differs");
            if(!role.equals("LOADER_IMAGE")&&!installed.contains(id))result.add(id);
        }
        return List.copyOf(result);
    }

    private static void verifyProductDerivedImportLibraries(R8EvidenceStore store,Target target,Map<String,ActualExternal> external,
            R8Budget.Profile budget,Checkpoint check){
        for(ActualExternal imported:external.values()){
            check.check();if(!imported.lock().role().equals("IMPORT_LIBRARY"))continue;
            Map<String,Object> resolution=store.readJson(imported.lock().resolution());
            Map<String,Object> acquisition=Json.object(resolution.get("actual_acquisition"));
            if(!"PRODUCT_DERIVED_NATIVE_IMPORT_LIBRARY".equals(acquisition.get("kind")))continue;
            require(target==Target.T_WX||target==Target.T_WA,"Product-derived import library is assigned to a non-PE target");
            ContentRef derivationRef=ContentRef.read(acquisition.get("proof_ref"));Map<String,Object> derivation=store.readJson(derivationRef);
            List<String> loaderIds=imported.lock().loaderProviders();require(loaderIds.size()==1,"Product-derived PE import library requires one exact loader provider");
            ActualExternal provider=external.get(loaderIds.get(0));
            require(provider!=null&&provider.lock().role().equals("LOADER_IMAGE")&&derivationRef.wire().equals(resolution.get("derivation_ref"))
                            &&provider.lock().id().equals(derivation.get("source_loader_dependency_id"))
                            &&provider.lock().artifact().wire().equals(derivation.get("source_artifact_ref"))
                            &&provider.lock().dependencyLock().wire().equals(derivation.get("source_dependency_lock_ref"))
                            &&provider.lock().resolution().wire().equals(derivation.get("source_resolution_ref"))
                            &&provider.lock().artifact().sha256().equals(derivation.get("source_sha256")),
                    "Product-derived PE import archive is not bound to its exact admitted loader artifact and acquisition");
            String dll=provider.original().path().getFileName().toString();
            require(dll.equals(derivation.get("dll_name")),"Product-derived PE import archive DLL basename differs from the actual loader path");
            List<Map<String,Object>> exportRows=Json.array(provider.lock().nativeObservation().get("exports")).stream().map(Json::object)
                    .filter(row->("CODE".equals(row.get("kind"))||"DATA".equals(row.get("kind")))&&row.get("name") instanceof String&&row.get("address")!=null
                            &&row.get("provider")==null&&row.get("resolver")==null).toList();
            List<String> exportNames=exportRows.stream().map(row->Json.text(row.get("name"))).toList();
            require(exportNames.equals(Json.array(derivation.get("export_names")).stream().map(Json::text).toList()),
                    "Product-derived PE import archive export population differs from the exact loader image observation");
            byte[] current=store.readVerified(imported.lock().artifact());
            Map<String,Object> actualArchive=R8NativeArchive.read(target,current,budget.cap("artifact_bytes"),check);
            require(Archive.sha256(Json.canonicalBytes(actualArchive,budget.cap("per_file_bytes"),Math.toIntExact(budget.cap("parse_depth")),check::check))
                            .equals(derivation.get("archive_observation_sha256")),
                    "Product-derived PE import archive observation differs from its retained derivation");
            List<Map<String,Object>> actualBindings=Json.array(actualArchive.get("members")).stream().map(Json::object)
                    .map(row->Json.obj("member_header_offset",row.get("header_offset"),"import_binding",row.get("import_binding"),"eligible_symbols",row.get("eligible_symbols"))).toList();
            require(Archive.sha256(Json.canonicalBytes(actualBindings,budget.cap("per_file_bytes"),Math.toIntExact(budget.cap("parse_depth")),check::check))
                            .equals(Archive.sha256(Json.canonicalBytes(derivation.get("member_bindings"),budget.cap("per_file_bytes"),Math.toIntExact(budget.cap("parse_depth")),check::check))),
                    "Product-derived PE import member list differs from its retained derivation");
            for(Map<String,Object> row:Json.array(actualArchive.get("members")).stream().map(Json::object).toList()){
                check.check();String name=Json.text(Json.object(row.get("import_binding")).get("imported_name"));
                Map<String,Object> binding=Json.object(row.get("import_binding"));List<String> symbols=Json.array(row.get("eligible_symbols")).stream().map(Json::text).toList();
                Map<String,Object> export=exportRows.stream().filter(candidate->name.equals(candidate.get("name"))).findFirst().orElse(null);
                int expectedType="CODE".equals(export==null?null:export.get("kind"))?0:1;
                List<String> expectedSymbols=expectedType==0?List.of(name,"__imp_"+name):List.of("__imp_"+name);
                require("SHORT_IMPORT".equals(row.get("member_kind"))&&dll.equals(binding.get("dll"))&&export!=null
                                &&String.valueOf(expectedType).equals(String.valueOf(binding.get("import_type")))&&symbols.equals(expectedSymbols),
                        "Product-derived PE import member does not match the direct named code or data export of the locked DLL");
            }
        }
    }

    private static List<Input> startupOrder(R8EvidenceStore store,HostInputs host,ArtifactKind kind,Target target,StartupOrder order,
                                            R8NativeLinkStaging.Result staging,Map<String,ActualExternal> external,Map<String,Input> available,
                                            Map<String,Input> generated,List<String> declaredInputs,String libSystemId,Checkpoint check){
        store.verifyPresent(order.approvedOrder());Map<String,Object> actual=store.readJson(order.approvedOrder());
        fact("APPROVED_NATIVE_STARTUP_ORDER".equals(actual.get("kind"))&&"ADMITTED".equals(actual.get("state"))&&target.id.equals(actual.get("target_id"))&&kind.name().equals(actual.get("artifact_kind"))
                        &&host.grant().authorizationDigest().equals(actual.get("authorization_sha256"))&&Objects.equals(order.entry(),actual.get("entry"))&&Objects.equals(order.imageName(),actual.get("image_name"))
                        &&order.initialCrt().equals(actual.get("initial_crt"))&&order.runtimeAndLibraries().equals(actual.get("runtime_and_libraries"))&&order.finalCrt().equals(actual.get("final_crt")),"Actual approved CRT/runtime/library startup order unavailable or differs");
        boolean shared=kind==ArtifactKind.SHARED_LIBRARY;
        if(shared&&!windows(target))require(order.entry()==null,"Shared ELF/Mach link has no native executable entry override");
        else if(elf(target))require("_start".equals(order.entry()),"Actual ELF startup requires _start");
        else if(windows(target)){if(!shared)require("mainCRTStartup".equals(order.entry()),"Actual PE executable requires mainCRTStartup");else identity(order.entry());}
        else require("_main".equals(order.entry()),"Actual Mach executable requires _main");
        List<Input> ordered=new ArrayList<>();Set<String> ids=new LinkedHashSet<>();
        for(String id:order.initialCrt()){Input input=available.get(id);require(input!=null&&input.role().equals("CRT")&&ids.add(id),"Initial CRT population is absent, duplicate, or not exact approved CRT");ordered.add(input);}
        for(Input input:generated.values()){require(ids.add(input.id()),"Generated native object collides with prior startup input");ordered.add(input);}
        for(String id:declaredInputs){Input input=available.get(id);require(input!=null&&ids.add(id),"Native declared dependency absent or duplicated in exact link order");ordered.add(input);}
        for(String id:order.runtimeAndLibraries()){Input input=available.get(id);require(input!=null&&ids.add(id),"Runtime/library input absent or duplicated in exact startup order");ordered.add(input);}
        for(String id:order.finalCrt()){Input input=available.get(id);require(input!=null&&input.role().equals("CRT")&&ids.add(id),"Final CRT population is absent, duplicate, or not exact approved CRT");ordered.add(input);}
        for(R8StaticLinker.Obligation obligation:staging.adapterObligations())if(obligation.kind().equals("NATIVE_DEPENDENCY_REQUIRED")&&Boolean.TRUE.equals(obligation.binding().get("required"))){
            check.check();String id=Json.text(obligation.binding().get("dependency_id"));ActualExternal dependency=external.get(id);
            require(dependency!=null,"Required actual native provider is not acquired for selected link input: "+id);
            if(dependency.lock().role().equals("LOADER_IMAGE"))require(external.values().stream().anyMatch(candidate->ids.contains(candidate.lock().id())&&candidate.lock().role().equals("IMPORT_LIBRARY")&&candidate.lock().loaderProviders().contains(id)),"Required Windows DLL provider has no actual ordered admitted import library");
            else require(ids.contains(id),"Required actual locked native provider omitted from ordered inputs");
        }
        if(elf(target)){
            if(!shared){require(order.initialCrt().stream().map(external::get).anyMatch(a->a!=null&&defines(a.lock(),"_start")),"Actual approved initial CRT has no _start definition");require(generatedDefines(staging,"main"),"Actual selected AICompiler executable lacks generated main wrapper");}
        }else if(windows(target)){
            String entry=order.entry();require(ordered.stream().anyMatch(input->input.role().equals("CRT")&&defines(external.get(input.id()).lock(),entry)),"Actual ordered Windows CRT lacks approved entry symbol");
            if(!shared)require(generatedDefines(staging,"main"),"Actual selected AICompiler executable lacks generated Windows main wrapper");
        }else{
            require(libSystemId!=null&&ids.contains(libSystemId),"Actual ordered Mach link lacks exact admitted libSystem SDK text stub");
            if(!shared)require(generatedDefines(staging,"_main"),"Actual selected AICompiler executable lacks generated Mach _main wrapper");
        }
        return List.copyOf(ordered);
    }
    private static boolean generatedDefines(R8NativeLinkStaging.Result staging,String name){return staging.objects().stream().flatMap(s->s.plan().symbols().stream()).anyMatch(s->s.name().equals(name)&&s.definition().equals("SECTION")&&s.kind().equals("FUNCTION")&&!s.binding().equals("LOCAL"));}
    private static boolean defines(R8NativeLinkBindings.LockedArtifact artifact,String name){Map<String,Object> observation=artifact.nativeObservation();Object direct=observation.get("eligible_symbols");
        if(direct!=null&&Json.array(direct).contains(name))return true;Object index=observation.get("primary_index");return index!=null&&Json.array(index).stream().map(Json::object).anyMatch(row->name.equals(row.get("symbol")));}

    private static Input retainedInput(R8EvidenceStore store,R8Policy.Grant grant,String id,String role,ContentRef source,String evidenceId,R8Budget.Profile budget,Checkpoint check){
        store.verifyPresent(source);Path path=store.bundleRoot().resolve(R8EvidenceStore.relative(source.location())).normalize();require(path.startsWith(store.bundleRoot()),"Retained native linker input escapes private bundle");
        FileObservation actual=observe(grant,R8Policy.RootAccess.CREATE_PRIVATE,path,source,budget,check);
        ContentRef observation=evidence(store,budget,evidenceId+"-observation",Json.obj("kind","ACTUAL_LINK_INPUT_FILE_READBACK","source_ref",source.wire(),"actual_file",actual.wire()),check);
        ContentRef binding=evidence(store,budget,evidenceId+"-binding",Json.obj("kind","LINK_INPUT_PATH","source_ref",source.wire(),"execution_path",path.toString(),"actual_file_observation_ref",observation.wire()),check);
        return new Input(id,role,source,path,binding);
    }
    private static FileObservation observeAcquired(R8EvidenceStore store,R8Policy.Grant grant,PinnedInput input,R8Budget.Profile budget,Checkpoint check){
        store.verifyPresent(input.artifact());store.verifyPresent(input.actualAcquisition());require(input.file().sha256().equals(input.artifact().sha256())&&input.file().sizeBytes()==input.artifact().sizeBytes(),"Actual acquired input pin differs from immutable content reference");
        Map<String,Object> acquisition=store.readJson(input.actualAcquisition());
        if("DependencyResolution".equals(acquisition.get("kind")))acquisition=Json.object(acquisition.get("actual_acquisition"));
        FileObservation actual=observeOriginal(store,grant,input.file().path(),input.artifact(),acquisition,budget,check);
        require("FILE".equals(acquisition.get("kind"))&&input.artifact().wire().equals(acquisition.get("content_ref"))&&input.file().path().toString().equals(acquisition.get("absolute_path"))
                        &&actual.rootIdentity().equals(acquisition.get("root_identity"))&&actual.fileIdentity().equals(acquisition.get("file_identity")),"Current acquired SDK/loader file differs from actual authorized acquisition");
        return actual;
    }
    private static FileObservation observeOriginal(R8EvidenceStore store,R8Policy.Grant grant,Path path,ContentRef expected,Map<String,Object> acquisition,R8Budget.Profile budget,Checkpoint check){
        Map<String,Object> observed=R8InstalledNativeLinkInputs.observedFile(store,acquisition,expected);
        if(observed==null){
            ContentRef proofRef=ContentRef.read(acquisition.get("proof_ref"));store.verifyPresent(proofRef);Map<String,Object> proof=store.readJson(proofRef);
            if(!Set.of("ACTUAL_GUARDED_SOURCE_ACQUISITION","ACTUAL_GUARDED_CONSUMER_SOURCE_ACQUISITION").contains(proof.get("kind")))return observe(grant,R8Policy.RootAccess.READ_ONLY,path,expected,budget,check);
            // The isolated worker uses actual protected source readback; the physical supervisor
            // independently rechecks the original path when authorizing the native linker.
            require("OBSERVED".equals(proof.get("state"))&&store.identity().wire().equals(proof.get("identity"))&&grant.authorizationDigest().equals(R8GuardChannel.Ref.read(proof.get("authorization_ref")).sha256())
                    &&store.guardRef(expected).equals(R8GuardChannel.Ref.read(proof.get("source_ref")))&&expected.sha256().equals(proof.get("sha256"))&&expected.sizeBytes()==R8Budget.unsigned(proof.get("size_bytes")),"Actual supervisor retained source acquisition differs");
            for(String field:List.of("absolute_path","file_identity","root_identity"))require(Objects.equals(acquisition.get(field),proof.get(field)),"Actual original source observation differs: "+field);
            observed=proof;
        }
        check.check();grant.require(R8Policy.Action.READ_INPUT);
        require(path.toString().equals(observed.get("absolute_path")),"Actual supervisor acquisition path differs");
        return new FileObservation(path,Json.text(observed.get("file_identity")),Json.text(observed.get("root_identity")),expected.sizeBytes(),expected.sha256());
    }
    private static FileObservation observe(R8Policy.Grant grant,R8Policy.RootAccess access,Path path,ContentRef expected,R8Budget.Profile budget,Checkpoint check){
        grant.require(access==R8Policy.RootAccess.READ_ONLY?R8Policy.Action.READ_INPUT:R8Policy.Action.WRITE_STAGING);
        R8Policy.Root root=grant.approvedRoot(access,path,true);FileObservation actual=readFile(path,root.stableIdentity(),expected,budget,check);
        R8Policy.verifyIdentity(root);return actual;
    }
    static void verifyOriginalIdentity(R8Policy.Grant grant,ContentRef expected,Map<String,Object> claimed){
        verifyOriginalIdentity(grant,expected,claimed,R8Policy.RootAccess.READ_ONLY);
    }
    static void verifyPrivateConsumerIdentity(R8Policy.Grant grant,ContentRef expected,Map<String,Object> claimed){
        grant.require(R8Policy.Action.LINK);grant.require(R8Policy.Action.EXECUTE);require(grant.operation()==R8Product.Operation.RUN,"Actual same-run consumer source requires RUN");
        verifyOriginalIdentity(grant,expected,claimed,R8Policy.RootAccess.CREATE_PRIVATE);
    }
    private static void verifyOriginalIdentity(R8Policy.Grant grant,ContentRef expected,Map<String,Object> claimed,R8Policy.RootAccess access){
        Path path=Path.of(Json.text(claimed.get("physical_path")));
        R8Policy.Root root=grant.approvedRoot(access,path,true);
        require(expected.present()&&expected.sha256().equals(claimed.get("sha256"))&&expected.sizeBytes()==R8Budget.unsigned(claimed.get("size_bytes"))&&root.stableIdentity().equals(claimed.get("root_identity")),"Actual native input readback differs from retained acquired content or granted root");
        FileObservation current=readFile(path,root.stableIdentity(),expected,grant.profile(),()->grant.require(R8Policy.Action.READ_INPUT));
        require(current.fileIdentity().equals(claimed.get("file_identity")),"Actual native input file identity changed after acquisition");
        R8Policy.verifyIdentity(root);
    }
    private static FileObservation readFile(Path path,String root,ContentRef expected,R8Budget.Profile budget,Checkpoint check){
        exactPath(path);fact(expected.present()&&expected.sizeBytes()<=budget.cap("artifact_bytes"),"Actual observed native input extent unavailable or outside reservation");
        try{
            String first=R8Policy.stableFileIdentity(path);BasicFileAttributes before=Files.readAttributes(path,BasicFileAttributes.class,NOFOLLOW);
            require(before.isRegularFile()&&!before.isSymbolicLink()&&!before.isOther()&&before.size()==expected.sizeBytes()&&path.equals(path.toRealPath()),"Current native input file identity/extent differs");
            MessageDigest sha=MessageDigest.getInstance("SHA-256");long count=0;try(InputStream in=Files.newInputStream(path,StandardOpenOption.READ,NOFOLLOW)){
                byte[] buffer=new byte[65536];int size;while((size=in.read(buffer))!=-1){check.check();require(size>0&&size<=expected.sizeBytes()-count,"Actual native input file read exceeds reserved extent");sha.update(buffer,0,size);count+=size;}
            }
            BasicFileAttributes after=Files.readAttributes(path,BasicFileAttributes.class,NOFOLLOW);String digest=HexFormat.of().formatHex(sha.digest());
            require(count==expected.sizeBytes()&&digest.equals(expected.sha256())&&first.equals(R8Policy.stableFileIdentity(path))&&before.lastModifiedTime().equals(after.lastModifiedTime())&&after.size()==before.size(),"Current native input file changed or hash differs from approved retained bytes");
            return new FileObservation(path,first,root,count,digest);
        }catch(AicException e){throw e;}catch(Exception e){throw blocked("Actual native input file readback unavailable: "+path.getFileName());}
    }
    private static Path executionPhysical(HostInputs host,Path execution){exactPath(execution);if(host.linuxIsolationRoot()!=null&&!execution.startsWith(host.workingRoot())){
            Path actual=host.linuxIsolationRoot().resolve(execution.toString().substring(1)).normalize();require(actual.startsWith(host.linuxIsolationRoot()),"Native execution path escapes approved isolated filesystem");return actual;}
        return execution;
    }
    private static int u16(byte[] bytes,int offset){return(bytes[offset]&255)|((bytes[offset+1]&255)<<8);}
    private static long u32(byte[] bytes,int offset){return Integer.toUnsignedLong(u16(bytes,offset)|(u16(bytes,offset+2)<<16));}
    private static boolean elf(Target target){return target==Target.T_LX||target==Target.T_LA||target==Target.T_LR;}
    private static boolean windows(Target target){return target==Target.T_WX||target==Target.T_WA;}
    private static boolean mach(Target target){return target==Target.T_MX||target==Target.T_MA;}
    private static void exactPath(Path path){require(path!=null&&path.isAbsolute()&&path.normalize().equals(path),"Native preparation requires exact absolute path");}
    private static void identity(String value){require(value!=null&&!value.isBlank()&&value.codePoints().noneMatch(Character::isISOControl),"Exact native preparation identity unavailable");}
    private static ContentRef evidence(R8EvidenceStore store,R8Budget.Profile budget,String id,Object value,Checkpoint check){check.check();return store.putBytes(id,"application/json",Json.canonicalBytes(value,budget.cap("per_file_bytes"),Math.toIntExact(budget.cap("parse_depth")),check::check));}
    private static void require(boolean value,String detail){if(!value)throw new AicException("E_LINK",detail);}
    private static void fact(boolean value,String detail){if(!value)throw blocked(detail);}
    private static AicException blocked(String detail){return new AicException("E_ENFORCEMENT_UNAVAILABLE",detail);}
}
