package aic;

import aic.R8GuardChannel.Ref;
import aic.R8HostProviders.PinnedFile;
import aic.R8ProtectedNativeManagedPlan.Binding;
import aic.R8ProtectedNativeManagedPlan.LeaseIdentity;

import java.io.IOException;
import java.nio.file.Path;
import java.util.*;

/** The approved Darwin SDK and actual mapped libSystem population used by the protected mapping controller. */
final class R8MacBootstrapPins {
    private R8MacBootstrapPins(){}

    record ModulePin(String name,String uuid,String identitySha256,PinnedFile file,String cacheUuid){}
    record Debugger(Map<String,PinnedFile> headers,Map<String,Long> layout,Map<String,ModulePin> loaderModules){
        Debugger{headers=Map.copyOf(headers);layout=Map.copyOf(layout);loaderModules=Map.copyOf(loaderModules);}
    }
    // Actual macOS SDK 15.5 control ABI. Independently supplied SDK pin and
    // layout evidence must match before invoking ptrace or debug-thread state.
    private static final Map<String,Long> DEBUG_COMMON=Map.ofEntries(Map.entry("pt_attach",10L),Map.entry("pt_continue",7L),Map.entry("pt_detach",11L),Map.entry("wnohang",1L),
            Map.entry("sigstop",17L),Map.entry("sigtrap",5L),Map.entry("dyld_shared_cache_uuid_version",13L),Map.entry("dyld_shared_cache_uuid_offset",160L),Map.entry("dyld_shared_cache_uuid_bytes",16L));
    private static final Map<String,Long> X86_DEBUG_LAYOUT=Map.ofEntries(Map.entry("x86_debug_state64_flavor",11L),Map.entry("x86_debug_state64_count",16L),
            Map.entry("x86_debug_state64_dr0",0L),Map.entry("x86_debug_state64_dr6",48L),Map.entry("x86_debug_state64_dr7",56L));
    private static final Map<String,Long> ARM_DEBUG_LAYOUT=Map.ofEntries(Map.entry("arm_debug_state64_flavor",15L),Map.entry("arm_debug_state64_count",130L),
            Map.entry("arm_debug_state64_bvr",0L),Map.entry("arm_debug_state64_bcr",128L),Map.entry("arm_debug_state64_wvr",256L),
            Map.entry("arm_debug_state64_wcr",384L),Map.entry("arm_debug_state64_mdscr_el1",512L),Map.entry("arm_debug_state64_execute_control",0x1e5L));
    private static final Map<String,Long> LIVE_STOP_LAYOUT=Map.of("wuntraced",2L,"sigcont",19L);
    private static boolean debuggerLayout(Map<String,Long> actual,R8Product.Target target){
        Map<String,Long> expected=new LinkedHashMap<>(DEBUG_COMMON);expected.putAll(target==R8Product.Target.T_MX?X86_DEBUG_LAYOUT:ARM_DEBUG_LAYOUT);
        Map<String,Long> extended=new LinkedHashMap<>(expected);extended.putAll(LIVE_STOP_LAYOUT);return actual.equals(expected)||actual.equals(extended);
    }
    static boolean supportsLiveStop(Debugger debugger){return debugger!=null&&LIVE_STOP_LAYOUT.entrySet().stream().allMatch(e->Objects.equals(debugger.layout().get(e.getKey()),e.getValue()));}
    record Selection(PinnedFile source,Path sdkRoot,PinnedFile sdkVersion,String loaderPath,PinnedFile loaderFile,Map<String,PinnedFile> headers,
                     Map<String,Long> layout,Map<String,String> headerDigests,Map<String,ModulePin> modules,Debugger debugger){
        Selection{headers=Map.copyOf(headers);layout=Map.copyOf(layout);headerDigests=Map.copyOf(headerDigests);modules=Map.copyOf(modules);}
    }
    record Material(R8NativeMappedLedgerFactory.Darwin inputs,Ref approvedPins){
        Material{Objects.requireNonNull(inputs);Objects.requireNonNull(approvedPins);}
    }

    static Selection approved(R8HostProviders.Bound host){
        require(host.grant.host()==R8Product.Host.MACOS&&host.prepared.install.facilities() instanceof R8HostProviders.MacFacilities,"Actual Darwin installation unavailable");
        PinnedFile source=Objects.requireNonNull(host.prepared.install.proofFiles().get(R8HostProviders.ProofRole.SDK_IDENTITY));
        return approved(host.grant,source);
    }
    private static Selection approved(R8Policy.Grant grant,PinnedFile source){
        Map<String,Object> sdk=Json.object(Json.parse(R8GuardLauncher.readPinnedMetadata(source)));
        Map<String,Object> target=Json.object(sdk.get("native_target_installation"));
        require(grant.target().id.equals(target.get("target_id")),"Approved Darwin SDK target differs");
        Map<String,Object> linkInputs=Json.object(target.get("native_link_inputs")),linkSdk=Json.object(linkInputs.get("sdk"));
        Map<String,Object> loader=Json.object(linkInputs.get("loader"));String loaderPath=Json.text(loader.get("native_path"));
        require("/usr/lib/dyld".equals(loaderPath),"Approved Darwin native loader path differs");PinnedFile loaderFile=pin(loader.get("file"));
        Path root=Path.of(Json.text(linkSdk.get("physical_root")));PinnedFile sdkVersion=pin(linkSdk.get("version_file"));
        // Additional controller ABI evidence belongs to the independently approved SDK identity file.
        // It uses the same layout and image identity fields consumed by R8NativeMappingAuthorities.Mac.
        Map<String,Object> bootstrap=Json.object(sdk.get("darwin_bootstrap"));
        require(bootstrap.keySet().equals(Set.of("sdk_headers","sdk_abi","modules"))||bootstrap.keySet().equals(Set.of("sdk_headers","sdk_abi","modules","debugger")),"Approved Darwin bootstrap pin source differs");
        Map<String,PinnedFile> headers=new LinkedHashMap<>();Json.object(bootstrap.get("sdk_headers")).forEach((name,value)->headers.put(name,pin(value)));
        Map<String,Object> abi=Json.object(bootstrap.get("sdk_abi"));
        require("ACTUAL_NATIVE_BOOTSTRAP_SDK_ABI".equals(abi.get("kind"))&&"15.5".equals(abi.get("sdk_version"))&&"DARWIN_LP64".equals(abi.get("control_abi"))
                &&sdkVersion.sha256().equals(abi.get("sdk_version_sha256"))&&Boolean.TRUE.equals(abi.get("actual_sdk_layout_observed")),"Approved exact Darwin SDK ABI source unavailable");
        Map<String,Long> layout=new LinkedHashMap<>();Json.object(abi.get("layout")).forEach((key,value)->layout.put(key,number(value)));
        Map<String,String> headerDigests=new LinkedHashMap<>();Json.object(abi.get("header_digests")).forEach((key,value)->headerDigests.put(key,digest(value)));
        require(headerDigests.equals(headers.entrySet().stream().collect(java.util.stream.Collectors.toMap(Map.Entry::getKey,e->e.getValue().sha256()))),"Approved Darwin SDK header digests differ from selected pins");
        Map<String,ModulePin> modules=modulePins(bootstrap.get("modules"));
        Debugger debugger=null;
        if(bootstrap.containsKey("debugger")){
            var d=Json.object(bootstrap.get("debugger"));
            require(d.keySet().equals(Set.of("kind","sdk_version_sha256","actual_sdk_layout_observed","sdk_headers","layout","loader_modules"))
                    &&"ACTUAL_DARWIN_NATIVE_DEBUGGER_SDK_ABI".equals(d.get("kind"))&&sdkVersion.sha256().equals(d.get("sdk_version_sha256"))&&Boolean.TRUE.equals(d.get("actual_sdk_layout_observed")),"Approved Darwin debugger SDK source differs");
            Map<String,PinnedFile> debugHeaders=new LinkedHashMap<>();Json.object(d.get("sdk_headers")).forEach((name,value)->debugHeaders.put(name,pin(value)));
            Map<String,Long> debugLayout=new LinkedHashMap<>();Json.object(d.get("layout")).forEach((key,value)->debugLayout.put(key,number(value)));
            Set<String> expectedHeaders=grant.target()==R8Product.Target.T_MA
                    ?Set.of("sys/ptrace.h","sys/wait.h","sys/signal.h","mach/arm/thread_status.h","mach/arm/_structs.h")
                    :Set.of("sys/ptrace.h","sys/wait.h","sys/signal.h");
            require(debugHeaders.keySet().equals(expectedHeaders)&&debuggerLayout(debugLayout,grant.target()),"Approved Darwin debugger SDK ABI differs");
            debugger=new Debugger(debugHeaders,debugLayout,modulePins(d.get("loader_modules")));
        }
        return new Selection(source,root,sdkVersion,loaderPath,loaderFile,headers,layout,headerDigests,modules,debugger);
    }
    private static Map<String,ModulePin> modulePins(Object raw){
        Map<String,ModulePin> modules=new LinkedHashMap<>();
        for(var entry:Json.object(raw).entrySet()){
            String name=entry.getKey();Map<String,Object> selected=Json.object(entry.getValue());
            require(name.startsWith("/usr/lib/")&&name.equals(selected.get("module_path")),"Approved Darwin module name differs");
            String uuid=uuid(selected.get("image_uuid")),imageDigest=digest(selected.get("image_identity_sha256"));
            ModulePin module=switch(Json.text(selected.get("backing_kind"))){
                case "IMAGE_FILE" -> new ModulePin(name,uuid,imageDigest,pin(selected.get("actual_file_pin")),null);
                case "DYLD_SHARED_CACHE" -> new ModulePin(name,uuid,imageDigest,null,uuid(selected.get("cache_uuid")));
                default -> throw blocked("Approved Darwin module backing kind unavailable");
            };
            modules.put(name,module);
        }
        require(!modules.isEmpty(),"Approved Darwin library population unavailable");
        return Map.copyOf(modules);
    }
    static Debugger debugger(R8Policy.Grant grant,Selection selected,R8MacProtectedMapping.InstallationObservation actual,R8SymbolJson.Checkpoint check)throws IOException{
        require((grant.target()==R8Product.Target.T_MX||grant.target()==R8Product.Target.T_MA)&&selected.debugger()!=null&&selected.equals(approved(grant,selected.source())),"Actual Darwin debugger SDK and target module approval unavailable");
        Debugger debug=selected.debugger();Set<String> actualCache=new HashSet<>();
        for(var module:actual.modules())if(module.cacheUuid()!=null)actualCache.add(module.cacheUuid());
        for(var entry:debug.headers().entrySet()){
            check.check();var pin=entry.getValue();require(pin.path().equals(selected.sdkRoot().resolve("usr/include").resolve(entry.getKey()).toRealPath()),"Actual Darwin debugger SDK header path differs");
            grant.requireRoot(R8Policy.RootAccess.READ_ONLY,pin.path(),true);observeFile(pin,grant.profile().cap("per_file_bytes"));
        }
        for(var pin:debug.loaderModules().values()){
            check.check();if(pin.file()!=null){require(pin.file().path().equals(Path.of(pin.name()).toRealPath()),"Actual approved system dylib vnode path differs");grant.requireRoot(R8Policy.RootAccess.READ_ONLY,pin.file().path(),true);observeFile(pin.file(),grant.profile().cap("per_file_bytes"));}
            else require(actualCache.size()==1&&actualCache.contains(pin.cacheUuid()),"Actual approved target dyld shared cache differs from loaded controller cache");
        }
        return debug;
    }

    static Selection gateSelection(R8Policy.Grant grant,PinnedFile source,R8SymbolJson.Checkpoint check)throws IOException{
        require(grant.host()==R8Product.Host.MACOS,"Actual Darwin grant unavailable");Selection selected=approved(grant,source);
        Map<String,String> actual=R8MacProtectedMapping.observeApprovedSdk(grant,selected.sdkRoot(),selected.sdkVersion(),selected.headers(),selected.layout(),check);
        require(actual.equals(selected.headerDigests()),"Actual Darwin SDK headers differ from approved gate ABI");
        require(Path.of(selected.loaderPath()).toRealPath().equals(selected.loaderFile().path()),"Actual Darwin loader path differs from approved file");
        grant.requireRoot(R8Policy.RootAccess.READ_ONLY,selected.loaderFile().path(),true);observeFile(selected.loaderFile(),grant.profile().cap("per_file_bytes"));check.check();return selected;
    }

    /** An actual target header can be compared to independent approval even before the
     * complete target dependency and cache population is observable. */
    static Map<String,Object> compareTargetImage(Selection selected,String path,String uuid,String headerDigest){
        ModulePin pin=selected.modules().get(path);
        if(pin==null)return Json.obj("approved_header_pin_available",false,"approved_header_identity_verified",false,"actual_target_cache_binding_verified",false);
        require(pin.uuid().equals(uuid)&&pin.identitySha256().equals(headerDigest),"Actual target Darwin system image header differs from independent approval: "+path);
        return Json.obj("approved_header_pin_available",true,"approved_header_identity_verified",true,"actual_target_cache_binding_verified",false,
                "approved_sdk_identity_sha256",selected.source().sha256(),"approved_header_identity_sha256",pin.identitySha256());
    }

    static R8MacProtectedMapping.InstallationObservation observe(R8HostProviders.Bound host,Selection selected,R8SymbolJson.Checkpoint check)throws IOException,R8ExecutionGuard.GuardFailure{
        return observe(host.grant,host.prepared.install.facts(),selected,check);
    }
    static R8MacProtectedMapping.InstallationObservation observe(R8Policy.Grant grant,R8HostProviders.HostFacts facts,Selection selected,R8SymbolJson.Checkpoint check)throws IOException,R8ExecutionGuard.GuardFailure{
        require(selected.equals(approved(grant,selected.source())),"Actual approved Darwin bootstrap source changed");
        var observation=R8MacProtectedMapping.inspectInstallation(grant,facts,selected.sdkRoot(),selected.sdkVersion(),selected.headers(),selected.layout(),check);
        require(observation.sdkHeaderDigests().equals(selected.headerDigests())&&observation.sdkAbiLayout().equals(selected.layout()),"Actual Darwin SDK bytes or layout differ from independent approval");
        Set<String> observed=new HashSet<>();
        for(var module:observation.modules()){
            check.check();ModulePin approval=selected.modules().get(module.installName());
            require(approval!=null&&observed.add(module.installName())&&module.imageUuid().equals(approval.uuid())&&module.imageIdentitySha256().equals(approval.identitySha256())&&Objects.equals(module.cacheUuid(),approval.cacheUuid()),"Actual loaded Darwin image identity differs from approved source: "+module.installName());
            if(approval.file()!=null){PinnedFile file=approval.file();require(file.path().equals(Path.of(module.installName()).toRealPath()),"Actual standalone Darwin image path differs");grant.requireRoot(R8Policy.RootAccess.READ_ONLY,file.path(),true);observeFile(file,grant.profile().cap("per_file_bytes"));}
        }
        require(observed.equals(selected.modules().keySet()),"Actual loaded Darwin module population differs");
        return observation;
    }

    static Material retain(R8HostProviders.Bound host,Binding binding,LeaseIdentity lease,R8GuardSupervisor guard,
                           Selection selected,R8MacProtectedMapping.InstallationObservation initial,R8SymbolJson.Checkpoint check)throws IOException,R8ExecutionGuard.GuardFailure{
        require(binding.grant()==host.grant&&lease.operationId().equals(binding.plan().operationId())&&lease.action().equals(binding.plan().ref()),"Actual Darwin bootstrap lease differs from native action");
        var scope=guard.nativeAdmissionScope();require(scope.identity().equals(binding.plan().identity())&&scope.authorization().equals(lease.authorization())&&scope.workerBinding().equals(lease.binding())&&scope.resourceProfile().equals(lease.resourceProfile()),"Actual Darwin bootstrap proof is outside guard scope");
        guard.verifyControllerNativeProof(binding.actualControllerAdmission());
        Map<String,Object> provider=guard.readNativeAdmissionContent(scope.providerProfile());
        require(host.providerId().equals(provider.get("provider_id"))&&host.grant.host().id.equals(provider.get("host_id")),"Actual Darwin host profile differs");
        Ref hostApproval=Ref.read(provider.get("approved_control_effect_ref"));Map<String,Object> approval=guard.readNativeAdmissionContent(hostApproval);
        host.prepared.approvalRecord.forEach((key,value)->require(Objects.equals(value,approval.get(key)),"Actual Darwin control approval differs"));
        Ref owner=Ref.read(approval.get("actual_approval_ref"));guard.verifyNativeAdmissionReference(owner);require(owner.sha256().equals(host.prepared.install.controlApproval().digest()),"Actual Darwin owner control approval differs");
        Ref retained=Json.array(provider.get("source_evidence_refs")).stream().map(Ref::read).filter(ref->ref.artifactId().equals("host-proof-SDK_IDENTITY")&&ref.sha256().equals(selected.source().sha256())&&ref.sizeBytes()==selected.source().sizeBytes()).findFirst().orElseThrow(()->blocked("Exact approved Darwin SDK source was not retained"));
        require(Arrays.equals(guard.readNativeAdmissionBytes(retained),R8GuardLauncher.readPinnedMetadata(selected.source())),"Actual retained Darwin SDK source differs");
        var actual=observe(host,selected,check);require(initial.equals(actual),"Actual Darwin supervisor SDK/image observation changed");
        Ref pinApproval=guard.retainMetadata("darwin-native-bootstrap-pin-approval",merge(custody(host,binding,lease,"ACTUAL_DARWIN_BOOTSTRAP_PIN_APPROVAL"),Json.obj("actual_host_control_approval_ref",hostApproval.wire(),"actual_owner_approval_ref",owner.wire(),"actual_sdk_source_ref",retained.wire(),"actual_provider_profile_ref",scope.providerProfile().wire())));
        Ref abi=guard.retainMetadata("darwin-native-bootstrap-sdk-abi",merge(custody(host,binding,lease,"ACTUAL_NATIVE_BOOTSTRAP_SDK_ABI"),Json.obj("actual_pin_approval_ref",pinApproval.wire(),"sdk_version","15.5","control_abi","DARWIN_LP64","sdk_version_sha256",selected.sdkVersion().sha256(),"header_digests",actual.sdkHeaderDigests(),"layout",actual.sdkAbiLayout(),"actual_sdk_layout_observed",true)));
        Map<String,Object> pins=new LinkedHashMap<>(),moduleProofs=new LinkedHashMap<>();Map<String,R8MacProtectedMapping.Module> modules=new LinkedHashMap<>();
        pins.put("sdk_version",pinWire(selected.sdkVersion()));selected.headers().forEach((name,value)->pins.put("sdk:"+name,pinWire(value)));
        for(var observed:actual.modules()){
            check.check();ModulePin approved=selected.modules().get(observed.installName());Ref cache=null;
            if(approved.file()!=null)pins.put("module:"+observed.installName(),pinWire(approved.file()));
            else cache=guard.retainMetadata("darwin-native-bootstrap-cache-image",merge(custody(host,binding,lease,"ACTUAL_DARWIN_CACHE_IMAGE_BINDING"),Json.obj("schema","AIC.ActualDyldCacheImageBinding/1","actual_pin_approval_ref",pinApproval.wire(),"module_path",observed.installName(),"cache_uuid",observed.cacheUuid(),"image_uuid",observed.imageUuid(),"image_identity_sha256",observed.imageIdentitySha256(),"image_identity_basis","MACH_HEADER_64_AND_EXACT_LOAD_COMMAND_BYTES","actualLoadedImageVerified",true,"approvedImageIdentityVerified",true)));
            Ref image=guard.retainMetadata("darwin-native-bootstrap-module",merge(custody(host,binding,lease,"ACTUAL_NATIVE_BOOTSTRAP_LIBRARY_BINDING"),Json.obj("actual_pin_approval_ref",pinApproval.wire(),"module_path",observed.installName(),"image_uuid",observed.imageUuid(),"image_identity_sha256",observed.imageIdentitySha256(),"image_base",observed.imageBase().toString(),"resolved_exports",observed.actualSymbols(),"backing_kind",approved.file()!=null?"IMAGE_FILE":"DYLD_SHARED_CACHE","actual_file_pin",approved.file()==null?null:pinWire(approved.file()),"cache_uuid",observed.cacheUuid(),"actual_cache_image_ref",cache==null?null:cache.wire(),"actual_loaded_module_verified",true)));
            moduleProofs.put(observed.installName(),Json.obj("actual_module_ref",image.wire(),"actual_cache_image_ref",cache==null?null:cache.wire()));
            modules.put(observed.installName(),new R8MacProtectedMapping.Module(observed.installName(),observed.imageUuid(),approved.file(),image,cache));
        }
        Ref all=guard.retainMetadata("darwin-native-bootstrap-pin-bindings",merge(custody(host,binding,lease,"ACTUAL_NATIVE_BOOTSTRAP_PIN_BINDINGS"),Json.obj("actual_pin_approval_ref",pinApproval.wire(),"approved_pins",pins,"module_proofs",moduleProofs,"sdk_abi_ref",abi.wire(),"actual_pin_approval_verified",true,"actual_pin_identity_verified",true)));
        return new Material(new R8NativeMappedLedgerFactory.Darwin(selected.sdkRoot(),selected.sdkVersion(),selected.headers(),abi,modules),all);
    }

    static Map<String,Object> observationWire(Selection selected,R8MacProtectedMapping.InstallationObservation actual){
        return Json.obj("sdk_identity_sha256",selected.source().sha256(),"sdk_version_sha256",selected.sdkVersion().sha256(),"header_digests",actual.sdkHeaderDigests(),"sdk_abi_layout",actual.sdkAbiLayout(),"controller_pid",Integer.toString(actual.pid()),"controller_generation",actual.generation(),"page_bytes",Integer.toString(actual.pageBytes()),"actual_modules",actual.modules().stream().map(module->Json.obj("module_path",module.installName(),"image_uuid",module.imageUuid(),"image_identity_sha256",module.imageIdentitySha256(),"image_base",module.imageBase().toString(),"resolved_exports",module.actualSymbols(),"cache_uuid",module.cacheUuid())).toList());
    }

    private static void observeFile(PinnedFile pin,long limit){require(pin.sizeBytes()>0&&pin.sizeBytes()<=limit,"Actual Darwin system image exceeds admitted extent");String before=R8FileIdentity.identity(pin.path());byte[] bytes=R8FileIdentity.read(pin.path(),pin.sizeBytes());require(bytes.length==pin.sizeBytes()&&Archive.sha256(bytes).equals(pin.sha256())&&before.equals(R8FileIdentity.identity(pin.path())),"Actual approved Darwin file changed");}
    private static PinnedFile pin(Object value){Map<String,Object> row=Json.object(value);require(row.keySet().equals(Set.of("path","sha256","size_bytes")),"Exact Darwin bootstrap file pin required");return new PinnedFile(Path.of(Json.text(row.get("path"))),digest(row.get("sha256")),number(row.get("size_bytes")));}
    private static long number(Object value){return value instanceof Number n?n.longValue():R8Budget.unsigned(value);}
    private static String digest(Object value){String text=Json.text(value);require(text.matches("[0-9a-f]{64}"),"Actual Darwin digest invalid");return text;}
    private static String uuid(Object value){String text=Json.text(value);require(text.matches("[0-9a-f]{32}"),"Actual Darwin UUID invalid");return text;}
    private static Map<String,Object> pinWire(PinnedFile pin){return Json.obj("path",pin.path().toString(),"sha256",pin.sha256(),"size_bytes",Long.toString(pin.sizeBytes()));}
    private static Map<String,Object> custody(R8HostProviders.Bound host,Binding binding,LeaseIdentity lease,String kind){return Json.obj("kind",kind,"identity",binding.plan().identity(),"lease_id",lease.leaseId(),"lease",lease.wire(),"controller_admission_ref",binding.actualControllerAdmission().wire(),"provider",host.providerId(),"host_id",host.grant.host().id,"target_id",host.grant.target().id,"installation_sha256",host.prepared.installationDigest());}
    private static Map<String,Object> merge(Map<String,Object> target,Map<String,Object> fields){target.putAll(fields);return target;}
    private static AicException blocked(String why){return new AicException("E_ENFORCEMENT_UNAVAILABLE",why);}
    private static void require(boolean valid,String why){if(!valid)throw blocked(why);}
}
