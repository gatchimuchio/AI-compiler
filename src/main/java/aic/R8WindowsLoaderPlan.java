package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8GuardChannel.Ref;
import aic.R8WindowsFileIdentity.PinnedImage;
import jdk.incubator.foreign.MemoryAddress;
import java.io.IOException;
import java.nio.file.Path;
import java.util.*;

/** Exact PE image and dependency lock for the guard's pre-entry loader stop. */
final class R8WindowsLoaderPlan {
    private record File(Path path,String sha256,long bytes){ }
    record Loaded(long base,String fileId,String sha256,String deviceName){
        Map<String,Object> wire(){return Json.obj("base",Long.toUnsignedString(base),"file_identity",fileId,"sha256",sha256,"actual_device_path",deviceName);}
    }
    record LoadedPin(Loaded loaded,R8WindowsFileIdentity.PinnedImage pin){}
    private final R8GuardSupervisor supervisor;
    private final R8EffectBroker.Lease lease;
    private final long entry;
    private final String rootHash;
    private final Map<String,PinnedImage> pins=new LinkedHashMap<>();
    private final Set<String> required=new LinkedHashSet<>();
    private final Set<String> observed=new LinkedHashSet<>();
    private final List<Loaded> images=new ArrayList<>();
    private boolean retired,retirementComplete;

    private R8WindowsLoaderPlan(R8GuardSupervisor supervisor,R8EffectBroker.Lease lease,long entry,String rootHash){
        this.supervisor=supervisor;this.lease=lease;this.entry=entry;this.rootHash=rootHash;
    }

    static R8WindowsLoaderPlan admit(R8ExecutionGuard.Spec spec,R8SymbolJson.Checkpoint check)throws IOException {
        require(spec.control().get("actualGuardSupervisor") instanceof R8GuardSupervisor&&spec.control().get("actualNativeEffectLease") instanceof R8EffectBroker.Lease&&spec.control().get("grant") instanceof R8Policy.Grant,"Actual protected Windows loader admission unavailable");
        R8GuardSupervisor supervisor=(R8GuardSupervisor)spec.control().get("actualGuardSupervisor");
        R8Policy.Grant grant=(R8Policy.Grant)spec.control().get("grant");
        R8EffectBroker.Lease lease=(R8EffectBroker.Lease)spec.control().get("actualNativeEffectLease");
        String expectedMachine=switch(grant.target()){case T_WX->"AMD64";case T_WA->"ARM64";default->null;};
        require(expectedMachine!=null&&expectedMachine.equals(spec.control().get("hostNativeMachine"))&&expectedMachine.equals(spec.control().get("expectedProcessMachine"))&&lease.plan.operationId().equals(spec.operationId())&&lease.plan.identity().equals(supervisor.nativeAdmissionScope().identity()),"Actual Windows loader debugger scope or native host-target architecture differs");
        Map<String,Object> admission=supervisor.readNativeAdmissionContent(lease.plan.payload());
        require(!"SHARED_LIBRARY_CONSUMER".equals(admission.get("artifact_kind")),"A shared consumer requires separately admitted loader execution and anchors");
        ContentRef executable=ContentRef.read(admission.get("executable_or_loader_ref"));Ref actualSource=guardRef(executable);
        require(executable.sha256().equals(spec.control().get("executableSha256"))&&supervisor.nativeAdmissionPath(actualSource).equals(Path.of(spec.argv().get(0))),"Actual guarded executable differs from loader plan");
        Map<String,Object> runner=supervisor.readNativeAdmissionContent(guardRef(ContentRef.read(admission.get("runner_ref"))));
        var linked=R8NativeRunnerPreparation.validateLinkEvidence(Json.object(runner.get("native_link_evidence")),executable,grant.target(),lease.plan.identity(),r->supervisor.readNativeAdmissionContent(guardRef(r)));
        Map<String,Object> structure=R8NativeImageReader.read(grant.target(),R8Product.ArtifactKind.EXE,supervisor.readNativeArtifactBytes(actualSource),grant.profile().cap("artifact_bytes"),check);
        for(Object value:Json.array(structure.get("tls")))require(Json.array(Json.object(value).get("callbacks")).isEmpty(),"Generated PE TLS callbacks cannot execute before native startup publication");
        long entry=R8Budget.unsigned(structure.get("entry"));require(entry>0,"Actual PE entry RVA unavailable");
        Path system=Path.of(Objects.requireNonNull(System.getenv("SystemRoot")),"System32").toRealPath();
        Map<String,File> exact=new LinkedHashMap<>();Set<String> mandatory=new LinkedHashSet<>();
        // The dependency closure is the existing adopted linker contract. Non-system
        // dependencies with loader-time execution require a separate guarded admission.
        Map<String,Object> closure=supervisor.readNativeAdmissionContent(guardRef(linked.dependencyClosure()));
        require("NativeDependencyClosure".equals(closure.get("kind"))&&grant.target().id.equals(closure.get("target"))&&linked.original().wire().equals(closure.get("root_image_ref")),"Actual Windows loader dependency closure differs");
        for(Object row:Json.array(closure.get("actual_dependencies"))){
            check.check();Map<String,Object> dependency=Json.object(row);
            String name=Json.text(dependency.get("loader_name")).toLowerCase(Locale.ROOT);
            ContentRef image=ContentRef.read(dependency.get("actual_image_ref"));
            Map<String,Object> acquisition=supervisor.readNativeAdmissionContent(guardRef(ContentRef.read(dependency.get("actual_acquisition_ref"))));
            Path path=Path.of(Json.text(Json.object(acquisition.get("actual_acquisition")).get("absolute_path"))).toRealPath();
            require(name.equalsIgnoreCase(path.getFileName().toString()),"Actual dependency path and loader identity differ");
            Map<String,Object> observed=Json.object(dependency.get("actual_native_observation"));
            if(!system.equals(path.getParent())){
                require(Json.object(observed.get("loader")).get("dll_entry_rva")==null,"Non-system dependency DLL entry cannot execute before startup publication");
                for(Object tls:Json.array(observed.get("tls")))require(Json.array(Json.object(tls).get("callbacks")).isEmpty(),"Non-system dependency TLS callback cannot execute before startup publication");
            }
            merge(exact,name,new File(path,image.sha256(),image.sizeBytes()));mandatory.add(name);
        }
        // Implicit Windows loader images need an independent approved module pin.
        // Merely being a DLL in System32 does not confer execution authority.
        Map<String,Object> provider=supervisor.readNativeAdmissionContent(supervisor.nativeAdmissionScope().providerProfile());
        for(Object ref:Json.array(provider.get("source_evidence_refs"))){
            Ref proof=Ref.read(ref);if(!Set.of("host-proof-ISOLATION","host-proof-PRIVILEGE_SCOPE").contains(proof.artifactId()))continue;
            Map<String,Object> source=supervisor.readNativeAdmissionContent(proof);
            if(!source.containsKey("windows_native_mapping_module_pins"))continue;
            Map<String,Object> extension=Json.object(source.get("windows_native_mapping_module_pins"));
            String pinArchitecture=grant.target()==R8Product.Target.T_WX?"X86_64":"AARCH64";
            require("AIC.WindowsNativeMappingModulePins/1".equals(extension.get("schema"))&&Objects.equals(provider.get("actual_os_build"),extension.get("actual_os_build"))&&pinArchitecture.equals(extension.get("control_architecture")),"Actual approved loader module pin scope differs");
            for(var item:Json.object(extension.get("modules")).entrySet()){
                check.check();String name=item.getKey();Map<String,Object> raw=Json.object(item.getValue());
                require(Set.of("kernel32.dll","advapi32.dll","kernelbase.dll","sechost.dll","ntdll.dll").contains(name),"Actual implicit loader module is outside approved system population");
                Path path=Path.of(Json.text(raw.get("path")));
                require(system.resolve(name).toRealPath().equals(path),"Actual approved implicit loader module path differs");
                merge(exact,name,new File(path,Json.text(raw.get("sha256")),R8Budget.unsigned(raw.get("size_bytes"))));
            }
        }
        require(exact.containsKey("ntdll.dll"),"Actual trusted implicit Windows loader image pin unavailable");
        mandatory.add("ntdll.dll");
        R8WindowsLoaderPlan plan=new R8WindowsLoaderPlan(supervisor,lease,entry,executable.sha256());
        try{
            for(var item:exact.entrySet()){
                check.check();File selected=item.getValue();require(selected.bytes()>0&&selected.bytes()<=grant.profile().cap("per_file_bytes"),"Actual loader DLL exceeds admitted byte extent");
                PinnedImage pin=R8FileIdentity.pinWindowsExecutable(selected.path(),selected.sha256(),selected.bytes());
                plan.pins.put(item.getKey(),pin);require(pin.size()==selected.bytes(),"Actual loader DLL pin extent differs");
            }
            plan.required.addAll(mandatory);return plan;
        }catch(IOException|RuntimeException failure){if(!plan.retire())failure.addSuppressed(new IOException("Actual loader pin close unresolved"));throw failure;}
    }

    long entry(){return entry;}
    String rootHash(){return rootHash;}
    /** Resolve one exact admitted dependency occurrence to its retained, non-replaceable file pin. */
    LoadedPin loadedImage(R8GuardChannel.Ref image){
        require(!retired&&image!=null,"Actual admitted loaded image reference unavailable");
        List<Loaded> occurrences=images.stream().filter(actual->actual.sha256().equals(image.sha256())).toList();
        require(occurrences.size()==1,"Actual dependency image occurrence is absent or ambiguous at the loader stop");
        Loaded occurrence=occurrences.get(0);
        List<R8WindowsFileIdentity.PinnedImage> exact=pins.values().stream().filter(pin->pin.sha256().equals(image.sha256())
                &&pin.size()==image.sizeBytes()&&pin.fileId().equals(occurrence.fileId())
                &&pin.deviceName().equalsIgnoreCase(occurrence.deviceName())).toList();
        require(exact.size()==1,"Actual loaded dependency does not resolve to one retained image pin");
        try{exact.get(0).verify();}catch(IOException failure){throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual loaded dependency pin changed after the loader stop");}
        return new LoadedPin(occurrence,exact.get(0));
    }
    void observe(MemoryAddress source,long imageBase)throws IOException{
        require(!retired&&imageBase>0,"Actual live loader image occurrence unavailable");
        List<Map.Entry<String,PinnedImage>> exact=new ArrayList<>();
        for(var pin:pins.entrySet())if(pin.getValue().matchesDebugHandle(source))exact.add(pin);
        require(exact.size()==1,"Loader attempted a DLL outside the protected dependency and approved OS pin population");
        var selected=exact.get(0);require(observed.add(selected.getKey()),"Repeated loader image admission");PinnedImage pin=selected.getValue();
        images.add(new Loaded(imageBase,pin.fileId(),pin.sha256(),pin.deviceName()));
    }
    boolean trustedInitialBreakpoint(String actualDevice){PinnedImage loader=pins.get("ntdll.dll");return loader!=null&&observed.contains("ntdll.dll")&&loader.deviceName().equalsIgnoreCase(actualDevice);}
    Ref stopped(R8GuardChannel.Ref gate,R8ActorLedger.ActorRecord root,long imageBase,long address,long teb,long primaryThread,long initialBreak,boolean debuggerDetached)throws IOException{
        require(!retired&&observed.containsAll(required)&&address==Math.addExact(imageBase,entry)&&teb>0&&primaryThread>0&&initialBreak>0,"Actual Windows loader completion or dependency population incomplete");
        for(PinnedImage pin:pins.values())pin.verify();
        return supervisor.retainMetadata("actual-windows-loader-entry-stop",Json.obj("kind","ACTUAL_WINDOWS_PREPAYLOAD_LOADER_STOP","identity",lease.plan.identity(),"lease_id",lease.id,"actual_root_gate_ref",gate.wire(),"actual_root_birth_ref",root.birth().observation().wire(),"actual_exe_sha256",rootHash,"actual_image_base",Long.toUnsignedString(imageBase),"actual_entry_rva",Long.toUnsignedString(entry),"actual_entry_address",Long.toUnsignedString(address),"actual_thread_local_base",Long.toUnsignedString(teb),"actual_primary_thread_id",Long.toUnsignedString(primaryThread),"actual_ntdll_breakpoint",Long.toUnsignedString(initialBreak),"actual_loader_images",images.stream().map(Loaded::wire).toList(),"actual_payload_entry_unexecuted",true,"actual_entry_breakpoint_retired",true,"actual_debugger_detached_primary_suspended",debuggerDetached,"actual_debugger_retained_primary_suspended",!debuggerDetached));
    }
    boolean retire(){if(retired)return retirementComplete;retired=true;boolean complete=true;for(PinnedImage pin:pins.values())complete&=pin.closeKnown();retirementComplete=complete;return complete;}
    private static void merge(Map<String,File> exact,String name,File selected){File prior=exact.putIfAbsent(name,selected);require(prior==null||prior.equals(selected),"Conflicting actual loader image pins");}
    private static Ref guardRef(ContentRef r){require(r.present(),"Actual retained loader source unavailable");return new Ref(r.artifactId(),r.sha256(),r.sizeBytes(),r.mediaType(),r.location());}
    private static void require(boolean yes,String reason){if(!yes)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",reason);}
}
