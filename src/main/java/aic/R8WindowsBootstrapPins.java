package aic;

import aic.R8GuardChannel.Ref;
import aic.R8HostProviders.PinnedFile;
import aic.R8HostProviders.ProofRole;
import aic.R8ProtectedNativeManagedPlan.Binding;
import aic.R8ProtectedNativeManagedPlan.LeaseIdentity;
import java.io.IOException;
import java.nio.file.Path;
import java.util.*;

/** Observes only system modules covered by the independently approved host installation. */
final class R8WindowsBootstrapPins {
    private R8WindowsBootstrapPins(){}
    private static final Set<String> MODULES=Set.of("kernel32.dll","advapi32.dll","kernelbase.dll","sechost.dll","ntdll.dll");
    record Source(R8NativeMappedLedgerFactory.Windows windows,Ref approvedPins){Source{Objects.requireNonNull(windows);Objects.requireNonNull(approvedPins);}}

    /** The optional module list must be part of an existing approved/pinned host proof, not a newly supplied approval. */
    static Source observe(Binding binding,LeaseIdentity lease,R8GuardSupervisor guard,R8HostProviders.Bound host,Ref actualMappingModuleSource,R8SymbolJson.Checkpoint check){
        Objects.requireNonNull(binding);Objects.requireNonNull(lease);Objects.requireNonNull(guard);Objects.requireNonNull(host);Objects.requireNonNull(check);
        R8HostProviders.Architecture expected=switch(binding.grant().target()){case T_WX->R8HostProviders.Architecture.X86_64;case T_WA->R8HostProviders.Architecture.AARCH64;default->null;};
        require(expected!=null&&host.grant==binding.grant()&&host.grant.host()==R8Product.Host.WINDOWS&&host.prepared.install.facts().controlArchitecture()==expected&&host.prepared.install.facts().nativeArchitecture()==expected
                &&host.prepared.install.facilities() instanceof R8HostProviders.WindowsFacilities,"Actual approved Windows bootstrap installation unavailable");
        require(lease.runId().equals(binding.plan().identity().get("run_id"))&&lease.sessionId().equals(binding.plan().sessionId())&&lease.operationId().equals(binding.plan().operationId())&&lease.actorId().equals(binding.plan().actorId())
                &&lease.guardIdentity().equals(binding.guardIdentity())&&lease.action().equals(binding.plan().ref())&&lease.binding().equals(binding.plan().binding())&&lease.authorization().equals(binding.plan().authorization())&&lease.resourceProfile().equals(binding.plan().resourceProfile()),"Actual Windows bootstrap pin lease differs");
        var current=guard.nativeAdmissionScope();require(current.identity().equals(binding.plan().identity())&&current.authorization().equals(lease.authorization())&&current.workerBinding().equals(lease.binding())&&current.resourceProfile().equals(lease.resourceProfile()),"Actual protected Windows bootstrap pin scope differs");
        guard.verifyControllerNativeProof(binding.actualControllerAdmission());
        Map<String,Object> provider=guard.readNativeAdmissionContent(current.providerProfile());
        require(host.providerId().equals(provider.get("provider_id"))&&host.grant.host().id.equals(provider.get("host_id"))&&host.prepared.install.facts().actualOsBuild().equals(provider.get("actual_os_build")),"Actual Windows provider profile differs from approved installation");
        Ref hostApproval=Ref.read(provider.get("approved_control_effect_ref"));Map<String,Object> approval=guard.readNativeAdmissionContent(hostApproval);
        host.prepared.approvalRecord.forEach((key,value)->require(Objects.equals(approval.get(key),value),"Actual host control approval scope differs: "+key));
        Ref original=Ref.read(approval.get("actual_approval_ref"));guard.verifyNativeAdmissionReference(original);
        require(host.prepared.install.controlApproval().digest().equals(original.sha256())&&host.prepared.install.controlApproval().digest().equals(Archive.sha256(guard.readNativeAdmissionBytes(original))),"Actual retained owner host approval bytes differ");
        R8HostProviders.WindowsFacilities facilities=(R8HostProviders.WindowsFacilities)host.prepared.install.facilities();
        Map<String,PinnedFile> selected=new TreeMap<>();selected.put("kernel32.dll",facilities.kernel32());selected.put("advapi32.dll",facilities.advapi());
        Map<String,Object> moduleSource=null;
        if(actualMappingModuleSource!=null){
            moduleSource=readApprovedModuleSource(host,guard,provider,actualMappingModuleSource,check);
            Map<String,Object> extension=Json.object(moduleSource.get("windows_native_mapping_module_pins"));
            String architecture=expected==R8HostProviders.Architecture.X86_64?"X86_64":"AARCH64";
            require(extension.keySet().equals(Set.of("schema","actual_os_build","control_architecture","modules"))&&"AIC.WindowsNativeMappingModulePins/1".equals(extension.get("schema"))
                    &&host.prepared.install.facts().actualOsBuild().equals(extension.get("actual_os_build"))&&architecture.equals(extension.get("control_architecture")),"Approved module pin population has a different host/ABI scope");
            for(var item:Json.object(extension.get("modules")).entrySet()){
                Map<String,Object> raw=Json.object(item.getValue());require(MODULES.contains(item.getKey())&&raw.keySet().equals(Set.of("path","sha256","size_bytes")),"Additional mapping module pin is outside the admitted Win32 module population");
                PinnedFile pin=new PinnedFile(Path.of(Json.text(raw.get("path"))),Json.text(raw.get("sha256")),R8Budget.unsigned(raw.get("size_bytes")));
                PinnedFile old=selected.putIfAbsent(item.getKey(),pin);require(old==null||old.equals(pin),"Additional approved module conflicts with the exact facility pin");
            }
        }
        try{
            Path system=approvedSystemDirectory(facilities);Map<String,Object> approvedPins=new LinkedHashMap<>(),moduleProofs=new LinkedHashMap<>();
            Ref pinApproval=guard.retainMetadata("native-windows-bootstrap-pin-approval",merge(scope(binding,lease,host,"ACTUAL_WINDOWS_BOOTSTRAP_PIN_APPROVAL"),Json.obj("actual_host_control_approval_ref",hostApproval.wire(),"actual_owner_approval_ref",original.wire(),
                    "actual_provider_profile_ref",current.providerProfile().wire(),"additional_module_source_ref",actualMappingModuleSource==null?null:actualMappingModuleSource.wire(),"approved_modules",selected.entrySet().stream().map(e->Json.obj("module",e.getKey(),"pin",pinWire(e.getValue()))).toList())));
            for(var item:selected.entrySet()){
                check.check();String name=item.getKey();PinnedFile pin=item.getValue();require(pin.path().equals(system.resolve(name).toRealPath()),"Actual approved module is not the selected system image: "+name);
                String identity=observePin(pin,binding.grant().profile().cap("per_file_bytes"),check);
                Ref observed=guard.retainMetadata("native-windows-bootstrap-module",merge(scope(binding,lease,host,"ACTUAL_WINDOWS_BOOTSTRAP_LIBRARY_BINDING"),Json.obj("module",name,"actual_pin_approval_ref",pinApproval.wire(),"actual_physical_path",pin.path().toString(),"actual_file_identity",identity,"actual_file_sha256",pin.sha256(),"actual_file_bytes",Long.toString(pin.sizeBytes()),"actual_system_directory",system.toString(),"pin_verified",true)));
                approvedPins.put(name,pinWire(pin));moduleProofs.put(name,Json.obj("actual_module_ref",observed.wire()));
            }
            check.check();require(system.equals(approvedSystemDirectory(facilities)),"Actual approved system directory changed during pin observation");
            Ref approved=guard.retainMetadata("native-windows-bootstrap-approved-pins",merge(scope(binding,lease,host,"ACTUAL_NATIVE_BOOTSTRAP_PIN_BINDINGS"),Json.obj("actual_pin_approval_ref",pinApproval.wire(),"approved_pins",approvedPins,"module_proofs",moduleProofs,"sdk_abi_ref",null,"actual_pin_approval_verified",true,"actual_pin_identity_verified",true)));
            return new Source(new R8NativeMappedLedgerFactory.Windows(selected),approved);
        }catch(IOException failure){throw unavailable("Actual approved Windows system module identity cannot be read");}
    }

    private static Map<String,Object> readApprovedModuleSource(R8HostProviders.Bound host,R8GuardSupervisor guard,Map<String,Object> provider,Ref source,R8SymbolJson.Checkpoint check){
        require(Json.array(provider.get("source_evidence_refs")).stream().map(Ref::read).anyMatch(source::equals),"Module pin source is absent from actual host provider evidence");
        PinnedFile pinned=null;
        for(ProofRole role:List.of(ProofRole.ISOLATION,ProofRole.PRIVILEGE_SCOPE)){
            PinnedFile candidate=host.prepared.install.proofFiles().get(role);
            if(candidate!=null&&source.artifactId().equals("host-proof-"+role.name())&&source.sha256().equals(candidate.sha256())&&source.sizeBytes()==candidate.sizeBytes())pinned=candidate;
        }
        require(pinned!=null,"Module pin source is not an approved installation control proof");
        check.check();String before=R8FileIdentity.identity(pinned.path());byte[] retained=guard.readNativeAdmissionBytes(source),actual=R8FileIdentity.read(pinned.path(),pinned.sizeBytes());
        require(actual.length==pinned.sizeBytes()&&Arrays.equals(actual,retained)&&Archive.sha256(actual).equals(pinned.sha256())&&before.equals(R8FileIdentity.identity(pinned.path())),"Actual approved module-list source changed");
        return Json.object(Json.parse(retained));
    }
    private static Path approvedSystemDirectory(R8HostProviders.WindowsFacilities facilities)throws IOException{
        String windows=System.getenv("SystemRoot");require(windows!=null&&!windows.isBlank(),"Actual Windows system root unavailable");
        Path system=Path.of(windows,"System32").toRealPath();
        require(facilities.kernel32().path().equals(system.resolve("kernel32.dll").toRealPath())&&facilities.advapi().path().equals(system.resolve("advapi32.dll").toRealPath()),"Actual approved system module directory differs");return system;
    }
    private static String observePin(PinnedFile pin,long cap,R8SymbolJson.Checkpoint check){
        require(pin.sizeBytes()>0&&pin.sizeBytes()<=cap,"Actual system module exceeds admitted verification extent");
        String before=R8FileIdentity.identity(pin.path());byte[] actual=R8FileIdentity.read(pin.path(),pin.sizeBytes());check.check();
        require(actual.length==pin.sizeBytes()&&Archive.sha256(actual).equals(pin.sha256())&&before.equals(R8FileIdentity.identity(pin.path())),"Actual approved system module bytes or identity changed");return before;
    }
    private static Map<String,Object> pinWire(PinnedFile pin){return Json.obj("path",pin.path().toString(),"sha256",pin.sha256(),"size_bytes",Long.toString(pin.sizeBytes()));}
    private static Map<String,Object> scope(Binding b,LeaseIdentity lease,R8HostProviders.Bound host,String kind){return Json.obj("kind",kind,"identity",b.plan().identity(),"lease_id",lease.leaseId(),"lease",lease.wire(),"controller_admission_ref",b.actualControllerAdmission().wire(),"provider",host.providerId(),"host_id",host.grant.host().id,"target_id",host.grant.target().id,"installation_sha256",host.prepared.installationDigest());}
    private static Map<String,Object> merge(Map<String,Object> target,Map<String,Object> fields){target.putAll(fields);return target;}
    private static AicException unavailable(String reason){return new AicException("E_ENFORCEMENT_UNAVAILABLE",reason);}
    private static void require(boolean valid,String reason){if(!valid)throw unavailable(reason);}
}
