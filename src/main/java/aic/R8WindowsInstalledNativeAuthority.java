package aic;

import aic.R8GuardChannel.Ref;
import aic.R8ProtectedNativeManagedPlan.*;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.AclFileAttributeView;
import java.util.*;
import java.util.function.Supplier;

/** Windows native selection for the approved installed controller and held startup source. */
final class R8WindowsInstalledNativeAuthority implements R8NativeManagedAuthority.WindowsSelectionProducer {
    private final R8HostProviders.Bound host;
    private final R8ProtectedActorAuthority actors;
    private final R8NativeManagedAuthority.RunAdmission admission;
    private final Path root;
    private final Map<String,Object> initialRoot;

    private R8WindowsInstalledNativeAuthority(R8HostProviders.Bound host,R8ProtectedActorAuthority actors,Supplier<R8GuardSupervisor> supervisor,Path root,Map<String,Object> initialRoot){
        this.host=host;this.actors=actors;this.root=root;this.initialRoot=initialRoot;admission=new R8NativeManagedAuthority.RunAdmission(host.grant,host,actors,supervisor);
    }
    private static void require(boolean valid,String message){if(!valid)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",message);}
    static R8WindowsInstalledNativeAuthority install(R8Policy.Grant grant,R8HostProviders.Bound host,R8ProtectedActorAuthority actors,Supplier<R8GuardSupervisor> supervisor)throws IOException{
        R8HostProviders.Architecture expected=switch(grant.target()){case T_WX->R8HostProviders.Architecture.X86_64;case T_WA->R8HostProviders.Architecture.AARCH64;default->null;};
        require(expected!=null&&grant==host.grant&&grant.host()==R8Product.Host.WINDOWS
                &&host.prepared.install.facts().nativeArchitecture()==expected
                &&R8HostProviders.windowsControlRouteAllowed(host.prepared.install.facts().controlArchitecture(),host.prepared.install.facts().nativeArchitecture())
                &&host.prepared.install.facilities() instanceof R8HostProviders.WindowsFacilities,"Actual Windows native target-compatible controller unavailable");
        require(host.adapters.windowsIsolation()!=null,"Actual independently authenticated Windows isolation controller unavailable");
        Path root=host.prepared.install.workingRoot();grant.require(R8Policy.Action.WRITE_STAGING);grant.requireRoot(R8Policy.RootAccess.CREATE_PRIVATE,root,true);
        return new R8WindowsInstalledNativeAuthority(host,actors,supervisor,root,observeRoot(root));
    }
    private static Map<String,Object> observeRoot(Path path)throws IOException{
        Archive.directoryAttributes(path);String identity=R8FileIdentity.identity(path);
        var view=Files.getFileAttributeView(path,AclFileAttributeView.class,LinkOption.NOFOLLOW_LINKS);require(view!=null,"Actual Windows controller root ACL unavailable");
        var owner=view.getOwner();var rows=view.getAcl();var current=path.getFileSystem().getUserPrincipalLookupService().lookupPrincipalByName(System.getProperty("user.name"));
        require(owner.equals(current)&&Archive.privateDirectory(path,false)&&owner.equals(view.getOwner())&&rows.equals(view.getAcl())&&identity.equals(R8FileIdentity.identity(path)),"Actual Windows controller-only root ACL or identity unavailable");
        return Json.obj("path",path.toString(),"identity",identity,"owner",owner.getName(),"actual_acl",rows.stream().map(row->Json.obj("principal",row.principal().getName(),"type",row.type().name(),"permissions",row.permissions().stream().map(Enum::name).sorted().toList(),"flags",row.flags().stream().map(Enum::name).sorted().toList())).toList());
    }
    synchronized Map<String,Object> readback(){Map<String,Object> caps=new LinkedHashMap<>();for(String field:List.of("native_steps","native_stack_depth","native_heap","native_threads","native_cpu_time","native_memory","native_wall_time","process_tree_limit","child_count"))caps.put(field,Long.toString(host.grant.profile().cap(field)));
        return Json.obj("kind","ACTUAL_WINDOWS_NATIVE_CONTROLLER_INSTALLATION","state","CONFIGURED","provider_id",host.providerId(),"host_id",host.grant.host().id,"target_id",host.grant.target().id,"authorization_sha256",host.grant.authorizationDigest(),"installation_sha256",host.prepared.installationDigest(),"actual_controller_root",initialRoot,"actual_control_limits",caps,"physical_runtime_admission","LEASE_REQUIRED","actual_completed_native_execution",false);}

    @Override public synchronized R8NativeManagedAuthority.WindowsSelection admit(R8EffectBroker.Plan plan,R8HostProviders.Launch launch,R8Policy.Grant grant,Map<String,Long> bounds,List<R8EffectBroker.FileAllowance> files,Map<R8EffectBroker.EffectKey,R8EffectBroker.Usage> effects,long deadline){
        var context=admission.context(plan,launch,grant,deadline);var guard=context.guard();
        require(host.adapters.windowsIsolation()!=null,"Actual Windows isolated controller unavailable");
        try{require(initialRoot.equals(observeRoot(root)),"Actual Windows protected root changed since installation");}catch(IOException failure){throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual Windows protected root observation unavailable");}
        Ref install=guard.retainMetadata("windows-native-controller-installation",readback());
        Ref containment=guard.retainMetadata("windows-native-selection-containment",Json.obj("kind","WINDOWS_NATIVE_SELECTION_CONTAINMENT_REQUIREMENT","identity",plan.identity(),"action_plan_ref",plan.ref().wire(),"actual_installation_ref",install.wire(),"actual_launch_argv",launch.arguments(),"actual_launch_root",launch.approvedRoot().toString(),"actual_process_limit",Long.toString(launch.processLimit()),"actual_cpu_ms",Long.toString(launch.cpuMs()),"actual_rss_bytes",Long.toString(launch.rssBytes()),"actual_wall_ms",Long.toString(launch.wallMs()),"actual_effect_admission","INDEPENDENT_LEASE_PREFLIGHT_AND_ARM_REQUIRED","selected_effects",effects.keySet().stream().map(k->Json.obj("effect_id",k.effectId(),"service_id",k.serviceId(),"resource_id",k.resourceId())).toList(),"actual_effect_bounds",effects.entrySet().stream().map(e->Json.obj("effect_id",e.getKey().effectId(),"service_id",e.getKey().serviceId(),"resource_id",e.getKey().resourceId(),"uses",Long.toString(e.getValue().uses()),"bytes",Long.toString(e.getValue().bytes()))).toList()));
        var selected=admission.admit(context,plan,launch,bounds,files,install,containment);
        return new R8NativeManagedAuthority.WindowsSelection(selected.binding(),(lease,binding,prior,actualFiles,until)->materialize(guard,lease,binding,selected.worker(),prior,actualFiles,files,effects,containment,until),admission);
    }
    private R8NativeManagedAuthority.WindowsLeaseSourceMaterial materialize(R8GuardSupervisor guard,LeaseIdentity lease,Binding binding,Worker worker,R8NativeBudgetBridge.Prior prior,List<R8EffectBroker.FileAllowance> actualFiles,List<R8EffectBroker.FileAllowance> selectedFiles,Map<R8EffectBroker.EffectKey,R8EffectBroker.Usage> effects,Ref containment,long deadline){
        R8SymbolJson.Checkpoint check=()->require(System.nanoTime()-deadline<0,"Actual Windows startup selection deadline elapsed");check.check();require(prior.matches(lease)&&actualFiles.equals(selectedFiles),"Actual Windows startup selection lease changed");
        final Map<String,Object> current;try{current=observeRoot(root);require(initialRoot.equals(current),"Actual Windows exclusive root changed");}catch(IOException failure){throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual Windows exclusive root readback unavailable");}
        var controller=actors.ledger().snapshot().actors().stream().filter(a->a.state()==R8ActorLedger.State.LIVE&&a.actor().admission().intent().role()==R8ActorLedger.Role.SUPERVISOR&&a.actor().birth().identity().pid()==ProcessHandle.current().pid()).map(R8ActorLedger.ActorView::actor).findFirst().orElseThrow(()->new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual Windows supervisor actor unavailable"));
        Ref os=guard.retainMetadata("windows-native-exclusive-root-observation",Json.obj("kind","ACTUAL_WINDOWS_NATIVE_EXCLUSIVE_ROOT_OBSERVATION","identity",binding.plan().identity(),"lease_id",lease.leaseId(),"actual_root",current));
        Ref exclusive=guard.retainMetadata("windows-native-bootstrap-private-root",Json.obj("kind","ACTUAL_NATIVE_BOOTSTRAP_PRIVATE_ROOT","identity",binding.plan().identity(),"lease_id",lease.leaseId(),"lease",lease.wire(),"controller_admission_ref",binding.actualControllerAdmission().wire(),"provider",host.providerId(),"host_id",host.grant.host().id,"target_id",host.grant.target().id,"installation_sha256",host.prepared.installationDigest(),"root_path",root.toString(),"root_identity",current.get("identity"),"supervisor_birth_ref",controller.birth().observation().wire(),"actual_supervisor_os_generation",controller.birth().identity().generation(),"controller_pid",Long.toString(ProcessHandle.current().pid()),"controller_java_generation",ProcessHandle.current().info().startInstant().orElseThrow().toString(),"actual_os_control_ref",os.wire(),"controller_only_access_verified",true,"native_payload_unstarted",true));
        var provider=guard.readNativeAdmissionContent(guard.nativeAdmissionScope().providerProfile());Ref modules=null;
        for(Object value:Json.array(provider.get("source_evidence_refs"))){Ref ref=Ref.read(value);if(Set.of("host-proof-ISOLATION","host-proof-PRIVILEGE_SCOPE").contains(ref.artifactId())){var body=guard.readNativeAdmissionContent(ref);if(body.containsKey("windows_native_mapping_module_pins")){require(modules==null,"Actual approved Windows module pin source ambiguous");modules=ref;}}}
        var pins=R8WindowsBootstrapPins.observe(binding,lease,guard,host,modules,check);
        var source=new R8WindowsInstalledStartupSource(binding,guard,worker,containment,actualFiles,pins,effects);
        return new R8NativeManagedAuthority.WindowsLeaseSourceMaterial(root,exclusive,pins.approvedPins(),pins.windows(),source,check);
    }
}
