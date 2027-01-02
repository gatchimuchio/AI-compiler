package aic;

import aic.R8EffectBroker.EffectKey;
import aic.R8GuardChannel.Ref;
import aic.R8NativeServiceEvidenceRegistry.Key;
import aic.R8NativeServiceEvidenceRegistry.Ticket;
import aic.R8NativeServiceEffectBackend.DeleteRefusal;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.file.Path;
import java.time.Instant;
import java.util.*;
import jdk.incubator.foreign.MemoryAddress;

/** Windows implementation of the host-neutral native service effect boundary. */
final class R8WindowsServiceEffects extends R8NativeServiceEffectBackend {
    private static final String IDENTITY_SERVICE="file.identity.observe";

    private static final class HeldIdentity {
        final R8WindowsRootedIdentity.Observation observation;
        final EffectKey effect;
        final Path root;
        final byte[] relative;
        final IdentityKey key;
        HeldIdentity(R8WindowsRootedIdentity.Observation observation,EffectKey effect,Path root,byte[] relative,IdentityKey key){
            this.observation=observation;this.effect=effect;this.root=root;this.relative=relative.clone();this.key=key;
        }
    }

    private final R8WindowsStartupCoordinator.TargetMaterial material;
    private final R8EffectBroker.Lease lease;
    private final R8NativeServiceEvidenceRegistry registry;
    private final R8GuardSupervisor supervisor;
    private final R8WindowsRootedIdentity endpoint;
    private final R8SymbolJson.Checkpoint check;
    private final Map<HandleKey,HeldIdentity> held=new LinkedHashMap<>();
    private record HeldFile(HandleKey key,R8WindowsRootedIdentity.ServiceFile file,EffectKey effect,
                            R8EffectBroker.FileAllowance allowance,String pathSha256,String resourceId){}
    private record Pending(R8NativeServiceEvidenceRegistry.Admission admission,EffectKey effect,Ref start){}
    private record Actual(R8EffectRuntime.Kind kind,int nativeError,Map<String,Object> facts,byte[] returned){
        static Actual completed(Map<String,Object> facts){return new Actual(R8EffectRuntime.Kind.COMPLETED,0,facts,null);}
    }
    @FunctionalInterface private interface StreamAction {Actual run()throws IOException;}
    private final Map<HandleKey,HeldFile> files=new LinkedHashMap<>();
    private final Map<HandleKey,HeldFile> closedFiles=new LinkedHashMap<>();
    private record ConsoleKey(HandleKey handle,boolean receiving){}
    private record ConsoleHandle(HandleKey key,String resourceId,boolean receiving,int targetFd,MemoryAddress nativeHandle,Ref registration){}
    private final Map<ConsoleKey,ConsoleHandle> consoleHandles=new LinkedHashMap<>();
    private final java.util.List<R8WindowsRootedIdentity.Observation> unresolvedObservations=new java.util.ArrayList<>();
    private final Map<EffectKey,R8EffectBroker.Usage> effects=new LinkedHashMap<>();
    private R8WindowsIdentitySourceAuthority.Admission current;
    private R8NativeEntryInput.Source currentRoot;
    private Ref currentRootProof;
    private OpenMode currentOpenMode;
    private R8LinuxServiceCallback.Source currentSource;
    private final Map<String,Long> counters=new LinkedHashMap<>(),fileCounts=new LinkedHashMap<>();
    private boolean unknown,retired;

    /** Read-only D15 preflight shared by the installed callback source admission.
     * This runs before token start and performs no native file mutation. */
    static OpenAdmission inspectIdentityEndpoint(R8WindowsRootedIdentity endpoint,R8GuardSupervisor supervisor,
            R8ProtectedNativeManagedPlan.Binding binding,R8EffectBroker.Lease lease,EffectKey effect,
            R8NativeEntryInput.Source source,R8EffectBroker.FileAllowance allowance,byte[] relative,
            R8SymbolJson.Checkpoint check)throws IOException{
        Objects.requireNonNull(endpoint);Objects.requireNonNull(supervisor);Objects.requireNonNull(binding);
        Objects.requireNonNull(lease);Objects.requireNonNull(effect);Objects.requireNonNull(source);
        Objects.requireNonNull(allowance);Objects.requireNonNull(relative);Objects.requireNonNull(check);
        require(lease.plan.equals(binding.plan())&&binding.grant().host()==R8Product.Host.WINDOWS
                &&java.util.Set.of(R8Product.Target.T_WX,R8Product.Target.T_WA).contains(binding.grant().target())
                &&IDENTITY_SERVICE.equals(effect.serviceId())&&"ROOT".equals(source.kind())
                &&source.resourceId().equals(effect.resourceId()),"Actual Windows identity preflight scope differs");
        binding.grant().requireEffect(effect.effectId(),IDENTITY_SERVICE,binding.plan().operationId(),effect.resourceId());
        R8EffectBroker.Usage bound=lease.reservation.effects().get(effect);
        require(bound!=null&&bound.uses()>0&&bound.bytes()==0,"Actual Windows identity preflight reservation absent");
        return endpoint.inspect(supervisor,binding,lease,effect,source,allowance,relative,
                binding.grant().profile().cap("native_heap"),Math.max(1,relative.length/2L),check);
    }

    /** Read-only D15 admission for an existing file selected by the exact writable ROOT slot. */
    static OpenAdmission inspectDeleteEndpoint(R8WindowsRootedIdentity endpoint,R8GuardSupervisor supervisor,
            R8ProtectedNativeManagedPlan.Binding binding,R8EffectBroker.Lease lease,EffectKey effect,
            R8NativeEntryInput.Source source,R8EffectBroker.FileAllowance allowance,byte[] relative,
            R8SymbolJson.Checkpoint check)throws IOException{
        Objects.requireNonNull(endpoint);Objects.requireNonNull(supervisor);Objects.requireNonNull(binding);
        Objects.requireNonNull(lease);Objects.requireNonNull(effect);Objects.requireNonNull(source);
        Objects.requireNonNull(allowance);Objects.requireNonNull(relative);Objects.requireNonNull(check);
        require(lease.plan.equals(binding.plan())&&binding.grant().host()==R8Product.Host.WINDOWS
                &&java.util.Set.of(R8Product.Target.T_WX,R8Product.Target.T_WA).contains(binding.grant().target())
                &&"io.file.delete".equals(effect.serviceId())&&"ROOT".equals(source.kind())
                &&source.resourceId().equals(effect.resourceId()),"Actual Windows delete preflight scope differs");
        require(source.rootAccess()==R8Policy.RootAccess.CREATE_PRIVATE&&allowance.access()==R8Policy.RootAccess.CREATE_PRIVATE&&allowance.existing(),
                "Actual Windows delete requires an existing exact CREATE_PRIVATE file slot");
        binding.grant().requireEffect(effect.effectId(),effect.serviceId(),binding.plan().operationId(),effect.resourceId());
        R8EffectBroker.Usage bound=lease.reservation.effects().get(effect);
        require(bound!=null&&bound.uses()>0&&bound.bytes()==0,"Actual Windows delete preflight reservation absent");
        return endpoint.inspect(supervisor,binding,lease,effect,source,allowance,relative,
                binding.grant().profile().cap("native_heap"),binding.grant().profile().cap("native_heap"),check);
    }

    R8WindowsServiceEffects(R8WindowsStartupCoordinator.TargetMaterial material,R8EffectBroker.Lease lease,
                            R8NativeServiceEvidenceRegistry registry,R8SymbolJson.Checkpoint check){
        this.material=Objects.requireNonNull(material);this.lease=Objects.requireNonNull(lease);this.registry=Objects.requireNonNull(registry);
        this.check=Objects.requireNonNull(check);supervisor=material.scope().local().preallocation().supervisor();
        endpoint=Objects.requireNonNull(material.rootedIdentity(),"Actual Windows rooted identity endpoint unavailable");
        var pre=material.scope().local().preallocation();
        require(lease.id.equals(pre.lease().leaseId())&&lease.plan.equals(pre.binding().plan())
                &&pre.binding().grant().host()==R8Product.Host.WINDOWS
                &&java.util.Set.of(R8Product.Target.T_WX,R8Product.Target.T_WA).contains(pre.binding().grant().target()),
                "Actual Windows service effect lease or target differs");
    }

    /** Bind the immutable source admission captured from the currently held callback stop. */
    synchronized void bindSource(R8WindowsIdentitySourceAuthority.Admission admitted){
        Objects.requireNonNull(admitted);require(!unknown&&!retired,"Actual Windows service effect custody is closed");
        var pre=material.scope().local().preallocation();
        require(admitted.callbackSource().identityObservation()!=null
                &&admitted.effect().equals(admitted.callbackSource().effect())
                &&admitted.typedIr().equals(admitted.callbackSource().typedIr())
                &&admitted.siteIdentity().equals(admitted.callbackSource().siteIdentity())
                &&pre.lease().leaseId().equals(lease.id),"Actual Windows source admission does not select rooted identity service");
        supervisor.verifyControllerNativeProof(admitted.evidence());
        current=admitted;
    }

    synchronized void bindRoot(R8NativeEntryInput.Source root,Ref proof){
        Objects.requireNonNull(root);Objects.requireNonNull(proof);require(!unknown&&!retired&&"ROOT".equals(root.kind()),"Actual Windows rooted file source is closed or has the wrong kind");
        supervisor.verifyControllerNativeProof(proof);Map<String,Object> issued=supervisor.readNativeAdmissionContent(proof);
        require("ACTUAL_WINDOWS_ENTRY_ISSUANCE".equals(issued.get("kind"))&&lease.plan.identity().equals(issued.get("identity"))
                &&lease.id.equals(issued.get("lease_id"))&&"ROOT".equals(issued.get("argument_kind")),
                "Actual Windows ROOT issuance proof differs from its native source");
        Ref sourceRef=reference(issued,"actual_source_ref"),rootScopeRef=reference(issued,"actual_root_scope_ref");
        Map<String,Object> retained=supervisor.readNativeAdmissionContent(sourceRef),scope=supervisor.readNativeAdmissionContent(rootScopeRef);
        R8NativeEntryInput.Source observed=R8NativeEntryInput.parseSource(retained);
        require(observed.root().equals(root.root())&&observed.rootIdentity().equals(root.rootIdentity())&&observed.rootAccess()==root.rootAccess()
                &&observed.resourceId().equals(root.resourceId())&&observed.files().equals(root.files())&&root.root().toString().equals(scope.get("root_path"))
                &&root.rootIdentity().equals(scope.get("root_identity")),"Actual Windows ROOT source or scope readback differs");
        currentRoot=root;currentRootProof=proof;
    }
    synchronized void bindRoot(R8NativeEntryInput.Source root,Ref proof,OpenMode mode){bindRoot(root,proof);currentOpenMode=Objects.requireNonNull(mode);}
    synchronized void bindSource(R8LinuxServiceCallback.Source source){
        Objects.requireNonNull(source);require(!unknown&&!retired&&source.open()!=null&&"io.file.open".equals(source.effect().serviceId())
                &&source.open().admission().fileSlot()!=null,"Actual Windows open source binding differs");
        supervisor.verifyControllerNativeProof(source.evidence());require(currentRoot!=null&&currentOpenMode==source.open().mode()
                &&source.open().root().equals(currentRoot.root())&&source.open().admission().rootIdentity().equals(currentRoot.rootIdentity()),
                "Actual Windows open source binding lost its issued ROOT or mode");currentSource=source;
    }
    synchronized void bindDeleteSource(R8LinuxServiceCallback.Source source){
        Objects.requireNonNull(source);require(!unknown&&!retired&&source.delete()!=null&&"io.file.delete".equals(source.effect().serviceId())
                &&source.delete().admission()!=null&&source.delete().identityKey()!=null&&source.delete().identityClaim()!=null,
                "Actual Windows delete source binding differs");
        supervisor.verifyControllerNativeProof(source.evidence());supervisor.verifyControllerNativeProof(source.delete().admission().evidence());
        require(currentRoot!=null&&source.delete().root().equals(currentRoot.root())&&source.delete().admission().rootIdentity().equals(currentRoot.rootIdentity())
                &&source.delete().admission().pathSha256().equals(Archive.sha256(source.delete().relative())),
                "Actual Windows delete source lost its issued ROOT or rooted admission");currentSource=source;
    }
    synchronized void bindStreamSource(R8LinuxServiceCallback.Source source){
        Objects.requireNonNull(source);require(!unknown&&!retired&&source.handle()!=null
                &&Set.of("io.stream.read","io.stream.write","io.stream.seek","io.stream.flush","io.handle.close").contains(source.effect().serviceId()),
                "Actual Windows stream source binding differs");
        supervisor.verifyControllerNativeProof(source.evidence());HeldFile heldFile=files.get(source.handle());
        require(heldFile!=null&&heldFile.key().equals(source.handle())&&heldFile.resourceId().equals(source.effect().resourceId())
                &&!heldFile.file().closed(),"Actual Windows stream source has no live retained file handle");currentSource=source;
    }

    @Override synchronized OpenAdmission inspectIdentity(EffectKey effect,Path root,byte[] relative,
            R8Policy.RootAccess rootAccess,String expectedRoot,long deadline)throws IOException{
        ensureOpen(deadline);dispatchAdmission(effect,root,relative);
        var source=currentRootSource();var allowance=current.fileAllowance();
        require(root.equals(source.root())&&rootAccess==source.rootAccess()&&expectedRoot.equals(source.rootIdentity()),
                "Actual Windows identity request differs from its admitted ROOT source");
        R8EffectBroker.Usage bound=lease.reservation.effects().get(effect),used=effects.getOrDefault(effect,new R8EffectBroker.Usage(0,0));
        require(bound!=null&&used.uses()<bound.uses()&&bound.bytes()==0,"Actual Windows identity effect reservation absent or exhausted");
        material.scope().local().preallocation().binding().grant().requireEffect(
                effect.effectId(),IDENTITY_SERVICE,lease.plan.operationId(),effect.resourceId());
        return inspectIdentityEndpoint(endpoint,supervisor,material.scope().local().preallocation().binding(),lease,
                effect,source,allowance,relative,check);
    }

    @Override synchronized OpenAdmission inspectOpen(EffectKey effect,Path root,byte[] relative,OpenMode mode,
            R8Policy.RootAccess rootAccess,String expectedRoot,long deadline)throws IOException{
        ensureOpen(deadline);Objects.requireNonNull(mode);R8NativeEntryInput.Source source=Objects.requireNonNull(currentRoot,"Actual Windows open ROOT source was not independently issued");
        require("io.file.open".equals(effect.serviceId())&&effect.resourceId().equals(source.resourceId())&&root.equals(source.root())
                &&rootAccess==source.rootAccess()&&expectedRoot.equals(source.rootIdentity())&&mode==currentOpenMode,
                "Actual Windows open request differs from its source-bound ROOT and typed mode");
        List<String> parts=R8WindowsRootedIdentity.components(relative,material.scope().local().preallocation().binding().grant().profile().cap("native_heap"),
                material.scope().local().preallocation().binding().grant().profile().cap("native_heap"));
        List<R8NativeEntryInput.FileNeed> needs=source.files().stream().filter(file->file.relative().getNameCount()==parts.size()
                &&java.util.stream.IntStream.range(0,parts.size()).allMatch(i->file.relative().getName(i).toString().equals(parts.get(i)))).toList();
        require(needs.size()==1,"Actual Windows open path has no unique issued ROOT file slot");var need=needs.get(0);
        List<R8EffectBroker.FileAllowance> allowances=lease.reservation.files().stream().filter(file->file.slotId().equals(need.slotId())
                &&file.path().equals(need.path(root))&&file.access()==need.access()&&file.existing()==need.existing()).toList();
        require(allowances.size()==1,"Actual Windows open path has no exact effect-lease file allowance");var allowance=allowances.get(0);
        material.scope().local().preallocation().binding().grant().requireEffect(effect.effectId(),effect.serviceId(),lease.plan.operationId(),effect.resourceId());
        R8EffectBroker.Usage bound=lease.reservation.effects().get(effect),used=effects.getOrDefault(effect,new R8EffectBroker.Usage(0,0));
        require(bound!=null&&used.uses()<bound.uses()&&used.bytes()==0,"Actual Windows file open effect budget is absent or exhausted");
        return endpoint.inspectOpen(supervisor,material.scope().local().preallocation().binding(),lease,effect,source,allowance,
                relative,mode,material.scope().local().preallocation().binding().grant().profile().cap("native_heap"),
                material.scope().local().preallocation().binding().grant().profile().cap("native_heap"),check);
    }

    @Override synchronized Result observeIdentity(Ticket ticket,EffectKey effect,Path root,byte[] relative,
            OpenAdmission expected,long deadline){
        R8WindowsRootedIdentity.Observation observed=null;
        try{
            ensureOpen(deadline);R8NativeServiceEvidenceRegistry.Admission admitted=registry.inspectDispatch(ticket);
            require(admitted.siteIdentity().equals(current.siteIdentity())
                    &&admitted.effectId().equals(effect.effectId())&&effect.equals(current.callbackSource().effect())
                    &&IDENTITY_SERVICE.equals(effect.serviceId())&&root.equals(current.rootSource().root())
                    &&java.util.Arrays.equals(relative,current.pathBytes())
                    &&expected.equals(current.rootedPathAdmission()),"Actual Windows identity dispatch differs from its typed ticket");
            Map<String,Object> reserved=supervisor.readNativeAdmissionContent(admitted.actualTicketReservation());
            require("ACTUAL_NATIVE_SERVICE_TERMINAL_TICKET_RESERVATION".equals(reserved.get("kind"))
                    &&admitted.key().wire().equals(reserved.get("key"))
                    &&effect.resourceId().equals(reserved.get("actual_effect_resource_id"))
                    &&current.fileAllowance().slotId().equals(reserved.get("actual_file_slot")),
                    "Actual Windows identity ticket reservation does not bind the exact ROOT file slot");
            material.scope().local().preallocation().binding().grant().requireEffect(
                    effect.effectId(),IDENTITY_SERVICE,lease.plan.operationId(),effect.resourceId());
            R8EffectBroker.Usage bound=lease.reservation.effects().get(effect),used=effects.getOrDefault(effect,new R8EffectBroker.Usage(0,0));
            require(bound!=null&&used.uses()<bound.uses()&&bound.bytes()==0,"Actual Windows identity dispatch reservation exhausted");
            require(registry.claimDispatch(ticket)==admitted,"Actual Windows identity ticket occurrence changed");
            check.check();
            R8WindowsRootedIdentity.Observation observation=endpoint.observe(material.scope().local().preallocation().binding().grant(),lease.plan.operationId(),effect,
                    current.rootSource(),current.fileAllowance(),relative,
                    material.scope().local().preallocation().binding().grant().profile().cap("native_heap"),
                    Math.max(1,relative.length/2L),check);
            observed=observation;
            Map<String,Object> facts=observation.verifiedFacts();
            if(!Boolean.TRUE.equals(facts.get("actual_identity_descriptor_held"))){
                unknown=true;
                unresolvedObservations.add(observation);
                Ref unresolved=supervisor.retainMetadata("windows-identity-endpoint-unresolved",Json.obj(
                        "kind","ACTUAL_WINDOWS_ROOTED_IDENTITY_ENDPOINT_UNRESOLVED","identity",lease.plan.identity(),
                        "lease_id",lease.id,"actual_ticket_reservation_ref",ticket.reservation().wire(),
                        "actual_source_ref",current.evidence().wire(),"actual_rooted_identity_admission_ref",expected.evidence().wire(),
                        "actual_windows_observation",facts,"actual_native_callback_continue_permitted",false));
                return new Result(R8EffectRuntime.Start.STARTED,R8EffectRuntime.Kind.UNKNOWN,0,unresolved,
                        Map.of("actual_started_action_outcome_unresolved",true,"actual_identity_descriptor_held",false,
                                "actual_windows_identity_facts",facts),null);
            }
            String digest=Json.text(facts.get("expected_identity_sha256"));
            HandleKey key=new HandleKey(admitted.key().ticket(),admitted.key().generation());
            Ref proof=supervisor.retainMetadata("windows-rooted-identity-terminal",Json.obj(
                    "kind","ACTUAL_WINDOWS_ROOTED_IDENTITY_TERMINAL_OBSERVATION","identity",lease.plan.identity(),
                    "lease_id",lease.id,"actual_ticket_reservation_ref",ticket.reservation().wire(),
                    "actual_source_admission_ref",current.evidence().wire(),"actual_effect_id",effect.effectId(),
                    "actual_service_id",effect.serviceId(),"actual_file_slot",current.fileAllowance().slotId(),
                    "actual_path_sha256",Archive.sha256(relative),"actual_observation",facts,
                    "actual_endpoint","NtCreateFile-relative-rooted-observation","actual_handle_lease_held",true));
            IdentityKey identity=new IdentityKey(key,current.rootSource().rootIdentity(),Archive.sha256(relative),digest,proof);
            require(held.putIfAbsent(key,new HeldIdentity(observation,effect,root,relative,identity))==null,
                    "Actual Windows identity lease generation already exists");
            effects.put(effect,new R8EffectBroker.Usage(Math.addExact(used.uses(),1),used.bytes()));
            return new Result(R8EffectRuntime.Start.STARTED,R8EffectRuntime.Kind.COMPLETED,0,proof,
                    Map.of("identity_lease",Json.obj("id",key.id().toString(),"generation",key.generation().toString()),
                            "authorized_root_id",identity.rootIdentity(),"actual_path_sha256",identity.pathSha256(),
                            "actual_file_slot",current.fileAllowance().slotId(),"expected_identity_sha256",digest,
                            "actual_identity_descriptor_held",true,"actual_windows_observation",facts),null);
        }catch(IOException|RuntimeException failure){
            unknown=true;
            if(observed!=null)unresolvedObservations.add(observed);
            Ref proof=supervisor.retainMetadata("windows-identity-dispatch-unknown",Json.obj(
                    "kind","ACTUAL_WINDOWS_ROOTED_IDENTITY_DISPATCH_UNKNOWN","identity",lease.plan.identity(),
                    "lease_id",lease.id,"actual_ticket_reservation_ref",ticket==null?null:ticket.reservation().wire(),
                    "actual_effect_id",effect==null?null:effect.effectId(),"actual_failure_class",failure.getClass().getName(),
                    "actual_native_callback_continue_permitted",false));
            return new Result(R8EffectRuntime.Start.STARTED,R8EffectRuntime.Kind.UNKNOWN,0,proof,
                    Map.of("actual_started_action_outcome_unresolved",true,"actual_identity_descriptor_held",false),null);
        }
    }

    @Override synchronized IdentityKey heldIdentity(Result terminal)throws IOException{
        supervisor.verifyControllerNativeProof(terminal.evidence());
        Map<String,Object> raw=Json.object(terminal.facts().get("identity_lease"));
        HandleKey key=new HandleKey(new BigInteger(Json.text(raw.get("id"))),new BigInteger(Json.text(raw.get("generation"))));
        HeldIdentity current=held.get(key);
        require(current!=null&&current.key.observation().equals(terminal.evidence()),"Actual Windows identity lease is not retained by this backend");
        Map<String,Object> facts=current.observation.verifiedFacts();
        require(Boolean.TRUE.equals(facts.get("actual_identity_descriptor_held"))
                &&current.key.identitySha256().equals(facts.get("expected_identity_sha256")),
                "Actual Windows held identity facts changed");
        return current.key;
    }

    @Override synchronized IdentityKey identityForClaim(Path root,byte[] relative,String observationId,String rootIdentity,String identitySha256){
        require(!unknown&&!retired,"Actual Windows identity claim custody is closed");
        var matches=held.values().stream().map(value->value.key).filter(key->key.rootIdentity().equals(rootIdentity)
                &&key.pathSha256().equals(Archive.sha256(relative))&&key.identitySha256().equals(identitySha256)
                &&key.observation().artifactId().equals(observationId)).toList();
        require(matches.size()<=1,"Actual Windows held identity claim is ambiguous");
        if(matches.isEmpty())return null;
        HeldIdentity selected=held.get(matches.get(0).lease());
        require(selected.root.equals(root)&&java.util.Arrays.equals(selected.relative,relative),"Actual Windows identity claim path differs");
        try{selected.observation.verifiedFacts();}catch(IOException failure){throw unavailable("Actual Windows identity HANDLE revalidation failed");}
        return selected.key;
    }

    @Override synchronized void verifyIdentityRetired(IdentityKey key){
        require(!held.containsKey(key.lease()),"Actual Windows identity HANDLE lease remains live");
    }
    @Override synchronized void verifyIdentityHeld(IdentityKey key)throws IOException{
        HeldIdentity actual=held.get(key.lease());require(actual!=null&&actual.key.equals(key),"Actual Windows identity HANDLE lease differs");
        Map<String,Object> facts=actual.observation.verifiedFacts();require(Boolean.TRUE.equals(facts.get("actual_identity_descriptor_held"))
                &&key.identitySha256().equals(facts.get("expected_identity_sha256")),"Actual Windows identity HANDLE facts changed");
    }

    private R8NativeEntryInput.Source currentRootSource(){
        require(current!=null,"Actual Windows identity source was not bound to the stopped callback");return current.rootSource();
    }
    private void dispatchAdmission(EffectKey effect,Path root,byte[] relative){
        require(current!=null&&current.effect().equals(effect)&&current.rootSource().root().equals(root)
                &&java.util.Arrays.equals(current.pathBytes(),relative),"Actual Windows identity request has no exact source admission");
    }
    private R8EffectBroker.FileAllowance allowance(Path root,byte[] relative,R8NativeEntryInput.Source source){
        List<String> components;try{components=R8WindowsRootedIdentity.components(relative,
                material.scope().local().preallocation().binding().grant().profile().cap("native_heap"),
                material.scope().local().preallocation().binding().grant().profile().cap("native_heap"));}
        catch(IOException invalid){throw unavailable("Actual Windows service PathBytes are invalid");}
        List<R8NativeEntryInput.FileNeed> needs=source.files().stream().filter(file->file.relative().getNameCount()==components.size()
                &&java.util.stream.IntStream.range(0,components.size()).allMatch(i->file.relative().getName(i).toString().equals(components.get(i)))).toList();
        require(needs.size()==1,"Actual Windows service path does not select one issued ROOT slot");var selected=needs.get(0);
        List<R8EffectBroker.FileAllowance> matches=lease.reservation.files().stream().filter(file->file.slotId().equals(selected.slotId())
                &&file.path().equals(selected.path(root))&&file.access()==selected.access()&&file.existing()==selected.existing()).toList();
        require(matches.size()==1,"Actual Windows service path has no exact effect-lease allowance");return matches.get(0);
    }
    private void ensureOpen(long deadline){require(!unknown&&!retired&&System.nanoTime()-deadline<0&&Instant.now().isBefore(leaseExpiry()),
            "Actual Windows service effect custody is closed or expired");}
    private Instant leaseExpiry(){return Instant.parse(lease.plan.expiresAt());}
    private static AicException unavailable(String reason){return new AicException("E_ENFORCEMENT_UNAVAILABLE",reason);}
    private static void require(boolean accepted,String reason){if(!accepted)throw unavailable(reason);}
    private static Ref reference(Map<String,Object> source,String key){var ref=R8EvidenceStore.ContentRef.read(source.get(key));require(ref.present(),"Actual Windows source reference unavailable: "+key);return new Ref(ref.artifactId(),ref.sha256(),ref.sizeBytes(),ref.mediaType(),ref.location());}
    private static AicException unsupported(String service){return unavailable("Actual Windows native service endpoint is not implemented: "+service);}

    private DeleteRefusal deleteRefusal(EffectKey effect,R8NativeFileBroker.Failure failure,String reason,Map<String,Object> decision){
        long tag=R8NativeFileBroker.serviceFailureTag(failure);
        Ref proof=supervisor.retainMetadata("windows-service-delete-prestart-refusal",Json.obj("kind","ACTUAL_WINDOWS_DELETE_PRESTART_REFUSAL",
                "identity",lease.plan.identity(),"lease_id",lease.id,"actual_effect_id",effect.effectId(),"actual_service_id",effect.serviceId(),
                "actual_resource_id",effect.resourceId(),"actual_failure_tag",Long.toString(tag),"registered_code",R8NativeFileBroker.serviceFailureCode(tag),
                "reason",reason,"actual_decision",decision,"actual_native_dispatch_started",false,"actual_delete_endpoint_started",false));
        return new DeleteRefusal(failure,proof);
    }
    @Override synchronized DeleteRefusal deleteStartPermission(EffectKey effect,long deadline){
        require(!unknown&&!retired&&System.nanoTime()-deadline<0&&currentRoot!=null&&"io.file.delete".equals(effect.serviceId())
                &&effect.resourceId().equals(currentRoot.resourceId()),"Actual Windows delete source custody or deadline unresolved");
        var grant=material.scope().local().preallocation().binding().grant();
        try{grant.requireEffect(effect.effectId(),effect.serviceId(),lease.plan.operationId(),effect.resourceId());}
        catch(AicException denied){
            if(!java.util.Set.of("E_PERMISSION","E_DEADLINE").contains(denied.code()))throw denied;
            return deleteRefusal(effect,R8NativeFileBroker.Failure.PERMISSION,"Exact Windows delete effect grant absent or expired",
                    Json.obj("actual_authorization_ref",lease.plan.authorization().wire(),"actual_authorization_status",denied.code(),"actual_observed_at",Instant.now().toString()));
        }
        R8EffectBroker.Usage limit=lease.reservation.effects().get(effect),used=effects.getOrDefault(effect,new R8EffectBroker.Usage(0,0));
        if(limit==null)return deleteRefusal(effect,R8NativeFileBroker.Failure.PERMISSION,"Exact Windows delete effect reservation absent",Json.obj("actual_effect_reserved",false));
        if(used.uses()>=limit.uses())return deleteRefusal(effect,R8NativeFileBroker.Failure.RESOURCE_LIMIT,"Actual reserved Windows delete-use population exhausted",
                Json.obj("actual_use_limit",Long.toString(limit.uses()),"actual_uses",Long.toString(used.uses())));
        return null;
    }
    @Override synchronized DeleteInspection inspectDelete(EffectKey effect,Path root,byte[] relative,R8Policy.RootAccess access,String expectedRoot,long deadline){
        ensureOpen(deadline);DeleteRefusal start=deleteStartPermission(effect,deadline);if(start!=null)return new DeleteInspection(null,start);
        R8NativeEntryInput.Source source=Objects.requireNonNull(currentRoot,"Actual Windows delete ROOT source is not bound");
        require(root.equals(source.root())&&access==source.rootAccess()&&expectedRoot.equals(source.rootIdentity()),"Actual Windows delete request differs from its ROOT source");
        R8EffectBroker.FileAllowance selected=allowance(root,relative,source);
        if(access!=R8Policy.RootAccess.CREATE_PRIVATE||selected.access()!=R8Policy.RootAccess.CREATE_PRIVATE||!selected.existing())
            return new DeleteInspection(null,deleteRefusal(effect,R8NativeFileBroker.Failure.PERMISSION,"No exact existing writable Windows ROOT file allowance",
                    Json.obj("actual_root_access",access.name(),"actual_file_slot",selected.slotId(),"actual_path_sha256",Archive.sha256(relative))));
        material.scope().local().preallocation().binding().grant().requireRoot(selected.access(),selected.path(),selected.existing());
        try{
            return new DeleteInspection(inspectDeleteEndpoint(endpoint,supervisor,material.scope().local().preallocation().binding(),lease,
                    effect,source,selected,relative,check),null);
        }catch(IOException|RuntimeException failure){throw unavailable("Actual Windows delete preflight could not prove the exact rooted target");}
    }
    private HeldFile streamFile(HandleKey key,String service,String resourceId){
        HeldFile file=files.get(key);require(file!=null&&file.key().equals(key)&&file.resourceId().equals(resourceId)&&!file.file().closed(),
                "Actual Windows stream handle is absent, stale, or outside the selected resource");
        OpenMode mode=file.file().mode();boolean read=mode==OpenMode.OPEN_EXISTING_R||mode==OpenMode.OPEN_EXISTING_RW||mode==OpenMode.CREATE_NEW_RW;
        boolean write=Set.of(OpenMode.OPEN_EXISTING_W,OpenMode.OPEN_EXISTING_RW,OpenMode.CREATE_NEW_RW,OpenMode.APPEND_EXISTING,OpenMode.TRUNCATE_EXISTING_W).contains(mode);
        if("io.stream.read".equals(service))require(read,"Actual Windows file handle has no read permission");
        if("io.stream.write".equals(service))require(write,"Actual Windows file handle has no write permission");
        if("io.stream.seek".equals(service))require(mode!=OpenMode.APPEND_EXISTING,"Actual Windows append handle is not seekable");
        if("io.stream.flush".equals(service))require(write,"Actual Windows file handle has no flush/write authority");
        require(Set.of("io.stream.read","io.stream.write","io.stream.seek","io.stream.flush","io.handle.close").contains(service),
                "Actual Windows file handle service is outside the stream contract");
        return file;
    }
    private static int consoleTargetFd(String resourceId,boolean receiving){
        int descriptor=switch(resourceId){case "stdin"->0;case "stdout"->1;case "stderr"->2;default->throw unavailable("Actual Windows console resource does not identify an inherited standard stream");};
        require(receiving?descriptor==0:descriptor==1||descriptor==2,"Actual Windows console direction differs from inherited stream");return descriptor;
    }
    private static String consoleSlot(ConsoleHandle handle){return "console:"+handle.targetFd()+":"+handle.resourceId();}
    private static String consoleOutputCounter(ConsoleHandle handle){require(!handle.receiving()&&(handle.targetFd()==1||handle.targetFd()==2),"Actual Windows console output identity differs");return handle.targetFd()==2?"stderr_bytes":"stdout_bytes";}
    private ConsoleHandle console(HandleKey key,boolean receiving){ConsoleHandle actual=consoleHandles.get(new ConsoleKey(key,receiving));require(actual!=null&&actual.key().equals(key)&&actual.receiving()==receiving,"Actual Windows registered console stream is unavailable");return actual;}
    @Override synchronized void registerConsole(HandleKey key,String resourceId,boolean receiving,long deadline)throws IOException{
        ensureOpen(deadline);require(resourceId!=null&&!resourceId.isBlank(),"Actual Windows console resource is absent");int descriptor=consoleTargetFd(resourceId,receiving);ConsoleKey selected=new ConsoleKey(key,receiving);ConsoleHandle prior=consoleHandles.get(selected);
        if(prior!=null){require(prior.resourceId().equals(resourceId)&&prior.targetFd()==descriptor,"Actual Windows console capability was rebound to another stream");try{material.scope().gate().verifyInheritedStandardStream(descriptor,prior.nativeHandle());}catch(R8ExecutionGuard.GuardFailure failure){throw new IOException("Actual Windows console identity verification failed",failure);}return;}
        MemoryAddress nativeHandle;try{nativeHandle=material.scope().gate().duplicateInheritedStandardStream(descriptor);}catch(R8ExecutionGuard.GuardFailure failure){throw new IOException("Actual Windows inherited console duplication failed",failure);}boolean held=false;
        try{try{material.scope().gate().verifyInheritedStandardStream(descriptor,nativeHandle);}catch(R8ExecutionGuard.GuardFailure failure){throw new IOException("Actual Windows console identity verification failed",failure);}
            Ref registration=supervisor.retainMetadata("windows-console-handle-registration",Json.obj("kind","ACTUAL_WINDOWS_CONSOLE_HANDLE_REGISTRATION","identity",lease.plan.identity(),"lease_id",lease.id,
                    "native_gate_ref",material.scope().gate().proof().evidence().wire(),"owned_handle",keyWire(key),"resource_id",resourceId,"service_direction",receiving?"READ":"WRITE",
                    "target_standard_handle",Integer.toString(descriptor),"actual_same_object_noninheritable_duplicate",true,"actual_native_registration_started",false));
            supervisor.verifyControllerNativeProof(registration);ConsoleHandle actual=new ConsoleHandle(key,resourceId,receiving,descriptor,nativeHandle,registration);
            require(consoleHandles.putIfAbsent(selected,actual)==null,"Actual Windows console handle identity was already registered");held=true;
        }finally{if(!held&&!material.scope().gate().retireInheritedStandardStream(nativeHandle))unknown=true;}
    }
    private void verifyConsole(ConsoleHandle actual)throws IOException{supervisor.verifyControllerNativeProof(actual.registration());try{material.scope().gate().verifyInheritedStandardStream(actual.targetFd(),actual.nativeHandle());}catch(R8ExecutionGuard.GuardFailure failure){throw new IOException("Actual Windows inherited console identity verification failed",failure);}}
    private R8EffectBroker.Usage usage(EffectKey effect){return effects.getOrDefault(effect,new R8EffectBroker.Usage(0,0));}
    private R8EffectBroker.Usage reservation(EffectKey effect,long requested,boolean allowZero){
        R8EffectBroker.Usage bound=lease.reservation.effects().get(effect),used=usage(effect);
        require(bound!=null&&requested>=0&&(allowZero&&requested==0?used.uses()<=bound.uses():used.uses()<bound.uses())
                &&requested<=bound.bytes()-used.bytes(),"Actual Windows service effect reservation is absent or exhausted");return used;
    }
    private R8NativeServiceEvidenceRegistry.Admission streamDispatch(Ticket ticket,EffectKey effect,HandleKey handle,String service,long deadline){
        ensureOpen(deadline);require(currentSource!=null&&currentSource.handle()!=null&&currentSource.handle().equals(handle)
                &&currentSource.effect().equals(effect)&&service.equals(effect.serviceId()),"Actual Windows stream dispatch lacks its stopped typed source");
        boolean consoleService=service.startsWith("io.console.");String actualSlot;
        if(consoleService){ConsoleHandle selected=console(handle,service.equals("io.console.read"));require(selected.resourceId().equals(effect.resourceId()),"Actual Windows console effect resource differs");try{verifyConsole(selected);}catch(IOException unavailable){throw unavailable("Actual Windows inherited console identity is unavailable before dispatch");}actualSlot=consoleSlot(selected);}
        else actualSlot=streamFile(handle,service,effect.resourceId()).allowance().slotId();
        R8NativeServiceEvidenceRegistry.Admission admitted=registry.inspectDispatch(ticket);
        supervisor.verifyControllerNativeProof(currentSource.evidence());supervisor.verifyControllerNativeProof(admitted.actualTicketReservation());
        Map<String,Object> sourceProof=supervisor.readNativeAdmissionContent(currentSource.evidence());
        require(admitted.siteIdentity().equals(currentSource.siteIdentity())&&admitted.effectId().equals(effect.effectId())
                &&admitted.key().site().longValueExact()==R8Budget.unsigned(sourceProof.get("actual_source_site")),
                "Actual Windows stream ticket differs from its source site or effect");
        Map<String,Object> reserved=supervisor.readNativeAdmissionContent(admitted.actualTicketReservation());
        require("ACTUAL_NATIVE_SERVICE_TERMINAL_TICKET_RESERVATION".equals(reserved.get("kind"))&&admitted.key().wire().equals(reserved.get("key"))
                &&effect.resourceId().equals(reserved.get("actual_effect_resource_id"))&&actualSlot.equals(reserved.get("actual_file_slot"))
                &&Long.toString(currentSource.handleDescriptor()).equals(reserved.get("actual_handle_descriptor"))
                &&Long.toString(currentSource.token()).equals(reserved.get("actual_effect_token")),
                "Actual Windows stream ticket does not bind its exact handle, token, and file slot");
        return admitted;
    }
    private Pending beginStream(Ticket ticket,EffectKey effect,HandleKey handle,String service,long deadline,Map<String,Object> request){
        R8NativeServiceEvidenceRegistry.Admission admitted=streamDispatch(ticket,effect,handle,service,deadline);
        require(registry.claimDispatch(ticket)==admitted,"Actual Windows stream ticket occurrence changed before dispatch");
        R8EffectBroker.Usage used=usage(effect),bound=lease.reservation.effects().get(effect);
        require(bound!=null&&used.uses()<bound.uses(),"Actual Windows stream effect-use reservation exhausted at dispatch");
        dispatchUsed(effect,used);
        Ref start=supervisor.retainMetadata("windows-os-service-dispatch-intent",Json.obj("kind","ACTUAL_WINDOWS_OS_SERVICE_DISPATCH_INTENT",
                "identity",lease.plan.identity(),"lease_id",lease.id,"key",admitted.key().wire(),"actual_provider_registration_ref",admitted.providerRegistration().wire(),
                "actual_ticket_reservation_ref",admitted.actualTicketReservation().wire(),"actual_source_ref",currentSource.evidence().wire(),
                "effect_id",effect.effectId(),"service_id",effect.serviceId(),"resource_id",effect.resourceId(),"actual_operand_scope",request));
        return new Pending(admitted,effect,start);
    }
    private Result executeStream(Pending started,StreamAction action){
        Actual actual;try{actual=action.run();}
        catch(R8WindowsRootedIdentity.NativeFailure failure){int nativeError=positiveNativeError(failure.status==null?null:failure.status.nativeStatus());unknown=true;
            actual=new Actual(R8EffectRuntime.Kind.UNKNOWN,nativeError,Json.obj("actual_native_error",Integer.toString(nativeError),
                    "actual_native_endpoint",failure.status==null?null:failure.status.endpoint(),"actual_started_action_outcome_unresolved",true),null);}
        catch(IOException|RuntimeException failure){unknown=true;actual=new Actual(R8EffectRuntime.Kind.UNKNOWN,0,Json.obj(
                "actual_failure_class",failure.getClass().getName(),"actual_started_action_outcome_unresolved",true),null);}
        if(actual.kind()==R8EffectRuntime.Kind.UNKNOWN)unknown=true;
        Map<String,Object> facts=new LinkedHashMap<>(actual.facts());
        if(actual.returned()!=null){facts.put("actual_returned_bytes",Integer.toString(actual.returned().length));facts.put("actual_returned_sha256",Archive.sha256(actual.returned()));
            if(actual.kind()==R8EffectRuntime.Kind.UNKNOWN&&actual.returned().length>0){
                try{facts.put("actual_returned_raw_capture_ref",supervisor.retainNativeWitnessBytes("windows-counted-unknown-returned-prefix","application/octet-stream",actual.returned()).wire());}
                catch(RuntimeException unavailable){facts.put("actual_returned_raw_capture_state","UNAVAILABLE");facts.put("actual_returned_raw_capture_failure",unavailable.getClass().getName());}
            }
        }
        Ref terminal=supervisor.retainMetadata("windows-os-service-terminal-observation",Json.obj("kind","ACTUAL_WINDOWS_OS_SERVICE_TERMINAL_OBSERVATION",
                "identity",lease.plan.identity(),"lease_id",lease.id,"key",started.admission().key().wire(),"actual_dispatch_intent_ref",started.start().wire(),
                "service_id",started.effect().serviceId(),"effect_id",started.effect().effectId(),"resource_id",started.effect().resourceId(),
                "start","STARTED","outcome",actual.kind().name(),"native_error",Integer.toString(actual.nativeError()),"actual_kernel_observation",facts,
                "cumulative_counters",Map.copyOf(counters),"cumulative_effects",effectRows(),"live_handle_count",Integer.toString(files.size()),
                "closed_handle_count",Integer.toString(closedFiles.size()),"result_visibility","NOT_OBSERVED"));
        return new Result(R8EffectRuntime.Start.STARTED,actual.kind(),actual.nativeError(),terminal,facts,actual.returned());
    }
    private Map<String,Object> countedFacts(HandleKey handle,long requested){
        return new LinkedHashMap<>(Json.obj("owned_handle",keyWire(handle),"actual_requested",Long.toString(requested),
                "actual_endpoint_started",false,"actual_count_known",false,"actual_cursor_confirmed",false,"actual_prefix_counter_observed",false));
    }
    private Actual countedUnknown(Map<String,Object> facts,int nativeError,byte[] returned,String reason){
        facts.put("actual_started_action_outcome_unresolved",true);facts.put("actual_count_usable_for_result",false);facts.put("actual_unknown_reason",reason);
        return new Actual(R8EffectRuntime.Kind.UNKNOWN,nativeError,facts,returned);
    }
    private static Map<String,Object> keyWire(HandleKey key){return Json.obj("id",key.id().toString(),"generation",key.generation().toString());}
    private List<Map<String,Object>> effectRows(){return effects.entrySet().stream().map(e->Json.obj("effect_id",e.getKey().effectId(),"service_id",e.getKey().serviceId(),
            "resource_id",e.getKey().resourceId(),"uses",Long.toString(e.getValue().uses()),"bytes",Long.toString(e.getValue().bytes()))).toList();}
    private void boundedTransfer(long bytes){require(bytes>=0&&bytes<=material.scope().local().preallocation().binding().grant().profile().cap("per_file_bytes")
            &&bytes<=Integer.MAX_VALUE-8L,"Actual Windows stream transfer extent exceeds its bound");}
    private void dispatchUsed(EffectKey effect,R8EffectBroker.Usage used){effects.put(effect,new R8EffectBroker.Usage(Math.addExact(used.uses(),1),used.bytes()));}
    private void consumeBytes(EffectKey effect,R8EffectBroker.Usage used,long bytes){
        require(bytes>=0&&bytes<=lease.reservation.effects().get(effect).bytes()-used.bytes(),"Actual Windows stream byte count exceeds its reserved effect");
        effects.put(effect,new R8EffectBroker.Usage(used.uses(),Math.addExact(used.bytes(),bytes)));
    }
    private long limit(String metric){return lease.reservation.managed().bounds().getOrDefault(metric,lease.reservation.counters().getOrDefault(metric,0L));}
    private void room(String metric,long requested,Map<String,Long> other){long bound=limit(metric),used=Math.addExact(counters.getOrDefault(metric,0L),other.getOrDefault(metric,0L));
        require(requested>=0&&used>=0&&used<=bound&&requested<=bound-used,"Actual Windows service counter reservation is exhausted: "+metric);}
    private void consume(String metric,long amount){require(amount>=0,"Actual Windows service counter amount is negative");counters.merge(metric,amount,Math::addExact);}
    private void roomFile(R8EffectBroker.FileAllowance allowance,Map<String,Long> other){
        long used=Math.addExact(fileCounts.getOrDefault(allowance.slotId(),0L),other.getOrDefault(allowance.slotId(),0L));
        require(used<allowance.maximumEntries(),"Actual Windows service file creation slot exhausted");
    }
    @Override EffectKey countedEffect(HandleKey h,String id,String service){
        require(Set.of("io.stream.read","io.stream.write","io.console.read","io.console.write").contains(service),"Actual Windows counted service differs");boolean consoleService=service.startsWith("io.console.");String resource;
        if(consoleService)resource=console(h,service.equals("io.console.read")).resourceId();else resource=streamFile(h,service,files.containsKey(h)?files.get(h).resourceId():"").resourceId();
        EffectKey effect=new EffectKey(id,service,resource);require(lease.reservation.effects().containsKey(effect),"Actual Windows stream has no exact counted effect reservation");return effect;
    }
    @Override EffectKey seekEffect(HandleKey h,String id){HeldFile file=streamFile(h,"io.stream.seek",files.containsKey(h)?files.get(h).resourceId():"");EffectKey effect=new EffectKey(id,"io.stream.seek",file.resourceId());require(lease.reservation.effects().containsKey(effect),"Actual Windows file has no exact seek reservation");return effect;}
    @Override EffectKey flushEffect(HandleKey h,String id){HeldFile file=streamFile(h,"io.stream.flush",files.containsKey(h)?files.get(h).resourceId():"");EffectKey effect=new EffectKey(id,"io.stream.flush",file.resourceId());require(lease.reservation.effects().containsKey(effect),"Actual Windows file has no exact flush reservation");return effect;}
    @Override EffectKey closeEffect(HandleKey h,String id){HeldFile file=streamFile(h,"io.handle.close",files.containsKey(h)?files.get(h).resourceId():"");EffectKey effect=new EffectKey(id,"io.handle.close",file.resourceId());require(lease.reservation.effects().containsKey(effect),"Actual Windows file has no exact close reservation");return effect;}
    @Override synchronized HandleKey verifyOpened(EffectKey effect,OpenAdmission expected,OpenMode mode,Result terminal)throws IOException{
        require(terminal.kind()==R8EffectRuntime.Kind.COMPLETED&&terminal.start()==R8EffectRuntime.Start.STARTED&&terminal.nativeError()==0
                &&Boolean.TRUE.equals(terminal.facts().get("handle_issued")),"Actual Windows file open did not publish a known handle");
        supervisor.verifyControllerNativeProof(terminal.evidence());Map<String,Object> raw=Json.object(terminal.facts().get("owned_handle"));
        HandleKey key=new HandleKey(new BigInteger(Json.text(raw.get("id"))),new BigInteger(Json.text(raw.get("generation"))));HeldFile heldFile=files.get(key);
        require(heldFile!=null&&heldFile.effect().equals(effect)&&heldFile.file().mode()==mode&&heldFile.allowance().slotId().equals(expected.fileSlot())
                &&heldFile.pathSha256().equals(expected.pathSha256())&&heldFile.resourceId().equals(effect.resourceId()),"Actual Windows retained file handle differs from its selected open scope");
        Map<String,Object> facts=heldFile.file().verify();require(Objects.equals(facts.get("actual_file_identity"),terminal.facts().get("actual_file_identity")),
                "Actual Windows retained file identity differs from its terminal readback");return key;
    }
    @Override synchronized void verifyClosed(HandleKey h,EffectKey e,Result t){
        supervisor.verifyControllerNativeProof(t.evidence());require(t.start()==R8EffectRuntime.Start.STARTED&&Boolean.TRUE.equals(t.facts().get("actual_handle_closed"))
                &&Boolean.TRUE.equals(t.facts().get("actual_handle_registry_retired")),"Actual Windows handle close did not confirm retirement");
        HeldFile closed=closedFiles.get(h);require(!files.containsKey(h)&&closed!=null&&closed.file().closed()&&e.serviceId().equals("io.handle.close")
                &&e.resourceId().equals(t.facts().get("actual_resource_id")),
                "Actual Windows closed handle remains live or its resource differs");
    }
    @Override synchronized Result open(Ticket ticket,EffectKey effect,Path root,byte[] relative,OpenMode mode,
            Map<String,Long> otherCounters,Map<String,Long> otherFiles,OpenAdmission expected,long deadline){
        ensureOpen(deadline);Objects.requireNonNull(ticket);Objects.requireNonNull(effect);Objects.requireNonNull(root);Objects.requireNonNull(relative);Objects.requireNonNull(mode);
        R8NativeServiceEvidenceRegistry.Admission admitted=null;R8WindowsRootedIdentity.ServiceFile opened=null;boolean claimed=false;
        R8EffectBroker.FileAllowance selectedAllowance=null;
        try{
            require("io.file.open".equals(effect.serviceId())&&currentSource!=null&&currentSource.open()!=null&&currentSource.effect().equals(effect)
                    &&currentOpenMode==mode&&currentRoot!=null&&currentRootProof!=null&&currentSource.open().root().equals(root)
                    &&java.util.Arrays.equals(currentSource.open().relative(),relative)&&currentSource.open().mode()==mode,
                    "Actual Windows file open is not bound to the stopped typed source");
            admitted=registry.inspectDispatch(ticket);Map<String,Object> sourceProof=supervisor.readNativeAdmissionContent(currentSource.evidence());
            require(admitted.siteIdentity().equals(currentSource.siteIdentity())&&admitted.effectId().equals(effect.effectId())
                    &&admitted.key().site().longValueExact()==R8Budget.unsigned(sourceProof.get("actual_source_site")),
                    "Actual Windows file open ticket differs from its source site or effect");
            Map<String,Object> reservation=supervisor.readNativeAdmissionContent(admitted.actualTicketReservation());
            require("ACTUAL_NATIVE_SERVICE_TERMINAL_TICKET_RESERVATION".equals(reservation.get("kind"))&&admitted.key().wire().equals(reservation.get("key"))
                    &&effect.resourceId().equals(reservation.get("actual_effect_resource_id"))&&currentSource.open().admission().fileSlot().equals(reservation.get("actual_file_slot")),
                    "Actual Windows file open ticket does not bind the exact ROOT slot");
            material.scope().local().preallocation().binding().grant().requireEffect(effect.effectId(),effect.serviceId(),lease.plan.operationId(),effect.resourceId());
            R8EffectBroker.Usage bound=lease.reservation.effects().get(effect),used=effects.getOrDefault(effect,new R8EffectBroker.Usage(0,0));
            require(bound!=null&&used.uses()<bound.uses()&&bound.bytes()==0,"Actual Windows file open effect reservation is absent or exhausted");
            supervisor.verifyControllerNativeProof(expected.evidence());require(expected.equals(currentSource.open().admission()),"Actual Windows file open admission changed after source observation");
            selectedAllowance=allowance(root,relative,currentRoot);
            if(mode==OpenMode.CREATE_NEW_RW)roomFile(selectedAllowance,otherFiles);
            require(registry.claimDispatch(ticket)==admitted,"Actual Windows file open ticket occurrence changed");claimed=true;
            effects.put(effect,new R8EffectBroker.Usage(Math.addExact(used.uses(),1),used.bytes()));
            HandleKey key=new HandleKey(admitted.key().ticket(),admitted.key().generation());
            opened=endpoint.openService(material.scope().local().preallocation().binding().grant(),lease.plan.operationId(),effect,currentRoot,selectedAllowance,relative,mode,expected,check);
            if(mode==OpenMode.CREATE_NEW_RW)fileCounts.merge(selectedAllowance.slotId(),1L,Math::addExact);
            require(files.putIfAbsent(key,new HeldFile(key,opened,effect,selectedAllowance,Archive.sha256(relative),effect.resourceId()))==null,
                    "Actual Windows native file handle identity was already retained");
            Map<String,Object> actual=opened.verify();
            Ref proof=supervisor.retainMetadata("windows-owned-file-open-terminal",Json.obj("kind","ACTUAL_WINDOWS_OWNED_FILE_OPEN_TERMINAL","identity",lease.plan.identity(),
                    "lease_id",lease.id,"actual_ticket_reservation_ref",ticket.reservation().wire(),"actual_source_ref",currentSource.evidence().wire(),
                    "actual_root_issuance_ref",currentRootProof.wire(),"actual_open_admission_ref",expected.evidence().wire(),"actual_file_slot",selectedAllowance.slotId(),
                    "actual_path_sha256",Archive.sha256(relative),"actual_open_mode",mode.name(),"actual_observation",actual,
                    "actual_created",mode==OpenMode.CREATE_NEW_RW,"actual_truncated",mode==OpenMode.TRUNCATE_EXISTING_W,
                    "actual_mutation_confirmed",mode==OpenMode.CREATE_NEW_RW||mode==OpenMode.TRUNCATE_EXISTING_W,
                    "actual_file_entry_accounted",mode==OpenMode.CREATE_NEW_RW,
                    "actual_file_entry_count",Long.toString(fileCounts.getOrDefault(selectedAllowance.slotId(),0L)),
                    "actual_native_open_status","0","actual_handle_lease_held",true));
            return new Result(R8EffectRuntime.Start.STARTED,R8EffectRuntime.Kind.COMPLETED,0,proof,
                    Map.ofEntries(Map.entry("owned_handle",Json.obj("id",key.id().toString(),"generation",key.generation().toString())),
                            Map.entry("actual_file_slot",selectedAllowance.slotId()),Map.entry("actual_path_sha256",Archive.sha256(relative)),
                            Map.entry("actual_open_mode",mode.name()),Map.entry("actual_file_identity",actual.get("actual_file_identity")),
                            Map.entry("created",mode==OpenMode.CREATE_NEW_RW),Map.entry("truncated",mode==OpenMode.TRUNCATE_EXISTING_W),
                            Map.entry("actual_mutation_confirmed",mode==OpenMode.CREATE_NEW_RW||mode==OpenMode.TRUNCATE_EXISTING_W),
                            Map.entry("actual_file_entry_accounted",mode==OpenMode.CREATE_NEW_RW),Map.entry("actual_name_identity_confirmed",true),
                            Map.entry("handle_issued",true),Map.entry("actual_identity_descriptor_held",true)),null);
        }catch(IOException|RuntimeException failure){
            if(claimed){unknown=true;if(opened!=null&&selectedAllowance!=null){HandleKey key=new HandleKey(admitted.key().ticket(),admitted.key().generation());files.putIfAbsent(key,new HeldFile(key,opened,effect,selectedAllowance,Archive.sha256(relative),effect.resourceId()));}
                Ref proof=supervisor.retainMetadata("windows-file-open-dispatch-unknown",Json.obj("kind","ACTUAL_WINDOWS_FILE_OPEN_DISPATCH_UNKNOWN","identity",lease.plan.identity(),
                        "lease_id",lease.id,"actual_ticket_reservation_ref",ticket.reservation().wire(),"actual_source_ref",currentSource==null?null:currentSource.evidence().wire(),
                        "actual_effect_id",effect.effectId(),"actual_failure_class",failure.getClass().getName(),"actual_started_action_outcome_unresolved",true,
                        "actual_windows_callback_continue_permitted",false));
                return new Result(R8EffectRuntime.Start.STARTED,R8EffectRuntime.Kind.UNKNOWN,0,proof,
                        Map.of("actual_started_action_outcome_unresolved",true,"actual_handle_lease_held",opened!=null),null);
            }
            throw unavailable("Actual Windows file open could not consume its typed ticket");
        }
    }
    @Override synchronized Result delete(Ticket ticket,EffectKey effect,Path root,byte[] relative,IdentityKey expected,OpenAdmission admission,long deadline){
        ensureOpen(deadline);Objects.requireNonNull(ticket);Objects.requireNonNull(effect);Objects.requireNonNull(root);Objects.requireNonNull(relative);
        Objects.requireNonNull(expected);Objects.requireNonNull(admission);
        R8NativeServiceEvidenceRegistry.Admission reserved=null;boolean claimed=false;
        try{
            R8LinuxServiceCallback.Source source=Objects.requireNonNull(currentSource,"Actual Windows delete source was not bound to the stopped callback");
            R8LinuxServiceCallback.FileDelete deletion=source.delete();require(deletion!=null&&source.effect().equals(effect)&&"io.file.delete".equals(effect.serviceId())
                    &&deletion.identityKey()!=null&&deletion.identityKey().equals(expected)&&deletion.admission()!=null&&deletion.admission().equals(admission)
                    &&deletion.root().equals(root)&&java.util.Arrays.equals(deletion.relative(),relative)&&expected.rootIdentity().equals(admission.rootIdentity())
                    &&expected.pathSha256().equals(Archive.sha256(relative))&&admission.pathSha256().equals(expected.pathSha256()),
                    "Actual Windows delete request differs from its held typed PathTarget and identity claim");
            require(!unknown&&!retired&&currentRoot!=null&&currentRoot.root().equals(root)&&currentRoot.rootIdentity().equals(expected.rootIdentity()),
                    "Actual Windows delete no longer holds its admitted ROOT source");
            reserved=registry.inspectDispatch(ticket);Map<String,Object> sourceProof=supervisor.readNativeAdmissionContent(source.evidence());
            require(reserved.siteIdentity().equals(source.siteIdentity())&&reserved.effectId().equals(effect.effectId())
                    &&reserved.key().site().longValueExact()==R8Budget.unsigned(sourceProof.get("actual_source_site")),
                    "Actual Windows delete ticket differs from its source site or effect");
            Map<String,Object> ticketReservation=supervisor.readNativeAdmissionContent(reserved.actualTicketReservation());
            require("ACTUAL_NATIVE_SERVICE_TERMINAL_TICKET_RESERVATION".equals(ticketReservation.get("kind"))
                    &&reserved.key().wire().equals(ticketReservation.get("key"))&&effect.resourceId().equals(ticketReservation.get("actual_effect_resource_id"))
                    &&admission.fileSlot().equals(ticketReservation.get("actual_file_slot")),
                    "Actual Windows delete ticket does not bind the exact ROOT file slot");
            material.scope().local().preallocation().binding().grant().requireEffect(effect.effectId(),effect.serviceId(),lease.plan.operationId(),effect.resourceId());
            R8EffectBroker.Usage bound=lease.reservation.effects().get(effect),used=effects.getOrDefault(effect,new R8EffectBroker.Usage(0,0));
            require(bound!=null&&used.uses()<bound.uses()&&bound.bytes()==0,"Actual Windows delete effect reservation is absent or exhausted");
            supervisor.verifyControllerNativeProof(admission.evidence());supervisor.verifyControllerNativeProof(deletion.identityClaim().proof());
            HeldIdentity heldIdentity=held.get(expected.lease());require(heldIdentity!=null&&heldIdentity.key.equals(expected)&&heldIdentity.effect.serviceId().equals("file.identity.observe")
                    &&heldIdentity.root.equals(root)&&java.util.Arrays.equals(heldIdentity.relative,relative)
                    &&deletion.identityClaim().lease()==expected.lease().id().longValueExact()
                    &&deletion.identityClaim().generation()==expected.lease().generation().longValueExact(),
                    "Actual Windows delete has no matching held identity observation and owner-scoped claim");
            if(registry.claimDispatch(ticket)!=reserved)throw unavailable("Actual Windows delete ticket occurrence changed");
            claimed=true;effects.put(effect,new R8EffectBroker.Usage(Math.addExact(used.uses(),1),used.bytes()));
            Map<String,Object> actual;
            try{actual=heldIdentity.observation.delete(expected.identitySha256());}
            catch(IOException|RuntimeException failure){
                unknown=true;unresolvedObservations.add(heldIdentity.observation);
                Ref proof=supervisor.retainMetadata("windows-file-delete-dispatch-unknown",Json.obj("kind","ACTUAL_WINDOWS_FILE_DELETE_DISPATCH_UNKNOWN",
                        "identity",lease.plan.identity(),"lease_id",lease.id,"actual_ticket_reservation_ref",ticket.reservation().wire(),
                        "actual_source_ref",source.evidence().wire(),"actual_delete_admission_ref",admission.evidence().wire(),
                        "actual_identity_claim_ref",deletion.identityClaim().proof().wire(),"actual_identity_lease",Json.obj("id",expected.lease().id().toString(),"generation",expected.lease().generation().toString()),
                        "actual_failure_class",failure.getClass().getName(),"actual_started_action_outcome_unresolved",true,
                        "actual_native_callback_continue_permitted",false));
                return new Result(R8EffectRuntime.Start.STARTED,R8EffectRuntime.Kind.UNKNOWN,0,proof,
                        Map.of("actual_started_action_outcome_unresolved",true,"actual_identity_lease",Json.obj("id",expected.lease().id().toString(),"generation",expected.lease().generation().toString()),
                                "actual_identity_descriptor_held",true,"actual_delete_endpoint_started",false),null);
            }
            Map<String,Object> facts=new LinkedHashMap<>(actual);facts.put("actual_identity_lease",Json.obj("id",expected.lease().id().toString(),"generation",expected.lease().generation().toString()));
            facts.put("actual_delete_admission_ref",admission.evidence().wire());facts.put("actual_identity_claim_ref",deletion.identityClaim().proof().wire());
            if(Boolean.TRUE.equals(actual.get("actual_delete_outcome_unknown"))){
                unknown=true;unresolvedObservations.add(heldIdentity.observation);
                Ref proof=supervisor.retainMetadata("windows-file-delete-terminal-unknown",Json.obj("kind","ACTUAL_WINDOWS_FILE_DELETE_TERMINAL_UNKNOWN",
                        "identity",lease.plan.identity(),"lease_id",lease.id,"actual_ticket_reservation_ref",ticket.reservation().wire(),
                        "actual_source_ref",source.evidence().wire(),"actual_delete_admission_ref",admission.evidence().wire(),
                        "actual_identity_claim_ref",deletion.identityClaim().proof().wire(),"actual_observation",actual,
                        "actual_started_action_outcome_unresolved",true,"actual_native_callback_continue_permitted",false));
                return new Result(R8EffectRuntime.Start.STARTED,R8EffectRuntime.Kind.UNKNOWN,0,proof,facts,null);
            }
            if(Boolean.TRUE.equals(actual.get("removed"))&&Boolean.TRUE.equals(actual.get("actual_name_absence_observed"))
                    &&Boolean.TRUE.equals(actual.get("actual_identity_fd_retired"))){
                require(held.remove(expected.lease())==heldIdentity,"Actual Windows delete identity lease retirement changed");
                Ref proof=supervisor.retainMetadata("windows-owned-file-delete-terminal",Json.obj("kind","ACTUAL_WINDOWS_OWNED_FILE_DELETE_TERMINAL",
                        "identity",lease.plan.identity(),"lease_id",lease.id,"actual_ticket_reservation_ref",ticket.reservation().wire(),
                        "actual_source_ref",source.evidence().wire(),"actual_root_issuance_ref",currentRootProof.wire(),
                        "actual_delete_admission_ref",admission.evidence().wire(),"actual_identity_claim_ref",deletion.identityClaim().proof().wire(),
                        "actual_endpoint","SetFileInformationByHandle(FileDispositionInfoEx)","actual_observation",actual,
                        "actual_native_delete_completed",true,"actual_identity_handle_retired",true));
                return new Result(R8EffectRuntime.Start.STARTED,R8EffectRuntime.Kind.COMPLETED,0,proof,facts,null);
            }
            require(Boolean.TRUE.equals(actual.get("actual_delete_no_action"))&&Boolean.TRUE.equals(actual.get("actual_identity_lease_still_held")),
                    "Actual Windows delete terminal has neither confirmed removal nor preserved no-action state");
            int nativeError=positiveNativeError(actual.get("actual_native_error"));
            require(nativeError>0,"Actual Windows delete failure has no observed native error");
            Ref proof=supervisor.retainMetadata("windows-owned-file-delete-known-error",Json.obj("kind","ACTUAL_WINDOWS_OWNED_FILE_DELETE_KNOWN_ERROR",
                    "identity",lease.plan.identity(),"lease_id",lease.id,"actual_ticket_reservation_ref",ticket.reservation().wire(),
                    "actual_source_ref",source.evidence().wire(),"actual_root_issuance_ref",currentRootProof.wire(),
                    "actual_delete_admission_ref",admission.evidence().wire(),"actual_identity_claim_ref",deletion.identityClaim().proof().wire(),
                    "actual_endpoint","SetFileInformationByHandle(FileDispositionInfoEx)","actual_observation",actual,
                    "actual_native_error",Integer.toUnsignedString(nativeError),"actual_delete_no_action",true));
            return new Result(R8EffectRuntime.Start.STARTED,R8EffectRuntime.Kind.KNOWN_ERROR,nativeError,proof,facts,null);
        }catch(RuntimeException failure){
            if(claimed){unknown=true;Ref proof=supervisor.retainMetadata("windows-file-delete-dispatch-unknown",Json.obj("kind","ACTUAL_WINDOWS_FILE_DELETE_DISPATCH_UNKNOWN",
                    "identity",lease.plan.identity(),"lease_id",lease.id,"actual_ticket_reservation_ref",ticket.reservation().wire(),
                    "actual_source_ref",currentSource==null?null:currentSource.evidence().wire(),"actual_effect_id",effect.effectId(),
                    "actual_failure_class",failure.getClass().getName(),"actual_started_action_outcome_unresolved",true,
                    "actual_native_callback_continue_permitted",false));
                return new Result(R8EffectRuntime.Start.STARTED,R8EffectRuntime.Kind.UNKNOWN,0,proof,
                        Map.of("actual_started_action_outcome_unresolved",true,"actual_identity_descriptor_held",true),null);}
            throw unavailable("Actual Windows file delete could not consume its typed ticket");
        }
    }
    private static int positiveNativeError(Object raw){
        try{long value=Long.parseUnsignedLong(Json.text(raw));return value>0&&value<=Integer.MAX_VALUE?(int)value:0;}
        catch(RuntimeException invalid){return 0;}
    }
    private static boolean temporaryNativeError(int nativeError){return nativeError==170||nativeError==232;}
    @Override synchronized CountedAdmission inspectCounted(HandleKey handle,EffectKey effect,boolean receiving,long requested,long deadline)throws IOException{
        ensureOpen(deadline);boolean consoleService=effect.serviceId().startsWith("io.console.");require((consoleService?(receiving?"io.console.read":"io.console.write"):(receiving?"io.stream.read":"io.stream.write")).equals(effect.serviceId()),"Actual Windows counted service differs");
        var grant=material.scope().local().preallocation().binding().grant();grant.requireEffect(effect.effectId(),effect.serviceId(),lease.plan.operationId(),effect.resourceId());
        R8EffectBroker.Usage bound=lease.reservation.effects().get(effect),used=usage(effect);
        require(bound!=null&&requested>=0&&(requested==0?used.uses()<=bound.uses():used.uses()<bound.uses())&&requested<=bound.bytes()-used.bytes(),
                "Actual Windows counted effect reservation is absent or exhausted");boundedTransfer(requested);
        if(consoleService){ConsoleHandle actual=console(handle,receiving);require(actual.resourceId().equals(effect.resourceId()),"Actual Windows console resource differs from entry issuance");verifyConsole(actual);
            String slot=consoleSlot(actual);Ref proof=supervisor.retainMetadata("windows-console-counted-admission",Json.obj("kind","ACTUAL_WINDOWS_CONSOLE_COUNTED_ADMISSION","identity",lease.plan.identity(),"lease_id",lease.id,
                    "effect_id",effect.effectId(),"service_id",effect.serviceId(),"resource_id",effect.resourceId(),"owned_handle",keyWire(handle),"target_standard_handle",Integer.toString(actual.targetFd()),
                    "actual_requested",Long.toString(requested),"actual_receiving",receiving,"actual_dispatch_started",false,"actual_console_registration_ref",actual.registration().wire()));
            return new CountedAdmission(handle,slot,effect,requested,receiving,proof);
        }
        HeldFile file=streamFile(handle,effect.serviceId(),effect.resourceId());Map<String,Object> actual=file.file().verify();
        Ref proof=supervisor.retainMetadata("windows-owned-file-counted-admission",Json.obj("kind","ACTUAL_WINDOWS_OWNED_FILE_COUNTED_ADMISSION",
                "identity",lease.plan.identity(),"lease_id",lease.id,"effect_id",effect.effectId(),"resource_id",effect.resourceId(),"owned_handle",keyWire(handle),
                "actual_file_slot",file.allowance().slotId(),"actual_file_identity",actual.get("actual_file_identity"),"actual_file_size",actual.get("actual_file_size"),
                "actual_requested",Long.toString(requested),"actual_receiving",receiving,"actual_dispatch_started",false));
        return new CountedAdmission(handle,file.allowance().slotId(),effect,requested,receiving,proof);
    }
    @Override synchronized void preflightCountedCounters(CountedAdmission admitted,Map<String,Long> otherCounters,long deadline)throws IOException{
        CountedAdmission current=inspectCounted(admitted.handle(),admitted.effect(),admitted.receiving(),admitted.requested(),deadline);
        require(admitted.fileSlot().equals(current.fileSlot()),"Actual Windows counted file changed before dispatch");
        room("io_bytes",admitted.requested(),otherCounters);if(!admitted.receiving())room(admitted.effect().serviceId().equals("io.console.write")?consoleOutputCounter(console(admitted.handle(),false)):"filesystem_write_bytes",admitted.requested(),otherCounters);
    }
    @Override synchronized Result countedResourceRefusal(CountedAdmission admitted,Map<String,Long> otherCounters,long deadline)throws IOException{
        CountedAdmission current=inspectCounted(admitted.handle(),admitted.effect(),admitted.receiving(),admitted.requested(),deadline);
        require(admitted.fileSlot().equals(current.fileSlot()),"Actual Windows counted file changed before refusal");
        String output=admitted.effect().serviceId().equals("io.console.write")?consoleOutputCounter(console(admitted.handle(),false)):"filesystem_write_bytes";
        for(String metric:admitted.receiving()?List.of("io_bytes"):List.of("io_bytes",output)){
            long bound=limit(metric),used=Math.addExact(counters.getOrDefault(metric,0L),otherCounters.getOrDefault(metric,0L));
            require(used>=0&&used<=bound,"Actual Windows counter prior use exceeds protected bound");if(admitted.requested()<=bound-used)continue;
            Map<String,Object> facts=Json.obj("registered_code","RESOURCE.LIMIT","metric",metric,"bound",Long.toString(bound),
                    "already_consumed",Long.toString(used),"requested",Long.toString(admitted.requested()),"actual_dispatch_started",false,
                    "actual_count_known",true,"count","0","actual_counted_admission_ref",current.evidence().wire());
            Ref proof=supervisor.retainMetadata("windows-counted-resource-refusal",Json.obj("kind","ACTUAL_WINDOWS_COUNTED_PRESTART_RESOURCE_REFUSAL",
                    "identity",lease.plan.identity(),"lease_id",lease.id,"effect_id",admitted.effect().effectId(),"service_id",admitted.effect().serviceId(),
                    "actual_resource_refusal",facts));return new Result(R8EffectRuntime.Start.NOT_STARTED,R8EffectRuntime.Kind.NOT_STARTED,0,proof,facts,null);
        }return null;
    }
    @Override synchronized SeekAdmission inspectSeek(HandleKey handle,EffectKey effect,Origin origin,long deadline)throws IOException{
        Objects.requireNonNull(origin);ensureOpen(deadline);require("io.stream.seek".equals(effect.serviceId()),"Actual Windows seek effect differs");
        var grant=material.scope().local().preallocation().binding().grant();grant.requireEffect(effect.effectId(),effect.serviceId(),lease.plan.operationId(),effect.resourceId());
        R8EffectBroker.Usage bound=lease.reservation.effects().get(effect),used=usage(effect);require(bound!=null&&used.uses()<bound.uses(),"Actual Windows seek reservation is absent or exhausted");
        HeldFile file=streamFile(handle,"io.stream.seek",effect.resourceId());Map<String,Object> actual=file.file().verify();long cursor=file.file().cursor();
        long size=Long.parseLong(Json.text(actual.get("actual_file_size")));require(size>=0,"Actual Windows seek file size is negative");
        long base=switch(origin){case BEGIN->0;case CURRENT->cursor;case END->size;};
        Ref proof=supervisor.retainMetadata("windows-owned-stream-seek-admission",Json.obj("kind","ACTUAL_WINDOWS_OWNED_STREAM_SEEK_ADMISSION",
                "identity",lease.plan.identity(),"lease_id",lease.id,"effect_id",effect.effectId(),"resource_id",effect.resourceId(),"owned_handle",keyWire(handle),
                "actual_file_slot",file.allowance().slotId(),"actual_file_identity",actual.get("actual_file_identity"),"actual_file_size",Long.toString(size),
                "actual_cursor",Long.toString(cursor),"actual_origin",origin.name(),"actual_origin_base",Long.toString(base),"actual_dispatch_started",false));
        return new SeekAdmission(handle,file.allowance().slotId(),effect,cursor,base,proof);
    }
    @Override synchronized CloseAdmission inspectClose(HandleKey handle,EffectKey effect,long deadline)throws IOException{
        ensureOpen(deadline);require("io.handle.close".equals(effect.serviceId()),"Actual Windows close effect differs");
        var grant=material.scope().local().preallocation().binding().grant();grant.requireEffect(effect.effectId(),effect.serviceId(),lease.plan.operationId(),effect.resourceId());
        R8EffectBroker.Usage bound=lease.reservation.effects().get(effect),used=usage(effect);require(bound!=null&&used.uses()<bound.uses(),"Actual Windows close reservation is absent or exhausted");
        HeldFile file=streamFile(handle,"io.handle.close",effect.resourceId());Map<String,Object> actual=file.file().verify();
        Ref proof=supervisor.retainMetadata("windows-owned-file-close-admission",Json.obj("kind","ACTUAL_WINDOWS_OWNED_FILE_CLOSE_ADMISSION",
                "identity",lease.plan.identity(),"lease_id",lease.id,"effect_id",effect.effectId(),"resource_id",effect.resourceId(),"owned_handle",keyWire(handle),
                "actual_file_slot",file.allowance().slotId(),"actual_file_identity",actual.get("actual_file_identity"),"actual_unbuffered_pending_bytes","0","actual_dispatch_started",false));
        return new CloseAdmission(handle,file.allowance().slotId(),effect,proof);
    }
    @Override synchronized FlushAdmission inspectFlush(HandleKey handle,EffectKey effect,long deadline)throws IOException{
        ensureOpen(deadline);require("io.stream.flush".equals(effect.serviceId()),"Actual Windows flush effect differs");
        var grant=material.scope().local().preallocation().binding().grant();grant.requireEffect(effect.effectId(),effect.serviceId(),lease.plan.operationId(),effect.resourceId());
        R8EffectBroker.Usage bound=lease.reservation.effects().get(effect),used=usage(effect);require(bound!=null&&used.uses()<bound.uses(),"Actual Windows flush reservation is absent or exhausted");
        HeldFile file=streamFile(handle,"io.stream.flush",effect.resourceId());Map<String,Object> actual=file.file().verify();long cursor=file.file().cursor();
        Ref proof=supervisor.retainMetadata("windows-owned-stream-flush-admission",Json.obj("kind","ACTUAL_WINDOWS_OWNED_STREAM_FLUSH_ADMISSION",
                "identity",lease.plan.identity(),"lease_id",lease.id,"effect_id",effect.effectId(),"resource_id",effect.resourceId(),"owned_handle",keyWire(handle),
                "actual_file_slot",file.allowance().slotId(),"actual_file_identity",actual.get("actual_file_identity"),"actual_cursor",Long.toString(cursor),
                "actual_unbuffered_pending_bytes","0","actual_dispatch_started",false));
        return new FlushAdmission(handle,file.allowance().slotId(),effect,(R8RootedFileIdentity)file.file().fileIdentity(),cursor,proof);
    }
    @Override synchronized Result read(Ticket ticket,EffectKey effect,HandleKey handle,long requested,Map<String,Long> otherCounters,long deadline){
        try{CountedAdmission admitted=inspectCounted(handle,effect,true,requested,deadline);preflightCountedCounters(admitted,otherCounters,deadline);}
        catch(IOException failure){throw unavailable("Actual Windows read preflight could not prove the exact count and resource reservation");}
        String service=effect.serviceId();Pending started=beginStream(ticket,effect,handle,service,deadline,Json.obj("owned_handle",keyWire(handle),"requested",Long.toString(requested)));
        return executeStream(started,()->service.equals("io.console.read")?readConsoleActual(handle,effect,requested):readActual(handle,effect,requested));
    }
    private Actual readConsoleActual(HandleKey handle,EffectKey effect,long requested)throws IOException{
        ConsoleHandle actual=console(handle,true);Map<String,Object> facts=countedFacts(handle,requested);facts.put("actual_console_resource_id",actual.resourceId());facts.put("actual_target_standard_handle",Integer.toString(actual.targetFd()));facts.put("actual_console_registration_ref",actual.registration().wire());
        try{
            facts.put("actual_endpoint_started",true);R8WindowsGuard.NativeRootGate.StandardStreamTransfer transfer=material.scope().gate().readInheritedStandardStream(actual.targetFd(),actual.nativeHandle(),Math.toIntExact(requested));
            if(!transfer.success()){
                if(transfer.transferred()==0&&(transfer.nativeError()==38||transfer.nativeError()==109)){
                    facts.put("actual_endpoint_returned_eof",true);facts.put("actual_native_error",Integer.toString(transfer.nativeError()));facts.put("count","0");facts.put("actual_count_known",true);
                    facts.put("eof",true);facts.put("temporary",false);facts.put("actual_prefix_counter_observed",true);facts.put("actual_cursor_confirmed",true);
                    consume("io_bytes",0);consumeBytes(effect,usage(effect),0);return new Actual(R8EffectRuntime.Kind.COMPLETED,0,facts,new byte[0]);
                }
                return countedUnknown(facts,transfer.nativeError(),null,"Windows ReadFile did not return a known success or EOF count; input outcome is not retried");
            }
            byte[] returned=transfer.returned();if(returned==null)return countedUnknown(facts,0,null,"Windows ReadFile omitted its accepted byte prefix");long count=transfer.transferred();
            if(count!=returned.length||count>requested)return countedUnknown(facts,0,returned,"Windows ReadFile count and returned prefix differ");
            consume("io_bytes",count);consumeBytes(effect,usage(effect),count);facts.put("count",Long.toString(count));facts.put("actual_count_known",true);facts.put("actual_counted_prefix_sha256",Archive.sha256(returned));
            facts.put("eof",requested>0&&count==0);facts.put("temporary",false);facts.put("actual_prefix_counter_observed",true);facts.put("actual_cursor_confirmed",true);
            return new Actual(R8EffectRuntime.Kind.COMPLETED,0,facts,returned);
        }catch(R8ExecutionGuard.GuardFailure|RuntimeException failure){facts.put("actual_observer_failure",failure.getClass().getName());return countedUnknown(facts,0,null,"Windows inherited console read observation or accounting is unavailable");}
    }
    private Actual readActual(HandleKey handle,EffectKey effect,long requested)throws IOException{
        HeldFile file=streamFile(handle,"io.stream.read",effect.resourceId());Map<String,Object> facts=countedFacts(handle,requested);byte[] returned=null;int nativeError=0;
        try{
            Map<String,Object> before=file.file().verify();long cursorBefore=file.file().cursor();facts.put("actual_file_identity_before",before.get("actual_file_identity"));
            facts.put("actual_cursor_before",Long.toString(cursorBefore));facts.put("actual_endpoint_started",true);
            try{returned=file.file().read(Math.toIntExact(requested));}
            catch(R8WindowsRootedIdentity.NativeFailure failure){
                nativeError=positiveNativeError(failure.status==null?null:failure.status.nativeStatus());facts.put("actual_endpoint_returned_failure",true);
                facts.put("actual_native_error",Integer.toString(nativeError));Map<String,Object> after=file.file().verify();long cursorAfter=file.file().cursor();
                facts.put("actual_file_identity_after",after.get("actual_file_identity"));facts.put("actual_cursor_after",Long.toString(cursorAfter));
                if(nativeError>0&&failure.status!=null&&"ReadFile".equals(failure.status.endpoint())
                        &&Objects.equals(before.get("actual_file_identity"),after.get("actual_file_identity"))&&cursorAfter==cursorBefore){
                    facts.put("count","0");facts.put("actual_count_known",true);facts.put("actual_cursor_confirmed",true);facts.put("eof",false);facts.put("temporary",temporaryNativeError(nativeError));
                    return new Actual(R8EffectRuntime.Kind.KNOWN_ERROR,nativeError,facts,null);
                }return countedUnknown(facts,nativeError,null,"Windows read failure did not establish an empty accepted prefix and unchanged cursor");
            }
            Map<String,Object> after=file.file().verify();long cursorAfter=file.file().cursor();long count=returned.length;
            facts.put("actual_endpoint_returned_success",true);facts.put("count",Long.toString(count));facts.put("actual_count_known",true);
            facts.put("eof",requested>0&&count==0);facts.put("temporary",false);consume("io_bytes",count);consumeBytes(effect,usage(effect),count);
            facts.put("actual_prefix_counter_observed",true);facts.put("actual_file_identity_after",after.get("actual_file_identity"));facts.put("actual_cursor_after",Long.toString(cursorAfter));
            if(!Objects.equals(before.get("actual_file_identity"),after.get("actual_file_identity"))||cursorAfter!=Math.addExact(cursorBefore,count))
                return countedUnknown(facts,0,returned,"Windows read count does not establish the held file identity and cursor");
            facts.put("actual_cursor_confirmed",true);return new Actual(R8EffectRuntime.Kind.COMPLETED,0,facts,returned);
        }catch(IOException|RuntimeException failure){facts.put("actual_observer_failure",failure.getClass().getName());return countedUnknown(facts,nativeError,returned,"Windows read observation or accounting is unavailable");}
    }
    @Override synchronized Result write(Ticket ticket,EffectKey effect,HandleKey handle,byte[] bytes,Map<String,Long> otherCounters,long deadline){
        byte[] exact=Objects.requireNonNull(bytes).clone();
        try{CountedAdmission admitted=inspectCounted(handle,effect,false,exact.length,deadline);preflightCountedCounters(admitted,otherCounters,deadline);}
        catch(IOException failure){throw unavailable("Actual Windows write preflight could not prove the exact count and resource reservation");}
        String service=effect.serviceId();Pending started=beginStream(ticket,effect,handle,service,deadline,Json.obj("owned_handle",keyWire(handle),"requested",Integer.toString(exact.length),"actual_input_sha256",Archive.sha256(exact)));
        return executeStream(started,()->service.equals("io.console.write")?writeConsoleActual(handle,effect,exact):writeActual(handle,effect,exact));
    }
    private Actual writeConsoleActual(HandleKey handle,EffectKey effect,byte[] exact)throws IOException{
        ConsoleHandle actual=console(handle,false);Map<String,Object> facts=countedFacts(handle,exact.length);facts.put("actual_console_resource_id",actual.resourceId());facts.put("actual_target_standard_handle",Integer.toString(actual.targetFd()));facts.put("actual_console_registration_ref",actual.registration().wire());
        try{
            facts.put("actual_endpoint_started",true);R8WindowsGuard.NativeRootGate.StandardStreamTransfer transfer=material.scope().gate().writeInheritedStandardStream(actual.targetFd(),actual.nativeHandle(),exact);
            if(!transfer.success())return countedUnknown(facts,transfer.nativeError(),null,"Windows WriteFile did not return a success count; output is not resent");
            long count=transfer.transferred();if(count<0||count>exact.length)return countedUnknown(facts,0,null,"Windows WriteFile count exceeds the admitted output prefix");
            String outputCounter=consoleOutputCounter(actual);consume("io_bytes",count);consume(outputCounter,count);consumeBytes(effect,usage(effect),count);
            facts.put("count",Long.toString(count));facts.put("actual_native_count",Long.toString(count));facts.put("actual_count_known",true);
            facts.put("actual_input_prefix_sha256",Archive.sha256(Arrays.copyOf(exact,Math.toIntExact(count))));facts.put("actual_prefix_counter_observed",true);
            facts.put("temporary",false);facts.put("actual_cursor_confirmed",true);
            return new Actual(count==exact.length?R8EffectRuntime.Kind.COMPLETED:R8EffectRuntime.Kind.PARTIAL,0,facts,null);
        }catch(R8ExecutionGuard.GuardFailure|RuntimeException failure){facts.put("actual_observer_failure",failure.getClass().getName());return countedUnknown(facts,0,null,"Windows inherited console write observation or accounting is unavailable");}
    }
    private Actual writeActual(HandleKey handle,EffectKey effect,byte[] exact)throws IOException{
        HeldFile file=streamFile(handle,"io.stream.write",effect.resourceId());Map<String,Object> facts=countedFacts(handle,exact.length);int nativeError=0;
        try{
            Map<String,Object> before=file.file().verify();long cursorBefore=file.file().cursor();long sizeBefore=Long.parseLong(Json.text(before.get("actual_file_size")));
            long base=file.file().mode()==OpenMode.APPEND_EXISTING?sizeBefore:cursorBefore;
            facts.put("actual_file_identity_before",before.get("actual_file_identity"));facts.put("actual_file_size_before",Long.toString(sizeBefore));
            facts.put("actual_cursor_before",Long.toString(cursorBefore));facts.put("actual_write_base",Long.toString(base));facts.put("actual_endpoint_started",true);
            long count;
            try{count=file.file().write(exact);}
            catch(R8WindowsRootedIdentity.NativeFailure failure){
                nativeError=positiveNativeError(failure.status==null?null:failure.status.nativeStatus());facts.put("actual_endpoint_returned_failure",true);
                facts.put("actual_native_error",Integer.toString(nativeError));Map<String,Object> after=file.file().verify();long cursorAfter=file.file().cursor();
                long sizeAfter=Long.parseLong(Json.text(after.get("actual_file_size")));
                facts.put("actual_file_identity_after",after.get("actual_file_identity"));facts.put("actual_file_size_after",Long.toString(sizeAfter));facts.put("actual_cursor_after",Long.toString(cursorAfter));
                if(nativeError>0&&failure.status!=null&&"WriteFile".equals(failure.status.endpoint())
                        &&Objects.equals(before.get("actual_file_identity"),after.get("actual_file_identity"))&&sizeAfter==sizeBefore&&cursorAfter==cursorBefore){
                    facts.put("count","0");facts.put("actual_count_known",true);facts.put("actual_cursor_confirmed",true);facts.put("temporary",temporaryNativeError(nativeError));
                    return new Actual(R8EffectRuntime.Kind.KNOWN_ERROR,nativeError,facts,null);
                }return countedUnknown(facts,nativeError,null,"Windows write failure did not establish an empty accepted prefix");
            }
            if(count<0||count>exact.length)return countedUnknown(facts,0,null,"Windows WriteFile count exceeds the admitted prefix");
            Map<String,Object> after=file.file().verify();long cursorAfter=file.file().cursor();long sizeAfter=Long.parseLong(Json.text(after.get("actual_file_size")));
            long expectedEnd=Math.addExact(base,count);long expectedCursor=count==0?cursorBefore:expectedEnd;
            long expectedSize=count==0?sizeBefore:Math.max(sizeBefore,expectedEnd);
            facts.put("actual_endpoint_returned_success",true);facts.put("actual_native_count",Long.toString(count));facts.put("count",Long.toString(count));
            facts.put("actual_count_known",true);facts.put("actual_input_prefix_sha256",Archive.sha256(Arrays.copyOf(exact,Math.toIntExact(count))));facts.put("temporary",false);
            consume("io_bytes",count);consume("filesystem_write_bytes",count);consumeBytes(effect,usage(effect),count);facts.put("actual_prefix_counter_observed",true);
            facts.put("actual_file_identity_after",after.get("actual_file_identity"));facts.put("actual_file_size_after",Long.toString(sizeAfter));facts.put("actual_cursor_after",Long.toString(cursorAfter));
            if(!Objects.equals(before.get("actual_file_identity"),after.get("actual_file_identity"))||cursorAfter!=expectedCursor||sizeAfter!=expectedSize)
                return countedUnknown(facts,0,null,"Windows accepted write count does not establish the held file cursor and extent");
            facts.put("actual_cursor_confirmed",true);return new Actual(count==exact.length?R8EffectRuntime.Kind.COMPLETED:R8EffectRuntime.Kind.PARTIAL,0,facts,null);
        }catch(IOException|RuntimeException failure){facts.put("actual_observer_failure",failure.getClass().getName());return countedUnknown(facts,nativeError,null,"Windows write observation or accounting is unavailable");}
    }
    @Override synchronized Result seek(Ticket ticket,EffectKey effect,HandleKey handle,long offset,Origin origin,long deadline){
        Objects.requireNonNull(origin);SeekAdmission admission;
        try{admission=inspectSeek(handle,effect,origin,deadline);}catch(IOException failure){throw unavailable("Actual Windows seek preflight could not observe the file and cursor");}
        Pending started=beginStream(ticket,effect,handle,"io.stream.seek",deadline,Json.obj("owned_handle",keyWire(handle),"offset",Long.toString(offset),"origin",origin.name(),"actual_seek_admission_ref",admission.evidence().wire()));
        return executeStream(started,()->seekActual(handle,effect,offset,origin,admission));
    }
    private Actual seekActual(HandleKey handle,EffectKey effect,long offset,Origin origin,SeekAdmission admission)throws IOException{
        HeldFile file=streamFile(handle,"io.stream.seek",effect.resourceId());Map<String,Object> before=file.file().verify();long cursorBefore=file.file().cursor();
        long sizeBefore=Long.parseLong(Json.text(before.get("actual_file_size")));
        if(!Objects.equals(before.get("actual_file_identity"),admissionIdentity(admission.evidence()))||cursorBefore!=admission.cursor())
            return countedUnknown(new LinkedHashMap<>(Json.obj("owned_handle",keyWire(handle),"actual_position_known",false,"actual_started_action_outcome_unresolved",true)),0,null,"Windows seek source differs from its stopped admission");
        try{
            long position;
            try{position=file.file().seek(offset,origin);}
            catch(R8WindowsRootedIdentity.NativeFailure failure){int nativeError=positiveNativeError(failure.status==null?null:failure.status.nativeStatus());
                Map<String,Object> after=file.file().verify();long cursorAfter=file.file().cursor();long sizeAfter=Long.parseLong(Json.text(after.get("actual_file_size")));
                if(nativeError>0&&failure.status!=null&&"SetFilePointerEx".equals(failure.status.endpoint())
                        &&Objects.equals(before.get("actual_file_identity"),after.get("actual_file_identity"))&&cursorAfter==cursorBefore&&sizeAfter==sizeBefore)
                    return new Actual(R8EffectRuntime.Kind.KNOWN_ERROR,nativeError,Json.obj("owned_handle",keyWire(handle),"actual_native_error",Integer.toString(nativeError),
                            "actual_position_known",false,"actual_origin_base_known",true,"actual_origin_base",Long.toString(admission.originBase()),
                            "actual_cursor_after",Long.toString(cursorAfter),"actual_cursor_unchanged",true,"actual_seek_admission_ref",admission.evidence().wire()),null);
                return countedUnknown(new LinkedHashMap<>(Json.obj("owned_handle",keyWire(handle),"actual_native_error",Integer.toString(nativeError))),nativeError,null,"Windows seek failure did not establish an unchanged cursor");
            }
            Map<String,Object> after=file.file().verify();long cursorAfter=file.file().cursor();long expected=Math.addExact(admission.originBase(),offset);
            long sizeAfter=Long.parseLong(Json.text(after.get("actual_file_size")));
            if(position<0||position!=cursorAfter||position!=expected||!Objects.equals(before.get("actual_file_identity"),after.get("actual_file_identity"))
                    ||(origin==Origin.END&&sizeAfter!=sizeBefore))return countedUnknown(new LinkedHashMap<>(Json.obj("owned_handle",keyWire(handle),
                            "actual_position",Long.toString(position),"actual_cursor_after",Long.toString(cursorAfter))),0,null,"Windows seek result differs from the exact observed cursor");
            return Actual.completed(Json.obj("owned_handle",keyWire(handle),"actual_position_known",true,"actual_position",Long.toString(position),
                    "actual_origin_base_known",true,"actual_origin_base",Long.toString(admission.originBase()),"actual_cursor_before",Long.toString(cursorBefore),
                    "actual_cursor_after",Long.toString(cursorAfter),"actual_cursor_committed",true,"actual_seek_admission_ref",admission.evidence().wire()));
        }catch(IOException|RuntimeException failure){return countedUnknown(new LinkedHashMap<>(Json.obj("owned_handle",keyWire(handle),"actual_failure_class",failure.getClass().getName())),0,null,"Windows seek observation is unresolved");}
    }
    private Object admissionIdentity(Ref evidence){supervisor.verifyControllerNativeProof(evidence);return supervisor.readNativeAdmissionContent(evidence).get("actual_file_identity");}
    @Override synchronized Result flush(Ticket ticket,EffectKey effect,HandleKey handle,long deadline){
        FlushAdmission admission;try{admission=inspectFlush(handle,effect,deadline);}catch(IOException failure){throw unavailable("Actual Windows flush preflight could not observe the file and cursor");}
        Pending started=beginStream(ticket,effect,handle,"io.stream.flush",deadline,Json.obj("owned_handle",keyWire(handle),"actual_flush_admission_ref",admission.evidence().wire()));
        return executeStream(started,()->flushActual(handle,effect,admission));
    }
    private Actual flushActual(HandleKey handle,EffectKey effect,FlushAdmission admission)throws IOException{
        HeldFile file=streamFile(handle,"io.stream.flush",effect.resourceId());Map<String,Object> facts=new LinkedHashMap<>(Json.obj("owned_handle",keyWire(handle),
                "actual_file_slot",file.allowance().slotId(),"actual_flush_endpoint_started",false,"actual_flush_completed",false,
                "actual_unbuffered_pending_bytes","0","actual_written_bytes","0","actual_write_endpoint_starts","0","durability_requested",false));
        try{
            Map<String,Object> before=file.file().verify();long cursorBefore=file.file().cursor();facts.put("actual_flush_admission_ref",admission.evidence().wire());
            facts.put("actual_file_identity_before",before.get("actual_file_identity"));facts.put("actual_cursor_before",Long.toString(cursorBefore));
            facts.put("actual_flush_endpoint_started",true);
            try{file.file().flush();}
            catch(R8WindowsRootedIdentity.NativeFailure failure){int nativeError=positiveNativeError(failure.status==null?null:failure.status.nativeStatus());
                Map<String,Object> after=file.file().verify();long cursorAfter=file.file().cursor();
                if(nativeError>0&&failure.status!=null&&"FlushFileBuffers".equals(failure.status.endpoint())
                        &&Objects.equals(before.get("actual_file_identity"),after.get("actual_file_identity"))&&cursorAfter==cursorBefore){
                    facts.put("actual_file_identity_after",after.get("actual_file_identity"));facts.put("actual_cursor_after",Long.toString(cursorAfter));
                    facts.put("actual_native_error",Integer.toString(nativeError));return new Actual(R8EffectRuntime.Kind.KNOWN_ERROR,nativeError,facts,null);
                }
                facts.put("actual_native_error",Integer.toString(nativeError));return countedUnknown(facts,nativeError,null,"Windows flush failure did not preserve observable file custody");
            }
            Map<String,Object> after=file.file().verify();long cursorAfter=file.file().cursor();
            if(!Objects.equals(before.get("actual_file_identity"),after.get("actual_file_identity"))||cursorAfter!=cursorBefore)
                return countedUnknown(facts,0,null,"Windows flush changed the held file identity or cursor");
            facts.put("actual_file_identity_after",after.get("actual_file_identity"));facts.put("actual_cursor_after",Long.toString(cursorAfter));facts.put("actual_flush_completed",true);
            return Actual.completed(facts);
        }catch(IOException|RuntimeException failure){facts.put("actual_observer_failure",failure.getClass().getName());return countedUnknown(facts,0,null,"Windows flush terminal observation is unresolved");}
    }
    @Override synchronized Result closeHandle(Ticket ticket,EffectKey effect,HandleKey handle,long deadline){
        CloseAdmission admission;try{admission=inspectClose(handle,effect,deadline);}catch(IOException failure){throw unavailable("Actual Windows close preflight could not observe the retained handle");}
        R8NativeServiceEvidenceRegistry.Admission admitted=streamDispatch(ticket,effect,handle,"io.handle.close",deadline);
        Map<String,Object> ticketData=supervisor.readNativeAdmissionContent(admitted.actualTicketReservation());
        Ref exact=reference(ticketData,"actual_close_admission_ref");supervisor.verifyControllerNativeProof(exact);Map<String,Object> prior=supervisor.readNativeAdmissionContent(exact);
        HeldFile file=streamFile(handle,"io.handle.close",effect.resourceId());
        require("ACTUAL_WINDOWS_OWNED_FILE_CLOSE_ADMISSION".equals(prior.get("kind"))&&keyWire(handle).equals(prior.get("owned_handle"))
                &&effect.effectId().equals(prior.get("effect_id"))&&file.allowance().slotId().equals(prior.get("actual_file_slot"))
                &&Objects.equals(prior.get("actual_file_identity"),file.file().fileIdentity().wire())&&admission.evidence().equals(exact),
                "Actual Windows close admission differs from the stopped typed ticket");
        Pending started=beginStream(ticket,effect,handle,"io.handle.close",deadline,Json.obj("owned_handle",keyWire(handle),"actual_close_admission_ref",exact.wire()));
        return executeStream(started,()->closeActual(handle,effect,file,exact));
    }
    private Actual closeActual(HandleKey handle,EffectKey effect,HeldFile file,Ref admission){
        Map<String,Object> facts=new LinkedHashMap<>(Json.obj("owned_handle",keyWire(handle),"actual_resource_id",effect.resourceId(),
                "actual_file_slot",file.allowance().slotId(),"actual_close_endpoint_started",false,"actual_close_state_known",false,
                "actual_handle_closed",false,"actual_handle_registry_retired",false,"actual_unbuffered_pending_bytes","0",
                "actual_written_bytes","0","actual_write_endpoint_starts","0","actual_delivered_count_known",true,"actual_flush_completed",false));
        int nativeError=0;
        try{
            Map<String,Object> before=file.file().verify();facts.put("actual_file_identity",before.get("actual_file_identity"));
            facts.put("actual_close_admission_ref",admission.wire());facts.put("actual_flush_completed",true);facts.put("actual_close_endpoint_started",true);
            List<Map<String,Object>> chain=file.file().close();
            facts.put("actual_closed_chain",chain);facts.put("actual_close_state_known",true);facts.put("actual_handle_closed",true);
            require(files.remove(handle,file)&&closedFiles.putIfAbsent(handle,file)==null,"Actual Windows handle generation retirement changed");
            facts.put("actual_handle_registry_retired",true);facts.put("actual_owned_fd_close_native_errno","0");facts.put("actual_owned_fd_descriptor_absence_observed",true);
            return Actual.completed(facts);
        }catch(R8WindowsRootedIdentity.NativeFailure failure){nativeError=positiveNativeError(failure.status==null?null:failure.status.nativeStatus());
            facts.put("actual_native_error",Integer.toString(nativeError));facts.put("actual_owned_fd_close_native_errno",Integer.toString(nativeError));
            facts.put("actual_owned_fd_descriptor_absence_observed",false);facts.put("actual_held_handle_registry_entry",files.containsKey(handle));
            facts.put("actual_started_action_outcome_unresolved",true);return new Actual(R8EffectRuntime.Kind.UNKNOWN,nativeError,facts,null);
        }catch(IOException|RuntimeException failure){facts.put("actual_failure_class",failure.getClass().getName());facts.put("actual_started_action_outcome_unresolved",true);
            facts.put("actual_held_handle_registry_entry",files.containsKey(handle));return new Actual(R8EffectRuntime.Kind.UNKNOWN,0,facts,null);}
    }
    @Override synchronized Ref holdOpenUnresolved(Key ticket,EffectKey effect,Result terminal,Ref observation){
        supervisor.verifyControllerNativeProof(observation);if(terminal!=null)supervisor.verifyControllerNativeProof(terminal.evidence());
        require("io.file.open".equals(effect.serviceId()),"Actual Windows open UNKNOWN effect differs");unknown=true;
        HandleKey key=new HandleKey(ticket.ticket(),ticket.generation());HeldFile heldFile=files.get(key);
        return supervisor.retainMetadata("windows-open-backend-unknown-hold",Json.obj("kind","ACTUAL_WINDOWS_OPEN_BACKEND_UNKNOWN_HOLD","identity",lease.plan.identity(),
                "lease_id",lease.id,"actual_handle_key",Json.obj("id",key.id().toString(),"generation",key.generation().toString()),"actual_effect_id",effect.effectId(),
                "actual_kernel_terminal_ref",terminal==null?null:terminal.evidence().wire(),"actual_controller_observation_ref",observation.wire(),
                "actual_backend_handle_registry_held",heldFile!=null,"actual_held_effect_usage",effects.entrySet().stream().map(e->Json.obj("effect_id",e.getKey().effectId(),
                        "service_id",e.getKey().serviceId(),"resource_id",e.getKey().resourceId(),"uses",Long.toString(e.getValue().uses()),"bytes",Long.toString(e.getValue().bytes()))).toList(),
                "actual_handle_reuse_permitted",false,"actual_native_callback_continue_permitted",false));
    }
    @Override synchronized Ref holdCountedUnresolved(CountedAdmission admitted,Result terminal,Ref observation){
        supervisor.verifyControllerNativeProof(admitted.evidence());supervisor.verifyControllerNativeProof(observation);
        if(terminal!=null)supervisor.verifyControllerNativeProof(terminal.evidence());
        require(Set.of("io.stream.read","io.stream.write","io.console.read","io.console.write").contains(admitted.effect().serviceId())
                        &&(files.containsKey(admitted.handle())||consoleHandles.values().stream().anyMatch(actual->actual.key().equals(admitted.handle()))),
                "Actual Windows unresolved stream scope has no retained handle");unknown=true;
        return supervisor.retainMetadata("windows-counted-backend-unknown-hold",Json.obj("kind","ACTUAL_WINDOWS_COUNTED_BACKEND_UNKNOWN_HOLD",
                "identity",lease.plan.identity(),"lease_id",lease.id,"owned_handle",keyWire(admitted.handle()),"actual_effect_id",admitted.effect().effectId(),
                "actual_service_id",admitted.effect().serviceId(),"actual_counted_admission_ref",admitted.evidence().wire(),
                "actual_kernel_terminal_ref",terminal==null?null:terminal.evidence().wire(),"actual_controller_observation_ref",observation.wire(),
                "actual_held_counters",Map.copyOf(counters),"actual_held_effect_usage",effectRows(),"actual_unused_reservation_released",false,
                "actual_handle_or_effect_reuse_permitted",false));
    }
    synchronized boolean retireConsoleStreams(){boolean closed=true;for(ConsoleHandle actual:consoleHandles.values())if(!material.scope().gate().retireInheritedStandardStream(actual.nativeHandle()))closed=false;consoleHandles.clear();if(!closed)unknown=true;return closed;}
    @Override synchronized Ref holdCloseUnresolved(HandleKey handle,EffectKey effect,Result terminal,Ref observation){
        supervisor.verifyControllerNativeProof(observation);if(terminal!=null)supervisor.verifyControllerNativeProof(terminal.evidence());
        require("io.handle.close".equals(effect.serviceId()),"Actual Windows close UNKNOWN effect differs");unknown=true;
        HeldFile open=files.get(handle),closed=closedFiles.get(handle);require(open==null||closed==null,"Actual Windows close has conflicting handle custody");
        return supervisor.retainMetadata("windows-close-backend-unknown-hold",Json.obj("kind","ACTUAL_WINDOWS_CLOSE_BACKEND_UNKNOWN_HOLD",
                "identity",lease.plan.identity(),"lease_id",lease.id,"actual_owned_handle",keyWire(handle),"actual_effect_id",effect.effectId(),
                "actual_kernel_terminal_ref",terminal==null?null:terminal.evidence().wire(),"actual_controller_observation_ref",observation.wire(),
                "actual_unresolved_handle_registry_held",open!=null,"actual_observed_closed_generation_held",closed!=null,
                "actual_held_counters",Map.copyOf(counters),"actual_held_effect_usage",effectRows(),"actual_unused_reservation_released",false,
                "actual_close_retry_permitted",false));
    }
}
