package aic;

import aic.R8GuardChannel.Ref;
import aic.R8EvidenceStore.ContentRef;
import aic.R8NativeLedgerBootstrap.Region;
import aic.R8ProtectedNativeManagedPlan.Binding;
import aic.R8ProtectedNativeManagedPlan.LeaseIdentity;
import java.nio.file.Path;
import java.time.Instant;
import java.util.*;

/** Installed Darwin startup's physical producer, requiring the existing
 * independently approved host source and managed-transaction authority. */
final class R8MacStartupCoordinator implements R8NativeManagedLedgerBacking.DarwinBootstrap {
    record LocalPlan(Path approvedRoot,Ref exclusiveRoot,R8MacBootstrapPins.Material pins,int pageBytes,List<R8NativeLocalLedgerController.WorkerSeed> workers,long stopSignal,Ref actualStop){
        LocalPlan{Objects.requireNonNull(approvedRoot);Objects.requireNonNull(exclusiveRoot);Objects.requireNonNull(pins);Objects.requireNonNull(actualStop);workers=List.copyOf(workers);require(pageBytes>=4096&&(pageBytes&(pageBytes-1))==0&&workers.size()==1&&stopSignal>0,"Actual Darwin startup worker, page or stop selection unavailable");}
    }
    record Local(Binding binding,LeaseIdentity lease,R8NativeBootstrapHeap heap,R8GuardSupervisor supervisor,LocalPlan plan,
                 R8NativeMappedLedgerFactory.Mapped mapping,R8NativeMappedLedgerFactory.Initialized ledger,R8MacRuntimeBackings runtimeBackings,R8NativeStartupSources.Retained startupSources,R8MacStartupBank bank){ }
    record Target(Local local,R8NativeLocalLedgerReservation.Result reservation,R8MacProtectedMapping.TargetView ledger,R8MacRootLedgerAccounting.Result rootAccounting,
                  R8MacGuard.NativeRootGate gate,R8ActorLedger.ActorRecord root,R8MacGuard.NativeRootGate.RootThreadIdentity primary,Ref primaryObservation){ }
    interface InstalledSource {
        LocalPlan select(Binding binding,LeaseIdentity lease,R8NativeBootstrapHeap heap,R8NativeBudgetBridge.Prior prior,List<R8EffectBroker.FileAllowance> files,R8NativeStartupSources.Retained sources,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure;
        R8NativeManagedLedgerBacking.RuntimeTransactions actualTransactions(Local local,R8MacInstalledRuntimeTables tables,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure;
    }
    private final Binding binding;
    private final R8GuardSupervisor supervisor;
    private final R8HostProviders.Bound host;
    private final InstalledSource installed;
    private final R8NativeManagedAuthority.RunAdmission admission;
    private Local local;
    private Target target;
    private R8MacInstalledRuntimeTables tables;
    private R8MacInstalledRuntimeTables.Material initializedTables;
    private R8MacServiceEffects serviceEffects;
    private R8NativeManagedLedgerBacking.DarwinLoaderMaterial loaderMaterial;
    private Region scratch;
    private Map<String,R8MacGuard.NativeRootGate.LoaderIds> loaderIds;
    private boolean attempted,completionAttempted;

    R8MacStartupCoordinator(Binding binding,R8GuardSupervisor supervisor,R8HostProviders.Bound host,InstalledSource installed,R8NativeManagedAuthority.RunAdmission admission){
        this.binding=Objects.requireNonNull(binding);this.supervisor=Objects.requireNonNull(supervisor);this.host=Objects.requireNonNull(host);this.installed=Objects.requireNonNull(installed);this.admission=Objects.requireNonNull(admission);
        require(binding.grant()==host.grant&&host.grant.host()==R8Product.Host.MACOS&&Set.of(R8Product.Target.T_MX,R8Product.Target.T_MA).contains(host.grant.target()),"Actual Darwin controlled startup target unavailable");
    }

    @Override public synchronized R8NativeManagedLedgerBacking.Prepared prepare(LeaseIdentity lease,Binding requested,R8NativeBudgetBridge.Prior prior,List<R8EffectBroker.FileAllowance> files,long deadline)throws R8ExecutionGuard.GuardFailure{
        require(!attempted&&binding.equals(requested)&&prior.matches(lease)&&System.nanoTime()-deadline<0,"Actual Darwin local startup occurrence or deadline differs");attempted=true;
        R8SymbolJson.Checkpoint check=()->require(System.nanoTime()-deadline<0&&Instant.now().isBefore(binding.grant().expiry()),"Actual Darwin native startup deadline expired");
        var heap=new R8NativeBootstrapHeap(binding,lease,supervisor);var sources=R8NativeStartupSources.read(binding,supervisor,check);
        var sourceMaterial=R8MacStartupBank.selected(heap,supervisor);
        LocalPlan plan=Objects.requireNonNull(installed.select(binding,lease,heap,prior,List.copyOf(files),sources,check));
        for(Ref ref:List.of(plan.exclusiveRoot(),plan.pins().approvedPins(),plan.actualStop()))supervisor.verifyControllerNativeProof(ref);
        int depth=Math.toIntExact(binding.grant().profile().cap("native_threads"));int counters=Math.addExact(R8ManagedMeter.Metric.values().length-1,binding.nativeRootScopes().size());long bytes=R8NativeLocalLedgerController.requiredBytes(counters,depth,Math.addExact(depth,1));
        long charge=Math.multiplyExact(Math.floorDiv(Math.addExact(bytes,plan.pageBytes()-1L),plan.pageBytes()),plan.pageBytes());
        R8NativeMappedLedgerFactory.Mapped mapping=R8NativeMappedLedgerFactory.map(heap,supervisor,host,plan.approvedRoot(),plan.exclusiveRoot(),plan.pins().approvedPins(),plan.pins().inputs(),charge,check);
        R8MacRuntimeBackings physical=new R8MacRuntimeBackings(heap,supervisor,host,plan.approvedRoot(),plan.exclusiveRoot(),plan.pins().approvedPins(),plan.pins().inputs(),plan.pageBytes());
        try{
            scratch=physical.allocate("LOADER_QUERY_STACK",65536,16,check);Map<String,R8MacGuard.NativeRootGate.LoaderIds> ids=new LinkedHashMap<>();
            for(var anchor:sources.loaderAnchors())require(ids.putIfAbsent(anchor.key(),new R8MacGuard.NativeRootGate.LoaderIds(heap.allocateIdentity(),heap.allocateIdentity(),heap.allocateIdentity()))==null,"Actual Darwin loader anchor reservation repeated");loaderIds=Map.copyOf(ids);
            R8MacStartupBank bank=R8MacStartupBank.prepare(heap,supervisor,physical,sourceMaterial,check);
            tables=new R8MacInstalledRuntimeTables(binding,supervisor);tables.preallocate(plan,heap,physical,sources,bytes,check);check.check();
            var ledger=mapping.initialize(prior,plan.workers(),plan.stopSignal(),plan.actualStop(),check);local=new Local(binding,lease,heap,supervisor,plan,mapping,ledger,physical,sources,bank);
            return new R8NativeManagedLedgerBacking.Prepared(supervisor,heap,mapping,ledger,Objects.requireNonNull(installed.actualTransactions(local,tables,check)),check);
        }catch(RuntimeException|R8ExecutionGuard.GuardFailure failure){
            physical.hold();if(tables!=null)tables.holdUnknown();try{((R8NativeMappedLedgerFactory.DarwinView)mapping.localView()).actual().hold();}catch(RuntimeException|R8ExecutionGuard.GuardFailure unresolved){failure.addSuppressed(unresolved);}throw failure;
        }
    }

    @Override public synchronized R8MacRuntimeBackings runtimeBackings(){require(local!=null,"Actual Darwin local startup unavailable");return local.runtimeBackings();}

    @Override public synchronized R8NativeManagedLedgerBacking.DarwinLoaderMaterial initializeTarget(R8NativeManagedLedgerBacking.Prepared prepared,LeaseIdentity lease,R8NativeLocalLedgerReservation.Result reservation,R8MacProtectedMapping.TargetView ledger,R8MacRootLedgerAccounting.Result accounting,R8MacGuard.NativeRootGate gate,R8ActorLedger.ActorRecord root,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        require(local!=null&&target==null&&local.lease().equals(lease)&&local.mapping()==prepared.mapping()&&local.heap()==prepared.heap()&&gate.proof().root().equals(root)&&gate.proof().evidence().equals(ledger.actual().gateProof())&&gate.actualLoaderStop()!=null,"Actual Darwin post-loader target startup scope differs");
        var primary=gate.primaryThread(root);Ref actualPrimary=supervisor.retainMetadata("darwin-native-runtime-primary-thread",Json.obj("kind","ACTUAL_DARWIN_NATIVE_PRIMARY_THREAD_OBSERVATION","identity",binding.plan().identity(),"lease_id",lease.leaseId(),"actual_root_gate_ref",gate.proof().evidence().wire(),"actual_root_birth_ref",root.birth().observation().wire(),"actual_loader_stop_ref",gate.actualLoaderStop().wire(),"process_id",Long.toString(primary.processId()),"process_generation",primary.processGeneration(),"actual_primary_thread_id",Long.toUnsignedString(primary.threadId()),"actual_primary_thread_held",true));
        target=new Target(local,reservation,ledger,accounting,gate,root,primary,actualPrimary);
        initializedTables=tables.initialize(target,check);var worker=initializedTables.runtime().publication().roots().get(local.plan().workers().get(0).worker());require(worker!=null,"Actual Darwin initialized runtime worker unavailable");
        Ref input=local.bank()==null?null:local.bank().publish(gate,root,worker,check);
        loaderMaterial=new R8NativeManagedLedgerBacking.DarwinLoaderMaterial(local.startupSources(),initializedTables.memory(),initializedTables.runtime(),scratch,initializedTables.stackGrant(),initializedTables.stackObservation(),input,loaderIds);return loaderMaterial;
    }

    @Override public synchronized Ref completeTarget(R8NativeManagedLedgerBacking.Prepared prepared,LeaseIdentity lease,R8NativeLocalLedgerReservation.Result reservation,R8MacProtectedMapping.TargetView ledger,R8MacRootLedgerAccounting.Result accounting,R8MacGuard.NativeRootGate gate,R8ActorLedger.ActorRecord root,R8NativeManagedLedgerBacking.DarwinLoaderMaterial material,Ref actualAnchorPublication,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        require(!completionAttempted&&target!=null&&target.local().lease().equals(lease)&&target.local().mapping()==prepared.mapping()&&target.reservation().equals(reservation)&&target.ledger().equals(ledger)&&target.rootAccounting().equals(accounting)&&target.gate()==gate&&target.root().equals(root)&&material==loaderMaterial&&actualAnchorPublication.equals(gate.actualLoaderAnchorPublication()),"Actual Darwin startup completion differs from the held target");completionAttempted=true;
        supervisor.verifyControllerNativeProof(actualAnchorPublication);check.check();Ref actualCall=gate.installStartupCallSource(target,check);Ref liveOutcome=gate.installLiveOutcomeDrain(target,initializedTables,check);var receiptGrant=tables.bindReceiptDrain(target,initializedTables,check);
        List<R8LinuxLinkMeter.ServiceCallback> callbacks=bindServiceCallbacks(target,initializedTables,check);
        R8MacServiceEffects serviceBackend=serviceEffects;require(callbacks.isEmpty()?serviceBackend==null:serviceBackend!=null,"Actual Darwin callback and typed service backend population differ");
        Ref callbackInstallation=gate.installServiceCallbacks(target,callbacks,serviceBackend,check);
        Ref held=supervisor.retainMetadata("darwin-native-startup-held-material",Json.obj("kind","ACTUAL_DARWIN_NATIVE_STARTUP_HELD_MATERIAL","identity",binding.plan().identity(),"lease_id",lease.leaseId(),"actual_root_gate_ref",gate.proof().evidence().wire(),"actual_runtime_publication_ref",material.runtime().publication().observed().wire(),"actual_memory_publication_ref",material.memory().publication().observed().wire(),"actual_loader_anchor_publication_ref",actualAnchorPublication.wire(),"actual_receipt_preparation_ref",initializedTables.receiptPrepared().reservation().wire(),"actual_receipt_target_grant_ref",receiptGrant.observed().wire(),"actual_startup_call_source_ref",actualCall.wire(),"actual_live_outcome_drain_ref",liveOutcome.wire(),"actual_startup_input_mapping_ref",material.inputMapping()==null?null:material.inputMapping().wire(),"actual_native_payload_unstarted",true,"actual_terminal_and_call_authority_bound",true));
        var worker=initializedTables.runtime().publication().roots().get(local.plan().workers().get(0).worker());require(worker!=null,"Actual Darwin startup worker root unavailable");
        List<Object> selectedServiceSites=target.local().startupSources().services().values().stream().sorted(Comparator.comparingLong(R8NativeStartupSources.ServiceSite::numericId)).map(site->{Ref serviceBinding=site.plan().pinned().get("service_binding_ref");require(serviceBinding!=null,"Actual Darwin selected service binding ref is absent");return (Object)Json.obj("source_site",Long.toString(site.numericId()),"service_id",site.service(),"actual_service_binding_ref",serviceBinding.wire(),"actual_callback_symbol",site.plan().callback().symbolId());}).toList();
        Ref endpoint=supervisor.retainMetadata("actual-darwin-native-startup-endpoint",Json.obj("kind","ACTUAL_NATIVE_DARWIN_STARTUP_ENDPOINT","identity",binding.plan().identity(),"lease_id",lease.leaseId(),"actual_root_gate_ref",gate.proof().evidence().wire(),"actual_root_birth_ref",root.birth().observation().wire(),"actual_loader_stop_ref",gate.actualLoaderStop().wire(),"actual_loader_anchor_publication_ref",actualAnchorPublication.wire(),"actual_endpoint_observation_ref",actualAnchorPublication.wire(),"actual_primary_thread_ref",target.primaryObservation().wire(),"actual_worker_root_ref",worker.actualObservation().wire(),"actual_memory_publication_ref",material.memory().publication().observed().wire(),"actual_runtime_publication_ref",material.runtime().publication().observed().wire(),"actual_ledger_custody_ref",local.runtimeBackings().custody().wire(),"actual_actor_meter_binding_ref",local.runtimeBackings().meterBinding().wire(),"actual_actor_meter_prior_ref",local.runtimeBackings().meterPrior().wire(),"actual_receipt_target_grant_ref",receiptGrant.observed().wire(),"actual_root_accounting_completion_ref",target.rootAccounting().completion().wire(),"actual_root_managed_accounting_ref",target.rootAccounting().actualTargetView().wire(),"actual_service_terminal_directory_publication_ref",initializedTables.servicePublication().wire(),"actual_service_callback_installation_ref",callbackInstallation.wire(),"actual_startup_call_source_ref",actualCall.wire(),"actual_live_outcome_drain_ref",liveOutcome.wire(),"actual_private_receipt_endpoint_ref",held.wire(),"actual_startup_input_mapping_ref",material.inputMapping()==null?null:material.inputMapping().wire(),"actual_selected_service_sites",selectedServiceSites,"actual_native_payload_unstarted",true));
        supervisor.verifyControllerNativeProof(endpoint);check.check();return endpoint;
    }

    private List<R8LinuxLinkMeter.ServiceCallback> bindServiceCallbacks(Target target,R8MacInstalledRuntimeTables.Material material,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        var sources=target.local().startupSources();List<R8MacServiceTerminalBootstrap.Installation> installations=material.serviceInstallations();
        require(installations.size()==sources.services().size(),"Actual Darwin service terminal installations do not cover selected sites");
        if(installations.isEmpty()){
            require(material.serviceTokens()==null,"Actual Darwin service token backing exists without selected service sites");
            return List.of();
        }
        require(material.serviceTokens()!=null,"Actual Darwin service continuation backing is absent");
        R8EffectBroker.Lease serviceLease=target.gate().serviceLease();
        require(serviceLease.id.equals(target.local().lease().leaseId())&&serviceLease.plan.equals(binding.plan()),"Actual Darwin service lease differs from the held run");
        R8NativeServiceEvidenceRegistry registry=new R8NativeServiceEvidenceRegistry(supervisor,binding,target.local().lease());
        R8MacServiceEffects backend=new R8MacServiceEffects(target,serviceLease,registry);require(serviceEffects==null,"Actual Darwin service effect backend installation repeated");serviceEffects=backend;
        Set<String> fileSlots=serviceLease.reservation.files().stream().filter(file->!file.writeSlot()).map(R8EffectBroker.FileAllowance::slotId).collect(java.util.stream.Collectors.toUnmodifiableSet());
        backend.bindServiceFileSlots(fileSlots);
        var worker=target.local().plan().workers().get(0).worker();
        R8NativeRuntimeTablesBootstrap.WorkerRoot workerRoot=material.runtime().publication().roots().get(worker);
        require(workerRoot!=null,"Actual Darwin service terminal worker root is unavailable");
        long deadline=target.gate().serviceDeadline();
        R8LinuxServiceSourceAuthority authority=new R8LinuxServiceSourceAuthority(target,serviceLease,registry,backend,material.memory(),material.runtime(),workerRoot,material.serviceTokens(),deadline);
        R8MacStartupAnchors anchors=target.gate().serviceStartupAnchors(target.root());
        Map<String,Object> request=supervisor.readNativeAdmissionContent(binding.plan().payload());
        ContentRef executable=ContentRef.read(request.get("executable_or_loader_ref"));
        require(executable.wire().equals(anchors.executable().wire())&&realPath(anchors.path()).equals(realPath(supervisor.nativeAdmissionPath(guardRef(executable)))),"Actual Darwin callback executable differs from the loader-gated image source");
        Ref contributionRef=anchors.contributionRef();supervisor.verifyNativeAdmissionReference(contributionRef);
        Map<String,Object> contribution=supervisor.readNativeAdmissionContent(contributionRef);
        require("NATIVE_LINK_CONTRIBUTION_OBSERVATION".equals(contribution.get("kind"))&&"OBSERVED".equals(contribution.get("state"))&&executable.wire().equals(contribution.get("image_ref")),"Actual Darwin callback linked contribution differs from the admitted executable");
        List<Map<String,Object>> symbols=Json.array(contribution.get("symbols")).stream().map(Json::object).toList();
        List<R8LinuxLinkMeter.ServiceCallback> callbacks=new ArrayList<>();Set<Long> selectedSites=new HashSet<>();
        for(R8MacServiceTerminalBootstrap.Installation installation:installations){
            check.check();var site=installation.site().source();var callback=installation.callback();
            require(selectedSites.add(site.numericId())&&site.equals(sources.services().get(site.numericId())),"Actual Darwin callback installation differs from the retained service population");
            supervisor.verifyControllerNativeProof(installation.physicalRegistration());
            String planId="native-service-adapter-plan-"+Archive.sha256((binding.grant().target().id+"/"+site.module().moduleId()+"/"+callback.registration().artifactId()).getBytes(java.nio.charset.StandardCharsets.UTF_8));
            String planName="aic_immutable_"+Archive.sha256(planId.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            Map<String,Object> function=callbackSymbol(symbols,callback.symbolId(),callback.symbolName());
            Map<String,Object> immutable=callbackSymbol(symbols,planId,planName);
            require(Objects.equals(function.get("object_id"),immutable.get("object_id"))&&R8Budget.unsigned(immutable.get("size_bytes"))==160,"Actual Darwin callback and immutable plan are not in one selected linked contribution");
            long functionVa=R8Budget.unsigned(function.get("linked_address")),planVa=R8Budget.unsigned(immutable.get("linked_address"));
            require(functionVa>=anchors.preferredBase()&&planVa>=anchors.preferredBase(),"Actual Darwin linked callback coordinate precedes its image base");
            int functionBytes=Math.toIntExact(R8Budget.unsigned(function.get("size_bytes")));
            require(functionBytes>0&&functionBytes<=binding.grant().profile().cap("per_file_bytes"),"Actual Darwin callback function extent exceeds the selected profile");
            byte[] expectedCode=anchors.linkedBytes(functionVa,functionBytes,true),expectedPlan=anchors.linkedBytes(planVa,160,false);
            supervisor.verifyNativeAdmissionReference(callback.immutablePlan());
            require(Arrays.equals(expectedPlan,supervisor.readNativeAdmissionBytes(callback.immutablePlan())),"Actual Darwin immutable service plan differs from its linked bytes");
            long address=Math.addExact(anchors.actualBase(),Math.subtractExact(functionVa,anchors.preferredBase()));
            long planAddress=Math.addExact(anchors.actualBase(),Math.subtractExact(planVa,anchors.preferredBase()));
            String mappedCode=target.gate().observeStoppedMappedFile(target.root(),address);
            String mappedPlan=target.gate().observeStoppedMappedFile(target.root(),planAddress);
            Path expectedPath=realPath(anchors.path());
            require(realPath(Path.of(mappedCode)).equals(expectedPath)&&realPath(Path.of(mappedPlan)).equals(expectedPath),"Actual Darwin callback or plan maps outside the exact admitted executable");
            R8MacNative.TargetTask.Region codeRegion=target.gate().observeStoppedRegion(target.root(),address);
            R8MacNative.TargetTask.Region planRegion=target.gate().observeStoppedRegion(target.root(),planAddress);
            require(codeRegion!=null&&codeRegion.includes(address,functionBytes)&&(codeRegion.protection()&5)==5&&(codeRegion.protection()&2)==0
                    &&planRegion!=null&&planRegion.includes(planAddress,160)&&(planRegion.protection()&1)==1&&(planRegion.protection()&6)==0,
                    "Actual Darwin callback code or immutable plan mapping protections differ");
            byte[] actualCode=target.gate().observeStoppedBytes(target.root(),address,functionBytes);
            byte[] actualPlan=target.gate().observeStoppedBytes(target.root(),planAddress,160);
            require(Arrays.equals(expectedCode,actualCode)&&Arrays.equals(expectedPlan,actualPlan),"Actual Darwin stopped callback or immutable plan bytes differ from the retained linked image");
            var regions=installation.site().regions();
            var placement=new R8LinuxServiceCallback.Placement(address,new R8LinuxServiceCallback.Region(workerRoot.context().longValueExact(),112),
                    new R8LinuxServiceCallback.Region(planAddress,160),callbackRegion(regions,R8LinuxServiceRuntimeRoot.Role.ADAPTER_ARGUMENTS),
                    callbackRegion(regions,R8LinuxServiceRuntimeRoot.Role.ADAPTER_ARGUMENT_BITMAP),callbackRegion(regions,R8LinuxServiceRuntimeRoot.Role.ADAPTER_RESULT),
                    callbackRegion(regions,R8LinuxServiceRuntimeRoot.Role.ADAPTER_RESULT_BITMAP),binding.runtime().runtimeInstance());
            R8LinuxServiceCallback.Bound bound=R8LinuxServiceCallback.bind(supervisor,site,callback.symbolId(),address,placement,binding.grant().target());
            Map<String,Object> attrs=Json.object(Json.object(supervisor.readNativeAdmissionContent(site.attributes()).get("source_syntax")).get("attrs"));
            Map<String,Object> budget=Json.object(attrs.getOrDefault("declared_limit",attrs.get("budget_ref")));
            String effect=Json.text(budget.get("effect_permission_ref"));
            require(serviceLease.reservation.effects().keySet().stream().anyMatch(key->key.effectId().equals(effect)&&key.serviceId().equals(site.service())),"Actual Darwin selected service has no protected effect reservation");
            R8LinuxServiceCallback.Controller controller=new R8LinuxServiceCallback.Controller(R8NativeServiceTerminalContext.fromDarwin(target),serviceLease,registry,backend,installation,bound,authority,deadline);
            callbacks.add(new R8LinuxLinkMeter.ServiceCallback(bound.name(),address,actualCode,anchors.path().toString(),controller.writable(),Set.of(effect),controller));
            supervisor.retainMetadata("darwin-native-service-callback-linked-binding",Json.obj("kind","ACTUAL_DARWIN_NATIVE_SERVICE_CALLBACK_LINKED_BINDING","identity",binding.plan().identity(),"lease_id",serviceLease.id,"actual_root_gate_ref",target.gate().proof().evidence().wire(),"actual_loader_stop_ref",target.gate().actualLoaderStop().wire(),"actual_loaded_image_ref",executable.wire(),"actual_link_contribution_ref",contributionRef.wire(),"actual_physical_registration_ref",installation.physicalRegistration().wire(),"source_site",Long.toString(site.numericId()),"actual_callback_symbol",callback.symbolId(),"actual_callback_address",Long.toString(address),"actual_callback_code_sha256",Archive.sha256(actualCode),"actual_callback_mapping",mappedCode,"actual_immutable_plan_address",Long.toString(planAddress),"actual_immutable_plan_ref",callback.immutablePlan().wire(),"actual_plan_mapping",mappedPlan,"actual_transport_ref",callback.transport().wire(),"dispatch_state","HANDLER_BOUND_BEFORE_RELEASE","payload_unstarted",true));
        }
        require(selectedSites.equals(sources.services().keySet()),"Actual Darwin loader-gated callback binding does not cover every selected service site");
        return List.copyOf(callbacks);
    }

    private static Map<String,Object> callbackSymbol(List<Map<String,Object>> symbols,String id,String name){
        List<Map<String,Object>> matches=symbols.stream().filter(row->id.equals(row.get("symbol_id"))&&name.equals(row.get("native_name"))).toList();
        require(matches.size()==1&&matches.get(0).get("owner_evidence")!=null&&Set.of("MAP_BYTES_OBSERVED","SYMBOL_BYTES_CORRELATED").contains(matches.get(0).get("state")),"Actual Darwin callback linked symbol owner is unresolved: "+id);
        return matches.get(0);
    }

    private static R8LinuxServiceCallback.Region callbackRegion(Map<R8LinuxServiceRuntimeRoot.Role,R8LinuxServiceRuntimeRoot.Backing> regions,R8LinuxServiceRuntimeRoot.Role role){
        var backing=regions.get(role);require(backing!=null,"Actual Darwin callback frame or bitmap backing is absent: "+role);
        return new R8LinuxServiceCallback.Region(backing.region().address().longValueExact(),backing.region().bytes());
    }

    private static Ref guardRef(ContentRef ref){
        require(ref.present(),"Actual Darwin native admission source reference is absent");
        return new Ref(ref.artifactId(),ref.sha256(),ref.sizeBytes(),ref.mediaType(),ref.location());
    }

    private static Path realPath(Path path){
        try{return path.toRealPath();}catch(java.io.IOException failure){AicException blocked=new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual Darwin callback path identity is unresolved");blocked.addSuppressed(failure);throw blocked;}
    }

    @Override public synchronized void settlementAccepted(LeaseIdentity lease,R8ProtectedNativeManagedPlan.Receipt settlement,R8NativeSidecars.Gate finalGate,long nextIdentity){
        require(local!=null&&local.lease().equals(lease)&&binding.plan().operationId().equals(lease.operationId()),"Actual Darwin native settlement scope unavailable");
        admission.settlementAccepted(binding,lease,settlement,finalGate,nextIdentity);
    }
    private static void require(boolean valid,String reason){if(!valid)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",reason);}
}
