package aic;

import aic.R8GuardChannel.Ref;
import aic.R8NativeLedgerBootstrap.*;
import aic.R8NativeRuntimeTablesBootstrap.*;
import aic.R8NativeSidecars.*;
import aic.R8ProtectedNativeManagedPlan.*;
import java.math.BigInteger;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.*;

/** Product-owned source of held Windows startup records for the ordinary native route. */
final class R8WindowsInstalledStartupSource implements R8WindowsStartupCoordinator.InstalledSource {
    private final Binding binding;
    private final R8GuardSupervisor supervisor;
    private final Worker worker;
    private final Ref containment;
    private final List<R8EffectBroker.FileAllowance> files;
    private final R8WindowsBootstrapPins.Source bootstrapPins;
    private R8NativeBootstrapHeap heap;
    private R8LinuxRuntimeRegistry registry;
    private R8NativeStartupSources.Retained sources;
    private long actor,actorGeneration,ownerScope,scopeIdentity,lifetime,regionContract,contextReceipt,workerAdmissionId,workerLifetimeId,actorLifecycleId;
    private Ref workerAdmission,registryRole,registryPublication;
    private R8WindowsProtectedMapping registryMapping;
    private Region registryBacking;
    private R8WindowsStartupCoordinator.Preallocation pre;
    private R8WindowsStartupCoordinator.TargetScope target;
    private RuntimeTransactions transactions;
    private Map<String,List<RecordImage>> initial;
    private R8WindowsRootedIdentity rootedIdentity;
    private Ref rootedIdentityInstallation;
    private R8WindowsIdentityServiceBackings serviceBackings;

    R8WindowsInstalledStartupSource(Binding binding,R8GuardSupervisor supervisor,Worker worker,Ref containment,List<R8EffectBroker.FileAllowance> files,R8WindowsBootstrapPins.Source bootstrapPins){
        this.binding=Objects.requireNonNull(binding);this.supervisor=Objects.requireNonNull(supervisor);this.worker=Objects.requireNonNull(worker);
        this.containment=Objects.requireNonNull(containment);this.files=List.copyOf(files);
        this.bootstrapPins=Objects.requireNonNull(bootstrapPins);
    }
    private static void require(boolean condition,String reason){if(!condition)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",reason);}
    private static long stride(String table){return R8NativeActorLowering.stride(table);}
    private static BigInteger n(long x){return BigInteger.valueOf(x);}
    private static String s(long x){return Long.toString(x);}
    private static long code(String domain,String value){return R8NativeSidecars.enumCode(domain,value);}
    private static long charge(long bytes){require(bytes>0,"Actual Windows backing extent absent");return Math.multiplyExact(Math.addExact(bytes,65535)/65536,65536);}
    private Ref retain(String role,String kind,Object... values){Map<String,Object> row=new LinkedHashMap<>(Json.obj("kind",kind,"identity",binding.plan().identity(),"lease_id",heap.lease().leaseId()));for(int i=0;i<values.length;i+=2)row.put((String)values[i],values[i+1]);return supervisor.retainMetadata(role,row);}
    private void live(R8WindowsStartupCoordinator.TargetScope scope,R8SymbolJson.Checkpoint check){check.check();require(scope==target&&scope.local().preallocation()==pre,"Actual Windows startup source target differs");supervisor.nativeActorAuthority().verifyNativeGate(binding.plan().operationId(),scope.gate().proof());}
    private Map<String,Object> view(Region region){return Json.obj("allocation_ref",region.allocation().receipt().wire(),"mapping_identity",region.allocation().mappingIdentity(),"address",region.address().toString(),"bytes",s(region.bytes()),"charge",s(region.charge()));}

    @Override public synchronized R8WindowsStartupCoordinator.LocalPlan select(Binding selected,LeaseIdentity lease,R8NativeBootstrapHeap actualHeap,R8NativeBudgetBridge.Prior prior,List<R8EffectBroker.FileAllowance> actualFiles,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        require(heap==null&&binding.equals(selected)&&actualHeap.binding().equals(binding)&&lease.equals(actualHeap.lease())&&prior.matches(lease)&&files.equals(actualFiles),"Actual Windows startup source lease differs");
        supervisor.verifyControllerNativeProof(containment);heap=actualHeap;sources=R8NativeStartupSources.read(binding,supervisor,check);
        var identitySites=sources.services().values().stream().filter(site->site.service().equals("file.identity.observe")).sorted(Comparator.comparingLong(R8NativeStartupSources.ServiceSite::numericId)).toList();
        require(identitySites.size()==sources.services().size(),"Actual Windows selected service provider not yet constructed");
        if(!identitySites.isEmpty()){
            require(identitySites.stream().allMatch(site->site.plan().callback()!=null),"Actual Windows identity protected compiler callback registration unavailable");
            supervisor.verifyControllerNativeProof(bootstrapPins.approvedPins());
            try{rootedIdentity=new R8WindowsRootedIdentity(bootstrapPins.windows().systemModules(),binding.grant().target(),binding.grant().profile().cap("per_file_bytes"),check);}
            catch(java.io.IOException|RuntimeException|LinkageError failure){var blocked=new R8ExecutionGuard.GuardFailure("E_ENFORCEMENT_UNAVAILABLE","Actual Windows rooted identity endpoint pre-admission unavailable",false);blocked.addSuppressed(failure);throw blocked;}
            rootedIdentityInstallation=retain("windows-rooted-identity-installation","ACTUAL_WINDOWS_ROOTED_IDENTITY_ENDPOINT_INSTALLATION","actual_approved_modules_ref",bootstrapPins.approvedPins().wire(),"actual_containment_requirement_ref",containment.wire(),"actual_retained_catalog_ref",sources.catalog().wire(),"actual_identity_sites",identitySites.stream().map(site->Json.obj("source_site",s(site.numericId()),"plan_ref",site.plan().plan().wire(),"provider_ref",site.plan().provider().wire(),"guard_ref",site.plan().guard().wire())).toList(),"actual_native_endpoint_resolution","OBSERVED","actual_callback_admitted",false,"actual_effect_started",false);
        }
        registry=new R8LinuxRuntimeRegistry(binding,supervisor,heap);registry.readTypes(sources,check);
        actor=registry.id();actorGeneration=registry.id();ownerScope=registry.id();scopeIdentity=registry.name("NATIVE_WORKER",0,0,0,0,s(worker.id())+"/"+s(worker.generation()));
        lifetime=registry.id();regionContract=registry.id();contextReceipt=registry.id();workerAdmissionId=registry.id();workerLifetimeId=registry.id();actorLifecycleId=registry.id();
        registry.add("OwnerScopeRecord",ownerScope,actor,code("ENUM_SCOPE_KIND","THREAD"),scopeIdentity,lifetime);
        registry.prepareStatic(sources.globals(),actor,check);
        var profile=binding.grant().profile();long depth=profile.cap("native_stack_depth"),records=profile.cap("record_count"),heapCap=profile.cap("native_heap");
        int workers=Math.toIntExact(profile.cap("native_threads")),actors=Math.toIntExact(Math.max(workers,Math.min(records,binding.stepAllowance()+1)));
        require(depth>0&&workers>0&&records>0,"Actual Windows native runtime capacity absent");
        int outcomes=Integer.highestOneBit(Math.toIntExact(Math.min(Math.max(1,binding.stepAllowance()),Math.min(records,Math.max(1,heapCap/Math.multiplyExact(8,stride(R8NativeActorLowering.OUTCOME)))))));
        var runtime=new R8WindowsRuntimeTablesController.Selection(workers,charge(Math.multiplyExact(workers,stride(R8NativeActorLowering.WORKER))),actors,charge(Math.multiplyExact(actors,stride(R8NativeActorLowering.ACTOR))),
                List.of(new R8WindowsRuntimeTablesController.WorkerSelection(worker,charge(stride(R8NativeActorLowering.WORKER_CONTEXT)),charge(112))),List.of(new R8WindowsRuntimeTablesController.ActorSelection(0,charge(Math.multiplyExact(depth,stride(R8NativeActorLowering.BINDING))))),
                RingMode.NEW_SHARED_RUN,outcomes,charge(stride(R8NativeActorLowering.OUTCOMES)),charge(Math.multiplyExact(outcomes,stride(R8NativeActorLowering.OUTCOME))));
        long rows=Math.max(1,Math.min(records,Math.max(depth,Math.max(1,heapCap/32768))));
        List<R8WindowsMemoryBootstrapController.TableSelection> tables=new ArrayList<>();
        long serviceAllocations=identitySites.isEmpty()?0:Math.addExact(1,Math.multiplyExact(R8WindowsIdentityServiceBackings.physicalAllocationsPerSite(),(long)identitySites.size()));
        var known=registry.rows();for(var geometry:R8NativeSidecars.geometries().stream().filter(g->g.tableOrdinal()!=null).sorted(Comparator.comparingInt(Geometry::tableOrdinal)).toList()){
            long required=known.get(geometry.id()).size();if(geometry.id().equals("SliceDescriptor"))required=registry.sliceCount()+3L;
            if(geometry.id().equals("AllocationHeader"))required=Math.addExact(required,Math.addExact(1,registry.pendingStaticAllocations()));
            else if(Set.of("InitMapRecord","FreeIntervalRecord").contains(geometry.id()))required=Math.addExact(required,1);
            if(geometry.id().equals("SliceDescriptor"))required=Math.addExact(required,Math.multiplyExact(3,serviceAllocations));
            if(Set.of("AllocationHeader","InitMapRecord").contains(geometry.id()))required=Math.addExact(required,serviceAllocations);
            require(required<=records,"Actual Windows initial registry exceeds record limit");
            int capacity=Math.toIntExact(Math.min(records,Math.addExact(required,rows)));
            tables.add(new R8WindowsMemoryBootstrapController.TableSelection(geometry.id(),capacity,charge(Math.multiplyExact(capacity,geometry.stride()))));
        }
        List<R8WindowsServiceTerminalBootstrap.Site> serviceSites=new ArrayList<>();
        int providerCapacity=Math.max(1,sources.services().size());
        int ticketCapacity=Math.toIntExact(Math.min(Math.max(1,binding.stepAllowance()),profile.cap("native_threads")));
        int receiptCapacity=Math.multiplyExact(ticketCapacity,64);
        for(var site:sources.services().values().stream().sorted(Comparator.comparingLong(R8NativeStartupSources.ServiceSite::numericId)).toList()){
            serviceSites.add(new R8WindowsServiceTerminalBootstrap.Site(site.module(),site.operation(),site.service(),site.numericId(),ticketCapacity,receiptCapacity));
        }
        long directoryBytes=R8NativeServiceTerminalGeometry.layout("directory").bytes();
        long providerBytes=Math.multiplyExact((long)providerCapacity,R8NativeServiceTerminalGeometry.layout("provider_row").stride());
        long ticketBytes=Math.multiplyExact((long)ticketCapacity,R8NativeServiceTerminalGeometry.layout("ticket_row").stride());
        long receiptBytes=Math.multiplyExact((long)receiptCapacity,R8NativeServiceTerminalGeometry.layout("receipt_binding_row").stride());
        long serviceIndexBytes=serviceSites.isEmpty()?0:R8LinuxServiceRuntimeRoot.bytes(serviceSites.size());
        long serviceBytes=Math.addExact(Math.addExact(Math.addExact(directoryBytes,serviceIndexBytes),providerBytes),Math.multiplyExact((long)serviceSites.size(),Math.addExact(ticketBytes,receiptBytes)));
        long serviceCharge=charge(serviceBytes);
        require(serviceCharge<=profile.cap("native_heap"),"Actual Windows service terminal population exceeds native heap");
        Ref service=retain("windows-service-selection","ACTUAL_NATIVE_SERVICE_TERMINAL_SELECTION","provider_capacity",Integer.toString(providerCapacity),"maximum_charge",s(serviceCharge),"sites",serviceSites.stream().map(R8WindowsServiceTerminalBootstrap::siteWire).toList(),"retained_source_catalog_ref",sources.catalog().wire());
        var services=new R8WindowsServiceTerminalBootstrap.Selection(providerCapacity,serviceCharge,serviceSites,service);
        long slotMax=Math.min(profile.cap("per_file_bytes"),Math.min(profile.cap("artifact_bytes"),65536)),slotRows=128;
        require(slotMax>=32768,"Actual Windows private receipt evidence capacity unavailable");
        long slotCount=Math.min(Math.min(profile.cap("total_artifact_bytes")/slotMax,profile.cap("filesystem_write_bytes")/slotMax),Math.min(records/slotRows,profile.cap("total_file_count")));
        require(slotCount>=1,"Actual Windows receipt evidence slot unavailable");
        int receiptCount=Math.toIntExact(Math.max(1,Math.min(Math.max(1,slotCount/4),Math.min(Math.addExact(depth,1),Math.max(1,binding.stepAllowance()+1)))));long retentionBytes=R8InstalledPrivateFrames.minimumTicketRetentionBytes(receiptCount);
        var demand=new R8NativeReceiptBootstrap.EvidenceDemand(slotMax,Math.multiplyExact(receiptCount,slotMax),Math.multiplyExact(receiptCount,slotRows),Math.multiplyExact(receiptCount,slotMax));
        long ledgerBytes=R8NativeLocalLedgerController.requiredBytes(Math.addExact(R8ManagedMeter.Metric.values().length-1,binding.nativeRootScopes().size()),workers,Math.addExact(workers,1));
        var receipts=new R8WindowsStartupAllocator.ReceiptSelection(receiptCount,retentionBytes,charge(ledgerBytes),Map.of(R8NativeReceiptBootstrap.Role.DIRECTORY,charge(R8NativeReceiptBootstrap.directoryBytes()),R8NativeReceiptBootstrap.Role.RECORDS,charge(R8NativeReceiptBootstrap.recordBytes(receiptCount)),R8NativeReceiptBootstrap.Role.RETENTION,charge(retentionBytes)),demand,Collections.nCopies(Math.toIntExact(receiptCount),new R8NativeReceiptRetention.SlotDemand(slotMax,slotMax,slotRows)));
        long eventCount=Math.max(1,Math.min(records,Math.min(Math.max(1,binding.stepAllowance()),Math.max(1,heapCap/65536))));
        var eventLayout=new R8NativeOperationGuardRoot.EventLayout(eventCount,actors,eventCount,workers,eventCount);
        var events=new R8WindowsArenaBootstrap.EventSelection(eventCount,actors,eventCount,workers,eventCount,charge(eventLayout.bytes()));
        long arenaBytes=(heapCap/4)&~65535L;require(arenaBytes>0,"Actual Windows protected heap arena capacity unavailable");
        var arena=new R8WindowsArenaBootstrap.Selection(charge(112),1,charge(80),charge(R8NativeOperationGuardRoot.BYTES),List.of(new R8WindowsArenaBootstrap.Extent("HEAP",arenaBytes,charge(arenaBytes),0)),events);
        long stop=heap.allocateIdentity();Ref stopRef=retain("windows-native-stop-signal","ACTUAL_NATIVE_STOP_SIGNAL_RESERVATION","stop_signal_id",s(stop),"actual_containment_ref",containment.wire());
        workerAdmission=retain("windows-native-primary-worker-reservation","ACTUAL_NATIVE_WORKER_PRE_ADMISSION","controller_admission_ref",binding.actualControllerAdmission().wire(),"actual_containment_ref",containment.wire(),"worker_id",s(worker.id()),"worker_generation",s(worker.generation()),"physical_thread_slot_state","RESERVED","current_depth","0","reserved_depth","0","unknown_depth","0");
        return new R8WindowsStartupCoordinator.LocalPlan(receipts,charge(1600),tables,runtime,services,List.of(new R8NativeLocalLedgerController.WorkerSeed(worker,0,0,0,workerAdmission)),stop,stopRef,arena);
    }

    @Override public synchronized Map<Allocation,Ref> allocateOtherRoles(R8WindowsStartupCoordinator.Preallocation actual,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        require(pre==null&&heap==actual.heap()&&sources.equals(actual.startupSources()),"Actual Windows registry preallocation differs");pre=actual;
        Region context=pre.runtime().workerBackings().get(0).runtimeContext().region();registerBacking(context,regionContract);
        if(rootedIdentity!=null)serviceBackings=new R8WindowsIdentityServiceBackings(pre,actor,ownerScope,scopeIdentity,lifetime,registry::id,this::registerBacking,check);
        registryMapping=pre.allocator().allocateAdditional(registry.backingExtent(),charge(registry.backingExtent()),check);registryBacking=registryMapping.localRegion(0,registry.backingExtent());registry.allocate(registryBacking);initial=registry.rows();
        Allocation physical=registryBacking.allocation();Ref selection=retain("windows-native-registry-selection","ACTUAL_WINDOWS_NATIVE_REGISTRY_SELECTION","actual_catalog_ref",sources.catalog().wire(),"actual_runtime_context",view(context),"actual_registry_backing",view(registryBacking));
        registryRole=retain("windows-native-registry-role","ACTUAL_NATIVE_BOOTSTRAP_ROLE_ASSIGNMENT","allocation_ref",physical.receipt().wire(),"selection_ref",selection.wire(),"role","IMMUTABLE_TYPE_IDENTITY_DATA","backing",view(registryBacking));
        heap.assignBootstrapRole(heap.reservationFor(physical),registryRole);R8WindowsMemoryBootstrapController.initialPopulation(pre.memory(),initial,check);
        Map<Allocation,Ref> roles=new LinkedHashMap<>();roles.put(physical,registryRole);if(serviceBackings!=null)roles.putAll(serviceBackings.roles());return Map.copyOf(roles);
    }
    private void registerBacking(Region region,long contract){
        Allocation allocation=region.allocation();int bitmapBytes=Math.toIntExact(Math.addExact(region.bytes(),7)/8);
        long bitmap=registry.slice("INIT_BITMAP",bitmapBytes,new byte[bitmapBytes]),cells=registry.slice("ID_WORD",0,new byte[0]),leases=registry.slice("ID_WORD",0,new byte[0]),init=registry.id();
        registry.add("InitMapRecord",init,region.bytes(),bitmap,0,code("ENUM_INIT_EVIDENCE","KNOWN"),0);
        registry.add("AllocationHeader",n(allocation.allocation()),n(allocation.generation()),n(code("ENUM_ALLOCATION_KIND","HEAP")),n(code("ENUM_ALLOC_STATE","LIVE")),n(region.bytes()),n(8),region.address(),n(allocation.chargedBytes()),n(actor),n(ownerScope),n(3),n(code("ENUM_SHARED_MODE","EXCLUSIVE")),n(0),n(init),n(cells),n(leases),n(0),n(allocation.charge()),n(contract),n(lifetime));
    }
    @Override public synchronized R8NativeManagedLedgerBacking.RuntimeTransactions runtimeTransactions(R8WindowsStartupCoordinator.Local actual,R8SymbolJson.Checkpoint check){
        require(actual.preallocation()==pre&&transactions==null,"Actual Windows managed ledger attachment differs");return transactions=new RuntimeTransactions(actual);
    }
    @Override public synchronized R8WindowsRootedIdentity rootedIdentity(){return rootedIdentity;}
    @Override public synchronized void prepareOpaqueTargetRoots(R8WindowsStartupCoordinator.TargetScope actual,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        require(target==null&&actual.local().preallocation()==pre&&actual.arena()!=null,"Actual Windows target registry preparation differs");target=actual;live(actual,check);
        var gate=actual.gate();var root=actual.root();var proof=gate.proof();Allocation allocation=registryBacking.allocation();
        if(serviceBackings!=null)serviceBackings.initialize(actual,check);
        List<Ref> staticRegistrations=registry.pendingStaticAllocations()==0?List.of():registry.registerStatic(R8WindowsGlobalStorage.observe(actual,sources.globals(),check),actor,check);
        initial=registry.rows();
        var mapped=pre.allocator().mapRegistryBacking(registryMapping,registryRole,gate,root,check);
        byte[] bytes=registry.backingBytes();Ref reservation=retain("windows-native-registry-initialization","ACTUAL_WINDOWS_NATIVE_REGISTRY_INITIALIZATION_RESERVATION","actual_root_gate_ref",proof.evidence().wire(),"allocation_ref",allocation.receipt().wire(),"actual_registry_role_ref",registryRole.wire(),"actual_initial_target_view_ref",mapped.observed().wire());
        Ref published=registryMapping.withGatedInitialization(gate,root,()->{
            Claim claim=heap.beginGatedInitialization(reservation,List.of(allocation),proof);registryMapping.begin(claim,check);registryMapping.write(claim,registryBacking,0,bytes);registryMapping.fence(claim);
            Region full=new Region(allocation,allocation.base(),allocation.mappedBytes());MessageDigest digest=sha256();
            for(long offset=0;offset<full.bytes();){check.check();int count=(int)Math.min(8192L,full.bytes()-offset);byte[] read=registryMapping.read(claim,full,offset,count);require(read.length==count,"Actual Windows registry readback extent differs");for(int i=0;i<count;i++){long position=offset+i;require(read[i]==(position<bytes.length?bytes[(int)position]:0),"Actual Windows registry bytes or padding differ");}digest.update(read);offset+=count;}
            Ref done=retain("windows-native-registry-gated-publication","ACTUAL_NATIVE_BOOTSTRAP_GATED_INITIALIZATION_PUBLICATION","bootstrap_reservation_ref",reservation.wire(),"claim_ref",claim.evidence().wire(),"actual_gate_ref",proof.evidence().wire(),"actual_root_birth_ref",root.birth().observation().wire(),"allocation_readbacks",List.of(Json.obj("allocation_ref",allocation.receipt().wire(),"mapping_identity",allocation.mappingIdentity(),"mapped_bytes",s(allocation.mappedBytes()),"sha256",HexFormat.of().formatHex(digest.digest()))));
            registryMapping.finishGated(claim,done,check);return done;
        },check);
        var observed=registryMapping.observeInitializedTarget(gate,root,check);heap.verifyWindowsTargetView(heap.reservationFor(allocation),observed.observed(),proof);
        require(Arrays.equals(bytes,registryMapping.readHeldPublished(heap,gate,root,registryBacking,0,bytes.length,check)),"Actual held Windows registry bytes differ");
        registryPublication=retain("windows-native-registry-publication","ACTUAL_WINDOWS_NATIVE_REGISTRY_PUBLICATION","actual_root_gate_ref",proof.evidence().wire(),"actual_registry_backing",view(registryBacking),"actual_gated_publication_ref",published.wire(),"actual_target_view_ref",observed.observed().wire(),"actual_static_global_registration_refs",staticRegistrations.stream().map(Ref::wire).toList(),"actual_registry_sha256",Archive.sha256(bytes));
    }
    private static MessageDigest sha256(){try{return MessageDigest.getInstance("SHA-256");}catch(NoSuchAlgorithmException impossible){throw new IllegalStateException(impossible);}}
    @Override public synchronized R8WindowsMemoryBootstrapController.InitialRows initialMemory(R8WindowsStartupCoordinator.TargetScope scope,R8SymbolJson.Checkpoint check){
        live(scope,check);require(registryPublication!=null,"Actual Windows registry publication missing");
        Ref source=retain("windows-native-memory-initial-source","ACTUAL_NATIVE_MEMORY_INITIAL_SOURCE","memory_selection_ref",pre.memory().selection().wire(),"actual_gate_ref",scope.gate().proof().evidence().wire(),"actual_root_birth_ref",scope.root().birth().observation().wire(),"process_scope",s(pre.memory().processScope()),"domain_generation",s(pre.memory().domainGeneration()),"actual_common_ledger_publication_ref",scope.local().ledger().result().publication().observed().wire(),"actual_common_ledger_target_view_ref",scope.receiptMappings().ledger().observed().wire(),"actual_initial_tables",R8WindowsMemoryBootstrapController.initialPopulation(pre.memory(),initial,check),"actual_authority_ref",registryPublication.wire());
        return new R8WindowsMemoryBootstrapController.InitialRows(initial,new TableAuthority(scope,null,null,null,null,check),source);
    }
    @Override public synchronized List<R8WindowsServiceTerminalBootstrap.Installed> installedServiceTerminals(R8WindowsStartupCoordinator.TargetScope scope,R8NativeMemoryBootstrap.Result memory,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        live(scope,check);
        if(rootedIdentity!=null){require(serviceBackings!=null,"Actual Windows rooted identity provider backing unavailable");return serviceBackings.registrations(scope,memory,rootedIdentityInstallation,check);}
        require(sources.services().isEmpty()&&pre.serviceTerminals().slots().isEmpty(),"Actual Windows selected service provider unavailable");return List.of();
    }
    @Override public synchronized R8WindowsStartupCoordinator.RuntimeInputs initialRuntime(R8WindowsStartupCoordinator.TargetScope scope,R8NativeMemoryBootstrap.Result memory,R8WindowsServiceTerminalBootstrap.Result terminal,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        live(scope,check);var wr=pre.runtime().workerBackings().get(0);var ar=pre.runtime().actorBackings().get(0);var gate=scope.gate().proof();
        var thread=scope.gate().primaryThread(scope.root());require(thread.gateEvidence().equals(gate.evidence()),"Actual Windows runtime primary thread changed");
        Ref owner=retain("windows-runtime-owner","ACTUAL_WINDOWS_RUNTIME_WORKER_SCOPE","actual_memory_publication_ref",memory.publication().observed().wire(),"actual_primary_thread_ref",scope.actualPrimaryThread().wire(),"actual_worker_reservation_ref",workerAdmission.wire(),"actual_owner_scope",s(ownerScope),"actual_actor",s(actor),"actual_actor_generation",s(actorGeneration));
        Ref contextRef=retain("windows-runtime-context","ACTUAL_WINDOWS_RUNTIME_CONTEXT_REGISTRATION","actual_memory_publication_ref",memory.publication().observed().wire(),"actual_context",view(wr.runtimeContext().region()),"actual_target_view_ref",scope.runtimeTargets().get(wr.runtimeContext().allocation()).observed().wire(),"actual_worker_scope_ref",owner.wire());
        ContextBacking context=new ContextBacking(wr.runtimeContext().region(),"THREAD",ownerScope,scopeIdentity,lifetime,regionContract,contextReceipt,contextRef);
        WorkerSeed workerSeed=new WorkerSeed(worker,0,wr.workerContext().region(),context,ownerScope,lifetime,thread.threadId(),workerAdmissionId,workerLifetimeId,0,actor,actorGeneration,scope.root(),scope.actualPrimaryThread(),owner);
        ActorSeed actorSeed=new ActorSeed(0,actor,actorGeneration,worker,ownerScope,actorLifecycleId,owner,ar.occurrences().region(),ar.slots());
        Ref ringAdmission=retain("windows-runtime-drain-reservation","ACTUAL_WINDOWS_RUNTIME_OUTCOME_DRAIN_RESERVATION","actual_root_gate_ref",gate.evidence().wire(),"actual_directory_view_ref",scope.runtimeTargets().get(pre.runtime().outcomeDirectory().allocation()).observed().wire(),"actual_rows_view_ref",scope.runtimeTargets().get(pre.runtime().outcomeRows().allocation()).observed().wire(),"drain_authority",s(pre.runtime().drainAuthority()));
        OutcomeRing ring=new OutcomeRing(RingMode.NEW_SHARED_RUN,pre.runtime().outcomeDirectory().region(),pre.runtime().outcomeRows().region(),pre.runtime().selected().outcomeCapacity(),pre.runtime().drainAuthority(),ringAdmission,null);
        Endpoint services=terminal.endpoint(),guard=scope.arena().guardEndpoint();Map<Allocation,Ref> views=Map.of(services.backing().allocation(),terminal.initializedTargetView(),guard.backing().allocation(),scope.arena().guardTargetView());
        Ref serviceRegistry=retain("windows-native-service-registry-binding","ACTUAL_NATIVE_RUNTIME_SERVICE_REGISTRY_BINDING","adopted_asset_sha256",Archive.sha256(R8Product.current().asset(R8ServiceRegistry.ASSET)),"actual_source_catalog_ref",sources.catalog().wire(),"actual_service_publication_ref",terminal.actualPublication().wire());
        var first=sources.modules().get(0).inputs();Sources actualSources=new Sources(sources,first.get("runtime_profile_ref"),serviceRegistry,first.get("guard_ref"));
        var auth=new TableAuthority(scope,memory,workerSeed,actorSeed,views,check);
        var provisional=new R8WindowsRuntimeTablesController.ActualSource(List.of(workerSeed),List.of(actorSeed),ring,services,guard,views,auth,owner);
        Ref source=retain("windows-native-runtime-initial-source","ACTUAL_NATIVE_RUNTIME_INITIAL_SOURCE","runtime_selection_ref",pre.runtime().selection().wire(),"actual_gate_ref",gate.evidence().wire(),"actual_root_birth_ref",scope.root().birth().observation().wire(),"actual_common_ledger_publication_ref",scope.local().ledger().result().publication().observed().wire(),"actual_memory_publication_ref",memory.publication().observed().wire(),"semantic_site_catalog_ref",actualSources.semanticSiteCatalog().wire(),"runtime_profile_ref",actualSources.runtimeProfile().wire(),"service_registry_ref",actualSources.serviceRegistry().wire(),"actual_guard_contract_ref",actualSources.actualGuardContract().wire(),"actual_runtime_population",R8WindowsRuntimeTablesController.sourcePopulation(provisional),"actual_authority_ref",owner.wire());
        return new R8WindowsStartupCoordinator.RuntimeInputs(actualSources,new R8WindowsRuntimeTablesController.ActualSource(List.of(workerSeed),List.of(actorSeed),ring,services,guard,views,auth,source));
    }
    @Override public synchronized Ref retentionEndpoint(R8WindowsStartupCoordinator.TargetScope scope,R8NativeMemoryBootstrap.Result memory,R8NativeRuntimeTablesBootstrap.Result runtime,R8SymbolJson.Checkpoint check){
        live(scope,check);var receipts=pre.receiptBacking();var prepared=receipts.receiptBootstrap();Ref reservation=receipts.retention().reservation();supervisor.verifyControllerNativeProof(reservation);var retained=supervisor.readNativeAdmissionContent(reservation);
        return retain("windows-native-retention-endpoint","ACTUAL_NATIVE_PRIVATE_CALL_RETENTION_ENDPOINT","bootstrap_reservation_ref",prepared.reservation().wire(),"retention_reservation_ref",reservation.wire(),"retention_mapping_observation_ref",scope.receiptMappings().receiptMappings().get(R8NativeReceiptBootstrap.Role.RETENTION).observed().wire(),"retention_authority",s(prepared.retentionAuthority()),"retention_charge",s(receipts.receipts().get(R8NativeReceiptBootstrap.Role.RETENTION).backing().allocation().charge()),"native_process_birth_ref",scope.root().birth().observation().wire(),"actual_memory_publication_ref",memory.publication().observed().wire(),"process_scope",s(memory.publication().processScope()),"actual_reserved_evidence_slots",retained.get("actual_reserved_evidence_slots"),"actual_runtime_publication_ref",runtime.publication().observed().wire());
    }
    @Override public synchronized Ref attachRootAccounting(R8WindowsStartupCoordinator.Local actual,R8NativeManagedLedgerBacking.RuntimeTransactions runtime,R8WindowsRootLedgerAccounting.Result accounting,R8SymbolJson.Checkpoint check){
        live(target,check);require(actual.preallocation()==pre&&runtime==transactions&&transactions.reservation!=null&&transactions.accounting==null,"Actual Windows root managed accounting occurrence differs");
        supervisor.verifyControllerNativeProof(accounting.completion());Map<String,Object> completion=supervisor.readNativeAdmissionContent(accounting.completion());require(transactions.reservation.receipt().evidence().wire().equals(completion.get("actual_reservation_receipt_ref"))&&transactions.reservation.actualMutation().wire().equals(completion.get("actual_ledger_reservation_completion_ref")),"Actual Windows root accounting does not follow retained local reservation");transactions.accounting=accounting;
        return retain("windows-native-root-managed-accounting","ACTUAL_NATIVE_WINDOWS_ROOT_MANAGED_ACCOUNTING_ADMISSION","actual_root_accounting_completion_ref",accounting.completion().wire(),"actual_preceding_reservation_ref",transactions.reservation.receipt().evidence().wire(),"actual_root_accounting_before_snapshot_ref",accounting.before().snapshotRef().wire(),"actual_root_accounting_after_snapshot_ref",accounting.after().snapshotRef().wire());
    }

    @Override public Ref publishStartup(R8WindowsStartupCoordinator.TargetMaterial actual,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        if(serviceBackings!=null){
  Ref traps=actual.scope().gate().installIdentityCallbackTraps(actual.scope().root(),supervisor,serviceBackings.linkedCallbacks(),serviceBackings.callbackProviderBackings(),serviceBackings.callbackTicketBackings(actual.scope()),serviceBackings.callbackTerminalFrameBackings(actual.scope()),actual,check);
            supervisor.verifyControllerNativeProof(traps);
            throw new R8ExecutionGuard.GuardFailure("E_ENFORCEMENT_UNAVAILABLE","Actual Windows callback traps prepared; independently admitted ticket/dispatch, typed terminal and D20 settlement authority unavailable",false);
        }
        return R8WindowsStartupEndpoint.publish(actual,actual.startupInputMapping(),check);
    }

    private final class TableAuthority implements R8WindowsRuntimeTablesController.InstalledRuntimeAuthority {
        final R8WindowsStartupCoordinator.TargetScope scope;final R8NativeMemoryBootstrap.Result memory;final WorkerSeed workerSeed;final ActorSeed actorSeed;final Map<Allocation,Ref> views;final R8SymbolJson.Checkpoint check;
        TableAuthority(R8WindowsStartupCoordinator.TargetScope scope,R8NativeMemoryBootstrap.Result memory,WorkerSeed workerSeed,ActorSeed actorSeed,Map<Allocation,Ref> views,R8SymbolJson.Checkpoint check){this.scope=scope;this.memory=memory;this.workerSeed=workerSeed;this.actorSeed=actorSeed;this.views=views;this.check=check;}
        private List<Region> observed(){live(scope,check);List<Region> result=new ArrayList<>(List.of(registryBacking));for(var backing:pre.runtime().backings()){var view=scope.runtimeTargets().get(backing.allocation());require(view!=null,"Actual Windows runtime target view absent");heap.verifyWindowsTargetView(heap.reservationFor(backing.allocation()),view.observed(),scope.gate().proof());result.add(backing.region());}if(serviceBackings!=null){var common=pre.serviceTerminals().backing();Ref commonView=views==null?scope.serviceTerminalTarget().observed():views.get(common.allocation());heap.verifyWindowsTargetView(heap.reservationFor(common.allocation()),commonView,scope.gate().proof());result.add(common);for(var entry:serviceBackings.extents().entrySet()){Ref ref=serviceBackings.views().get(entry.getKey());require(ref!=null,"Actual Windows provider target view missing");heap.verifyWindowsTargetView(heap.reservationFor(entry.getKey()),ref,scope.gate().proof());result.add(entry.getValue());}}if(memory!=null){result.add(memory.admission().directory());for(var table:memory.admission().tables())if(table.backing()!=null)result.add(table.backing());}var ledger=scope.local().ledger().result().admission();result.add(ledger.ledger());for(var table:List.of(ledger.counters(),ledger.depths(),ledger.denials())){result.add(table.descriptor());if(table.backing()!=null)result.add(table.backing());}return result;}
        @Override public void identity(RecordImage row,Field field,BigInteger value){live(scope,check);long id=value.longValueExact();var run=binding.runtime();boolean known=registry.identities().contains(id)||List.of(run.runtimeInstance(),run.ledgerId(),run.generation(),run.authorityId(),worker.id(),worker.generation(),pre.memory().processScope(),pre.memory().domainGeneration()).contains(id)||heap.initialAccounting().allocations().stream().anyMatch(a->a.allocation()==id||a.charge()==id||a.generation()==id)||row.geometry().id().equals("TypeLayoutRecord")&&field.name().equals("type_index")&&initial.get("TypeLayoutRecord").contains(row);require(known,"Actual Windows startup identity unavailable: "+row.geometry().id()+"/"+field.name());}
        @Override public void reference(RecordImage row,Field field,String domain,BigInteger value){live(scope,check);var candidates=memory==null?initial.getOrDefault(domain,List.of()):memory.admission().tables().stream().filter(t->t.geometry().id().equals(domain)).flatMap(t->t.initial().stream()).toList();require(candidates.stream().anyMatch(r->r.word(r.geometry().fields().get(0).name()).equals(value)),"Actual Windows startup reference unavailable: "+domain);}
        @Override public void pointer(RecordImage row,Field field,BigInteger address){require(registry.staticPointer(row,field,address)||observed().stream().anyMatch(r->address.compareTo(r.address())>=0&&address.compareTo(r.address().add(n(r.bytes())))<0),"Actual Windows startup pointer outside observed mappings");}
        @Override public void protectedExtent(BigInteger address,BigInteger extent,int alignment,BigInteger charge){require(extent.signum()>0&&alignment>0&&(alignment&(alignment-1))==0&&address.mod(n(alignment)).signum()==0&&observed().stream().anyMatch(r->charge.equals(n(r.charge()))&&address.compareTo(r.address())>=0&&address.add(extent).compareTo(r.address().add(n(r.bytes())))<=0),"Actual Windows startup extent outside observed mapping");}
        @Override public void processIdentity(BigInteger instance,BigInteger generation,BigInteger scopeId){live(scope,check);require(instance.equals(n(binding.runtime().runtimeInstance()))&&generation.equals(n(pre.memory().domainGeneration()))&&scopeId.equals(n(pre.memory().processScope())),"Actual Windows runtime process identity differs");}
        @Override public void commonLedger(BigInteger instance,BigInteger ledger,BigInteger generation,BigInteger authority){live(scope,check);var run=binding.runtime();require(instance.equals(n(run.runtimeInstance()))&&ledger.equals(n(run.ledgerId()))&&generation.equals(n(run.generation()))&&authority.equals(n(run.authorityId())),"Actual Windows runtime common ledger identity differs");}
        @Override public ObservedRecord ledgerDescriptor(RecordImage row,BigInteger address,String field){live(scope,check);var ledger=scope.local().ledger().result().admission();Region region=switch(field){case "budget_counter_table"->ledger.counters().descriptor();case "frame_depth_table"->ledger.depths().descriptor();case "denial_cell_table"->ledger.denials().descriptor();default->throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual Windows ledger descriptor field unavailable");};require(address.equals(region.address()),"Actual Windows ledger descriptor address differs");try{return new ObservedRecord(((R8NativeMappedLedgerFactory.WindowsView)pre.receiptBacking().ledger().localView()).actual().readHeldPublished(heap,scope.gate(),scope.root(),region,0,Math.toIntExact(region.bytes()),check),n(region.charge()));}catch(R8ExecutionGuard.GuardFailure failure){throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual Windows ledger descriptor readback unavailable");}}
        @Override public void verifyWorker(Binding actual,WorkerSeed seed,Frame frame)throws R8ExecutionGuard.GuardFailure{live(scope,check);require(binding.equals(actual)&&workerSeed.equals(seed)&&frame.worker().equals(worker)&&scope.gate().primaryThread(scope.root()).threadId()==seed.nativeThreadIdentity(),"Actual Windows primary worker changed");}
        @Override public void verifyActor(Binding actual,ActorSeed seed){live(scope,check);require(binding.equals(actual)&&actorSeed.equals(seed),"Actual Windows initial actor changed");}
        @Override public void verifyEndpoint(Binding actual,Sources source,Endpoint endpoint){live(scope,check);require(binding.equals(actual)&&source.retained().equals(sources)&&views.containsKey(endpoint.backing().allocation()),"Actual Windows installed endpoint differs");supervisor.verifyControllerNativeProof(endpoint.nativePublication());supervisor.verifyControllerNativeProof(views.get(endpoint.backing().allocation()));}
        @Override public void verifyExistingOutcome(Binding actual,OutcomeRing ring){throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual Windows startup has no preexisting outcome history");}
        @Override public byte[] readPublished(Region region,long offset,int bytes){
            live(scope,check);
            require(region!=null&&bytes>0&&offset>=0&&offset<=region.bytes()-bytes,"Actual Windows published read extent differs");
            List<Region> admitted=observed().stream().filter(owner->owner.allocation().equals(region.allocation())
                    &&region.address().compareTo(owner.address())>=0&&region.bytes()<=owner.bytes()
                    &&region.address().subtract(owner.address()).compareTo(n(owner.bytes()-region.bytes()))<=0).toList();
            require(admitted.size()==1,"Actual Windows published read is outside one uniquely observed allocation");
            R8WindowsProtectedMapping mapping=pre.allocator().additional().get(region.allocation());
            if(mapping==null&&scope.local().ledger().result().admission().ledger().allocation().equals(region.allocation()))
                mapping=((R8NativeMappedLedgerFactory.WindowsView)pre.receiptBacking().ledger().localView()).actual();
            require(mapping!=null,"Actual Windows published backing has no installed native mapping");
            try{return mapping.readHeldPublished(heap,scope.gate(),scope.root(),region,offset,bytes,check);}
            catch(R8ExecutionGuard.GuardFailure failure){throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual Windows published backing readback unavailable");}
        }
    }
    private final class RuntimeTransactions implements R8NativeManagedLedgerBacking.RuntimeTransactions {
        final R8WindowsStartupCoordinator.Local local;R8NativeLocalLedgerReservation.Result reservation;R8WindowsRootLedgerAccounting.Result accounting;
        RuntimeTransactions(R8WindowsStartupCoordinator.Local local){this.local=local;}
        @Override public void attach(LeaseIdentity lease,Binding actual,R8NativeLocalLedgerReservation.Result result){require(reservation==null&&lease.equals(heap.lease())&&binding.equals(actual),"Actual Windows native managed reservation differs");result.verify(lease,actual,result.receipt(),supervisor);reservation=result;}
        @Override public Receipt observation(LeaseIdentity lease,Ref actual,String observationId){throw missing();}
        @Override public Receipt settleKnownUnused(LeaseIdentity lease,String reservationId,String settlementId,Ref previous){throw missing();}
        @Override public Receipt holdUnknown(LeaseIdentity lease,String reservationId,String observationId,Ref previous){require(lease.equals(heap.lease())&&reservation!=null&&reservation.receipt().nativeReservation().equals(reservationId),"Actual Windows unknown custody scope differs");pre.receiptBacking().retention().holdUnknown();try{pre.receiptBacking().ledger().holdReservationUnknown();}catch(R8ExecutionGuard.GuardFailure failure){throw missing();}throw missing();}
        @Override public void verifyPhysicalTransaction(LeaseIdentity lease,Binding actual,Receipt receipt){require(reservation!=null&&reservation.receipt().equals(receipt),"Actual Windows terminal transaction observation unavailable");reservation.verify(lease,actual,receipt,supervisor);}
        @Override public NativeCapture capture(LeaseIdentity lease,Ref snapshot){require(lease.equals(heap.lease())&&reservation!=null,"Actual Windows capture lease differs");if(snapshot.equals(reservation.before().snapshotRef()))return reservation.before();if(snapshot.equals(reservation.after().snapshotRef()))return reservation.after();if(accounting!=null){if(snapshot.equals(accounting.before().snapshotRef()))return accounting.before();if(snapshot.equals(accounting.after().snapshotRef()))return accounting.after();}throw missing();}
        private AicException missing(){return new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual Windows terminal ledger, outcome and independently settled receipt producer unavailable");}
    }
}
