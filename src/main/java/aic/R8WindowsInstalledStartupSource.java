package aic;

import aic.R8GuardChannel.Ref;
import aic.R8NativeLedgerBootstrap.*;
import aic.R8NativeRuntimeTablesBootstrap.*;
import aic.R8NativeSidecars.*;
import aic.R8ManagedMeter.CounterKey;
import aic.R8ManagedMeter.Metric;
import aic.R8ProtectedNativeManagedPlan.*;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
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
    private final Map<R8EffectBroker.EffectKey,R8EffectBroker.Usage> effectBounds;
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
    private long successorCapacity;
    private R8WindowsRootedIdentity rootedIdentity;
    private Ref rootedIdentityInstallation;
    private R8WindowsIdentityServiceBackings serviceBackings;

    R8WindowsInstalledStartupSource(Binding binding,R8GuardSupervisor supervisor,Worker worker,Ref containment,List<R8EffectBroker.FileAllowance> files,R8WindowsBootstrapPins.Source bootstrapPins,
                                    Map<R8EffectBroker.EffectKey,R8EffectBroker.Usage> effectBounds){
        this.binding=Objects.requireNonNull(binding);this.supervisor=Objects.requireNonNull(supervisor);this.worker=Objects.requireNonNull(worker);
        this.containment=Objects.requireNonNull(containment);this.files=List.copyOf(files);
        this.bootstrapPins=Objects.requireNonNull(bootstrapPins);this.effectBounds=Map.copyOf(effectBounds);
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
        var selectedServiceSites=sources.services().values().stream().sorted(Comparator.comparingLong(R8NativeStartupSources.ServiceSite::numericId)).toList();
        require(selectedServiceSites.stream().allMatch(site->R8WindowsStartupEndpoint.SUPPORTED_SERVICE_CALLBACKS.contains(site.service())),"Actual Windows selected service provider not yet constructed");
        long successorCount=effectBounds.entrySet().stream().filter(entry->R8WindowsStartupEndpoint.SUPPORTED_SERVICE_CALLBACKS.contains(entry.getKey().serviceId()))
                .mapToLong(entry->entry.getValue().uses()).reduce(0,Math::addExact);
        require(selectedServiceSites.isEmpty()?successorCount==0:successorCount>0&&successorCount<=binding.stepAllowance()
                &&successorCount<=binding.grant().profile().cap("record_count"),"Actual Windows effect-token successor capacity differs from the selected identity effect reservation");
        this.successorCapacity=successorCount;
        if(!selectedServiceSites.isEmpty()){
            require(selectedServiceSites.stream().allMatch(site->site.plan().callback()!=null),"Actual Windows protected service callback registration unavailable");
            supervisor.verifyControllerNativeProof(bootstrapPins.approvedPins());
            try{rootedIdentity=new R8WindowsRootedIdentity(bootstrapPins.windows().systemModules(),binding.grant().target(),binding.grant().profile().cap("per_file_bytes"),check);}
            catch(java.io.IOException|RuntimeException|LinkageError failure){var blocked=new R8ExecutionGuard.GuardFailure("E_ENFORCEMENT_UNAVAILABLE","Actual Windows rooted identity endpoint pre-admission unavailable",false);blocked.addSuppressed(failure);throw blocked;}
            rootedIdentityInstallation=retain("windows-rooted-identity-installation","ACTUAL_WINDOWS_ROOTED_IDENTITY_ENDPOINT_INSTALLATION","actual_approved_modules_ref",bootstrapPins.approvedPins().wire(),"actual_containment_requirement_ref",containment.wire(),"actual_retained_catalog_ref",sources.catalog().wire(),"actual_identity_sites",selectedServiceSites.stream().filter(site->site.service().equals("file.identity.observe")).map(site->Json.obj("source_site",s(site.numericId()),"plan_ref",site.plan().plan().wire(),"provider_ref",site.plan().provider().wire(),"guard_ref",site.plan().guard().wire())).toList(),"actual_service_sites",selectedServiceSites.stream().map(site->Json.obj("source_site",s(site.numericId()),"service_id",site.service(),"plan_ref",site.plan().plan().wire(),"provider_ref",site.plan().provider().wire(),"guard_ref",site.plan().guard().wire())).toList(),"actual_native_endpoint_resolution","OBSERVED","actual_callback_admitted",false,"actual_effect_started",false);
        }
        registry=new R8LinuxRuntimeRegistry(binding,supervisor,heap);registry.readTypes(sources,check);
        actor=registry.id();actorGeneration=registry.id();ownerScope=registry.id();scopeIdentity=registry.name("NATIVE_WORKER",0,0,0,0,s(worker.id())+"/"+s(worker.generation()));
        lifetime=registry.id();regionContract=registry.id();contextReceipt=registry.id();workerAdmissionId=registry.id();workerLifetimeId=registry.id();actorLifecycleId=registry.id();
        registry.add("OwnerScopeRecord",ownerScope,actor,code("ENUM_SCOPE_KIND","THREAD"),scopeIdentity,lifetime);
        registry.prepareImmutableConstants(actor,check);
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
        long serviceAllocations=selectedServiceSites.isEmpty()?0:Math.addExact(2,Math.multiplyExact(R8WindowsIdentityServiceBackings.physicalAllocationsPerSite(),(long)selectedServiceSites.size()));
        var known=registry.rows();for(var geometry:R8NativeSidecars.geometries().stream().filter(g->g.tableOrdinal()!=null).sorted(Comparator.comparingInt(Geometry::tableOrdinal)).toList()){
            long required=known.get(geometry.id()).size();if(geometry.id().equals("SliceDescriptor"))required=Math.addExact(registry.sliceCount(),Math.addExact(3L,successorCount));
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
        if(rootedIdentity!=null)serviceBackings=new R8WindowsIdentityServiceBackings(pre,actor,ownerScope,scopeIdentity,lifetime,successorCapacity,registry,registry::id,this::registerBacking,check);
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
            Ref traps=actual.scope().gate().installIdentityCallbackTraps(actual.scope().root(),supervisor,serviceBackings.linkedCallbacks(),serviceBackings.callbackProviderBackings(),serviceBackings.callbackTicketBackings(actual.scope()),serviceBackings.callbackTerminalFrameBackings(actual.scope()),actual,serviceBackings.successorPool(),check);
            supervisor.verifyControllerNativeProof(traps);
            return traps;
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
        final Map<Ref,NativeCapture> captures=new LinkedHashMap<>();Receipt terminalObserved,settlementReceipt;Ref terminalBoundary,actorHistory;boolean observationConsumed;
        RuntimeTransactions(R8WindowsStartupCoordinator.Local local){this.local=local;}
        @Override public void attach(LeaseIdentity lease,Binding actual,R8NativeLocalLedgerReservation.Result result){require(reservation==null&&lease.equals(heap.lease())&&binding.equals(actual),"Actual Windows native managed reservation differs");result.verify(lease,actual,result.receipt(),supervisor);reservation=result;}
        @Override public Receipt observation(LeaseIdentity lease,Ref actual,String observationId){
            require(lease.equals(heap.lease())&&terminalObserved!=null&&!observationConsumed&&terminalObserved.evidence().equals(actual)
                    &&terminalObserved.observationId().equals(observationId),"Actual Windows terminal managed observation is absent, foreign or repeated");
            observationConsumed=true;return terminalObserved;
        }
        @Override public R8NativeManagedLedgerBacking.WindowsTerminal windowsTerminal(LeaseIdentity lease,Map<String,Object> outcome,Map<String,Long> common,Map<String,Long> actualFiles)throws R8ExecutionGuard.GuardFailure{
            require(lease.equals(heap.lease())&&reservation!=null&&target!=null&&accounting!=null&&terminalObserved==null&&settlementReceipt==null
                    &&Boolean.TRUE.equals(outcome.get("started"))&&Boolean.TRUE.equals(outcome.get("stop_complete"))&&Boolean.TRUE.equals(outcome.get("stop_quiescent")),
                    "Actual Windows started terminal managed scope or stop evidence unavailable");
            try{
                R8SymbolJson.Checkpoint check=terminalCheck();
                terminalBoundary=supervisor.nativeActorAuthority().closedNativeHistory(binding.plan().operationId(),target.root());
                supervisor.verifyControllerNativeProof(terminalBoundary);actorHistory=terminalBoundary;
                Map<Region,byte[]> initial=images(accounting.after()),actual=readImages(check);verifyImmutableGeometry(initial,actual);
                Counters seen=observeCounters(initial,actual,common,actualFiles,check);
                NativeCapture after=capture(actual,check);
                String observationId=lease.leaseId()+"-native-1";
                Ref completion=supervisor.retainMetadata("windows-native-ledger-observed",Json.obj("kind","ACTUAL_WINDOWS_NATIVE_TERMINAL_LEDGER_OBSERVATION",
                        "identity",binding.plan().identity(),"lease_id",lease.leaseId(),"actual_terminal_boundary_ref",terminalBoundary.wire(),
                        "actual_actor_history_ref",actorHistory.wire(),"actual_root_accounting_ref",accounting.completion().wire(),
                        "actual_outcome",outcome,"actual_common_counters",common,"actual_file_entries",actualFiles,
                        "before_snapshot_ref",accounting.after().snapshotRef().wire(),"after_snapshot_ref",after.snapshotRef().wire(),
                        "actual_step_decrement",Long.toString(seen.steps()),"actual_full_ledger_readback",true));
                String status=Json.text(outcome.get("status"));Object exitFact=outcome.get("terminal_exit");
                boolean typedExit=exitFact instanceof Map<?,?> exit&&exit.get("kind") instanceof String kind&&Set.of("NORMAL_EXIT","TRAP","SIGNAL","EXCEPTION").contains(kind);
                boolean terminalKnown=(typedExit||Set.of("TIMEOUT","LIMIT_EXCEEDED").contains(status))&&!"UNKNOWN".equals(outcome.get("broker_state"));
                terminalObserved=receipt(Transition.OBSERVE,observationId,reservation.receipt(),accounting.after().snapshotRef(),after.snapshotRef(),
                        seen.counters(),seen.frames(),managedFiles(actualFiles),seen.steps(),completion,false);
                return new R8NativeManagedLedgerBacking.WindowsTerminal(terminalObserved.evidence(),common,cumulative(seen.counters()),managedFiles(actualFiles),
                        Json.obj("actual_terminal_boundary_ref",terminalBoundary.wire(),"actual_actor_history_ref",actorHistory.wire(),
                                "actual_windows_managed_receipt_ref",terminalObserved.evidence().wire(),"actual_step_decrement",Long.toString(seen.steps()),
                                "actual_native_outcome",exitFact,"unused_proved",terminalKnown),terminalKnown);
            }catch(RuntimeException|R8ExecutionGuard.GuardFailure failure){
                pre.receiptBacking().retention().holdUnknown();try{pre.receiptBacking().ledger().holdReservationUnknown();}catch(R8ExecutionGuard.GuardFailure hold){failure.addSuppressed(hold);}
                var unresolved=new R8ExecutionGuard.GuardFailure("E_ENFORCEMENT_UNAVAILABLE","Actual Windows started terminal ledger observation is unresolved",true);unresolved.addSuppressed(failure);throw unresolved;
            }
        }
        @Override public Receipt settleKnownUnused(LeaseIdentity lease,String reservationId,String settlementId,Ref previous)throws R8ExecutionGuard.GuardFailure{
            boolean unstarted=terminalObserved==null&&reservation!=null&&previous.equals(reservation.receipt().evidence());
            boolean started=terminalObserved!=null&&observationConsumed&&previous.equals(terminalObserved.evidence());
            require(lease.equals(heap.lease())&&reservation!=null&&target!=null&&accounting!=null&&settlementReceipt==null
                    &&reservationId.equals(reservation.receipt().nativeReservation())&&(unstarted||started),
                    "Actual Windows known-terminal settlement is not bound to its observed receipt");
            try{
                R8SymbolJson.Checkpoint check=terminalCheck();
                if(terminalBoundary==null)terminalBoundary=supervisor.nativeActorAuthority().closedNativeHistory(binding.plan().operationId(),target.root());
                supervisor.verifyControllerNativeProof(terminalBoundary);actorHistory=terminalBoundary;
                R8NativeLedgerBootstrap.Admission admission=local.ledger().result().admission();
                Receipt basis=started?terminalObserved:reservation.receipt();NativeCapture beforeCapture=started?captures.get(basis.afterSnapshot()):accounting.after();
                require(beforeCapture!=null,"Actual Windows known-terminal settlement baseline snapshot is unavailable");
                Map<R8NativeLedgerBootstrap.Region,byte[]> expected=images(beforeCapture),actual=readImages(check);
                require(sameImages(expected,actual),"Actual Windows ledger changed after its last protected observation and before settlement");
                Map<CounterKey,Amount> counters=new LinkedHashMap<>();List<LedgerWord> writes=new ArrayList<>();
                List<CounterKey> ordered=admission.initialCounters().keySet().stream().sorted(Comparator.comparingInt((CounterKey key)->key.metric().code).thenComparingLong(CounterKey::scopeIdentity)).toList();
                var counterBacking=admission.counters().backing();byte[] counterBytes=actual.get(counterBacking);
                for(var entry:basis.counters().entrySet()){
                    CounterKey key=entry.getKey();Amount prior=entry.getValue();long consumed=unstarted?accounting.leaseConsumed().getOrDefault(key,0L):0;
                    require(consumed>=0&&consumed<=prior.held()&&prior.live()==0&&prior.unknown()==0,"Actual Windows terminal accounting has live, unknown or over-consumed counter custody");
                    int ordinal=ordered.indexOf(key);require(ordinal>=0,"Actual Windows reserved counter has no admitted native row");int offset=Math.multiplyExact(ordinal,R8NativeSidecars.stride("BudgetCounterRecord"));
                    RecordImage row=R8NativeSidecars.decode("BudgetCounterRecord",counterBytes,offset);R8NativeSidecars.verifyBudgetCounter(row,beforeCapture);
                    long release=unstarted&&key.metric().cumulative?prior.held()-consumed:prior.held();long held=word(row,"reserved");
                    require(word(row,"unknown_hold")==0&&held>=release,"Actual Windows settlement found uncertain or insufficient reserved capacity");
                    addLedgerWord(writes,counterBacking,offset,"BudgetCounterRecord","reserved",held,held-release);
                    counters.put(key,new Amount(0,Math.addExact(prior.spent(),unstarted&&key.metric().cumulative?consumed:0),0,0));
                }
                Map<Worker,Amount> frames=new LinkedHashMap<>();
                if(!basis.frames().isEmpty()){
                    var depthBacking=admission.depths().backing();byte[] depthBytes=actual.get(depthBacking);
                    for(var entry:basis.frames().entrySet()){
                        var frame=admission.frames().stream().filter(candidate->candidate.worker().equals(entry.getKey())).findFirst().orElseThrow(()->missing());
                        Amount prior=entry.getValue();int offset=Math.multiplyExact(frame.ordinal(),R8NativeSidecars.stride("FrameDepthRecord"));RecordImage row=R8NativeSidecars.decode("FrameDepthRecord",depthBytes,offset);
                        require(row.word("worker_id").equals(BigInteger.valueOf(frame.worker().id()))&&row.word("worker_generation").equals(BigInteger.valueOf(frame.worker().generation()))
                                &&row.word("unknown_hold").signum()==0&&row.word("reserved_depth").compareTo(BigInteger.valueOf(prior.held()))>=0&&prior.live()==0&&prior.unknown()==0,
                                "Actual Windows terminal frame reservation differs");
                        addLedgerWord(writes,depthBacking,offset,"FrameDepthRecord","reserved_depth",word(row,"reserved_depth"),word(row,"reserved_depth")-prior.held());
                        frames.put(entry.getKey(),new Amount(0,prior.spent(),0,0));
                    }
                }
                Map<R8NativeLedgerBootstrap.Region,byte[]> afterImages=mutate(actual,writes,check);
                NativeCapture after=capture(afterImages,check);
                long steps=basis.admittedSteps();Ref completion=supervisor.retainMetadata("windows-native-ledger-settlement",Json.obj("kind",started?"ACTUAL_WINDOWS_NATIVE_TERMINAL_LEDGER_SETTLEMENT":"ACTUAL_WINDOWS_NATIVE_UNSTARTED_LEDGER_SETTLEMENT",
                        "identity",binding.plan().identity(),"lease_id",lease.leaseId(),"actual_actor_history_ref",terminalBoundary.wire(),
                        "actual_root_accounting_ref",accounting.completion().wire(),"prior_receipt_ref",previous.wire(),
                        "before_snapshot_ref",beforeCapture.snapshotRef().wire(),"after_snapshot_ref",after.snapshotRef().wire(),
                        "actual_exact_reserved_fields_released",writes.stream().map(LedgerWord::wire).toList(),"actual_semantic_steps",Long.toString(steps),
                        "actual_prior_observation_ref",started?basis.evidence().wire():null,"actual_closed_actor_history_verified",true));
                Ref step=supervisor.retainMetadata("windows-native-unstarted-managed-step",Json.obj("schema","AIC.ProtectedNativeStepReceipt/1","lease",lease.wire(),
                        "runtime_identity",runtimeWire(),"observation_id",settlementId,"native_reservation",reservationId,"transition","SETTLE",
                        "before_snapshot_ref",beforeCapture.snapshotRef().wire(),"after_snapshot_ref",after.snapshotRef().wire(),"admitted_steps",Long.toString(steps),
                        "actual_transaction_completion_ref",completion.wire(),"actual_terminal_boundary_ref",terminalBoundary.wire()));
                Map<String,Object> counterWire=new LinkedHashMap<>(),frameWire=new LinkedHashMap<>(),fileWire=new LinkedHashMap<>();
                counters.forEach((key,value)->counterWire.put(key.metric().field+"/"+key.scopeIdentity(),amountWire(value)));
                frames.forEach((key,value)->frameWire.put(key.id()+"/"+key.generation(),amountWire(value)));
                basis.fileEntries().forEach((key,value)->fileWire.put(key,Long.toString(value)));
                Ref receipt=supervisor.retainMetadata("windows-native-unstarted-managed-receipt",Json.obj("schema","AIC.ProtectedNativeManagedReceipt/1",
                        "lease",lease.wire(),"actual_controller_admission_ref",binding.actualControllerAdmission().wire(),"runtime_identity",runtimeWire(),
                        "transition","SETTLE","observation_id",settlementId,"native_reservation",reservationId,"prior_receipt_ref",previous.wire(),
                        "before_snapshot_ref",beforeCapture.snapshotRef().wire(),"after_snapshot_ref",after.snapshotRef().wire(),"lease_counters",counterWire,
                        "lease_frames",frameWire,"file_entries",fileWire,"admitted_steps",Long.toString(steps),"actual_step_evidence_ref",step.wire(),"unused_proved",true));
                settlementReceipt=new Receipt(receipt,Transition.SETTLE,settlementId,reservationId,previous,beforeCapture.snapshotRef(),after.snapshotRef(),counters,frames,
                        basis.fileEntries(),steps,step,true);return settlementReceipt;
            }catch(RuntimeException|R8ExecutionGuard.GuardFailure failure){
                pre.receiptBacking().retention().holdUnknown();try{pre.receiptBacking().ledger().holdReservationUnknown();}catch(R8ExecutionGuard.GuardFailure hold){failure.addSuppressed(hold);}
                var unresolved=new R8ExecutionGuard.GuardFailure("E_ENFORCEMENT_UNAVAILABLE","Actual Windows known-unstarted settlement is unresolved",true);unresolved.addSuppressed(failure);throw unresolved;
            }
        }
        @Override public Receipt holdUnknown(LeaseIdentity lease,String reservationId,String observationId,Ref previous){require(lease.equals(heap.lease())&&reservation!=null&&reservation.receipt().nativeReservation().equals(reservationId),"Actual Windows unknown custody scope differs");pre.receiptBacking().retention().holdUnknown();try{pre.receiptBacking().ledger().holdReservationUnknown();}catch(R8ExecutionGuard.GuardFailure failure){throw missing();}throw missing();}
        @Override public void verifyPhysicalTransaction(LeaseIdentity lease,Binding actual,Receipt receipt){require(lease.equals(heap.lease())&&binding.equals(actual)&&reservation!=null
                &&(reservation.receipt().equals(receipt)||terminalObserved!=null&&terminalObserved.equals(receipt)||settlementReceipt!=null&&settlementReceipt.equals(receipt)),"Actual Windows native transaction observation is foreign or unobserved");
            supervisor.verifyControllerNativeProof(receipt.evidence());supervisor.verifyControllerNativeProof(receipt.actualStepEvidence());}
        @Override public NativeCapture capture(LeaseIdentity lease,Ref snapshot){require(lease.equals(heap.lease())&&reservation!=null,"Actual Windows capture lease differs");if(snapshot.equals(reservation.before().snapshotRef()))return reservation.before();if(snapshot.equals(reservation.after().snapshotRef()))return reservation.after();if(accounting!=null){if(snapshot.equals(accounting.before().snapshotRef()))return accounting.before();if(snapshot.equals(accounting.after().snapshotRef()))return accounting.after();}NativeCapture captured=captures.get(snapshot);if(captured!=null)return captured;throw missing();}
        @Override public void acceptVerifiedSettlement(LeaseIdentity lease,Receipt settlement)throws R8ExecutionGuard.GuardFailure{
            require(lease.equals(heap.lease())&&reservation!=null&&target!=null&&accounting!=null&&settlement.transition()==Transition.SETTLE&&settlementReceipt!=null&&settlementReceipt.equals(settlement),
                    "Actual Windows settled target custody differs");
            var retention=pre.receiptBacking().retention();require(!retention.closed(),"Actual Windows receipt retention already closed");
            try{
                Ref history=supervisor.nativeActorAuthority().closedNativeHistory(binding.plan().operationId(),target.root());
                R8SymbolJson.Checkpoint terminalCheck=terminalCheck();List<Map<String,Object>> sections=new ArrayList<>();byte[][] bytes=new byte[3][];
                R8NativeReceiptBootstrap.Role[] roles={R8NativeReceiptBootstrap.Role.DIRECTORY,R8NativeReceiptBootstrap.Role.RECORDS,R8NativeReceiptBootstrap.Role.RETENTION};
                String[] names={"PRIVATE_CALL_DIRECTORY","PRIVATE_CALL_RECORDS","PRIVATE_CALL_RETENTION"};
                for(int i=0;i<roles.length;i++){
                    terminalCheck.check();var selected=pre.receiptBacking().receipts().get(roles[i]);var view=target.receiptMappings().physical().get(roles[i]);
                    require(selected!=null&&view!=null&&selected.backing().bytes()<=binding.grant().profile().cap("per_file_bytes"),"Actual Windows terminal receipt section unavailable");
                    var region=new Region(selected.backing().allocation(),view.actual().address(),selected.backing().bytes());
                    byte[] observed=new byte[Math.toIntExact(region.bytes())];
                    for(int offset=0;offset<observed.length;){terminalCheck.check();int count=Math.min(65536,observed.length-offset);byte[] chunk=selected.mapping().terminalRead(heap,supervisor,target.root(),history,region,offset,count,terminalCheck);require(chunk.length==count,"Partial actual Windows terminal receipt readback");System.arraycopy(chunk,0,observed,offset,count);offset+=count;}
                    Ref content=supervisor.retainNativeWitnessBytes("windows-native-private-terminal-backing","application/octet-stream",observed);bytes[i]=observed;
                    sections.add(Json.obj("role",names[i],"allocation_ref",selected.backing().allocation().receipt().wire(),"actual_region_address",region.address().toString(),
                            "actual_region_bytes",Long.toString(region.bytes()),"actual_bytes_ref",content.wire(),"actual_sha256",Archive.sha256(observed),"actual_target_view_ref",view.observed().wire()));
                }
                Ref capture=supervisor.retainMetadata("windows-native-terminal-backing-capture",Json.obj("kind","ACTUAL_WINDOWS_NATIVE_TERMINAL_BACKING_CAPTURE",
                        "identity",binding.plan().identity(),"run_id",binding.plan().identity().get("run_id"),"operation_id",binding.plan().operationId(),"lease_id",lease.leaseId(),
                        "actual_root_birth_ref",target.root().birth().observation().wire(),"actual_actor_history_ref",history.wire(),"actual_settlement_ref",settlement.evidence().wire(),
                        "actual_all_target_actors_retired",true,"actual_complete_shared_backing_readback",true,"actual_selected_shared_backing_readbacks",sections));
                retention.finishWindowsQuiescent(history,capture,settlement.evidence(),bytes[0],bytes[1],bytes[2]);
                require(retention.closed(),"Actual Windows private receipt retention did not close");
            }catch(RuntimeException failure){retention.holdUnknown();var unresolved=new R8ExecutionGuard.GuardFailure("E_ENFORCEMENT_UNAVAILABLE","Actual Windows native terminal receipt closure unresolved",true);unresolved.addSuppressed(failure);throw unresolved;}
        }
        private R8SymbolJson.Checkpoint terminalCheck(){long deadline=Math.addExact(System.nanoTime(),5_000_000_000L);return ()->require(System.nanoTime()-deadline<0,"Actual Windows terminal receipt capture deadline elapsed");}
        private List<R8NativeLedgerBootstrap.Region> regions(){var admission=local.ledger().result().admission();List<R8NativeLedgerBootstrap.Region> result=new ArrayList<>();result.add(admission.ledger());for(var table:List.of(admission.counters(),admission.depths(),admission.denials())){result.add(table.descriptor());if(table.backing()!=null)result.add(table.backing());}return List.copyOf(result);}
        private Map<R8NativeLedgerBootstrap.Region,byte[]> images(NativeCapture capture){Map<R8NativeLedgerBootstrap.Region,byte[]> result=new LinkedHashMap<>();for(var region:regions())result.put(region,capture.read(region.address(),Math.toIntExact(region.bytes()),BigInteger.valueOf(region.charge())));return result;}
        private record Counters(Map<CounterKey,Amount> counters,Map<Worker,Amount> frames,long steps){}
        private Counters observeCounters(Map<Region,byte[]> initial,Map<Region,byte[]> actual,Map<String,Long> common,Map<String,Long> actualFiles,R8SymbolJson.Checkpoint check){
            var admission=local.ledger().result().admission();Map<CounterKey,Amount> effective=new LinkedHashMap<>(reservation.receipt().counters());
            accounting.leaseConsumed().forEach((key,used)->{Amount prior=effective.get(key);require(prior!=null&&used>=0&&used<=prior.held(),"Actual Windows root actor debit differs from its held lease reservation");effective.put(key,new Amount(prior.held()-used,used,0,0));});
            Map<CounterKey,Long> external=new LinkedHashMap<>();for(Metric metric:Metric.values())if(common.containsKey(metric.field)&&binding.demand().containsKey(key(metric)))external.put(key(metric),common.get(metric.field));
            if(binding.demand().containsKey(key(Metric.TOTAL_FILE_COUNT))){long total=0;for(var file:files){Long count=actualFiles.get(file.slotId());require(count!=null&&count>=0&&count<=file.maximumEntries(),"Actual Windows terminal file count exceeds its reserved slot");total=Math.addExact(total,count);for(String root:file.coveringRoots())external.merge(new CounterKey(Metric.PER_PATH_FILE_COUNT,Objects.requireNonNull(binding.nativeRootScopes().get(root))),count,Math::addExact);}external.put(key(Metric.TOTAL_FILE_COUNT),total);}
            Map<CounterKey,Amount> amounts=new LinkedHashMap<>();Map<Worker,Amount> frames=new LinkedHashMap<>();Region counterRegion=admission.counters().backing();long processes=-1,children=-1;
            List<CounterKey> ordered=admission.initialCounters().keySet().stream().sorted(Comparator.comparingInt((CounterKey item)->item.metric().code).thenComparingLong(CounterKey::scopeIdentity)).toList();
            for(int i=0;i<ordered.size();i++){
                CounterKey key=ordered.get(i);int offset=Math.multiplyExact(i,R8NativeSidecars.stride("BudgetCounterRecord"));RecordImage before=R8NativeSidecars.decode("BudgetCounterRecord",initial.get(counterRegion),offset),seen=R8NativeSidecars.decode("BudgetCounterRecord",actual.get(counterRegion),offset);
                Amount prior=effective.getOrDefault(key,new Amount(0,0,0,0));long oldUsed=word(before,"used"),newUsed=word(seen,"used"),oldReserved=word(before,"reserved"),newReserved=word(seen,"reserved"),unknown=word(seen,"unknown_hold");
                require(unknown==word(before,"unknown_hold")&&prior.unknown()==0,"Actual Windows terminal native counter has unresolved prior custody");long usedDelta=Math.subtractExact(newUsed,oldUsed),heldBaseline=Math.subtractExact(oldReserved,prior.held());require(usedDelta>=0&&heldBaseline>=0,"Actual Windows native counter regressed from its root-accounted baseline");
                if(key.metric().cumulative){
                    long spent=Math.addExact(prior.spent(),usedDelta);if(external.containsKey(key)){long observed=external.get(key);require(observed>=spent,"Windows native cumulative ledger exceeds its independently observed process or effect counter");spent=observed;}
                    if(key.metric().actorMetric())require(usedDelta==0,"Actual Windows root actor debit differs from native process accounting");long bound=Math.addExact(prior.held(),prior.spent());require(spent<=bound,"Actual Windows native cumulative consumption exceeded its admitted lease");
                    long held=bound-spent,expectedUsed=Math.addExact(oldUsed,spent-prior.spent()),expectedReserved=Math.addExact(heldBaseline,held);
                    require(newReserved>=expectedReserved,"Actual Windows native execution released unexplained cumulative capacity");
                    if(binding.demand().containsKey(key))amounts.put(key,new Amount(held,spent,0,0));
                    if(key.metric()==Metric.PROCESS_TREE_LIMIT)processes=expectedUsed;if(key.metric()==Metric.CHILD_COUNT)children=expectedUsed;
                }else{
                    long live=Math.addExact(prior.live(),usedDelta),held=Math.subtractExact(newReserved,heldBaseline);require(live==0&&held>=0&&held<=prior.held()+prior.live(),"Actual Windows terminal gauge or live allocation remains unresolved");
                    if(binding.demand().containsKey(key))amounts.put(key,new Amount(held,0,live,0));else require(held==0,"Unadmitted Windows native gauge reservation remained");
                }
            }
            Region depth=admission.depths().backing();for(var frame:admission.frames()){
                int offset=Math.multiplyExact(frame.ordinal(),R8NativeSidecars.stride("FrameDepthRecord"));RecordImage before=R8NativeSidecars.decode("FrameDepthRecord",initial.get(depth),offset),seen=R8NativeSidecars.decode("FrameDepthRecord",actual.get(depth),offset);
                Amount prior=reservation.receipt().frames().getOrDefault(frame.worker(),new Amount(0,0,0,0));long heldBaseline=Math.subtractExact(word(before,"reserved_depth"),prior.held()),held=Math.subtractExact(word(seen,"reserved_depth"),heldBaseline);
                require(word(seen,"current_depth")==word(before,"current_depth")&&word(seen,"unknown_hold")==0&&held>=0&&held<=prior.held(),"Actual Windows native frame custody remains unresolved");
                if(binding.frameDemand().containsKey(frame.worker()))frames.put(frame.worker(),new Amount(held,0,0,0));else require(held==0,"Unadmitted Windows native frame reservation remained");
            }
            require(processes>=0&&children>=0&&amounts.keySet().equals(binding.demand().keySet())&&frames.keySet().equals(binding.frameDemand().keySet()),"Actual Windows terminal native lease population differs");
            RecordImage before=R8NativeSidecars.decode("LedgerDirectoryPrefix",initial.get(admission.ledger()),0),seen=R8NativeSidecars.decode("LedgerDirectoryPrefix",actual.get(admission.ledger()),0);
            long limit=binding.grant().profile().cap("native_steps");long steps=Math.subtractExact(R8NativeSidecars.gate(before.word("step_gate"),limit).remaining(),R8NativeSidecars.gate(seen.word("step_gate"),limit).remaining());
            require(steps>=0&&steps<=binding.stepAllowance(),"Actual Windows semantic-step charge exceeds the admitted lease");check.check();return new Counters(Map.copyOf(amounts),Map.copyOf(frames),steps);
        }
        private void verifyImmutableGeometry(Map<Region,byte[]> before,Map<Region,byte[]> after){
            var admission=local.ledger().result().admission();for(var table:List.of(admission.counters(),admission.depths(),admission.denials()))require(Arrays.equals(before.get(table.descriptor()),after.get(table.descriptor())),"Actual Windows terminal table descriptor changed");
            RecordImage rootBefore=R8NativeSidecars.decode("LedgerDirectoryPrefix",before.get(admission.ledger()),0),rootAfter=R8NativeSidecars.decode("LedgerDirectoryPrefix",after.get(admission.ledger()),0);
            for(String field:rootBefore.values().keySet())if(!Set.of("step_gate","next_identity","ledger_lock").contains(field))require(rootBefore.word(field).equals(rootAfter.word(field)),"Actual Windows native ledger immutable header changed: "+field);
            require(rootAfter.word("next_identity").compareTo(rootBefore.word("next_identity"))>=0&&rootAfter.word("ledger_lock").signum()==0,"Actual Windows native ledger identity regressed or remained locked");
            Region counters=admission.counters().backing();for(int i=0;i<admission.counters().capacity();i++){int offset=Math.multiplyExact(i,R8NativeSidecars.stride("BudgetCounterRecord"));RecordImage a=R8NativeSidecars.decode("BudgetCounterRecord",before.get(counters),offset),b=R8NativeSidecars.decode("BudgetCounterRecord",after.get(counters),offset);for(String field:a.values().keySet())if(!Set.of("used","reserved","unknown_hold").contains(field))require(a.word(field).equals(b.word(field)),"Actual Windows counter identity changed");}
            Region depths=admission.depths().backing();for(var frame:admission.frames()){int offset=Math.multiplyExact(frame.ordinal(),R8NativeSidecars.stride("FrameDepthRecord"));RecordImage a=R8NativeSidecars.decode("FrameDepthRecord",before.get(depths),offset),b=R8NativeSidecars.decode("FrameDepthRecord",after.get(depths),offset);for(String field:List.of("worker_id","worker_generation","limit"))require(a.word(field).equals(b.word(field)),"Actual Windows frame identity changed");}
            Region denials=admission.denials().backing();for(int i=0;i<admission.denials().capacity();i++){int offset=Math.multiplyExact(i,R8NativeSidecars.stride("DenialCellRecord"));require(Arrays.equals(Arrays.copyOfRange(before.get(denials),offset,offset+R8NativeSidecars.stride("DenialCellRecord")),Arrays.copyOfRange(after.get(denials),offset,offset+R8NativeSidecars.stride("DenialCellRecord"))),"Actual Windows terminal denial record changed");}
        }
        private Map<R8NativeLedgerBootstrap.Region,byte[]> readImages(R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{Map<R8NativeLedgerBootstrap.Region,byte[]> result=new LinkedHashMap<>();
            var mapping=((R8NativeMappedLedgerFactory.WindowsView)pre.receiptBacking().ledger().localView()).actual();
            for(var region:regions()){byte[] bytes=new byte[Math.toIntExact(region.bytes())];for(int offset=0;offset<bytes.length;){check.check();int count=Math.min(8192,bytes.length-offset);byte[] observed=mapping.terminalRead(heap,supervisor,target.root(),terminalBoundary,region,offset,count,check);require(observed.length==count,"Partial actual Windows terminal ledger readback");System.arraycopy(observed,0,bytes,offset,count);offset+=count;}result.put(region,bytes);}return result;}
        private static boolean sameImages(Map<R8NativeLedgerBootstrap.Region,byte[]> left,Map<R8NativeLedgerBootstrap.Region,byte[]> right){return left.keySet().equals(right.keySet())&&left.entrySet().stream().allMatch(entry->Arrays.equals(entry.getValue(),right.get(entry.getKey())));}
        private Map<R8NativeLedgerBootstrap.Region,byte[]> mutate(Map<R8NativeLedgerBootstrap.Region,byte[]> before,List<LedgerWord> writes,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
            require(sameImages(before,readImages(check)),"Actual Windows terminal ledger changed before settlement mutation");if(writes.isEmpty())return before;
            var admission=local.ledger().result().admission();Map<R8NativeLedgerBootstrap.Region,byte[]> expected=new LinkedHashMap<>();before.forEach((region,bytes)->expected.put(region,bytes.clone()));
            for(LedgerWord write:writes){byte[] region=expected.get(write.span().region());int offset=Math.toIntExact(write.span().offset());require(region!=null&&ByteBuffer.wrap(region).order(ByteOrder.LITTLE_ENDIAN).getLong(offset)==write.before(),"Actual Windows terminal prior word differs");System.arraycopy(wordBytes(write.after()),0,region,offset,8);}
            Ref txEvidence=supervisor.retainMetadata("windows-native-terminal-ledger-transaction",Json.obj("kind","ACTUAL_WINDOWS_NATIVE_TERMINAL_LEDGER_TRANSACTION","identity",binding.plan().identity(),
                    "lease_id",heap.lease().leaseId(),"allocation_ref",admission.ledger().allocation().receipt().wire(),"actual_actor_history_ref",terminalBoundary.wire(),
                    "actual_root_accounting_target_ref",accounting.actualTargetView().wire(),"phase",terminalObserved==null?"UNSTARTED_SETTLEMENT":"KNOWN_TERMINAL_SETTLEMENT","fields",writes.stream().map(LedgerWord::wire).toList()));
            var transaction=new R8NativeBootstrapHeap.LocalLedgerTransaction(R8NativeBootstrapHeap.LocalTransactionKind.SETTLE,admission.ledger().allocation(),regions(),writes.stream().map(LedgerWord::span).toList(),txEvidence);
            var mapping=((R8NativeMappedLedgerFactory.WindowsView)pre.receiptBacking().ledger().localView()).actual();
            mapping.terminalMutation(heap,supervisor,target.root(),terminalBoundary,transaction,access->{for(LedgerWord write:writes){byte[] observed=access.read(write.span().region(),write.span().offset(),8);require(Arrays.equals(observed,wordBytes(write.before())),"Actual Windows terminal ledger field changed before write");access.write(write.span(),wordBytes(write.after()));}access.fence();return Boolean.TRUE;},check);
            Map<R8NativeLedgerBootstrap.Region,byte[]> actual=readImages(check);require(sameImages(actual,expected),"Actual Windows terminal ledger changed outside exact settlement fields");return actual;
        }
        private NativeCapture capture(Map<R8NativeLedgerBootstrap.Region,byte[]> bytes,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{require(sameImages(bytes,readImages(check)),"Actual Windows terminal capture is not coherent");NativeCapture captured=new WindowsTerminalCapture(bytes);captures.put(captured.snapshotRef(),captured);return captured;}
        private final class WindowsTerminalCapture implements NativeCapture{
            private final Map<R8NativeLedgerBootstrap.Region,Ref> retained=new LinkedHashMap<>();private final Ref reference,proof;
            WindowsTerminalCapture(Map<R8NativeLedgerBootstrap.Region,byte[]> bytes){var admission=local.ledger().result().admission();for(var entry:bytes.entrySet())retained.put(entry.getKey(),supervisor.retainNativeWitnessBytes("windows-native-terminal-ledger-bytes","application/octet-stream",entry.getValue()));
                List<Map<String,Object>> tables=new ArrayList<>();for(String pointer:List.of("counter_table","depth_table","denial_cells")){R8NativeLedgerBootstrap.TableGrant table=switch(pointer){case "counter_table"->admission.counters();case "depth_table"->admission.depths();default->admission.denials();};String kind=switch(pointer){case "counter_table"->"BudgetCounterRecord";case "depth_table"->"FrameDepthRecord";default->"DenialCellRecord";};Ref backing=table.backing()==null?supervisor.retainNativeWitnessBytes("windows-native-terminal-empty","application/octet-stream",new byte[0]):retained.get(table.backing());tables.add(Json.obj("pointer_field",pointer,"record_kind",kind,"descriptor_address",table.descriptor().address().toString(),"descriptor_charge",Long.toString(table.descriptor().charge()),"descriptor_ref",retained.get(table.descriptor()).wire(),"backing_ref",backing.wire()));}
                proof=retain("windows-native-terminal-ledger-capture-boundary","ACTUAL_WINDOWS_NATIVE_TERMINAL_LEDGER_CAPTURE_BOUNDARY","actual_actor_history_ref",terminalBoundary.wire(),"actual_root_accounting_ref",accounting.completion().wire());
                reference=supervisor.retainMetadata("windows-native-terminal-ledger-snapshot",Json.obj("schema","AIC.ProtectedNativeManagedSnapshot/1","lease",heap.lease().wire(),"runtime_identity",runtimeWire(),"actual_controller_admission_ref",binding.actualControllerAdmission().wire(),"ledger_address",admission.ledger().address().toString(),"ledger_charge",Long.toString(admission.ledger().charge()),"ledger_bytes_ref",retained.get(admission.ledger()).wire(),"tables",tables,"actual_capture_boundary_ref",proof.wire()));}
            @Override public Ref snapshotRef(){return reference;}
            @Override public void verifyCaptured(LeaseIdentity lease,Ref controllerAdmission){require(lease.equals(heap.lease())&&binding.actualControllerAdmission().equals(controllerAdmission),"Actual Windows terminal capture admission differs");supervisor.verifyControllerNativeProof(reference);supervisor.verifyControllerNativeProof(proof);supervisor.verifyControllerNativeProof(terminalBoundary);}
            @Override public byte[] read(BigInteger address,int count,BigInteger charge){var region=retained.keySet().stream().filter(item->item.address().equals(address)&&item.bytes()==count&&BigInteger.valueOf(item.charge()).equals(charge)).findFirst().orElseThrow(()->missing());return supervisor.readNativeAdmissionBytes(retained.get(region));}
            @Override public void identity(RecordImage image,R8NativeSidecars.Field field,BigInteger id){local.ledger().controller().identity(image,field,id);}
            @Override public void reference(RecordImage image,R8NativeSidecars.Field field,String domain,BigInteger id){local.ledger().controller().reference(image,field,domain,id);}
            @Override public void pointer(RecordImage image,R8NativeSidecars.Field field,BigInteger address){local.ledger().controller().pointer(image,field,address);}
            @Override public void protectedExtent(BigInteger address,BigInteger extent,int alignment,BigInteger charge){read(address,extent.intValueExact(),charge);local.ledger().controller().protectedExtent(address,extent,alignment,charge);}
            @Override public void processIdentity(BigInteger runtime,BigInteger generation,BigInteger scope){local.ledger().controller().processIdentity(runtime,generation,scope);}
            @Override public void commonLedger(BigInteger runtime,BigInteger ledger,BigInteger generation,BigInteger authority){local.ledger().controller().commonLedger(runtime,ledger,generation,authority);}
            @Override public R8NativeSidecars.ObservedRecord ledgerDescriptor(RecordImage ledger,BigInteger address,String field){var admission=local.ledger().result().admission();var table=switch(field){case "counter_table"->admission.counters();case "depth_table"->admission.depths();case "denial_cells"->admission.denials();default->throw missing();};require(table.descriptor().address().equals(address),"Actual Windows terminal descriptor pointer differs");return new R8NativeSidecars.ObservedRecord(supervisor.readNativeAdmissionBytes(retained.get(table.descriptor())),BigInteger.valueOf(table.descriptor().charge()));}
        }
        private Map<String,Object> runtimeWire(){var runtime=binding.runtime();return Json.obj("runtime_instance",Long.toString(runtime.runtimeInstance()),"run_ledger_identity",Long.toString(runtime.ledgerId()),"ledger_generation",Long.toString(runtime.generation()),"authority_id",Long.toString(runtime.authorityId()));}
        private static Map<String,Object> amountWire(Amount amount){return Json.obj("held",Long.toString(amount.held()),"spent",Long.toString(amount.spent()),"live",Long.toString(amount.live()),"unknown",Long.toString(amount.unknown()));}
        private Receipt receipt(Transition transition,String observation,Receipt prior,Ref before,Ref after,Map<CounterKey,Amount> counters,Map<Worker,Amount> frames,Map<String,Long> fileEntries,long steps,Ref completion,boolean unused){
            Ref step=supervisor.retainMetadata("windows-native-protected-step-receipt",Json.obj("schema","AIC.ProtectedNativeStepReceipt/1","lease",heap.lease().wire(),"runtime_identity",runtimeWire(),
                    "observation_id",observation,"native_reservation",prior.nativeReservation(),"transition",transition.name(),"before_snapshot_ref",before.wire(),"after_snapshot_ref",after.wire(),
                    "admitted_steps",Long.toString(steps),"actual_transaction_completion_ref",completion.wire(),"actual_terminal_boundary_ref",terminalBoundary.wire()));
            Map<String,Object> count=new LinkedHashMap<>(),depth=new LinkedHashMap<>(),files=new LinkedHashMap<>();counters.forEach((key,value)->count.put(key.metric().field+"/"+key.scopeIdentity(),amountWire(value)));
            frames.forEach((key,value)->depth.put(key.id()+"/"+key.generation(),amountWire(value)));fileEntries.forEach((key,value)->files.put(key,Long.toString(value)));
            Ref evidence=supervisor.retainMetadata("windows-native-protected-managed-receipt",Json.obj("schema","AIC.ProtectedNativeManagedReceipt/1","lease",heap.lease().wire(),
                    "actual_controller_admission_ref",binding.actualControllerAdmission().wire(),"runtime_identity",runtimeWire(),"transition",transition.name(),"observation_id",observation,
                    "native_reservation",prior.nativeReservation(),"prior_receipt_ref",prior.evidence().wire(),"before_snapshot_ref",before.wire(),"after_snapshot_ref",after.wire(),
                    "lease_counters",count,"lease_frames",depth,"file_entries",files,"admitted_steps",Long.toString(steps),"actual_step_evidence_ref",step.wire(),"unused_proved",unused));
            return new Receipt(evidence,transition,observation,prior.nativeReservation(),prior.evidence(),before,after,counters,frames,fileEntries,steps,step,unused);
        }
        private Map<String,Long> cumulative(Map<CounterKey,Amount> counters){Map<String,Long> result=new LinkedHashMap<>();counters.forEach((key,value)->{if(key.metric().cumulative)result.merge(key.metric().field,value.spent(),Math::max);});return Map.copyOf(result);}
        private Map<String,Long> managedFiles(Map<String,Long> actualFiles){if(!binding.demand().containsKey(key(Metric.TOTAL_FILE_COUNT)))return Map.of();require(actualFiles.keySet().equals(files.stream().map(R8EffectBroker.FileAllowance::slotId).collect(java.util.stream.Collectors.toSet())),"Actual Windows managed file population differs");return Map.copyOf(actualFiles);}
        private CounterKey key(Metric metric){return new CounterKey(metric,binding.runtime().ledgerId());}
        private static long word(RecordImage row,String field){return row.word(field).longValueExact();}
        private static byte[] wordBytes(long value){return ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putLong(value).array();}
        private static void addLedgerWord(List<LedgerWord> writes,R8NativeLedgerBootstrap.Region region,int rowOffset,String record,String field,long before,long after){require(after>=0,"Actual Windows settlement counter underflow");if(before!=after)writes.add(new LedgerWord(new R8NativeLedgerReservationAccess.Span(region,Math.addExact(rowOffset,R8NativeSidecars.fieldOffset(record,field)),8),before,after));}
        private record LedgerWord(R8NativeLedgerReservationAccess.Span span,long before,long after){Map<String,Object> wire(){return Json.obj("region",span.region().address().toString(),"offset",Long.toString(span.offset()),"before",Long.toString(before),"after",Long.toString(after));}}
        private AicException missing(){return new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual Windows terminal ledger, outcome and independently settled receipt producer unavailable");}
    }
}
