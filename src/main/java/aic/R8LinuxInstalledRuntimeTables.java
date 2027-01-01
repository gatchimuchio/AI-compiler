package aic;

import aic.R8GuardChannel.Ref;
import aic.R8NativeLedgerBootstrap.*;
import aic.R8NativeSidecars.*;
import aic.R8NativeRuntimeTablesBootstrap.*;
import aic.R8ProtectedNativeManagedPlan.Binding;
import aic.R8ProtectedNativeManagedPlan.Worker;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.*;

/** Exact Linux startup tables on supervisor-charged, held target mappings. */
final class R8LinuxInstalledRuntimeTables {
    record Material(R8NativeMemoryBootstrap.Result memory,R8NativeRuntimeTablesBootstrap.Result runtime,
                    R8NativeReceiptBootstrap.Prepared receiptPrepared,Map<R8NativeReceiptBootstrap.Role,R8NativeReceiptBootstrap.Mapped> receiptMappings,
                    R8NativeReceiptRetention retention,long stackGrant,long stackObservation,Ref arenaPublication,Ref servicePublication,
                    R8NativeReceiptBootstrap.TargetGrant targetGrant,Ref ledgerCustody,List<R8LinuxServiceTerminalBootstrap.Installation> serviceInstallations,R8LinuxPublicCopyGrants.Prepared publicCopyGrants,R8LinuxServiceSourceAuthority.Pool serviceTokens,List<R8LinuxEntryIssuance.Issued> entryIssues){Material{receiptMappings=Map.copyOf(receiptMappings);serviceInstallations=List.copyOf(serviceInstallations);entryIssues=List.copyOf(entryIssues);}}
    private final Binding binding;
    private final R8GuardSupervisor supervisor;
    private R8NativeBootstrapHeap heap;
    private R8LinuxRuntimeBackings physical;
    private R8NativeStartupSources.Retained sources;
    private R8LinuxRuntimeRegistry registry;
    private R8LinuxStartupCoordinator.Target actual;
    private R8SymbolJson.Checkpoint check;
    private Region directory,workers,actors,workerContext,context,occurrences,outcomeDirectory,outcomeRows,arenaDirectory,arenaTable,arena,guard,eventBacking;
    private R8LinuxServiceTerminalBootstrap services;
    private R8LinuxServiceSourceAuthority.Pool serviceTokens;
    private R8LinuxEntryIssuance entryIssuance;
    private R8LinuxServiceTerminalBootstrap.Result installedServices;
    private R8LinuxPublicCopyGrants.Reservation publicCopies;
    private R8NativeOperationGuardRoot.EventLayout eventLayout;
    private final Map<String,Region> tables=new LinkedHashMap<>();
    private final Map<String,Integer> capacities=new LinkedHashMap<>();
    private final Map<String,Long> generations=new LinkedHashMap<>();
    private final EnumMap<R8NativeReceiptBootstrap.Role,Region> receipts=new EnumMap<>(R8NativeReceiptBootstrap.Role.class);
    private R8NativeReceiptBootstrap.Prepared receiptPrepared;
    private R8NativeReceiptRetention retention;
    private Worker worker;
    private Ref workerSeedProof,preallocation;
    private int workerCapacity,actorCapacity,outcomeCapacity;
    private long processScope,domainGeneration,actorIdentity,actorGeneration,ownerScope,scopeIdentity,lifetime,regionContract,contextReceipt,admissionIdentity,lifetimeIdentity,lifecycleIdentity,rootObservation,drainAuthority,arenaId,arenaAuthority,arenaFree,arenaGeneration,registryArenaId,registryArenaAuthority,stackGrant,stackObservation;
    private List<R8NativeRuntimeTablesBootstrap.Slot> slots;
    private Endpoint serviceEndpoint,guardEndpoint;
    private Ref arenaPublication,servicePublication;
    private R8NativeMemoryBootstrap.Result memory;
    private R8NativeRuntimeTablesBootstrap.Result runtime;
    private Map<String,List<RecordImage>> initialRows;
    private List<Ref> staticRegistration=List.of();
    private Ref immutableConstantRegistration;
    private boolean initialized;

    R8LinuxInstalledRuntimeTables(Binding binding,R8GuardSupervisor supervisor){this.binding=Objects.requireNonNull(binding);this.supervisor=Objects.requireNonNull(supervisor);}
    private Region allocate(String role,long bytes)throws R8ExecutionGuard.GuardFailure{check.check();return physical.allocate(role,bytes,8,check);}
    private long id(){return registry.id();}
    private static long stride(String id){return R8NativeActorLowering.stride(id);}
    private static BigInteger n(long value){return BigInteger.valueOf(value);}
    private static String s(long value){return Long.toString(value);}
    private static long code(String domain,String selected){return R8NativeSidecars.enumCode(domain,selected);}
    private static AicException blocked(String reason){return new AicException("E_ENFORCEMENT_UNAVAILABLE",reason);}
    private static void require(boolean ok,String reason){if(!ok)throw blocked(reason);}
    private Ref retain(String role,Object document){return supervisor.retainMetadata(role,document);}
    private Map<String,Object> view(Region r){return Json.obj("allocation_ref",r.allocation().receipt().wire(),"mapping_identity",r.allocation().mappingIdentity(),"address",r.address().toString(),"bytes",s(r.bytes()),"charge",s(r.charge()),"role_ref",physical.role(r).wire());}
    private Ref evidence(String name,String kind,Object... fields){Map<String,Object> body=new LinkedHashMap<>(Json.obj("kind",kind,"identity",binding.plan().identity(),"lease_id",heap.lease().leaseId()));for(int i=0;i<fields.length;i+=2)body.put((String)fields[i],fields[i+1]);return retain(name,body);}

    synchronized void preallocate(R8LinuxStartupCoordinator.LocalPlan plan,R8NativeBootstrapHeap actualHeap,R8LinuxRuntimeBackings backings,
                                  R8NativeStartupSources.Retained retained,R8LinuxStartupBank inputBank,List<R8EffectBroker.FileAllowance> files,R8SymbolJson.Checkpoint checkpoint)throws R8ExecutionGuard.GuardFailure{
        require(heap==null&&binding.equals(actualHeap.binding())&&plan.workers().size()==1,"Actual Linux table startup scope differs");
        heap=actualHeap;physical=backings;sources=retained;check=checkpoint;
        // Missing emitted callback registration is an admission failure before
        // the native process is created or any provider state is published.
        R8LinuxServiceTerminalBootstrap.verifySelected(binding,sources);
        worker=plan.workers().get(0).worker();workerSeedProof=plan.workers().get(0).actual();
        registry=new R8LinuxRuntimeRegistry(binding,supervisor,heap);
        var profile=binding.grant().profile();registry.readTypes(sources,check);
        processScope=id();domainGeneration=id();actorIdentity=id();actorGeneration=id();ownerScope=id();
        scopeIdentity=registry.name("NATIVE_WORKER",0,0,0,0,s(worker.id())+"/"+s(worker.generation()));
        lifetime=id();regionContract=id();contextReceipt=id();admissionIdentity=id();lifetimeIdentity=id();lifecycleIdentity=id();rootObservation=id();drainAuthority=id();
        stackGrant=id();stackObservation=id();arenaId=id();arenaAuthority=id();arenaFree=id();arenaGeneration=id();registryArenaId=id();registryArenaAuthority=id();
        workerCapacity=Math.toIntExact(profile.cap("native_threads"));actorCapacity=Math.toIntExact(Math.max(workerCapacity,Math.min(profile.cap("record_count"),binding.stepAllowance()+1)));
        long depth=profile.cap("native_stack_depth");require(depth>0&&workerCapacity>0,"Actual admitted native worker/frame capacity absent");
        long records=profile.cap("record_count");long outcomeLimit=Math.min(Math.max(1,binding.stepAllowance()),Math.min(records,Math.max(1,profile.cap("native_heap")/Math.multiplyExact(8,stride(R8NativeActorLowering.OUTCOME)))));
        outcomeCapacity=Integer.highestOneBit(Math.toIntExact(outcomeLimit));require(outcomeCapacity>0,"Actual native outcome capacity absent");
        workers=allocate("NATIVE_WORKER_TABLE",Math.multiplyExact(workerCapacity,stride(R8NativeActorLowering.WORKER)));
        actors=allocate("NATIVE_ACTOR_TABLE",Math.multiplyExact(actorCapacity,stride(R8NativeActorLowering.ACTOR)));
        workerContext=allocate("NATIVE_WORKER_CONTEXT",stride(R8NativeActorLowering.WORKER_CONTEXT));context=allocate("NATIVE_RUNTIME_CONTEXT",112);
        occurrences=allocate("NATIVE_ROOT_OCCURRENCES",Math.multiplyExact(depth,stride(R8NativeActorLowering.BINDING)));
        outcomeDirectory=allocate("NATIVE_OUTCOME_DIRECTORY",stride(R8NativeActorLowering.OUTCOMES));outcomeRows=allocate("NATIVE_OUTCOME_ROWS",Math.multiplyExact(outcomeCapacity,stride(R8NativeActorLowering.OUTCOME)));
        List<Long> ids=new ArrayList<>();for(long i=0;i<depth;i++){check.check();ids.add(id());}
        Ref slotProof=evidence("linux-root-occurrence-reservation","ACTUAL_NATIVE_ROOT_OCCURRENCE_RESERVATION","worker",s(worker.id()),"worker_generation",s(worker.generation()),"actor",s(actorIdentity),"slot_ids",ids.stream().map(R8LinuxInstalledRuntimeTables::s).toList(),"physical_backing",view(occurrences),"actual_worker_seed_ref",workerSeedProof.wire());
        slots=ids.stream().map(v->new R8NativeRuntimeTablesBootstrap.Slot(v,slotProof)).toList();
        registry.add("OwnerScopeRecord",ownerScope,actorIdentity,code("ENUM_SCOPE_KIND","THREAD"),scopeIdentity,lifetime);
        registry.prepareImmutableConstants(actorIdentity,check);
        registry.prepareStatic(sources.globals(),actorIdentity,check);
        registerBacking(context,regionContract);
        publicCopies=R8LinuxPublicCopyGrants.preallocate(binding,supervisor,registry,stackGrant,stackObservation,actorIdentity,ownerScope,lifetime,check);
        services=new R8LinuxServiceTerminalBootstrap(binding,heap,supervisor,physical,registry,sources,actorIdentity,ownerScope,scopeIdentity,lifetime,processScope,this::registerBacking,check);
        if(!sources.services().isEmpty()){
            serviceTokens=R8LinuxServiceSourceAuthority.preallocate(binding,supervisor,physical,registry,check);
            for(var slot:serviceTokens.slots())registry.carrierIssuer("service-token",slot.id());
            for(var slot:serviceTokens.capabilitySlots())registry.carrierIssuer("service-file",slot.id());
        }
        entryIssuance=R8LinuxEntryIssuance.reserve(binding,heap,supervisor,registry,sources,inputBank,files,actorIdentity,actorGeneration,ownerScope,lifetime,check);
        long tableRows=Math.max(1,Math.min(records,Math.max(depth,Math.max(1,profile.cap("native_heap")/32768))));
        directory=allocate("MEMORY_DIRECTORY",1600);registry.allocate(physical,check);Map<String,List<RecordImage>> immutable=registry.rows();
        for(var g:R8NativeSidecars.geometries().stream().filter(x->x.tableOrdinal()!=null).sorted(Comparator.comparingInt(Geometry::tableOrdinal)).toList()){
            int initial=immutable.get(g.id()).size();int extra=g.id().equals("FreeIntervalRecord")?1:Set.of("AllocationHeader","LeaseRecord").contains(g.id())?R8LinuxPublicCopyGrants.count(publicCopies):0;if(g.id().equals("AllocationHeader"))extra=Math.addExact(extra,registry.pendingStaticAllocations());if(g.id().equals("DescriptorHeader")){if(serviceTokens!=null)extra=Math.addExact(extra,Math.toIntExact(serviceTokens.additionalDescriptorCount()));if(entryIssuance!=null)extra=Math.addExact(extra,Math.multiplyExact(2,entryIssuance.descriptorCount()));}
            long required=Math.addExact(initial,extra);require(required<=records,"Actual initial native table population exceeds protected record capacity");
            // Static aggregate trees already occupy cell and path rows at startup. Retain
            // bounded capacity for normal subsequent reference projection and allocation.
            long available=Set.of("TypedCellRecord","SliceDescriptor").contains(g.id())&&initial>0?Math.min(records,Math.addExact(required,tableRows)):Math.max(required,tableRows);
            int capacity=Math.toIntExact(available);
            capacities.put(g.id(),capacity);generations.put(g.id(),id());tables.put(g.id(),allocate("MEMORY_TABLE_"+g.id(),Math.multiplyExact(capacity,g.stride())));
        }
        if(entryIssuance!=null)entryIssuance.addDescriptors(tables.get("DescriptorHeader"));
        arenaDirectory=allocate("NATIVE_ARENA_DIRECTORY",112);arenaTable=allocate("NATIVE_ARENA_TABLE",160);guard=allocate("NATIVE_OPERATION_GUARD",R8NativeOperationGuardRoot.BYTES);
        long eventCount=Math.max(1,Math.min(records,Math.min(Math.max(1,binding.stepAllowance()),Math.max(1,profile.cap("native_heap")/65536))));
        eventLayout=new R8NativeOperationGuardRoot.EventLayout(eventCount,actorCapacity,eventCount,workerCapacity,eventCount);eventBacking=allocate("NATIVE_OPERATION_EVENT_TABLES",eventLayout.bytes());
        long slotMaximum=Math.min(profile.cap("per_file_bytes"),Math.min(profile.cap("artifact_bytes"),65536)),slotRecords=128;
        require(slotMaximum>=32768,"Actual native receipt evidence capacity unavailable");
        long availableSlots=Math.min(Math.min(profile.cap("total_artifact_bytes")/slotMaximum,profile.cap("filesystem_write_bytes")/slotMaximum),Math.min(profile.cap("record_count")/slotRecords,profile.cap("total_file_count")));
        int receiptCapacity=Math.toIntExact(Math.max(1,Math.min(Math.max(1,availableSlots/4),Math.min(Math.addExact(depth,1),Math.max(1,binding.stepAllowance()+1)))));require(availableSlots>=1,"Actual native receipt evidence capacity unavailable");
        Region rd=physical.allocateReceipt(R8NativeReceiptBootstrap.Role.DIRECTORY,R8NativeReceiptBootstrap.directoryBytes(),check),rr=physical.allocateReceipt(R8NativeReceiptBootstrap.Role.RECORDS,R8NativeReceiptBootstrap.recordBytes(receiptCapacity),check),rt=physical.allocateReceipt(R8NativeReceiptBootstrap.Role.RETENTION,R8InstalledPrivateFrames.minimumTicketRetentionBytes(receiptCapacity),check);
        receipts.put(R8NativeReceiptBootstrap.Role.DIRECTORY,rd);receipts.put(R8NativeReceiptBootstrap.Role.RECORDS,rr);receipts.put(R8NativeReceiptBootstrap.Role.RETENTION,rt);
        List<R8NativeReceiptRetention.SlotDemand> demands=Collections.nCopies(receiptCapacity,new R8NativeReceiptRetention.SlotDemand(slotMaximum,slotMaximum,slotRecords));
        var demand=new R8NativeReceiptBootstrap.EvidenceDemand(slotMaximum,Math.multiplyExact(receiptCapacity,slotMaximum),Math.multiplyExact(receiptCapacity,slotRecords),Math.multiplyExact(receiptCapacity,slotMaximum));
        retention=R8NativeReceiptRetention.reserve(binding,heap,supervisor,new R8NativeReceiptBootstrap.Backing(R8NativeReceiptBootstrap.Role.RETENTION,rt.allocation(),rt.bytes()),receiptCapacity,demand,demands,check);
        receiptPrepared=R8NativeReceiptBootstrap.prepare(binding,heap,supervisor,receiptCapacity,rd.allocation(),rr.allocation(),rt.allocation(),rt.bytes(),demand,retention.reservation(),check);
        long occupied=physical.regions().stream().map(Region::allocation).distinct().mapToLong(Allocation::chargedBytes).reduce(0,Math::addExact);
        long residual=Math.subtractExact(profile.cap("native_heap"),occupied);long arenaBytes=(residual/4)&~4095L;require(arenaBytes>0,"Actual native arena storage cannot be reserved within heap cap");arena=allocate("NATIVE_HEAP_ARENA",arenaBytes);
        registry.add("FreeIntervalRecord",arenaFree,arenaId,0,arena.bytes(),tables.get("FreeIntervalRecord").charge(),code("ENUM_ALLOC_STATE","LIVE"));initialRows=registry.rows();
        preallocation=evidence("linux-native-table-preallocation","ACTUAL_LINUX_RUNTIME_TABLE_PREALLOCATION","retained_graph_ref",sources.graph().wire(),"semantic_catalog_ref",sources.catalog().wire(),"worker_seed_ref",workerSeedProof.wire(),"process_scope",s(processScope),"domain_generation",s(domainGeneration),"actual_allocations",physical.regions().stream().map(this::view).toList(),"actual_receipt_preparation_ref",receiptPrepared.reservation().wire());
    }
    private void registerBacking(Region region,long contract){
        int bitmapBytes=Math.toIntExact(Math.addExact(region.bytes(),7)/8);
        long initializedBits=registry.slice("INIT_BITMAP",bitmapBytes,new byte[bitmapBytes]),cells=registry.slice("ID_WORD",0,new byte[0]),leases=registry.slice("ID_WORD",0,new byte[0]),initMap=id();
        registry.add("InitMapRecord",initMap,region.bytes(),initializedBits,0,code("ENUM_INIT_EVIDENCE","KNOWN"),0);
        Allocation allocation=region.allocation();registry.add("AllocationHeader",n(allocation.allocation()),n(allocation.generation()),n(code("ENUM_ALLOCATION_KIND","HEAP")),n(code("ENUM_ALLOC_STATE","LIVE")),n(region.bytes()),n(8),region.address(),n(allocation.chargedBytes()),n(actorIdentity),n(ownerScope),n(3),n(code("ENUM_SHARED_MODE","EXCLUSIVE")),n(0),n(initMap),n(cells),n(leases),n(0),n(allocation.charge()),n(contract),n(lifetime));
    }
    synchronized R8NativeReceiptRetention retention(){return Objects.requireNonNull(retention);}
    synchronized Material initialize(R8LinuxStartupCoordinator.Target target,R8SymbolJson.Checkpoint checkpoint)throws R8ExecutionGuard.GuardFailure{
        require(!initialized&&preallocation!=null&&target.local().binding().equals(binding)&&target.local().heap()==heap&&target.local().runtimeBackings()==physical&&target.local().startupSources().equals(sources),"Actual Linux target startup table scope differs");
        initialized=true;actual=target;check=checkpoint;supervisor.nativeActorAuthority().verifyNativeGate(binding.plan().operationId(),target.gate().proof());
        try{
            var observedGlobals=R8LinuxGlobalStorage.observe(target,sources.globals(),check);staticRegistration=registry.registerStatic(observedGlobals,actorIdentity,check);initialRows=registry.rows();
            Ref registryPublication=publishWholeBacking(registry.backing(),registry.backingBytes(),"linux-immutable-runtime-registry");
            immutableConstantRegistration=registry.immutableConstantRegistration(registryPublication,check);
            if(serviceTokens!=null)publishWholeBacking(serviceTokens.backing(),new byte[Math.toIntExact(serviceTokens.backing().bytes())],"linux-service-token-continuation-backing");
            if(serviceTokens!=null&&serviceTokens.capabilityBacking()!=null)publishWholeBacking(serviceTokens.capabilityBacking(),new byte[Math.toIntExact(serviceTokens.capabilityBacking().bytes())],"linux-service-capability-continuation-backing");
            Map<R8NativeReceiptBootstrap.Role,R8NativeReceiptBootstrap.Mapped> mapped=mapReceipts();publishArena(mapped);
            memory=R8NativeMemoryBootstrap.initialize(binding,target.local().ledger().result(),new MemoryController(),check);publishServices();
            Ref serviceRegistry=evidence("linux-native-service-registry-binding","ACTUAL_NATIVE_RUNTIME_SERVICE_REGISTRY_BINDING","adopted_asset_sha256",Archive.sha256(R8Product.current().asset(R8ServiceRegistry.ASSET)),"actual_source_catalog_ref",sources.catalog().wire(),"actual_service_publication_ref",servicePublication.wire());
            var first=sources.modules().get(0).inputs();Sources runtimeSources=new Sources(sources,first.get("runtime_profile_ref"),serviceRegistry,first.get("guard_ref"));
            runtime=R8NativeRuntimeTablesBootstrap.initialize(binding,target.local().ledger().result(),memory,runtimeSources,new RuntimeController(),check);
            List<R8LinuxEntryIssuance.Issued> issued=entryIssuance==null?List.of():entryIssuance.observe(target,memory,runtime.publication().roots().get(worker),check);
            return new Material(memory,runtime,receiptPrepared,mapped,retention,stackGrant,stackObservation,arenaPublication,servicePublication,null,null,installedServices.installations(),publicCopies==null?null:new R8LinuxPublicCopyGrants.Prepared(publicCopies,target,memory,stackGrant,stackObservation,actorIdentity,ownerScope,lifetime,guard,eventBacking),serviceTokens,issued);
        }catch(RuntimeException|R8ExecutionGuard.GuardFailure failure){physical.hold();retention.holdUnknown();throw failure;}
    }
    synchronized Material finishCustody(R8LinuxStartupCoordinator.Target target,Material material,R8SymbolJson.Checkpoint checkpoint){
        check=checkpoint;require(actual==target&&material.memory()==memory&&material.runtime()==runtime&&material.targetGrant()==null&&material.ledgerCustody()==null,"Actual Linux runtime custody already published or foreign");
        var accounting=heap.initialAccounting();Ref custody=heap.publishLinuxCustody(accounting,target.gate().proof(),target.local().mapping().allocation(),target.reservation(),target.rootAccounting());
        var mapped=material.receiptMappings();Map<String,Object> reservation=supervisor.readNativeAdmissionContent(retention.reservation());
        Ref endpoint=evidence("linux-native-receipt-retention-endpoint","ACTUAL_NATIVE_PRIVATE_CALL_RETENTION_ENDPOINT","bootstrap_reservation_ref",receiptPrepared.reservation().wire(),"retention_reservation_ref",retention.reservation().wire(),"retention_mapping_observation_ref",mapped.get(R8NativeReceiptBootstrap.Role.RETENTION).observed().wire(),"retention_authority",s(receiptPrepared.retentionAuthority()),"retention_charge",s(receiptPrepared.retention().allocation().charge()),"native_process_birth_ref",target.root().birth().observation().wire(),"actual_memory_publication_ref",memory.publication().observed().wire(),"process_scope",s(processScope),"actual_reserved_evidence_slots",reservation.get("actual_reserved_evidence_slots"),"actual_ledger_custody_ref",custody.wire());
        Ref admission=retention.admit(receiptPrepared,mapped.get(R8NativeReceiptBootstrap.Role.RETENTION),target.root(),memory,endpoint);
        var grant=R8NativeReceiptBootstrap.bindTarget(receiptPrepared,heap,supervisor,accounting,target.local().ledger().result(),memory,runtime,worker,mapped.get(R8NativeReceiptBootstrap.Role.DIRECTORY),mapped.get(R8NativeReceiptBootstrap.Role.RECORDS),mapped.get(R8NativeReceiptBootstrap.Role.RETENTION),custody,admission,check);
        retention.attach(grant);return new Material(memory,runtime,receiptPrepared,mapped,retention,stackGrant,stackObservation,arenaPublication,servicePublication,grant,custody,material.serviceInstallations(),material.publicCopyGrants(),material.serviceTokens(),material.entryIssues());
    }
    private Map<R8NativeReceiptBootstrap.Role,R8NativeReceiptBootstrap.Mapped> mapReceipts(){
        Map<R8NativeReceiptBootstrap.Role,R8NativeReceiptBootstrap.Mapped> result=new EnumMap<>(R8NativeReceiptBootstrap.Role.class);
        for(var backing:receiptPrepared.backings()){
            Region region=receipts.get(backing.role());var target=physical.freshTarget(region);
            supervisor.verifyControllerNativeProof(target.observed());Map<String,Object> observed=supervisor.readNativeAdmissionContent(target.observed());
            require("ACTUAL_NATIVE_BOOTSTRAP_LINUX_FRESH_TARGET_VIEW".equals(observed.get("kind"))&&Boolean.TRUE.equals(observed.get("actual_complete_target_zero_readback"))&&target.gate().equals(actual.gate().proof()),"Actual virgin Linux receipt target view unavailable");
            Ref receipt=evidence("linux-native-private-call-target-mapping","ACTUAL_NATIVE_PRIVATE_CALL_TARGET_MAPPING","bootstrap_reservation_ref",receiptPrepared.reservation().wire(),"backing",backing.wire(),"mapping_admission_ref",target.admission().wire(),"native_process_birth_ref",actual.root().birth().observation().wire(),"native_process_prior_admission_ref",actual.root().priorAdmission().wire(),"native_process_id",s(actual.root().birth().identity().pid()),"native_process_generation",actual.root().birth().identity().generation(),"actual_target_mapping_identity",backing.allocation().mappingIdentity(),"actual_target_mapped_bytes",s(backing.allocation().mappedBytes()),"actual_protected_access",true,"actual_target_base",region.address().toString(),"actual_fresh_target_view_ref",target.observed().wire());
            result.put(backing.role(),R8NativeReceiptBootstrap.mapped(receiptPrepared,heap,supervisor,backing.role(),actual.root(),target.admission(),receipt));
        }return Map.copyOf(result);
    }
    private Ref publishWholeBacking(Region region,byte[] bytes,String purpose)throws R8ExecutionGuard.GuardFailure{
        Ref reservation=evidence(purpose+"-reservation","ACTUAL_LINUX_RUNTIME_INITIALIZATION_RESERVATION","actual_root_gate_ref",actual.gate().proof().evidence().wire(),"preallocation_ref",preallocation.wire(),"actual_region",view(region));
        Claim claim=physical.claim(reservation,List.of(region),check);physical.write(claim,region,0,bytes);physical.fence(claim);
        require(Arrays.equals(bytes,physical.read(region,0,bytes.length)),"Actual immutable registry byte readback differs");return physical.publish(claim,check).publication();
    }
    private void publishArena(Map<R8NativeReceiptBootstrap.Role,R8NativeReceiptBootstrap.Mapped> mapped)throws R8ExecutionGuard.GuardFailure{
        var run=binding.runtime();byte[] directoryImage=words(magic("AICARN1\0"),1,112,run.runtimeInstance(),run.ledgerId(),run.generation(),run.authorityId(),arenaTable.address().longValueExact(),2,2,arenaTable.bytes(),arenaGeneration,arenaTable.charge(),arenaDirectory.charge());
        // Registry data and startup cell/index/bitmap slices share a separately
        // charged, live protected mapping. It has no allocator free intervals;
        // retiring one slice must never release or recycle the whole backing.
        Region registryBacking=registry.backing();require(registryArenaId>arenaId&&registryBacking!=null&&registryBacking.charge()!=arena.charge(),"Actual static metadata arena backing differs");
        byte[] row=words(arenaId,arena.allocation().generation(),code("ENUM_ALLOCATION_KIND","HEAP"),code("ENUM_ALLOC_STATE","LIVE"),arena.address().longValueExact(),arena.bytes(),arena.charge(),arenaAuthority,3,0,
                registryArenaId,registryBacking.allocation().generation(),code("ENUM_ALLOCATION_KIND","STATIC"),code("ENUM_ALLOC_STATE","LIVE"),registryBacking.address().longValueExact(),registryBacking.bytes(),registryBacking.charge(),registryArenaAuthority,3,0);
        byte[] grant=R8NativeReceiptBootstrap.nativeGrant(receiptPrepared,mapped,retention.reservedSlotCount());
        byte[] rootImage=R8NativeOperationGuardRoot.image(run,arenaDirectory.address(),arenaDirectory.charge(),guard.charge(),eventBacking.address(),eventBacking.charge(),eventLayout,grant);
        byte[] eventImage=R8NativeOperationGuardRoot.atomicDirectoryImage(run,eventBacking.address(),eventBacking.charge(),eventLayout);
        List<Region> regions=List.of(arenaDirectory,arenaTable,arena,guard,eventBacking);Ref reservation=evidence("linux-native-arena-initialization","ACTUAL_LINUX_NATIVE_ARENA_RESERVATION","preallocation_ref",preallocation.wire(),"actual_root_gate_ref",actual.gate().proof().evidence().wire(),"regions",regions.stream().map(this::view).toList());
        Claim claim=physical.claim(reservation,regions,check);physical.write(claim,arenaTable,0,row);physical.write(claim,eventBacking,0,eventImage);physical.write(claim,arenaDirectory,8,Arrays.copyOfRange(directoryImage,8,directoryImage.length));physical.write(claim,guard,8,Arrays.copyOfRange(rootImage,8,rootImage.length));physical.fence(claim);
        physical.write(claim,arenaDirectory,0,Arrays.copyOf(directoryImage,8));physical.write(claim,guard,0,Arrays.copyOf(rootImage,8));physical.fence(claim);
        for(var v:Map.of(arenaDirectory,directoryImage,arenaTable,row,guard,rootImage,eventBacking,eventImage).entrySet())require(Arrays.equals(v.getValue(),physical.read(v.getKey(),0,v.getValue().length)),"Actual arena or operation guard bytes differ");
        var published=physical.publish(claim,check);
        Ref layout=evidence("linux-native-operation-guard-layout","NATIVE_OPERATION_GUARD_ROOT_LAYOUT","version","4","bytes",s(R8NativeOperationGuardRoot.BYTES),"private_receipt_grant_offset",s(R8NativeOperationGuardRoot.RECEIPT_OFFSET),"arena_binding_sha256",Archive.sha256(R8Product.current().asset("DP12_NativeArenaBindingSupplement.json")),"atomic_observation_sha256",Archive.sha256(R8Product.current().asset(R8NativeAtomicWitness.ASSET)));
        arenaPublication=evidence("linux-native-arena-publication","ACTUAL_NATIVE_ARENA_DIRECTORY_PUBLICATION","actual_root_gate_ref",actual.gate().proof().evidence().wire(),"actual_gated_initialization_publication_ref",published.publication().wire(),"regions",regions.stream().map(this::view).toList(),"arena_id",s(arenaId),"region_authority_id",s(arenaAuthority),"free_interval_id",s(arenaFree),"static_metadata_arena_id",s(registryArenaId),"static_metadata_authority_id",s(registryArenaAuthority),"static_metadata_backing",view(registryBacking),"static_metadata_free_intervals",0,"guard_layout_ref",layout.wire(),"guard_sha256",Archive.sha256(rootImage),"receipt_preparation_ref",receiptPrepared.reservation().wire());
        guardEndpoint=new Endpoint(EndpointKind.GUARD,guard,layout,arenaPublication,Archive.sha256(rootImage),List.of());
    }
    private void publishServices()throws R8ExecutionGuard.GuardFailure{
        installedServices=services.publish(actual,memory,preallocation,check);serviceEndpoint=installedServices.endpoint();servicePublication=installedServices.publication();
    }
    private static long magic(String text){return ByteBuffer.wrap(text.getBytes(StandardCharsets.US_ASCII)).order(ByteOrder.LITTLE_ENDIAN).getLong();}
    private static byte[] words(long... values){ByteBuffer result=ByteBuffer.allocate(values.length*8).order(ByteOrder.LITTLE_ENDIAN);for(long v:values)result.putLong(v);return result.array();}

    private abstract class ActualController implements R8NativeSidecars.Authority {
        void live(){check.check();supervisor.nativeActorAuthority().verifyNativeGate(binding.plan().operationId(),actual.gate().proof());}
        List<Region> ledgerRegions(){var l=actual.local().ledger().result().admission();List<Region> result=new ArrayList<>(List.of(l.ledger()));for(var t:List.of(l.counters(),l.depths(),l.denials())){result.add(t.descriptor());if(t.backing()!=null)result.add(t.backing());}return result;}
        List<Region> allRegions(){List<Region> result=new ArrayList<>(physical.regions());result.addAll(ledgerRegions());return result;}
        @Override public void protectedExtent(BigInteger address,BigInteger extent,int alignment,BigInteger charge){live();require(address.signum()>0&&extent.signum()>0&&alignment>0&&address.mod(n(alignment)).signum()==0,"Actual protected extent malformed");var region=allRegions().stream().filter(r->r.charge()==charge.longValueExact()&&address.compareTo(r.address())>=0&&address.add(extent).compareTo(r.address().add(n(r.bytes())))<=0).findFirst().orElseThrow(()->blocked("Address/charge outside actual held mapped backing"));verifyRegion(region);}
        private void verifyRegion(Region r){if(physical.regions().stream().anyMatch(x->x.allocation().equals(r.allocation())))supervisor.verifyControllerNativeProof(physical.freshView(r));else supervisor.verifyControllerNativeProof(actual.ledger().observed());heap.reservationFor(r.allocation());}
        @Override public void pointer(RecordImage image,Field field,BigInteger address){live();require(allRegions().stream().anyMatch(r->address.compareTo(r.address())>=0&&address.compareTo(r.address().add(n(r.bytes())))<0)||registry.staticPointer(image,field,address),"Actual protected pointer outside mapped allocation");}
        @Override public void identity(RecordImage row,Field field,BigInteger id){live();long value=id.longValueExact();var accounting=heap.initialAccounting();boolean known=registry.identities().contains(value)||accounting.allocations().stream().anyMatch(a->a.allocation()==value||a.charge()==value||a.generation()==value)||List.of(binding.runtime().runtimeInstance(),binding.runtime().ledgerId(),binding.runtime().generation(),binding.runtime().authorityId(),worker.id(),worker.generation()).contains(value)||row.geometry().id().equals("TypeLayoutRecord")&&field.name().equals("type_index")&&initialRows.get("TypeLayoutRecord").contains(row);require(known,"Actual protected row identity unavailable: "+row.geometry().id()+"/"+field.name());}
        @Override public void reference(RecordImage row,Field field,String domain,BigInteger id){live();require(initialRows.getOrDefault(domain,List.of()).stream().anyMatch(r->r.word(r.geometry().fields().get(0).name()).equals(id)),"Actual protected row reference unavailable: "+domain);}
        @Override public void processIdentity(BigInteger instance,BigInteger generation,BigInteger scope){live();require(instance.equals(n(binding.runtime().runtimeInstance()))&&generation.equals(n(domainGeneration))&&scope.equals(n(processScope)),"Actual protected process identity differs");}
        @Override public void commonLedger(BigInteger instance,BigInteger ledger,BigInteger generation,BigInteger authority){live();var run=binding.runtime();require(instance.equals(n(run.runtimeInstance()))&&ledger.equals(n(run.ledgerId()))&&generation.equals(n(run.generation()))&&authority.equals(n(run.authorityId())),"Actual common ledger identity differs");}
        @Override public ObservedRecord ledgerDescriptor(RecordImage ledger,BigInteger address,String pointerField){
            live();var a=actual.local().ledger().result().admission();Region r=switch(pointerField){case "budget_counter_table"->a.counters().descriptor();case "frame_depth_table"->a.depths().descriptor();case "denial_cell_table"->a.denials().descriptor();default->throw blocked("Actual ledger descriptor source unavailable");};require(r.address().equals(address),"Actual ledger descriptor pointer differs");
            try{return new ObservedRecord(actual.gate().read(address.longValueExact(),Math.toIntExact(r.bytes())),n(r.charge()));}catch(java.io.IOException failure){throw blocked("Actual ledger descriptor readback unavailable");}
        }
        Ref reservation(String role,List<Region> regions){live();return R8LinuxInstalledRuntimeTables.this.evidence(role,"ACTUAL_LINUX_PROTECTED_RUNTIME_INITIALIZATION_RESERVATION","preallocation_ref",preallocation.wire(),"actual_root_gate_ref",actual.gate().proof().evidence().wire(),"actual_regions",regions.stream().map(R8LinuxInstalledRuntimeTables.this::view).toList());}
        void verifyClaim(Claim source,Ref reservation){live();require(source.state()==ClaimState.STARTED&&source.reservation().equals(reservation),"Actual Linux runtime START claim differs");supervisor.verifyControllerNativeProof(source.evidence());}
        void hold(){physical.hold();retention.holdUnknown();}
    }
    private final class MemoryController extends ActualController implements R8NativeMemoryBootstrap.Controller{
        R8NativeMemoryBootstrap.Admission admitted;Claim claim;R8NativeMemoryBootstrap.Publication publication;
        List<Region> regions(){List<Region> result=new ArrayList<>(List.of(directory));result.addAll(tables.values());return result;}
        @Override public R8NativeMemoryBootstrap.Admission prepare(Binding b,R8NativeLedgerBootstrap.Result ledger,List<Geometry> exact){
            live();require(binding.equals(b)&&ledger==actual.local().ledger().result()&&admitted==null&&exact.size()==19,"Actual memory startup lineage differs");
            List<R8NativeMemoryBootstrap.Table> selected=exact.stream().map(g->new R8NativeMemoryBootstrap.Table(g,generations.get(g.id()),capacities.get(g.id()),tables.get(g.id()),initialRows.get(g.id()))).toList();
            Ref reservation=reservation("linux-memory-initialization-reservation",regions());var accounting=heap.initialAccounting();Ref actualAdmission=R8LinuxInstalledRuntimeTables.this.evidence("linux-native-memory-admission","ACTUAL_LINUX_RUNTIME_MEMORY_ADMISSION","preallocation_ref",preallocation.wire(),"actual_root_gate_ref",actual.gate().proof().evidence().wire(),"actual_static_global_registration_refs",staticRegistration.stream().map(Ref::wire).toList(),"actual_immutable_constant_registration_ref",immutableConstantRegistration==null?null:immutableConstantRegistration.wire());
            admitted=new R8NativeMemoryBootstrap.Admission(reservation,actualAdmission,accounting.actual(),processScope,domainGeneration,directory,selected,accounting.used());return admitted;
        }
        @Override public void verifyAdmission(Binding b,R8NativeLedgerBootstrap.Result ledger,R8NativeMemoryBootstrap.Admission a){live();require(binding.equals(b)&&ledger==actual.local().ledger().result()&&a==admitted,"Actual Linux memory admission changed");supervisor.verifyControllerNativeProof(a.actualAdmission());supervisor.verifyControllerNativeProof(a.actualHeapAccounting());}
        @Override public Claim claim(Binding b,R8NativeMemoryBootstrap.Admission a)throws R8ExecutionGuard.GuardFailure{require(b.equals(binding)&&a==admitted&&claim==null,"Actual Linux memory claim repeated");claim=physical.claim(a.reservation(),regions(),check);return claim;}
        @Override public void verifyClaim(Binding b,R8NativeMemoryBootstrap.Admission a,Claim c){require(b.equals(binding)&&a==admitted&&claim==c,"Actual Linux memory claim differs");verifyClaim(c,a.reservation());}
        @Override public byte[] read(R8NativeMemoryBootstrap.Admission a,Region r,long offset,int bytes)throws R8ExecutionGuard.GuardFailure{require(a==admitted&&regions().contains(r),"Actual Linux memory read scope differs");return physical.read(r,offset,bytes);}
        @Override public void write(R8NativeMemoryBootstrap.Admission a,Claim c,Region r,long offset,byte[] bytes)throws R8ExecutionGuard.GuardFailure{require(a==admitted&&c==claim&&regions().contains(r),"Actual Linux memory write scope differs");physical.write(c,r,offset,bytes);}
        @Override public void fence(R8NativeMemoryBootstrap.Admission a,Claim c){require(a==admitted&&c==claim,"Actual Linux memory fence scope differs");physical.fence(c);}
        @Override public R8NativeMemoryBootstrap.Publication publish(Binding b,R8NativeMemoryBootstrap.Admission a,Claim c)throws R8ExecutionGuard.GuardFailure{verifyClaim(b,a,c);var observed=physical.publish(c,check);publication=new R8NativeMemoryBootstrap.Publication(a.reservation(),c.evidence(),observed.publication(),directory.address(),directory.charge(),processScope,domainGeneration);return publication;}
        @Override public void verifyPublication(Binding b,R8NativeMemoryBootstrap.Admission a,Claim c,R8NativeMemoryBootstrap.Publication p){verifyClaim(b,a,c);require(p==publication,"Actual Linux memory publication differs");supervisor.verifyControllerNativeProof(p.observed());}
        @Override public void cancelUnstarted(Binding b,R8NativeMemoryBootstrap.Admission a,Claim c){hold();}
        @Override public void holdUnknown(Binding b,R8NativeMemoryBootstrap.Admission a,Claim c){hold();}
    }
    private final class RuntimeController extends ActualController implements R8NativeRuntimeTablesBootstrap.Controller {
        R8NativeRuntimeTablesBootstrap.Admission admitted;Claim claim;R8NativeRuntimeTablesBootstrap.Publication publication;
        List<Region> regions(){return List.of(workers,actors,workerContext,context,occurrences,outcomeDirectory,outcomeRows);}
        @Override public R8NativeRuntimeTablesBootstrap.Admission prepare(Binding b,R8NativeLedgerBootstrap.Result ledger,R8NativeMemoryBootstrap.Result prior,Sources source){
            live();require(binding.equals(b)&&ledger==actual.local().ledger().result()&&prior==memory&&source.retained().equals(sources)&&admitted==null,"Actual Linux worker runtime scope differs");var accounting=heap.initialAccounting();
            Ref scope=R8LinuxInstalledRuntimeTables.this.evidence("linux-runtime-worker-admission","ACTUAL_LINUX_RUNTIME_WORKER_ADMISSION","actual_root_birth_ref",actual.root().birth().observation().wire(),"actual_root_gate_ref",actual.gate().proof().evidence().wire(),"actual_worker_seed_ref",workerSeedProof.wire(),"actual_initial_stack_ref",actual.initialStack().evidence().wire(),"worker_id",s(worker.id()),"worker_generation",s(worker.generation()),"owner_scope",s(ownerScope),"actor_id",s(actorIdentity),"actor_generation",s(actorGeneration));
            Ref contextBacking=R8LinuxInstalledRuntimeTables.this.evidence("linux-runtime-context-registration","ACTUAL_LINUX_RUNTIME_CONTEXT_REGISTRATION","actual_memory_publication_ref",memory.publication().observed().wire(),"actual_context",view(context),"owner_scope",s(ownerScope),"scope_identity",s(scopeIdentity),"lifetime",s(lifetime),"receipt_id",s(contextReceipt));
            Ref drain=R8LinuxInstalledRuntimeTables.this.evidence("linux-runtime-outcome-drain-admission","ACTUAL_LINUX_RUNTIME_OUTCOME_DRAIN_ADMISSION","actual_root_gate_ref",actual.gate().proof().evidence().wire(),"directory",view(outcomeDirectory),"rows",view(outcomeRows),"drain_authority",s(drainAuthority));
            ContextBacking cb=new ContextBacking(context,"THREAD",ownerScope,scopeIdentity,lifetime,regionContract,contextReceipt,contextBacking);
            WorkerSeed seed=new WorkerSeed(worker,0,workerContext,cb,ownerScope,lifetime,actual.root().birth().identity().pid(),admissionIdentity,lifetimeIdentity,0,actorIdentity,actorGeneration,actual.root(),actual.initialStack().evidence(),scope);
            ActorSeed actor=new ActorSeed(0,actorIdentity,actorGeneration,worker,ownerScope,lifecycleIdentity,scope,occurrences,slots);
            OutcomeRing ring=new OutcomeRing(RingMode.NEW_SHARED_RUN,outcomeDirectory,outcomeRows,outcomeCapacity,drainAuthority,drain,null);
            Ref reserve=reservation("linux-runtime-table-initialization-reservation",regions());
            admitted=new R8NativeRuntimeTablesBootstrap.Admission(reserve,preallocation,accounting.actual(),actual.rootAccounting().actualTargetView(),accounting.nextIdentity(),accounting.used(),workers,workerCapacity,actors,actorCapacity,List.of(seed),List.of(actor),ring,serviceEndpoint,guardEndpoint);return admitted;
        }
        @Override public void verifyAdmission(Binding b,R8NativeLedgerBootstrap.Result ledger,R8NativeMemoryBootstrap.Result m,Sources s,R8NativeRuntimeTablesBootstrap.Admission a){live();require(binding.equals(b)&&ledger==actual.local().ledger().result()&&m==memory&&s.retained().equals(sources)&&a==admitted,"Actual Linux runtime admission changed");supervisor.verifyControllerNativeProof(a.reserveReceipt());}
        @Override public byte[] evidence(Ref ref){return supervisor.readNativeAdmissionBytes(ref);}
        @Override public void verifyWorker(Binding b,WorkerSeed seed,R8NativeLedgerBootstrap.Frame frame){live();require(binding.equals(b)&&seed.physicalProcess().equals(actual.root())&&seed.worker().equals(worker)&&frame.worker().equals(worker)&&seed.nativeThreadObservation().equals(actual.initialStack().evidence()),"Actual Linux runtime worker identity differs");supervisor.nativeActorAuthority().verifyInitialNativeRoot(b.plan().operationId(),actual.root());}
        @Override public void verifyActor(Binding b,ActorSeed seed){live();require(binding.equals(b)&&seed.owner().equals(worker)&&seed.actor()==actorIdentity&&seed.generation()==actorGeneration&&seed.scope()==ownerScope&&seed.slots().equals(slots),"Actual Linux root actor identity differs");}
        @Override public void verifyEndpoint(Binding b,Sources source,Endpoint endpoint){live();require(binding.equals(b)&&source.retained().equals(sources)&&(endpoint==serviceEndpoint||endpoint==guardEndpoint),"Actual Linux runtime endpoint changed");supervisor.verifyControllerNativeProof(endpoint.nativePublication());}
        @Override public void verifyExistingOutcome(Binding b,OutcomeRing ring){throw blocked("Actual new Linux lease has no attached preexisting outcome history");}
        @Override public Claim claim(Binding b,R8NativeRuntimeTablesBootstrap.Admission a)throws R8ExecutionGuard.GuardFailure{require(b.equals(binding)&&a==admitted&&claim==null,"Actual Linux runtime claim repeated");claim=physical.claim(a.reserveReceipt(),regions(),check);return claim;}
        @Override public void verifyClaim(Binding b,R8NativeRuntimeTablesBootstrap.Admission a,Claim c){require(b.equals(binding)&&a==admitted&&claim==c,"Actual Linux runtime claim differs");verifyClaim(c,a.reserveReceipt());}
        @Override public byte[] read(R8NativeRuntimeTablesBootstrap.Admission a,Region r,long offset,int bytes)throws R8ExecutionGuard.GuardFailure{require(a==admitted&&(regions().contains(r)||r.equals(serviceEndpoint.backing())||r.equals(guardEndpoint.backing())),"Actual Linux runtime read scope differs");return physical.read(r,offset,bytes);}
        @Override public void write(R8NativeRuntimeTablesBootstrap.Admission a,Claim c,Region r,long offset,byte[] bytes)throws R8ExecutionGuard.GuardFailure{require(a==admitted&&c==claim&&regions().contains(r),"Actual Linux runtime write scope differs");physical.write(c,r,offset,bytes);}
        @Override public void fence(R8NativeRuntimeTablesBootstrap.Admission a,Claim c){require(a==admitted&&c==claim,"Actual Linux runtime fence scope differs");physical.fence(c);}
        @Override public R8NativeRuntimeTablesBootstrap.Publication publish(Binding b,R8NativeLedgerBootstrap.Result ledger,R8NativeMemoryBootstrap.Result m,Sources s,R8NativeRuntimeTablesBootstrap.Admission a,Claim c)throws R8ExecutionGuard.GuardFailure{
            verifyClaim(b,a,c);var observed=physical.publish(c,check);var seed=a.activeWorkers().get(0);
            Ref root=R8LinuxInstalledRuntimeTables.this.evidence("linux-native-runtime-worker-root","ACTUAL_LINUX_NATIVE_RUNTIME_WORKER_ROOT","actual_table_publication_ref",observed.publication().wire(),"actual_memory_publication_ref",memory.publication().observed().wire(),"actual_root_gate_ref",actual.gate().proof().evidence().wire(),"actual_worker_admission_ref",seed.workerAdmission().wire(),"worker",R8LinuxInstalledRuntimeTables.s(worker.id()),"worker_generation",R8LinuxInstalledRuntimeTables.s(worker.generation()),"root_observation",R8LinuxInstalledRuntimeTables.s(rootObservation),"context",context.address().toString(),"actor_root",workerContext.address().toString(),"service_root",serviceEndpoint.backing().address().toString(),"outcome_root",outcomeDirectory.address().toString(),"guard_root",guard.address().toString(),"actual_context_registered",true);
            WorkerRoot result=new WorkerRoot(worker,actorIdentity,actorGeneration,context.address(),workerContext.address(),serviceEndpoint.backing().address(),outcomeDirectory.address(),guard.address(),directory.address(),ledger.publication().ledgerAddress(),seed.context(),rootObservation,root);
            publication=new R8NativeRuntimeTablesBootstrap.Publication(a.reserveReceipt(),c.evidence(),observed.publication(),s.runtimeProfile(),s.semanticSiteCatalog(),outcomeDirectory.allocation().mappingIdentity(),outcomeRows.allocation().mappingIdentity(),Map.of(worker,result));return publication;
        }
        @Override public void verifyPublication(Binding b,R8NativeRuntimeTablesBootstrap.Admission a,Claim c,R8NativeRuntimeTablesBootstrap.Publication p){verifyClaim(b,a,c);require(p==publication,"Actual Linux runtime publication differs");supervisor.verifyControllerNativeProof(p.observed());supervisor.verifyControllerNativeProof(p.roots().get(worker).actualObservation());}
        @Override public void cancelUnstarted(Binding b,R8NativeRuntimeTablesBootstrap.Admission a,Claim c){hold();}
        @Override public void holdUnknown(Binding b,R8NativeRuntimeTablesBootstrap.Admission a,Claim c){hold();}
    }
}
