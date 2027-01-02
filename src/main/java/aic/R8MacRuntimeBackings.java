package aic;

import aic.R8GuardChannel.Ref;
import aic.R8ManagedMeter.CounterKey;
import aic.R8ManagedMeter.Metric;
import aic.R8NativeLedgerBootstrap.Allocation;
import aic.R8NativeLedgerBootstrap.Claim;
import aic.R8NativeLedgerBootstrap.Region;
import java.math.BigInteger;
import java.nio.file.Path;
import java.util.*;

/** The installed Darwin runtime's charged physical backings, held under the same
 * stopped image as common-ledger root accounting. Each target readback comes
 * from mach_vm_read_overwrite, never from assumed inherited process memory. */
final class R8MacRuntimeBackings {
    private record Slot(R8MacProtectedMapping mapping,Region region,Ref role){}
    record Published(Claim claim,Ref publication,Map<Allocation,R8MacProtectedMapping.TargetView> actualViews){Published{actualViews=Map.copyOf(actualViews);}}
    private final R8NativeBootstrapHeap heap;
    private final R8GuardSupervisor supervisor;
    private final R8HostProviders.Bound host;
    private final Path privateRoot;
    private final Ref exclusiveRoot,approvedPins;
    private final R8NativeMappedLedgerFactory.Darwin inputs;
    private final int pageBytes;
    private final Map<Allocation,Slot> slots=new LinkedHashMap<>();
    private final Map<Allocation,R8MacProtectedMapping.TargetView> fresh=new LinkedHashMap<>();
    private final Map<Claim,List<Allocation>> active=new LinkedHashMap<>();
    private final Set<Allocation> completed=new HashSet<>();
    private R8MacGuard.NativeRootGate gate;
    private R8ActorLedger.ActorRecord root;
    private Ref custody,meterBinding,meterPrior;
    private boolean mapAttempted,unknown;

    R8MacRuntimeBackings(R8NativeBootstrapHeap heap,R8GuardSupervisor supervisor,R8HostProviders.Bound host,Path privateRoot,
                         Ref exclusiveRoot,Ref approvedPins,R8NativeMappedLedgerFactory.Darwin inputs,int pageBytes){
        this.heap=Objects.requireNonNull(heap);this.supervisor=Objects.requireNonNull(supervisor);this.host=Objects.requireNonNull(host);
        this.privateRoot=Objects.requireNonNull(privateRoot);this.exclusiveRoot=Objects.requireNonNull(exclusiveRoot);this.approvedPins=Objects.requireNonNull(approvedPins);this.inputs=Objects.requireNonNull(inputs);
        require(heap.binding().grant()==host.grant&&host.grant.host()==R8Product.Host.MACOS&&pageBytes>=4096&&(pageBytes&(pageBytes-1))==0,"Actual Darwin runtime backing host or page differs");this.pageBytes=pageBytes;
    }
    long roundedCharge(long bytes){require(bytes>0,"Actual Darwin mapping extent unavailable");return Math.multiplyExact(Math.floorDiv(Math.addExact(bytes,pageBytes-1L),pageBytes),pageBytes);}
    synchronized Region allocate(String role,long bytes,int alignment,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{return allocate(role,bytes,alignment,roundedCharge(Math.addExact(bytes,alignment-1L)),check);}
    synchronized Region allocateReceipt(R8NativeReceiptBootstrap.Role role,long bytes,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{return allocateReceipt(role,bytes,roundedCharge(Math.addExact(bytes,7)),check);}
    synchronized Region allocate(String role,long bytes,int alignment,long maximumCharge,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        return allocate(role,bytes,alignment,maximumCharge,true,check);
    }
    synchronized Region allocateReceipt(R8NativeReceiptBootstrap.Role role,long bytes,long maximumCharge,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        return allocate("PRIVATE_CALL_"+role.name(),bytes,8,maximumCharge,false,check);
    }
    private Region allocate(String role,long bytes,int alignment,long maximumCharge,boolean assign,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        require(!unknown&&!mapAttempted&&role!=null&&!role.isBlank()&&!role.equals("COMMON_LEDGER")&&bytes>0&&alignment>0&&(alignment&(alignment-1))==0,"Actual Darwin runtime allocation selection differs");
        long extent=Math.addExact(bytes,alignment-1L);require(maximumCharge>=extent&&maximumCharge<=heap.binding().grant().profile().cap("native_heap"),"Actual Darwin runtime allocation charge ceiling differs");
        Ref admission=R8NativeMappingAuthorities.retainHostAdmission(heap,supervisor,host,privateRoot,exclusiveRoot,approvedPins);
        var request=new R8MacProtectedMapping.Request(heap.binding(),R8Policy.Action.valueOf(heap.binding().plan().operation().name()),privateRoot,host.prepared.install.facts(),inputs.sdkRoot(),inputs.sdkVersion(),inputs.sdkHeaders(),inputs.actualSdkAbi(),inputs.modules(),admission,extent,maximumCharge);
        R8MacProtectedMapping actual=R8MacProtectedMapping.create(request,R8NativeMappingAuthorities.mac(heap,supervisor,host),check);Allocation allocation=actual.localAllocation();
        try{long offset=(-allocation.base().longValueExact())&(alignment-1L);Region region=actual.localRegion(offset,bytes);Ref proof=null;
            if(assign){proof=supervisor.retainMetadata("darwin-native-runtime-backing-role",Json.obj("kind","ACTUAL_NATIVE_BOOTSTRAP_ROLE_ASSIGNMENT","identity",heap.binding().plan().identity(),"lease_id",heap.lease().leaseId(),"allocation_ref",allocation.receipt().wire(),"role",role,"region_address",region.address().toString(),"region_bytes",Long.toString(bytes),"region_alignment",Integer.toString(alignment),"actual_precharged_bytes",Long.toString(allocation.chargedBytes())));heap.assignBootstrapRole(heap.reservationFor(allocation),proof);}
            require(slots.putIfAbsent(allocation,new Slot(actual,region,proof))==null,"Actual Darwin runtime allocation repeated");return region;
        }catch(RuntimeException failure){holdFailure(failure,actual);throw failure;}
    }
    synchronized void mapTargets(R8MacGuard.NativeRootGate actual,R8ActorLedger.ActorRecord actor,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        require(!unknown&&!mapAttempted&&!slots.isEmpty()&&actual.proof().root().equals(actor),"Actual Darwin target runtime mapping unavailable");mapAttempted=true;gate=actual;root=actor;
        try{for(var row:slots.entrySet()){check.check();Slot slot=row.getValue();Ref role=role(slot.region());var target=slot.mapping().mapFreshTarget(gate,root,role,check);fresh.put(row.getKey(),target);
            Map<String,Object> assignment=supervisor.readNativeAdmissionContent(role);gate.registerTerminalBacking(root,slot.mapping(),slot.region(),Json.text(assignment.get("role")),target);}}
        catch(RuntimeException|R8ExecutionGuard.GuardFailure failure){holdFailure(failure,null);throw failure;}
    }
    synchronized Claim claim(Ref reservation,List<Region> regions,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        require(!unknown&&gate!=null&&fresh.size()==slots.size()&&!regions.isEmpty()&&custody==null,"Actual Darwin runtime initialization unavailable");
        List<Allocation> selected=regions.stream().map(this::slot).map(s->s.region().allocation()).distinct().toList();require(selected.stream().noneMatch(a->completed.contains(a)||active.values().stream().anyMatch(population->population.contains(a))),"Actual Darwin runtime initialization backing already claimed");
        try{return gate.withGatedRoot(root,(task,proof)->{for(Allocation a:selected){Slot s=slots.get(a);String before=s.mapping().gatedVirginHash(gate,root,check);require(before.equals(fresh.get(a).actual().localAndTargetSha256()),"Actual Darwin virgin runtime bytes changed before claim");}Claim claim=heap.beginGatedInitialization(reservation,selected,proof);for(Allocation a:selected)slots.get(a).mapping().begin(claim,check);active.put(claim,selected);return claim;});}
        catch(RuntimeException|R8ExecutionGuard.GuardFailure failure){holdFailure(failure,null);throw failure;}
    }
    synchronized byte[] read(Region region,long offset,int bytes,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        Slot s=slot(region);require(!unknown&&gate!=null&&fresh.containsKey(region.allocation()),"Actual Darwin runtime target read unavailable");return s.mapping().targetRead(region,offset,bytes,gate,root,check);
    }
    synchronized void fence(Claim claim)throws R8ExecutionGuard.GuardFailure{
        require(!unknown&&active.containsKey(claim),"Actual Darwin initialization fence outside admitted claim");gate.withGatedRoot(root,(task,proof)->{for(Allocation allocation:active.get(claim))slots.get(allocation).mapping().fence(claim);return null;});
    }
    synchronized R8MacProtectedMapping.TargetView freshTarget(Region region){slot(region);var target=fresh.get(region.allocation());require(!unknown&&target!=null,"Actual Darwin target backing unavailable");supervisor.verifyControllerNativeProof(target.observed());return target;}
    synchronized Ref freshView(Region region){return freshTarget(region).observed();}
    synchronized Ref sealInputBank(Region region,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        Slot slot=slot(region);require(completed.contains(region.allocation())&&"STARTUP_INPUT_BANK".equals(supervisor.readNativeAdmissionContent(role(region)).get("role")),"Actual Darwin only initialized startup input bank may be sealed");
        var actual=slot.mapping().sealTargetReadOnly(gate,root,check);return supervisor.retainMetadata("darwin-native-startup-read-only-view",Json.obj("kind","ACTUAL_DARWIN_NATIVE_STARTUP_READ_ONLY_VIEW","identity",heap.binding().plan().identity(),"lease_id",heap.lease().leaseId(),"actual_root_gate_ref",gate.proof().evidence().wire(),"actual_target_view_ref",freshTarget(region).observed().wire(),"allocation_ref",region.allocation().receipt().wire(),"actual_mapping_identity",actual.backingIdentity(),"actual_target_base",actual.address().toString(),"actual_target_extent",Long.toString(actual.mappedBytes()),"actual_current_protection",Integer.toString(actual.protection()),"actual_maximum_protection",Integer.toString(actual.maximumProtection()),"actual_local_and_target_sha256",actual.localAndTargetSha256()));
    }
    synchronized void hold(){unknown=true;for(var slot:slots.values())try{slot.mapping().hold();}catch(R8ExecutionGuard.GuardFailure ignored){/* retention attempted by mapping */}}
    synchronized void write(Claim claim,Region region,long offset,byte[] bytes)throws R8ExecutionGuard.GuardFailure{
        Slot s=slot(region);require(!unknown&&active.getOrDefault(claim,List.of()).contains(region.allocation()),"Actual Darwin write outside current initialization claim");gate.withGatedRoot(root,(task,proof)->{s.mapping().write(claim,region,offset,bytes);return null;});
    }
    synchronized Published publish(Claim claim,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        require(!unknown&&active.containsKey(claim),"Actual Darwin runtime initialization publication unavailable");List<Allocation> selected=active.get(claim);
        try{return gate.withGatedRoot(root,(task,proof)->{
            List<Map<String,Object>> readbacks=new ArrayList<>();for(Allocation a:selected)readbacks.add(Json.obj("allocation_ref",a.receipt().wire(),"mapping_identity",a.mappingIdentity(),"mapped_bytes",Long.toString(a.mappedBytes()),"sha256",slots.get(a).mapping().gatedReadback(claim,gate,root,check)));
            Ref publication=supervisor.retainMetadata("darwin-native-runtime-gated-publication",Json.obj("kind","ACTUAL_NATIVE_BOOTSTRAP_GATED_INITIALIZATION_PUBLICATION","identity",heap.binding().plan().identity(),"lease_id",heap.lease().leaseId(),"bootstrap_reservation_ref",claim.reservation().wire(),"claim_ref",claim.evidence().wire(),"actual_gate_ref",proof.evidence().wire(),"actual_root_birth_ref",root.birth().observation().wire(),"allocation_readbacks",readbacks));
            Map<Allocation,R8MacProtectedMapping.TargetView> observed=new LinkedHashMap<>();for(Allocation a:selected)observed.put(a,slots.get(a).mapping().finishGatedRuntime(claim,publication,gate,root,check));active.remove(claim);completed.addAll(selected);return new Published(claim,publication,observed);
        });}catch(RuntimeException|R8ExecutionGuard.GuardFailure failure){holdFailure(failure,null);throw failure;}
    }
    synchronized Ref finishCustody(R8NativeMappedLedgerFactory.Initialized initialized,R8NativeLocalLedgerReservation.Result reservation,R8MacRootLedgerAccounting.Result accounting,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        require(!unknown&&custody==null&&gate!=null&&active.isEmpty()&&fresh.size()==slots.size(),"Actual Darwin runtime custody publication unavailable");
        try{return gate.withGatedRoot(root,(task,proof)->{
            check.check();var binding=heap.binding();var actors=supervisor.nativeActorAuthority();var slice=actors.activeNativeAdmission(binding.plan().operationId());require(actors.actualNativeRoot(slice).equals(root),"Actual Darwin custody actor differs");
            long processes=counter(initialized,accounting,Metric.PROCESS_TREE_LIMIT),children=counter(initialized,accounting,Metric.CHILD_COUNT),threads=counter(initialized,accounting,Metric.NATIVE_THREADS);
            require(processes==Math.addExact(slice.priorProcessCount(),1)&&children==Math.addExact(slice.priorChildCount(),slice.rootCharge()==R8ActorLedger.Charge.PROCESS_AND_CHILD?1:0)&&threads==1,"Actual Darwin root counters differ from actor admission");
            custody=heap.publishDarwinCustody(heap.initialAccounting(),proof,initialized.result().admission().ledger().allocation(),reservation,accounting);var runtime=binding.runtime();
            meterBinding=supervisor.retainMetadata("darwin-native-actor-meter-binding",Json.obj("kind","ACTUAL_NATIVE_ACTOR_METER_BINDING","run_id",slice.runId(),"operation_id",slice.operationId(),"runtime_identity",Json.obj("runtime_instance",Long.toString(runtime.runtimeInstance()),"run_ledger_identity",Long.toString(runtime.ledgerId()),"ledger_generation",Long.toString(runtime.generation()),"authority_id",Long.toString(runtime.authorityId())),"actual_root_birth_ref",root.birth().observation().wire(),"native_admission_ref",slice.priorAdmission().wire(),"actual_ledger_custody_ref",custody.wire(),"actual_reserved_ledger_snapshot_ref",reservation.after().snapshotRef().wire(),"actual_root_accounting_completion_ref",accounting.completion().wire(),"actual_root_accounting_after_snapshot_ref",accounting.after().snapshotRef().wire(),"actual_guard_root_gate_ref",proof.evidence().wire()));
            actors.bindNativeMeter(slice,runtime,meterBinding);var prior=slice.claim(binding.grant().profile().cap("process_tree_limit"),binding.grant().profile().cap("child_count"),runtime);
            meterPrior=supervisor.retainMetadata("darwin-native-actor-meter-prior",Json.obj("kind","ACTUAL_NATIVE_ACTOR_METER_PRIOR","identity",binding.plan().identity(),"lease_id",heap.lease().leaseId(),"actual_meter_binding_ref",meterBinding.wire(),"actual_ledger_custody_ref",custody.wire(),"actual_root_accounting_completion_ref",accounting.completion().wire(),"prior_process_count",Integer.toString(prior.processCount()),"prior_child_count_with_root_charge",Integer.toString(prior.childCount()),"root_process_count_after",Long.toString(processes),"root_child_count_after",Long.toString(children),"primary_native_thread_count_after",Long.toString(threads)));return custody;
        });}
        catch(RuntimeException|R8ExecutionGuard.GuardFailure failure){holdFailure(failure,null);throw failure;}
    }
    synchronized Ref custody(){require(!unknown&&custody!=null,"Actual Darwin complete runtime custody unavailable");supervisor.verifyControllerNativeProof(custody);return custody;}
    synchronized Ref meterBinding(){custody();require(meterBinding!=null&&meterPrior!=null,"Actual Darwin actor meter claim unavailable");supervisor.verifyControllerNativeProof(meterBinding);return meterBinding;}
    synchronized Ref meterPrior(){meterBinding();supervisor.verifyControllerNativeProof(meterPrior);return meterPrior;}
    private long counter(R8NativeMappedLedgerFactory.Initialized initialized,R8MacRootLedgerAccounting.Result accounting,Metric metric){
        var admission=initialized.result().admission();var snapshot=accounting.after();snapshot.verifyCaptured(heap.lease(),heap.binding().actualControllerAdmission());long ledger=heap.binding().runtime().ledgerId();List<CounterKey> keys=admission.initialCounters().keySet().stream().sorted(Comparator.comparingInt((CounterKey k)->k.metric().code).thenComparingLong(CounterKey::scopeIdentity)).toList();int index=keys.indexOf(new CounterKey(metric,ledger));require(index>=0,"Actual Darwin root counter absent");
        Region backing=admission.counters().backing();byte[] bytes=snapshot.read(backing.address(),Math.toIntExact(backing.bytes()),BigInteger.valueOf(backing.charge()));var row=R8NativeSidecars.decode("BudgetCounterRecord",bytes,Math.multiplyExact(index,R8NativeSidecars.stride("BudgetCounterRecord")));R8NativeSidecars.verifyBudgetCounter(row,snapshot);require(row.word("metric_code").longValueExact()==metric.code&&row.word("scope_identity").longValueExact()==ledger,"Actual Darwin root counter identity differs");return row.word("used").longValueExact();
    }
    synchronized Ref role(Region region){Slot s=slot(region);return s.role()==null?heap.bootstrapRoleAssignment(heap.reservationFor(region.allocation())):s.role();}
    /** The resolver may use only a separately charged, mapped and virgin
     * scratch stack supplied by this exact runtime backing owner. */
    synchronized Ref loaderScratch(Region region,R8MacGuard.NativeRootGate actualGate,R8ActorLedger.ActorRecord actualRoot,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        Slot s=slot(region);require(gate==actualGate&&root.equals(actualRoot)&&s.region().equals(region)&&region.bytes()==65536,"Actual Darwin resolver scratch selection differs");
        Ref actualRole=role(region);Map<String,Object> assigned=supervisor.readNativeAdmissionContent(actualRole);
        require("LOADER_QUERY_STACK".equals(assigned.get("role")),"Actual Darwin resolver scratch role not admitted");
        var mapped=fresh.get(region.allocation());require(mapped!=null,"Actual Darwin resolver scratch not mapped");
        if(!completed.contains(region.allocation())){
            Ref reservation=supervisor.retainMetadata("darwin-native-loader-query-scratch-reservation",Json.obj("kind","ACTUAL_DARWIN_LOADER_QUERY_SCRATCH_RESERVATION","identity",heap.binding().plan().identity(),"lease_id",heap.lease().leaseId(),"actual_root_gate_ref",gate.proof().evidence().wire(),"allocation_ref",region.allocation().receipt().wire(),"role_assignment_ref",actualRole.wire(),"actual_fresh_view_ref",mapped.observed().wire(),"scratch_bytes",Long.toString(region.bytes())));
            Claim claim=claim(reservation,List.of(region),check);require(Arrays.equals(read(region,0,Math.toIntExact(region.bytes()),check),new byte[Math.toIntExact(region.bytes())]),"Actual Darwin resolver scratch not virgin before admission");
            publish(claim,check);
        }
        byte[] readback=read(region,0,Math.toIntExact(region.bytes()),check);require(Arrays.equals(readback,new byte[readback.length]),"Actual Darwin resolver scratch not virgin");
        return supervisor.retainMetadata("darwin-native-loader-query-scratch",Json.obj("kind","ACTUAL_DARWIN_LOADER_QUERY_SCRATCH","identity",heap.binding().plan().identity(),"lease_id",heap.lease().leaseId(),"actual_root_gate_ref",gate.proof().evidence().wire(),"allocation_ref",region.allocation().receipt().wire(),"actual_role_ref",actualRole.wire(),"actual_backing_ref",mapped.observed().wire(),"scratch_address",region.address().toString(),"scratch_bytes",Long.toString(region.bytes()),"actual_virgin_sha256",Archive.sha256(readback)));
    }
    static boolean terminalCaptureRole(String role){return role.equals("COMMON_LEDGER")||role.startsWith("PRIVATE_CALL_")||Set.of("NATIVE_OUTCOME_DIRECTORY","NATIVE_OUTCOME_ROWS","NATIVE_ROOT_OCCURRENCES","NATIVE_OPERATION_GUARD","NATIVE_OPERATION_EVENT_TABLES","SERVICE_TERMINAL_DIRECTORY_AND_TABLES").contains(role)||role.startsWith("NATIVE_SERVICE_");}
    synchronized long terminalCaptureBytes(R8GuardSupervisor supervisor,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        Set<Allocation> selected=new LinkedHashSet<>();long bytes=0;
        for(Region region:regions()){
            check.check();String role=Json.text(supervisor.readNativeAdmissionContent(role(region)).get("role"));
            if(terminalCaptureRole(role)){require(selected.add(region.allocation()),"Actual Darwin terminal capture allocation repeated");bytes=Math.addExact(bytes,region.bytes());}
        }
        return bytes;
    }
    synchronized List<Region> regions(){return slots.values().stream().map(Slot::region).toList();}
    synchronized void retireAfterProcess(Ref history,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        require(!unknown&&active.isEmpty()&&fresh.size()==slots.size(),"Actual Darwin target runtime retirement unavailable");
        try{supervisor.nativeActorAuthority().verifyClosedNativeHistory(history,heap.binding().plan().operationId(),root);for(Slot slot:slots.values())slot.mapping().retireAfterProcess(history,check);}
        catch(RuntimeException|R8ExecutionGuard.GuardFailure failure){holdFailure(failure,null);throw failure;}
    }
    private Slot slot(Region region){Slot s=slots.get(region.allocation());require(s!=null&&region.address().compareTo(s.region().address())>=0&&region.address().add(BigInteger.valueOf(region.bytes())).compareTo(s.region().address().add(BigInteger.valueOf(s.region().bytes())))<=0,"Actual Darwin runtime region outside selected backing");return s;}
    private void holdFailure(Throwable failure,R8MacProtectedMapping extra){unknown=true;Set<R8MacProtectedMapping> actual=new LinkedHashSet<>();for(Slot s:slots.values())actual.add(s.mapping());if(extra!=null)actual.add(extra);for(var mapping:actual)try{mapping.hold();}catch(RuntimeException|R8ExecutionGuard.GuardFailure hold){failure.addSuppressed(hold);}}
    private static void require(boolean value,String reason){if(!value)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",reason);}
}
