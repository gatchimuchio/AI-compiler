package aic;

import aic.R8GuardChannel.Ref;
import aic.R8NativeLedgerBootstrap.Allocation;
import aic.R8NativeLedgerBootstrap.Claim;
import aic.R8NativeLedgerBootstrap.Region;

import java.io.IOException;
import java.math.BigInteger;
import java.util.*;

/** Actual Linux runtime tables and arena storage, allocated before ledger initialization.
 * Every declared backing is charged, transferred through a verified manager procfd,
 * mapped at its exact observed address, initialized behind the native payload gate,
 * and read back independently from the target. */
final class R8LinuxRuntimeBackings {
    private record Slot(String role,R8LinuxProtectedMapping mapping,Region region,Ref assignment){}
    record Published(Claim claim,Ref publication,Map<Allocation,R8LinuxProtectedMapping.TargetView> targetViews){Published{targetViews=Map.copyOf(targetViews);}}
    private final R8NativeBootstrapHeap heap;
    private final R8GuardSupervisor supervisor;
    private final R8HostProviders.Bound host;
    private final R8LinuxStartupCoordinator.LocalPlan plan;
    private final Map<Allocation,Slot> slots=new LinkedHashMap<>();
    private final Map<Allocation,R8LinuxProtectedMapping.TargetView> fresh=new LinkedHashMap<>();
    private final Map<Claim,List<Allocation>> active=new LinkedHashMap<>();
    private final List<Published> completed=new ArrayList<>();
    private R8LinuxGuard.NativeRootGate gate;
    private boolean transferAttempted,mapAttempted,unknown;

    R8LinuxRuntimeBackings(R8NativeBootstrapHeap heap,R8GuardSupervisor supervisor,R8HostProviders.Bound host,R8LinuxStartupCoordinator.LocalPlan plan){
        this.heap=Objects.requireNonNull(heap);this.supervisor=Objects.requireNonNull(supervisor);this.host=Objects.requireNonNull(host);this.plan=Objects.requireNonNull(plan);
    }

    synchronized Region allocate(String role,long bytes,int alignment,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        return allocate(role,bytes,alignment,true,check);
    }
    /** Receipt bootstrap owns its exact role assignment, including its reservation and selection lineage. */
    synchronized Region allocateReceipt(R8NativeReceiptBootstrap.Role role,long bytes,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        return allocate("PRIVATE_CALL_"+role.name(),bytes,8,false,check);
    }
    private Region allocate(String role,long bytes,int alignment,boolean assign,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        require(!unknown&&!transferAttempted&&role!=null&&!role.isBlank()&&!Set.of("COMMON_LEDGER","STARTUP_INPUT_BANK").contains(role)&&bytes>0&&alignment>0&&(alignment&(alignment-1))==0,"Actual runtime allocation request unavailable");
        long extent=Math.addExact(bytes,alignment-1L);Ref admission=R8NativeMappingAuthorities.retainHostAdmission(heap,supervisor,host,plan.approvedRoot(),plan.exclusiveRoot(),plan.approvedPins());
        var request=new R8LinuxProtectedMapping.Request(heap.binding(),R8Policy.Action.valueOf(heap.binding().plan().operation().name()),plan.approvedRoot(),plan.libc(),admission,extent,R8LinuxProtectedMapping.roundedCharge(extent));
        R8LinuxProtectedMapping mapping=R8LinuxProtectedMapping.create(request,R8NativeMappingAuthorities.linux(heap,supervisor,host),check);Allocation allocation=mapping.localAllocation();
        try{
            long offset=(-allocation.base().longValueExact())&(alignment-1L);Region region=mapping.localRegion(offset,bytes);
            Ref assignment=null;
            if(assign){assignment=supervisor.retainMetadata("linux-native-runtime-backing-role",Json.obj("kind","ACTUAL_NATIVE_BOOTSTRAP_ROLE_ASSIGNMENT","identity",heap.binding().plan().identity(),"lease_id",heap.lease().leaseId(),"allocation_ref",allocation.receipt().wire(),"role",role,"region_address",region.address().toString(),"region_bytes",Long.toString(bytes),"region_alignment",Integer.toString(alignment),"actual_precharged_bytes",Long.toString(allocation.chargedBytes())));heap.assignBootstrapRole(heap.reservationFor(allocation),assignment);}
            require(slots.putIfAbsent(allocation,new Slot(role,mapping,region,assignment))==null,"Actual runtime allocation identity repeated");return region;
        }catch(RuntimeException failure){holdFailure(failure,mapping);throw failure;}
    }

    synchronized List<R8LinuxProtectedMapping.ManagerTransfer> beginTransfer(int firstDescriptor,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        require(!unknown&&!transferAttempted&&!slots.isEmpty()&&firstDescriptor>=4&&slots.size()<=Integer.MAX_VALUE-firstDescriptor,"Actual runtime backing transfer unavailable");transferAttempted=true;
        try{List<R8LinuxProtectedMapping.ManagerTransfer> transfers=new ArrayList<>();int descriptor=firstDescriptor;for(Slot slot:slots.values())transfers.add(slot.mapping().beginRuntimeTransfer(heap,supervisor,descriptor++,slot.role(),check));return List.copyOf(transfers);}
        catch(RuntimeException|R8ExecutionGuard.GuardFailure failure){holdFailure(failure,null);throw failure;}
    }

    synchronized void mapTargets(R8LinuxGuard.NativeRootGate actualGate,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        require(!unknown&&transferAttempted&&!mapAttempted&&gate==null,"Actual held runtime target mapping unavailable");mapAttempted=true;gate=Objects.requireNonNull(actualGate);
        try{for(var row:slots.entrySet())fresh.put(row.getKey(),row.getValue().mapping().mapFreshRuntime(heap,supervisor,gate,check));}
        catch(RuntimeException|R8ExecutionGuard.GuardFailure failure){holdFailure(failure,null);throw failure;}
    }

    synchronized Claim claim(Ref reservation,List<Region> regions,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        require(!unknown&&gate!=null&&fresh.size()==slots.size()&&!regions.isEmpty(),"Actual gated runtime initialization unavailable");
        List<Allocation> allocations=regions.stream().map(this::slot).map(s->s.region().allocation()).distinct().toList();require(allocations.stream().noneMatch(a->active.values().stream().anyMatch(used->used.contains(a))||completed.stream().anyMatch(p->p.targetViews().containsKey(a))),"Actual runtime initialization backing already claimed");
        try{Claim claim=heap.beginGatedInitialization(reservation,allocations,gate.proof());for(Allocation allocation:allocations)slots.get(allocation).mapping().begin(claim,check);active.put(claim,allocations);return claim;}
        catch(RuntimeException|R8ExecutionGuard.GuardFailure failure){holdFailure(failure,null);throw failure;}
    }

    synchronized byte[] read(Region region,long offset,int bytes)throws R8ExecutionGuard.GuardFailure{
        require(!unknown&&gate!=null&&fresh.size()==slots.size(),"Actual runtime target readback unavailable");slot(region);require(offset>=0&&bytes>0&&offset<=region.bytes()-bytes,"Actual runtime read extent differs");
        try{return gate.read(region.address().add(BigInteger.valueOf(offset)).longValueExact(),bytes);}
        catch(IOException|RuntimeException failure){var error=new R8ExecutionGuard.GuardFailure("E_ENFORCEMENT_UNAVAILABLE","Actual held runtime region readback unresolved",true);error.addSuppressed(failure);holdFailure(error,null);throw error;}
    }
    synchronized void write(Claim claim,Region region,long offset,byte[] bytes)throws R8ExecutionGuard.GuardFailure{Slot slot=slot(region);require(!unknown&&active.getOrDefault(claim,List.of()).contains(region.allocation()),"Actual runtime write outside active initialization claim");slot.mapping().write(claim,region,offset,bytes);}
    synchronized void fence(Claim claim){require(!unknown&&active.containsKey(claim),"Actual runtime claim not live");for(Allocation allocation:active.get(claim))slots.get(allocation).mapping().fence(claim);}

    synchronized Published publish(Claim claim,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        require(!unknown&&active.containsKey(claim),"Actual runtime initialization claim unavailable");List<Allocation> allocations=active.get(claim);
        try{
            List<Map<String,Object>> readbacks=new ArrayList<>();for(Allocation a:allocations){String digest=slots.get(a).mapping().gatedReadback(claim,gate,check);readbacks.add(Json.obj("allocation_ref",a.receipt().wire(),"mapping_identity",a.mappingIdentity(),"mapped_bytes",Long.toString(a.mappedBytes()),"sha256",digest));}
            Ref publication=supervisor.retainMetadata("linux-native-runtime-gated-publication",Json.obj("kind","ACTUAL_NATIVE_BOOTSTRAP_GATED_INITIALIZATION_PUBLICATION","identity",heap.binding().plan().identity(),"lease_id",heap.lease().leaseId(),"bootstrap_reservation_ref",claim.reservation().wire(),"claim_ref",claim.evidence().wire(),"actual_gate_ref",gate.proof().evidence().wire(),"actual_root_birth_ref",gate.proof().root().birth().observation().wire(),"allocation_readbacks",readbacks));
            Map<Allocation,R8LinuxProtectedMapping.TargetView> views=new LinkedHashMap<>();for(Allocation a:allocations)views.put(a,slots.get(a).mapping().finishGatedRuntime(heap,supervisor,claim,publication,gate,check));
            Published result=new Published(claim,publication,views);active.remove(claim);completed.add(result);return result;
        }catch(RuntimeException|R8ExecutionGuard.GuardFailure failure){holdFailure(failure,null);throw failure;}
    }
    synchronized Ref freshView(Region region){Slot slot=slot(region);var target=fresh.get(slot.region().allocation());require(!unknown&&target!=null,"Actual fresh runtime backing readback unavailable");return target.observed();}
    synchronized R8LinuxProtectedMapping.TargetView freshTarget(Region region){Slot slot=slot(region);var target=fresh.get(slot.region().allocation());require(!unknown&&target!=null,"Actual fresh runtime target unavailable");return target;}
    synchronized Ref role(Region region){Slot slot=slot(region);return slot.assignment()==null?heap.bootstrapRoleAssignment(heap.reservationFor(region.allocation())):slot.assignment();}
    synchronized List<Region> regions(){return slots.values().stream().map(Slot::region).toList();}
    synchronized void hold(){holdFailure(new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual runtime startup custody unresolved"),null);}
    synchronized byte[] terminalRead(Region region,long offset,int bytes,Ref boundary,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        require(!unknown&&active.isEmpty()&&fresh.containsKey(region.allocation()),"Actual runtime backing omitted at terminal");return slot(region).mapping().terminalRead(heap,supervisor,boundary,region,offset,bytes,check);
    }
    synchronized void retireTerminal(Ref boundary,Ref history,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        require(!unknown&&active.isEmpty()&&fresh.size()==slots.size(),"Actual complete runtime backing population required before retirement");for(Slot slot:slots.values())slot.mapping().retireTerminal(heap,supervisor,boundary,history,check);
    }
    synchronized void retireUnexposed(R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{require(!unknown&&!transferAttempted&&active.isEmpty(),"Actual unexposed Linux runtime backing unavailable");for(Slot slot:slots.values())slot.mapping().retire(heap.localRetirement(heap.reservationFor(slot.region().allocation())),check);}
    private Slot slot(Region region){Slot slot=slots.get(region.allocation());require(slot!=null&&region.address().compareTo(slot.region().address())>=0&&region.address().add(BigInteger.valueOf(region.bytes())).compareTo(slot.region().address().add(BigInteger.valueOf(slot.region().bytes())))<=0,"Actual runtime region outside assigned backing");return slot;}
    private void holdFailure(Throwable failure,R8LinuxProtectedMapping extra){unknown=true;Set<R8LinuxProtectedMapping> maps=new LinkedHashSet<>();for(Slot slot:slots.values())maps.add(slot.mapping());if(extra!=null)maps.add(extra);for(var mapping:maps)try{mapping.hold();}catch(RuntimeException|R8ExecutionGuard.GuardFailure held){failure.addSuppressed(held);}}
    private static void require(boolean valid,String reason){if(!valid)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",reason);}
}
