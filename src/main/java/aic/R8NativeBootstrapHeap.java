package aic;

import aic.R8GuardChannel.Ref;
import aic.R8NativeLedgerBootstrap.Allocation;
import aic.R8NativeLedgerBootstrap.Claim;
import aic.R8NativeLedgerBootstrap.ClaimState;
import aic.R8NativeLedgerBootstrap.Publication;
import aic.R8ProtectedNativeManagedPlan.Binding;
import aic.R8ProtectedNativeManagedPlan.LeaseIdentity;
import java.math.BigInteger;
import java.util.*;

/** Controller-owned actual pre-bootstrap heap accounting until the protected native ledger takes custody. */
final class R8NativeBootstrapHeap {
    enum State { RESERVED, COMMITTED, CANCELLED, UNKNOWN, RETIRED }
    record Reservation(Ref receipt,long chargeId,long allocationId,long generation,long roundedBytes,long maximumCharge,String provider){
        Reservation{Objects.requireNonNull(receipt);Objects.requireNonNull(provider);require(chargeId>0&&allocationId>0&&generation>0&&roundedBytes>0&&maximumCharge>=roundedBytes,"Invalid actual native heap reservation");}
    }
    record Physical(String identity,BigInteger address,long mappedBytes,Map<String,Object> actual){
        Physical{require(identity!=null&&!identity.isBlank()&&address!=null&&address.signum()>0&&mappedBytes>0,"Actual native mapped backing unavailable");actual=R8ObjectModel.freezeMap(actual);}
    }
    record Snapshot(long used,long reserved,long unknown,long nextIdentity,Ref actual,List<Allocation> allocations){Snapshot{Objects.requireNonNull(actual);allocations=List.copyOf(allocations);}}
    private static final class Entry {
        final Reservation reservation;State state=State.RESERVED;Physical physical;Allocation allocation;Ref last;
        Claim initialization;Ref knownRetirement,delegation,roleAssignment;boolean delegated;
        Entry(Reservation reservation){this.reservation=reservation;last=reservation.receipt();}
    }
    private final Binding binding;private final LeaseIdentity lease;private final R8GuardSupervisor supervisor;
    private final long limit;private long nextIdentity,used,reserved,unknown;private boolean transferred;
    private Snapshot lastSnapshot;
    private final Map<Long,Entry> entries=new LinkedHashMap<>();private final Set<Ref> claims=new HashSet<>();

    R8NativeBootstrapHeap(Binding binding,LeaseIdentity actualLease,R8GuardSupervisor supervisor){
        this.binding=Objects.requireNonNull(binding);this.lease=Objects.requireNonNull(actualLease);this.supervisor=Objects.requireNonNull(supervisor);
        var plan=binding.plan();require(lease.runId().equals(Json.text(plan.identity().get("run_id")))&&lease.sessionId().equals(plan.sessionId())&&lease.operationId().equals(plan.operationId())&&lease.actorId().equals(plan.actorId())&&lease.guardIdentity().equals(binding.guardIdentity())&&lease.action().equals(plan.ref())&&lease.binding().equals(plan.binding())&&lease.authorization().equals(plan.authorization())&&lease.resourceProfile().equals(plan.resourceProfile()),"Actual protected native bootstrap lease differs");
        supervisor.verifyControllerNativeProof(binding.actualControllerAdmission());R8GuardChannel.Scope scope=supervisor.nativeAdmissionScope();require(scope.identity().equals(binding.plan().identity())&&scope.authorization().equals(binding.plan().authorization())&&scope.workerBinding().equals(binding.plan().binding()),"Actual protected native bootstrap scope differs");
        limit=binding.grant().profile().cap("native_heap");var run=binding.runtime();nextIdentity=Math.addExact(Math.max(Math.max(run.runtimeInstance(),run.ledgerId()),Math.max(run.generation(),run.authorityId())),1);checkPrePayload();
    }

    Binding binding(){return binding;}
    LeaseIdentity lease(){return lease;}

    /** Actual controller-issued native identities are never reused, including failed physical allocation attempts. */
    synchronized long allocateIdentity(){checkOpen();long id=nextIdentity;nextIdentity=Math.addExact(nextIdentity,1);return id;}
    synchronized long nextIdentity(){return nextIdentity;}
    synchronized Reservation reserve(String provider,Ref actualHostAdmission,long roundedBytes,long maximumCharge,Map<String,Object> actualHost){
        checkOpen();checkPrePayload();supervisor.verifyControllerNativeProof(actualHostAdmission);
        require(provider!=null&&!provider.isBlank()&&roundedBytes>0&&maximumCharge>=roundedBytes&&maximumCharge<=limit-used-reserved-unknown,"Native bootstrap physical backing exceeds selected heap reservation");
        long charge=allocateIdentity(),allocation=allocateIdentity();Ref proof=retain("native-heap-bootstrap-reserve",Json.obj("kind","ACTUAL_NATIVE_BOOTSTRAP_HEAP_RESERVATION","identity",binding.plan().identity(),"lease_id",lease.leaseId(),"action_plan_ref",binding.plan().ref().wire(),"controller_admission_ref",binding.actualControllerAdmission().wire(),"actual_host_admission_ref",actualHostAdmission.wire(),"provider",provider,"actual_host",actualHost,"charge_id",Long.toString(charge),"allocation_id",Long.toString(allocation),"allocation_generation","1","rounded_bytes",Long.toString(roundedBytes),"maximum_charge",Long.toString(maximumCharge),"pre_reservation_used",Long.toString(used),"pre_reservation_held",Long.toString(reserved),"heap_limit",Long.toString(limit)));
        Reservation result=new Reservation(proof,charge,allocation,1,roundedBytes,maximumCharge,provider);entries.put(charge,new Entry(result));reserved=Math.addExact(reserved,maximumCharge);return result;
    }
    synchronized void verifyReservation(Reservation receipt,String provider,long roundedBytes){Entry actual=entry(receipt);require(actual.state==State.RESERVED&&provider.equals(receipt.provider())&&roundedBytes==receipt.roundedBytes(),"Protected physical backing reservation no longer actual");checkPrePayload();}
    synchronized Allocation commit(Reservation reservation,Physical physical){
        Entry entry=entry(reservation);require(entry.state==State.RESERVED&&physical.mappedBytes()==reservation.roundedBytes()&&physical.mappedBytes()<=reservation.maximumCharge(),"Actual mapped backing extent differs from pre-consumption reservation");checkPrePayload();
        for(Entry previous:entries.values())if(previous.allocation!=null&&previous.state!=State.RETIRED){Allocation a=previous.allocation;require(!a.mappingIdentity().equals(physical.identity())&&disjoint(a.base(),a.mappedBytes(),physical.address(),physical.mappedBytes()),"Actual native bootstrap allocation aliases existing charged backing");}
        long charge=physical.mappedBytes();Ref proof=retain("native-heap-bootstrap-allocation",Json.obj("kind","ACTUAL_NATIVE_BOOTSTRAP_HEAP_ALLOCATION","identity",binding.plan().identity(),"lease_id",lease.leaseId(),"reservation_ref",reservation.receipt().wire(),"charge_id",Long.toString(reservation.chargeId()),"allocation_id",Long.toString(reservation.allocationId()),"allocation_generation",Long.toString(reservation.generation()),"mapping_identity",physical.identity(),"mapped_address",physical.address().toString(),"actual_mapped_bytes",Long.toString(physical.mappedBytes()),"charged_native_backing_bytes",Long.toString(charge),"actual_mapping_observation",physical.actual(),"known_unused_reservation",Long.toString(reservation.maximumCharge()-charge)));
        Allocation actual=new Allocation(reservation.chargeId(),reservation.allocationId(),reservation.generation(),physical.identity(),physical.address(),physical.mappedBytes(),charge,proof);
        entry.physical=physical;entry.allocation=actual;entry.last=proof;entry.state=State.COMMITTED;reserved-=reservation.maximumCharge();used=Math.addExact(used,charge);return actual;
    }
    synchronized void verifyCommit(Reservation reservation,Physical physical,Allocation allocation){Entry entry=entry(reservation);require(entry.state==State.COMMITTED&&physical.equals(entry.physical)&&allocation.equals(entry.allocation),"Actual charged bootstrap allocation occurrence differs");supervisor.verifyControllerNativeProof(allocation.receipt());}
    synchronized Reservation reservationFor(Allocation allocation){Entry actual=entries.get(allocation.charge());require(actual!=null&&actual.state==State.COMMITTED&&allocation.equals(actual.allocation),"Allocation is not within the actual local bootstrap heap");supervisor.verifyControllerNativeProof(allocation.receipt());return actual.reservation;}
    synchronized void assignBootstrapRole(Reservation reservation,Ref exactRoleAssignment){Entry entry=entry(reservation);checkOpen();checkPrePayload();supervisor.verifyControllerNativeProof(exactRoleAssignment);require(entry.state==State.COMMITTED&&entry.roleAssignment==null&&entry.initialization==null&&!entry.delegated,"Native bootstrap allocation already assigned or used");Map<String,Object> source=supervisor.readNativeAdmissionContent(exactRoleAssignment);require("ACTUAL_NATIVE_BOOTSTRAP_ROLE_ASSIGNMENT".equals(source.get("kind"))&&binding.plan().identity().equals(source.get("identity"))&&lease.leaseId().equals(source.get("lease_id"))&&entry.allocation.receipt().wire().equals(source.get("allocation_ref"))&&source.get("role") instanceof String role&&!role.isBlank(),"Actual native allocation role assignment differs");entry.roleAssignment=exactRoleAssignment;}
    synchronized void verifyBootstrapRole(Reservation reservation,Ref exactRoleAssignment){Entry entry=entry(reservation);supervisor.verifyControllerNativeProof(exactRoleAssignment);require(entry.state==State.COMMITTED&&exactRoleAssignment.equals(entry.roleAssignment),"Actual native bootstrap allocation role differs");}

    synchronized void cancelUnstarted(Reservation reservation){Entry entry=entry(reservation);require(entry.state==State.RESERVED,"Only actually unused native mapping reservation can be returned");
        entry.last=retain("native-heap-bootstrap-unused",Json.obj("kind","ACTUAL_NATIVE_BOOTSTRAP_HEAP_UNUSED","identity",binding.plan().identity(),"lease_id",lease.leaseId(),"reservation_ref",reservation.receipt().wire(),"actual_mapping_creation_proved_absent",true,"released_bytes",Long.toString(reservation.maximumCharge())));entry.state=State.CANCELLED;reserved-=reservation.maximumCharge();}
    synchronized void holdUnknown(Reservation reservation,Map<String,Object> custody){Entry entry=entry(reservation);if(entry.state==State.UNKNOWN)return;require(entry.state==State.RESERVED||entry.state==State.COMMITTED,"Actual native backing uncertainty cannot replace settled reservation");
        long held=entry.state==State.RESERVED?reservation.maximumCharge():entry.allocation.chargedBytes();if(entry.state==State.RESERVED)reserved-=held;else used-=held;unknown=Math.addExact(unknown,held);entry.state=State.UNKNOWN;
        entry.last=retain("native-heap-bootstrap-unknown",Json.obj("kind","ACTUAL_NATIVE_BOOTSTRAP_HEAP_UNKNOWN","identity",binding.plan().identity(),"lease_id",lease.leaseId(),"reservation_ref",reservation.receipt().wire(),"prior_receipt_ref",entry.last.wire(),"held_bytes",Long.toString(held),"actual_custody",custody));}

    /** Initial metadata is written under one actual claim over exactly the committed protected allocations. */
    synchronized Claim beginInitialization(Ref actualBootstrapReservation,List<Allocation> exactAllocations){
        checkOpen();checkPrePayload();supervisor.verifyControllerNativeProof(actualBootstrapReservation);require(unknown==0&&!exactAllocations.isEmpty()&&!claims.contains(actualBootstrapReservation),"Actual protected bootstrap claim unavailable or already attempted");
        Set<Long> distinct=new HashSet<>();for(Allocation a:exactAllocations){Entry e=entries.get(a.charge());require(e!=null&&e.state==State.COMMITTED&&e.initialization==null&&a.equals(e.allocation)&&distinct.add(a.charge()),"Actual initialization allocation is not a unique unclaimed protected backing");}
        claims.add(actualBootstrapReservation);
        Ref actual=retain("native-heap-bootstrap-start",Json.obj("kind","ACTUAL_NATIVE_BOOTSTRAP_INITIALIZATION_START","identity",binding.plan().identity(),"lease_id",lease.leaseId(),"bootstrap_reservation_ref",actualBootstrapReservation.wire(),"allocations",exactAllocations.stream().map(a->a.receipt().wire()).toList(),"actual_native_payload_not_started",true));
        Claim claim=new Claim(ClaimState.STARTED,actualBootstrapReservation,actual);for(long id:distinct)entries.get(id).initialization=claim;return claim;
    }
    synchronized void verifyExclusiveStart(Reservation reservation,Physical physical,Claim claim){Entry actual=entry(reservation);checkPrePayload();require(actual.state==State.COMMITTED&&actual.physical.equals(physical)&&claim.equals(actual.initialization),"Actual mapping is not within the exclusive initialization claim");supervisor.verifyControllerNativeProof(claim.evidence());}
    synchronized void verifyLocalPublication(Reservation reservation,Physical physical,Claim claim,Publication publication){verifyExclusiveStart(reservation,physical,claim);supervisor.verifyControllerNativeProof(publication.observed());require(publication.reservation().equals(claim.reservation())&&publication.started().equals(claim.evidence())&&entries.containsKey(publication.ledgerCharge()),"Actual locally initialized ledger publication differs from bootstrap claim");Entry root=entries.get(publication.ledgerCharge());require(root.allocation!=null&&publication.backingIdentity().equals(root.allocation.mappingIdentity())&&publication.ledgerAddress().compareTo(root.allocation.base())>=0&&publication.ledgerAddress().compareTo(root.allocation.base().add(BigInteger.valueOf(root.allocation.mappedBytes())))<0,"Actual locally initialized ledger address outside its charged backing");}

    /** Actual initial accounting is exported once to the native ledger; after transfer no local budget substitute may admit payload allocation. */
    synchronized Snapshot snapshot(){
        checkOpen();checkPrePayload();require(unknown==0,"Unknown native prebootstrap backing precludes live-ledger admission");List<Allocation> allocations=entries.values().stream().filter(e->e.state==State.COMMITTED).map(e->e.allocation).toList();
        Ref proof=retain("native-heap-bootstrap-accounting",Json.obj("kind","ACTUAL_NATIVE_BOOTSTRAP_HEAP_ACCOUNTING","identity",binding.plan().identity(),"lease_id",lease.leaseId(),"native_heap_limit",Long.toString(limit),"used",Long.toString(used),"reserved",Long.toString(reserved),"unknown",Long.toString(unknown),"next_identity",Long.toString(nextIdentity),"allocation_receipts",allocations.stream().map(a->a.receipt().wire()).toList(),"all_reservation_evidence",entries.values().stream().map(e->e.last.wire()).toList()));lastSnapshot=new Snapshot(used,reserved,unknown,nextIdentity,proof,allocations);return lastSnapshot;
    }
    /** Close local-only retirement before the first effect that might give a native actor access. */
    synchronized void beginDelegation(Reservation reservation,Ref actualMappingAdmission){Entry entry=entry(reservation);checkOpen();checkPrePayload();supervisor.verifyControllerNativeProof(actualMappingAdmission);require(entry.state==State.COMMITTED&&!entry.delegated&&entry.knownRetirement==null,"Actual native backing cannot be delegated");Map<String,Object> source=supervisor.readNativeAdmissionContent(actualMappingAdmission);require("ACTUAL_NATIVE_BOOTSTRAP_MAPPING_ADMISSION".equals(source.get("kind"))&&binding.plan().identity().equals(source.get("identity"))&&lease.leaseId().equals(source.get("lease_id"))&&entry.allocation.receipt().wire().equals(source.get("allocation_ref")),"Actual native mapping delegation admission differs");entry.delegated=true;entry.delegation=actualMappingAdmission;}
    synchronized void verifyBootstrapDelegation(Reservation reservation,Ref exact){Entry entry=entry(reservation);supervisor.verifyControllerNativeProof(exact);require(entry.state==State.COMMITTED&&entry.delegated&&exact.equals(entry.delegation),"Actual native mapping delegation differs");}
    synchronized void transferToNative(Snapshot snapshot,Ref actualLedgerCustody){checkOpen();supervisor.verifyControllerNativeProof(actualLedgerCustody);require(snapshot.equals(lastSnapshot)&&snapshot.used()==used&&snapshot.reserved()==0&&reserved==0&&unknown==0&&snapshot.unknown()==0&&snapshot.nextIdentity()==nextIdentity&&entries.values().stream().filter(e->e.state==State.COMMITTED).allMatch(e->e.delegated&&e.delegation!=null),"Actual bootstrap accounting differs from the coherent native ledger handoff");Map<String,Object> proof=supervisor.readNativeAdmissionContent(actualLedgerCustody);require("ACTUAL_NATIVE_BOOTSTRAP_LEDGER_CUSTODY".equals(proof.get("kind"))&&snapshot.actual().wire().equals(proof.get("initial_accounting_ref"))&&binding.plan().identity().equals(proof.get("identity"))&&lease.leaseId().equals(proof.get("lease_id"))&&Boolean.TRUE.equals(proof.get("actual_native_counter_readback_verified")),"Actual native ledger did not observe the selected bootstrap charge population");transferred=true;}

    synchronized Ref localRetirement(Reservation reservation){Entry entry=entry(reservation);checkNoNativePayload();require(!entry.delegated&&entry.state==State.COMMITTED,"Actual mapping has native references or is not known live");Ref proof=retain("native-heap-bootstrap-local-retirement",Json.obj("kind","ACTUAL_NATIVE_BOOTSTRAP_MAPPING_RETIREMENT","identity",binding.plan().identity(),"lease_id",lease.leaseId(),"allocation_ref",entry.allocation.receipt().wire(),"all_references_retired",true,"local_only_never_delegated",true));entry.knownRetirement=proof;return proof;}
    synchronized void verifyRetirement(Reservation reservation,Physical physical,Ref retirement){Entry entry=entry(reservation);require(entry.state==State.COMMITTED&&entry.physical.equals(physical),"Actual native backing retirement occurrence differs");supervisor.verifyControllerNativeProof(retirement);
        if(!retirement.equals(entry.knownRetirement)){Map<String,Object> source=supervisor.readNativeAdmissionContent(retirement);require("ACTUAL_NATIVE_BOOTSTRAP_MAPPING_RETIREMENT".equals(source.get("kind"))&&binding.plan().identity().equals(source.get("identity"))&&lease.leaseId().equals(source.get("lease_id"))&&entry.allocation.receipt().wire().equals(source.get("allocation_ref"))&&Boolean.TRUE.equals(source.get("all_references_retired")),"Actual all-reference native backing retirement proof unavailable");entry.knownRetirement=retirement;}}
    synchronized void release(Reservation reservation,Physical physical,Allocation allocation,Ref retirement,Map<String,Object> actualLocalRelease){verifyRetirement(reservation,physical,retirement);Entry entry=entry(reservation);require(allocation.equals(entry.allocation)&&Boolean.TRUE.equals(actualLocalRelease.get("all_local_views_and_handles_released")),"Native backing actual local release unavailable");entry.last=retain("native-heap-bootstrap-release",Json.obj("kind","ACTUAL_NATIVE_BOOTSTRAP_HEAP_RELEASE","identity",binding.plan().identity(),"lease_id",lease.leaseId(),"allocation_ref",allocation.receipt().wire(),"retirement_ref",retirement.wire(),"actual_local_release",actualLocalRelease,"physically_retired_charge_bytes",Long.toString(allocation.chargedBytes()),"native_ledger_counter_release_pending",transferred));entry.state=State.RETIRED;used-=allocation.chargedBytes();}

    private Ref retain(String name,Object value){return supervisor.retainMetadata(name,value);}
    private Entry entry(Reservation reservation){Entry actual=entries.get(reservation.chargeId());require(actual!=null&&actual.reservation.equals(reservation),"Foreign native bootstrap heap reservation");supervisor.verifyControllerNativeProof(reservation.receipt());return actual;}
    private void checkNoNativePayload(){R8ActorLedger.Snapshot actor=supervisor.nativeActorAuthority().ledger().snapshot();require(actor.runId().equals(Json.text(binding.plan().identity().get("run_id")))&&!actor.nativeDelegated()&&!actor.unresolved()&&actor.actors().stream().noneMatch(row->row.actor().admission().intent().domain()==R8ActorLedger.Domain.NATIVE),"Protected local-only bootstrap phase is no longer established");}
    private void checkPrePayload(){checkNoNativePayload();R8ActorLedger.Snapshot actor=supervisor.nativeActorAuthority().ledger().snapshot();require(!actor.admissionsClosed()&&!actor.knownLimitViolation(),"Actual native admission gate is closed");}
    private void checkOpen(){require(!transferred&&unknown==0&&java.time.Instant.now().isBefore(binding.grant().expiry()),"Native pre-bootstrap heap admissions are closed or unresolved");}
    private static boolean disjoint(BigInteger a,long aBytes,BigInteger b,long bBytes){return a.add(BigInteger.valueOf(aBytes)).compareTo(b)<=0||b.add(BigInteger.valueOf(bBytes)).compareTo(a)<=0;}
    private static void require(boolean condition,String message){if(!condition)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",message);}
}
