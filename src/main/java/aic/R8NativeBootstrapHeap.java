package aic;

import aic.R8GuardChannel.Ref;
import aic.R8NativeLedgerBootstrap.Allocation;
import aic.R8NativeLedgerBootstrap.Admission;
import aic.R8NativeLedgerBootstrap.Claim;
import aic.R8NativeLedgerBootstrap.ClaimState;
import aic.R8NativeLedgerBootstrap.Publication;
import aic.R8NativeLedgerBootstrap.Region;
import aic.R8NativeLedgerReservationAccess.Span;
import aic.R8ManagedMeter.CounterKey;
import aic.R8ManagedMeter.Metric;
import aic.R8NativeSidecars.RecordImage;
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
    enum LocalTransactionKind { RESERVE, SETTLE }
    record LocalLedgerTransaction(LocalTransactionKind kind,Allocation allocation,List<Region> readRegions,List<Span> writeSpans,Ref evidence){LocalLedgerTransaction{Objects.requireNonNull(kind);Objects.requireNonNull(allocation);readRegions=List.copyOf(readRegions);writeSpans=List.copyOf(writeSpans);Objects.requireNonNull(evidence);}}
    enum RootCounterSource { LEASE_PROCESS, LEASE_CHILD, BOOTSTRAP_PRIMARY_THREAD }
    record RootCounterDelta(CounterKey key,RootCounterSource source,Span used,long usedBefore,long usedAfter,Span reserved,long reservedBefore,long reservedAfter){
        RootCounterDelta{Objects.requireNonNull(key);Objects.requireNonNull(source);Objects.requireNonNull(used);Objects.requireNonNull(reserved);require(used.region().equals(reserved.region())&&used.offset()!=reserved.offset()&&used.bytes()==8&&reserved.bytes()==8&&usedBefore>=0&&reservedBefore>0&&usedAfter==Math.addExact(usedBefore,1)&&reservedAfter==reservedBefore-1,"Actual native root counter conversion differs");}
        Map<String,Object> wire(){return Json.obj("metric",key.metric().field,"scope_identity",Long.toString(key.scopeIdentity()),"source",source.name(),"counter_table_address",used.region().address().toString(),"counter_charge",Long.toString(used.region().charge()),"used_offset",Long.toString(used.offset()),"reserved_offset",Long.toString(reserved.offset()),"used_before",Long.toString(usedBefore),"used_after",Long.toString(usedAfter),"reserved_before",Long.toString(reservedBefore),"reserved_after",Long.toString(reservedAfter));}
    }
    record RootLedgerTransaction(Allocation allocation,List<Region> readRegions,List<RootCounterDelta> deltas,Ref reserveCompletion,Ref originalTargetView,Ref reserveSnapshot,
                                 String expectedBeforeSha256,R8ProtectedActorAuthority.NativeGate gate,R8WindowsGuard.RootThreadIdentity primaryThread,Ref evidence){
        RootLedgerTransaction{for(Object value:List.of(allocation,reserveCompletion,originalTargetView,reserveSnapshot,expectedBeforeSha256,gate,primaryThread,evidence))Objects.requireNonNull(value);readRegions=List.copyOf(readRegions);deltas=List.copyOf(deltas);require(expectedBeforeSha256.matches("[0-9a-f]{64}")&&(deltas.size()==2||deltas.size()==3),"Actual root ledger transaction population differs");}
        List<Span> writeSpans(){List<Span> spans=new ArrayList<>();for(RootCounterDelta delta:deltas){spans.add(delta.used());spans.add(delta.reserved());}return List.copyOf(spans);}
    }
    private static final class Entry {
        final Reservation reservation;State state=State.RESERVED;Physical physical;Allocation allocation;Ref last;
        Claim initialization;R8ProtectedActorAuthority.NativeGate initializationGate;Publication localPublication;LocalLedgerTransaction ledgerTransaction,settlementTransaction;RootLedgerTransaction rootAccounting;R8WindowsRootLedgerAccounting.Result observedRootAccounting;Ref ledgerTransactionCompletion,settlementTransactionCompletion,rootAccountingTarget,rootAccountingCompletion;Ref knownRetirement,delegation,roleAssignment,targetObservation,targetInitializedObservation,gatedPublication,targetRetirement;boolean delegated;
        Entry(Reservation reservation){this.reservation=reservation;last=reservation.receipt();}
    }
    private final Binding binding;private final LeaseIdentity lease;private final R8GuardSupervisor supervisor;
    private final long limit;private long nextIdentity,used,reserved,unknown;private boolean transferred;
    private Snapshot lastSnapshot;
    private Ref verifiedManagedSettlement;
    private final Map<Long,Entry> entries=new LinkedHashMap<>();private final Set<Ref> claims=new HashSet<>();

    R8NativeBootstrapHeap(Binding binding,LeaseIdentity actualLease,R8GuardSupervisor supervisor){
        this.binding=Objects.requireNonNull(binding);this.lease=Objects.requireNonNull(actualLease);this.supervisor=Objects.requireNonNull(supervisor);
        var plan=binding.plan();require(lease.runId().equals(Json.text(plan.identity().get("run_id")))&&lease.sessionId().equals(plan.sessionId())&&lease.operationId().equals(plan.operationId())&&lease.actorId().equals(plan.actorId())&&lease.guardIdentity().equals(binding.guardIdentity())&&lease.action().equals(plan.ref())&&lease.binding().equals(plan.binding())&&lease.authorization().equals(plan.authorization())&&lease.resourceProfile().equals(plan.resourceProfile()),"Actual protected native bootstrap lease differs");
        supervisor.verifyControllerNativeProof(binding.actualControllerAdmission());R8GuardChannel.Scope scope=supervisor.nativeAdmissionScope();require(scope.identity().equals(binding.plan().identity())&&scope.authorization().equals(binding.plan().authorization())&&scope.workerBinding().equals(binding.plan().binding()),"Actual protected native bootstrap scope differs");
        limit=binding.grant().profile().cap("native_heap");var run=binding.runtime();long issued=Math.max(Math.max(run.runtimeInstance(),run.ledgerId()),Math.max(run.generation(),run.authorityId()));for(long scopeId:binding.nativeRootScopes().values())issued=Math.max(issued,scopeId);for(var worker:binding.frameDemand().keySet())issued=Math.max(issued,Math.max(worker.id(),worker.generation()));nextIdentity=Math.addExact(issued,1);checkPrePayload();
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
    synchronized Ref bootstrapRoleAssignment(Reservation reservation){Entry entry=entry(reservation);require(entry.state==State.COMMITTED&&entry.roleAssignment!=null,"Actual native bootstrap allocation role unavailable");supervisor.verifyControllerNativeProof(entry.roleAssignment);return entry.roleAssignment;}
    synchronized void verifyFreshBootstrapRole(Reservation reservation,Ref exactRoleAssignment){verifyBootstrapRole(reservation,exactRoleAssignment);Entry entry=entry(reservation);require(entry.initialization==null&&!entry.delegated&&entry.knownRetirement==null,"Actual bootstrap role has already been used or delegated");}

    synchronized void cancelUnstarted(Reservation reservation){Entry entry=entry(reservation);require(entry.state==State.RESERVED,"Only actually unused native mapping reservation can be returned");
        entry.last=retain("native-heap-bootstrap-unused",Json.obj("kind","ACTUAL_NATIVE_BOOTSTRAP_HEAP_UNUSED","identity",binding.plan().identity(),"lease_id",lease.leaseId(),"reservation_ref",reservation.receipt().wire(),"actual_mapping_creation_proved_absent",true,"released_bytes",Long.toString(reservation.maximumCharge())));entry.state=State.CANCELLED;reserved-=reservation.maximumCharge();}
    synchronized void holdUnknown(Reservation reservation,Map<String,Object> custody){Entry entry=entry(reservation);if(entry.state==State.UNKNOWN)return;require(entry.state==State.RESERVED||entry.state==State.COMMITTED,"Actual native backing uncertainty cannot replace settled reservation");
        long held=entry.state==State.RESERVED?reservation.maximumCharge():entry.allocation.chargedBytes();if(entry.state==State.RESERVED)reserved-=held;else used-=held;unknown=Math.addExact(unknown,held);entry.state=State.UNKNOWN;
        entry.last=retain("native-heap-bootstrap-unknown",Json.obj("kind","ACTUAL_NATIVE_BOOTSTRAP_HEAP_UNKNOWN","identity",binding.plan().identity(),"lease_id",lease.leaseId(),"reservation_ref",reservation.receipt().wire(),"prior_receipt_ref",entry.last.wire(),"held_bytes",Long.toString(held),"actual_custody",custody));}

    /** Initial metadata is written under one actual claim over exactly the committed protected allocations. */
    synchronized Claim beginInitialization(Ref actualBootstrapReservation,List<Allocation> exactAllocations){
        checkOpen();checkPrePayload();return beginInitialization(actualBootstrapReservation,exactAllocations,null);
    }
    /** Initialization after physical root creation is limited to the actual still-closed, verified native payload gate. */
    synchronized Claim beginGatedInitialization(Ref actualBootstrapReservation,List<Allocation> exactAllocations,R8ProtectedActorAuthority.NativeGate gate){
        checkOpen();verifyGate(gate);return beginInitialization(actualBootstrapReservation,exactAllocations,gate);
    }
    private Claim beginInitialization(Ref actualBootstrapReservation,List<Allocation> exactAllocations,R8ProtectedActorAuthority.NativeGate gate){
        supervisor.verifyControllerNativeProof(actualBootstrapReservation);require(unknown==0&&!exactAllocations.isEmpty()&&!claims.contains(actualBootstrapReservation),"Actual protected bootstrap claim unavailable or already attempted");
        Set<Long> distinct=new HashSet<>();for(Allocation a:exactAllocations){Entry e=entries.get(a.charge());require(e!=null&&e.state==State.COMMITTED&&e.initialization==null&&a.equals(e.allocation)&&distinct.add(a.charge()),"Actual initialization allocation is not a unique unclaimed protected backing");}
        claims.add(actualBootstrapReservation);
        Ref actual=retain("native-heap-bootstrap-start",Json.obj("kind","ACTUAL_NATIVE_BOOTSTRAP_INITIALIZATION_START","identity",binding.plan().identity(),"lease_id",lease.leaseId(),"bootstrap_reservation_ref",actualBootstrapReservation.wire(),"allocations",exactAllocations.stream().map(a->a.receipt().wire()).toList(),"actual_root_gate_ref",gate==null?null:gate.evidence().wire(),"actual_native_payload_not_started",true));
        Claim claim=new Claim(ClaimState.STARTED,actualBootstrapReservation,actual);for(long id:distinct){Entry e=entries.get(id);e.initialization=claim;e.initializationGate=gate;}return claim;
    }
    synchronized void verifyExclusiveStart(Reservation reservation,Physical physical,Claim claim){Entry actual=entry(reservation);if(actual.initializationGate==null)checkPrePayload();else verifyGate(actual.initializationGate);require(actual.state==State.COMMITTED&&actual.physical.equals(physical)&&claim.equals(actual.initialization),"Actual mapping is not within the exclusive initialization claim");supervisor.verifyControllerNativeProof(claim.evidence());}
    synchronized void verifyLocalPublication(Reservation reservation,Physical physical,Claim claim,Publication publication){verifyExclusiveStart(reservation,physical,claim);supervisor.verifyControllerNativeProof(publication.observed());require(publication.reservation().equals(claim.reservation())&&publication.started().equals(claim.evidence())&&entries.containsKey(publication.ledgerCharge()),"Actual locally initialized ledger publication differs from bootstrap claim");Entry root=entries.get(publication.ledgerCharge());require(root.allocation!=null&&publication.backingIdentity().equals(root.allocation.mappingIdentity())&&publication.ledgerAddress().compareTo(root.allocation.base())>=0&&publication.ledgerAddress().compareTo(root.allocation.base().add(BigInteger.valueOf(root.allocation.mappedBytes())))<0,"Actual locally initialized ledger address outside its charged backing");Entry current=entry(reservation);require(current.localPublication==null||current.localPublication.equals(publication),"Actual local mapping publication changed");current.localPublication=publication;}
    synchronized void verifyGatedInitializationPublication(Reservation reservation,Physical physical,Claim claim,Ref actualPublication,String actualFullBackingSha256){
        verifyExclusiveStart(reservation,physical,claim);Entry current=entry(reservation);supervisor.verifyControllerNativeProof(actualPublication);require(current.initializationGate!=null&&current.roleAssignment!=null&&actualFullBackingSha256.matches("[0-9a-f]{64}"),"Actual gated initialization backing not admitted");
        Map<String,Object> proof=supervisor.readNativeAdmissionContent(actualPublication);var gate=current.initializationGate;require("ACTUAL_NATIVE_BOOTSTRAP_GATED_INITIALIZATION_PUBLICATION".equals(proof.get("kind"))&&binding.plan().identity().equals(proof.get("identity"))&&lease.leaseId().equals(proof.get("lease_id"))&&claim.reservation().wire().equals(proof.get("bootstrap_reservation_ref"))&&claim.evidence().wire().equals(proof.get("claim_ref"))&&gate.evidence().wire().equals(proof.get("actual_gate_ref"))&&gate.root().birth().observation().wire().equals(proof.get("actual_root_birth_ref")),"Actual gated initialization publication scope differs");
        List<Entry> population=entries.values().stream().filter(e->claim.equals(e.initialization)).toList();Map<Ref,Entry> expected=new HashMap<>();for(Entry e:population)require(e.state==State.COMMITTED&&gate.equals(e.initializationGate)&&e.roleAssignment!=null&&expected.putIfAbsent(e.allocation.receipt(),e)==null,"Actual gated initialization allocation population differs");
        Set<Ref> seen=new HashSet<>();String currentHash=null;for(Object row:Json.array(proof.get("allocation_readbacks"))){Map<String,Object> readback=Json.object(row);Ref ref=Ref.read(readback.get("allocation_ref"));Entry e=expected.get(ref);require(e!=null&&seen.add(ref)&&e.allocation.mappingIdentity().equals(readback.get("mapping_identity"))&&Long.toString(e.allocation.mappedBytes()).equals(readback.get("mapped_bytes"))&&readback.get("sha256") instanceof String hash&&hash.matches("[0-9a-f]{64}"),"Actual gated initialized backing readback population differs");if(e==current)currentHash=Json.text(readback.get("sha256"));}
        require(seen.equals(expected.keySet())&&actualFullBackingSha256.equals(currentHash)&&current.gatedPublication==null,"Actual gated initialized backing bytes differ from protected publication");current.gatedPublication=actualPublication;
    }

    synchronized LocalLedgerTransaction beginLocalLedgerTransaction(Reservation reservation,Admission admission,Publication publication){
        Entry e=entry(reservation);checkOpen();checkPrePayload();require(e.state==State.COMMITTED&&!e.delegated&&e.ledgerTransaction==null&&e.localPublication!=null&&e.localPublication.equals(publication)&&e.roleAssignment!=null&&e.initialization!=null&&e.initialization.reservation().equals(admission.reserveReceipt())&&e.initialization.evidence().equals(publication.started())&&e.allocation.equals(admission.ledger().allocation()),"Actual common ledger pre-payload reservation transaction unavailable");
        Map<String,Object> role=supervisor.readNativeAdmissionContent(e.roleAssignment);require("COMMON_LEDGER".equals(role.get("role"))&&admission.ledger().address().equals(publication.ledgerAddress()),"Actual selected common ledger allocation role differs");
        List<Region> read=new ArrayList<>();read.add(admission.ledger());for(var table:List.of(admission.counters(),admission.depths(),admission.denials())){read.add(table.descriptor());if(table.backing()!=null)read.add(table.backing());}require(read.stream().allMatch(r->r.allocation().equals(e.allocation)),"Actual initial ledger read regions differ from the same allocated view");
        List<Span> spans=new ArrayList<>();var ordered=admission.initialCounters().keySet().stream().sorted(Comparator.comparingInt((R8ManagedMeter.CounterKey k)->k.metric().code).thenComparingLong(R8ManagedMeter.CounterKey::scopeIdentity)).toList();require(admission.initialCounters().keySet().containsAll(binding.demand().keySet()),"Actual native reservation counter population differs");
        for(int i=0;i<ordered.size();i++)if(binding.demand().getOrDefault(ordered.get(i),0L)>0)spans.add(new Span(admission.counters().backing(),Math.addExact(Math.multiplyExact((long)i,R8NativeSidecars.stride("BudgetCounterRecord")),R8NativeSidecars.fieldOffset("BudgetCounterRecord","reserved")),8));
        Set<R8ProtectedNativeManagedPlan.Worker> workers=new HashSet<>();for(var frame:admission.frames()){workers.add(frame.worker());if(binding.frameDemand().getOrDefault(frame.worker(),0L)>0)spans.add(new Span(admission.depths().backing(),Math.addExact(Math.multiplyExact((long)frame.ordinal(),R8NativeSidecars.stride("FrameDepthRecord")),R8NativeSidecars.fieldOffset("FrameDepthRecord","reserved_depth")),8));}require(workers.containsAll(binding.frameDemand().keySet()),"Actual native reservation frame population differs");
        Ref actual=retain("native-ledger-reservation-start",Json.obj("kind","ACTUAL_NATIVE_LEDGER_PREPAYLOAD_RESERVATION_START","identity",binding.plan().identity(),"lease_id",lease.leaseId(),"allocation_ref",e.allocation.receipt().wire(),"actual_local_publication_ref",publication.observed().wire(),"actual_initialization_start_ref",e.initialization.evidence().wire(),"actual_native_payload_not_started",true,"read_regions",read.stream().map(r->Json.obj("address",r.address().toString(),"bytes",Long.toString(r.bytes()))).toList(),"write_spans",spans.stream().map(s->Json.obj("region",s.region().address().toString(),"offset",Long.toString(s.offset()),"bytes",Integer.toString(s.bytes()))).toList()));
        LocalLedgerTransaction transaction=new LocalLedgerTransaction(LocalTransactionKind.RESERVE,e.allocation,read,spans,actual);e.ledgerTransaction=transaction;return transaction;
    }
    synchronized boolean canSettleLocal(Reservation reservation){Entry entry=entry(reservation);R8ActorLedger.Snapshot actor=supervisor.nativeActorAuthority().ledger().snapshot();return entry.state==State.COMMITTED&&!entry.delegated&&entry.ledgerTransactionCompletion!=null&&entry.settlementTransaction==null&&!transferred&&unknown==0&&!actor.nativeDelegated()&&!actor.unresolved()&&actor.actors().stream().noneMatch(row->row.actor().admission().intent().domain()==R8ActorLedger.Domain.NATIVE);}
    synchronized LocalLedgerTransaction beginLocalLedgerSettlement(Reservation reservation,Ref priorReceipt){Entry entry=entry(reservation);require(canSettleLocal(reservation),"Actual unexposed local native ledger unused settlement unavailable");checkNoNativePayload();supervisor.verifyControllerNativeProof(priorReceipt);Map<String,Object> source=supervisor.readNativeAdmissionContent(priorReceipt);require("AIC.ProtectedNativeManagedReceipt/1".equals(source.get("schema"))&&lease.wire().equals(source.get("lease"))&&"RESERVE".equals(source.get("transition"))&&entry.ledgerTransactionCompletion.artifactId().equals(source.get("native_reservation")),"Actual prior local native ledger reservation receipt differs");Ref evidence=retain("native-ledger-local-settlement-start",Json.obj("kind","ACTUAL_NATIVE_LEDGER_LOCAL_UNUSED_SETTLEMENT_START","identity",binding.plan().identity(),"lease_id",lease.leaseId(),"allocation_ref",entry.allocation.receipt().wire(),"reserve_transaction_ref",entry.ledgerTransaction.evidence().wire(),"reserve_completion_ref",entry.ledgerTransactionCompletion.wire(),"prior_receipt_ref",priorReceipt.wire(),"actual_native_payload_not_started",true));LocalLedgerTransaction tx=new LocalLedgerTransaction(LocalTransactionKind.SETTLE,entry.allocation,entry.ledgerTransaction.readRegions(),entry.ledgerTransaction.writeSpans(),evidence);entry.settlementTransaction=tx;return tx;}
    synchronized void verifyLocalLedgerTransaction(Reservation reservation,Physical physical,LocalLedgerTransaction transaction){Entry e=entry(reservation);if(transaction.kind()==LocalTransactionKind.RESERVE){checkOpen();checkPrePayload();}else checkNoNativePayload();supervisor.verifyControllerNativeProof(transaction.evidence());boolean owns=transaction.kind()==LocalTransactionKind.RESERVE?e.ledgerTransaction==transaction&&e.ledgerTransactionCompletion==null:e.settlementTransaction==transaction&&e.settlementTransactionCompletion==null&&e.ledgerTransactionCompletion!=null;require(e.state==State.COMMITTED&&e.physical.equals(physical)&&e.allocation.equals(transaction.allocation())&&owns&&!e.delegated&&!transferred&&unknown==0,"Actual local ledger transaction no longer exclusive");}
    synchronized void finishLocalLedgerTransaction(Reservation reservation,LocalLedgerTransaction transaction,Ref completion){Entry e=entry(reservation);verifyLocalLedgerTransaction(reservation,e.physical,transaction);supervisor.verifyControllerNativeProof(completion);Map<String,Object> source=supervisor.readNativeAdmissionContent(completion);String kind=transaction.kind()==LocalTransactionKind.RESERVE?"ACTUAL_NATIVE_LEDGER_PREPAYLOAD_RESERVATION_COMPLETE":"ACTUAL_NATIVE_LEDGER_LOCAL_UNUSED_SETTLEMENT_COMPLETE";require(kind.equals(source.get("kind"))&&binding.plan().identity().equals(source.get("identity"))&&lease.leaseId().equals(source.get("lease_id"))&&transaction.evidence().wire().equals(source.get("transaction_ref"))&&e.allocation.receipt().wire().equals(source.get("allocation_ref")),"Actual native ledger transaction completion differs");if(transaction.kind()==LocalTransactionKind.RESERVE)e.ledgerTransactionCompletion=completion;else e.settlementTransactionCompletion=completion;}
    synchronized void acceptVerifiedManagedSettlement(Ref receipt){require(verifiedManagedSettlement==null,"Actual native managed settlement already accepted");supervisor.verifyControllerNativeProof(receipt);Map<String,Object> proof=supervisor.readNativeAdmissionContent(receipt);require("AIC.ProtectedNativeManagedReceipt/1".equals(proof.get("schema"))&&lease.wire().equals(proof.get("lease"))&&"SETTLE".equals(proof.get("transition"))&&Boolean.TRUE.equals(proof.get("unused_proved")),"Actual verified native managed settlement scope differs");verifiedManagedSettlement=receipt;}
    synchronized Ref localLedgerTransactionCompletion(Reservation reservation){Entry e=entry(reservation);require(e.state==State.COMMITTED&&e.ledgerTransactionCompletion!=null,"Actual completed native ledger reservation unavailable");supervisor.verifyControllerNativeProof(e.ledgerTransactionCompletion);return e.ledgerTransactionCompletion;}
    private record CounterLocation(Region region,int rowOffset,RecordImage row){}
    private CounterLocation rootCounter(Admission admission,R8NativeInitialLedgerCapture capture,Metric metric){
        List<CounterKey> keys=admission.initialCounters().keySet().stream().sorted(Comparator.comparingInt((CounterKey key)->key.metric().code).thenComparingLong(CounterKey::scopeIdentity)).toList();
        CounterKey key=new CounterKey(metric,binding.runtime().ledgerId());int ordinal=keys.indexOf(key);require(ordinal>=0,"Actual native root counter absent");
        Region region=admission.counters().backing();int offset=Math.multiplyExact(ordinal,R8NativeSidecars.stride("BudgetCounterRecord"));
        RecordImage row=R8NativeSidecars.decode("BudgetCounterRecord",capture.read(region.address(),Math.toIntExact(region.bytes()),BigInteger.valueOf(region.charge())),offset);
        R8NativeSidecars.verifyBudgetCounter(row,capture);
        require(row.word("metric_code").equals(BigInteger.valueOf(metric.code))&&row.word("scope_identity").equals(BigInteger.valueOf(binding.runtime().ledgerId()))
                &&row.word("counter_id").equals(BigInteger.valueOf(admission.initialCounters().get(key).id())),"Actual native root counter identity or ordinal differs");
        return new CounterLocation(region,offset,row);
    }
    private static long counterValue(CounterLocation location,String field){return location.row().word(field).longValueExact();}
    private long ownedHold(R8NativeLocalLedgerReservation.Result actual,Metric metric){
        var amount=actual.receipt().counters().get(new CounterKey(metric,binding.runtime().ledgerId()));
        if(amount==null)return 0;
        require(amount.spent()==0&&amount.live()==0&&amount.unknown()==0,"Actual root lease counter reservation was previously consumed");
        return amount.held();
    }
    private RootCounterDelta rootDelta(Metric metric,RootCounterSource source,CounterLocation location){
        long used=counterValue(location,"used"),held=counterValue(location,"reserved"),unknown=counterValue(location,"unknown_hold"),limit=counterValue(location,"limit");
        require(used>=0&&held>0&&unknown==0&&used<limit&&held<=limit-used,"Actual root counter conversion exceeds existing hold or selected cap");
        Span usedSpan=new Span(location.region(),Math.addExact(location.rowOffset(),R8NativeSidecars.fieldOffset("BudgetCounterRecord","used")),8);
        Span heldSpan=new Span(location.region(),Math.addExact(location.rowOffset(),R8NativeSidecars.fieldOffset("BudgetCounterRecord","reserved")),8);
        return new RootCounterDelta(new CounterKey(metric,binding.runtime().ledgerId()),source,usedSpan,used,Math.addExact(used,1),heldSpan,held,held-1);
    }
    /** One exact root/thread conversion, only after the reserve bytes are mapped into the actual suspended native root. */
    synchronized RootLedgerTransaction beginWindowsRootAccounting(Reservation reserved,Admission admission,Publication publication,R8NativeLocalLedgerReservation.Result reserve,
                        R8ProtectedActorAuthority.NativeGate gate,R8WindowsGuard.RootThreadIdentity primary)throws R8ExecutionGuard.GuardFailure{
        Entry e=entry(reserved);checkOpen();verifyGate(gate);
        require("SUSPENDED_NATIVE_IMAGE".equals(gate.phase())&&e.state==State.COMMITTED&&e.delegated&&e.rootAccounting==null&&e.rootAccountingTarget==null&&e.rootAccountingCompletion==null&&e.targetRetirement==null&&e.targetInitializedObservation==null
                &&e.targetObservation!=null&&e.ledgerTransactionCompletion!=null&&e.ledgerTransactionCompletion.equals(reserve.actualMutation())&&e.settlementTransaction==null
                &&e.localPublication!=null&&e.localPublication.equals(publication)&&e.allocation.equals(admission.ledger().allocation()),"Actual guarded common ledger root accounting unavailable or already attempted");
        require("COMMON_LEDGER".equals(supervisor.readNativeAdmissionContent(bootstrapRoleAssignment(reserved)).get("role")),"Actual root accounting allocation role differs");
        reserve.verify(lease,binding,reserve.receipt(),supervisor);
        R8ProtectedActorAuthority actors=supervisor.nativeActorAuthority();R8ActorLedger.NativeAdmission slice=actors.activeNativeAdmission(binding.plan().operationId());
        require(actors.actualNativeRoot(slice).equals(gate.root())&&!slice.meterClaimed(binding.runtime())&&slice.rootCharge()!=null,"Actual native root meter was previously bound or root differs");
        Object actualHostGate=actors.nativeGateAccess(binding.plan().operationId());
        require(actualHostGate instanceof R8WindowsGuard.NativeRootGate,"Actual Windows primary thread gate unavailable");
        R8WindowsGuard.NativeRootGate hostGate=(R8WindowsGuard.NativeRootGate)actualHostGate;
        require(hostGate.proof().equals(gate)&&hostGate.primaryThread(gate.root()).equals(primary)&&primary.processId()==gate.root().birth().identity().pid()&&primary.threadId()>0&&primary.creationTicks()!=0,"Actual guarded primary thread identity differs");
        Map<String,Object> target=targetProof(e,gate,e.targetObservation,"ACTUAL_NATIVE_BOOTSTRAP_TARGET_VIEW"),completion=supervisor.readNativeAdmissionContent(e.ledgerTransactionCompletion);
        String digest=Json.text(completion.get("actual_full_backing_sha256"));
        require(digest.matches("[0-9a-f]{64}")&&e.ledgerTransactionCompletion.wire().equals(target.get("actual_ledger_reservation_completion_ref"))&&digest.equals(target.get("local_and_target_sha256")),"Actual root target does not hold the completed reservation bytes");
        CounterLocation process=rootCounter(admission,reserve.after(),Metric.PROCESS_TREE_LIMIT),child=rootCounter(admission,reserve.after(),Metric.CHILD_COUNT),thread=rootCounter(admission,reserve.after(),Metric.NATIVE_THREADS);
        CounterLocation preThread=rootCounter(admission,reserve.before(),Metric.NATIVE_THREADS);
        require(counterValue(process,"used")==slice.priorProcessCount()&&counterValue(child,"used")==slice.priorChildCount()
                &&ownedHold(reserve,Metric.PROCESS_TREE_LIMIT)>=1&&counterValue(process,"reserved")>=ownedHold(reserve,Metric.PROCESS_TREE_LIMIT),"Actual root process slot not held by this lease");
        require(admission.frames().size()==1&&counterValue(preThread,"used")==0&&counterValue(preThread,"reserved")==1&&counterValue(preThread,"unknown_hold")==0
                &&counterValue(thread,"used")==0&&counterValue(thread,"reserved")==Math.addExact(1,ownedHold(reserve,Metric.NATIVE_THREADS))&&counterValue(thread,"unknown_hold")==0,
                "Actual root primary thread does not have the unique bootstrap pre-admission hold");
        var frame=admission.frames().get(0);supervisor.verifyControllerNativeProof(frame.admission());Map<String,Object> worker=supervisor.readNativeAdmissionContent(frame.admission());
        require("ACTUAL_NATIVE_WORKER_PRE_ADMISSION".equals(worker.get("kind"))&&binding.plan().identity().equals(worker.get("identity"))&&lease.leaseId().equals(worker.get("lease_id"))
                &&Long.toString(frame.worker().id()).equals(worker.get("worker_id"))&&Long.toString(frame.worker().generation()).equals(worker.get("worker_generation"))
                &&"RESERVED".equals(worker.get("physical_thread_slot_state")),"Actual root primary thread worker pre-admission proof differs");
        List<RootCounterDelta> deltas=new ArrayList<>();deltas.add(rootDelta(Metric.PROCESS_TREE_LIMIT,RootCounterSource.LEASE_PROCESS,process));
        if(slice.rootCharge()==R8ActorLedger.Charge.PROCESS_AND_CHILD){
            require(ownedHold(reserve,Metric.CHILD_COUNT)>=1&&counterValue(child,"reserved")>=ownedHold(reserve,Metric.CHILD_COUNT),"Actual root child slot not held by this lease");
            deltas.add(rootDelta(Metric.CHILD_COUNT,RootCounterSource.LEASE_CHILD,child));
        }
        deltas.add(rootDelta(Metric.NATIVE_THREADS,RootCounterSource.BOOTSTRAP_PRIMARY_THREAD,thread));
        Ref start=retain("native-windows-root-ledger-accounting-start",Json.obj("kind","ACTUAL_NATIVE_WINDOWS_ROOT_LEDGER_ACCOUNTING_START","identity",binding.plan().identity(),"lease_id",lease.leaseId(),
                "allocation_ref",e.allocation.receipt().wire(),"actual_ledger_reservation_completion_ref",reserve.actualMutation().wire(),"actual_reserved_snapshot_ref",reserve.after().snapshotRef().wire(),"actual_reservation_receipt_ref",reserve.receipt().evidence().wire(),"initial_target_view_ref",e.targetObservation.wire(),
                "actual_root_gate_ref",gate.evidence().wire(),"actual_root_birth_ref",gate.root().birth().observation().wire(),"native_admission_ref",slice.priorAdmission().wire(),"actual_primary_thread_id",Long.toUnsignedString(primary.threadId()),"actual_primary_thread_creation_ticks",Long.toUnsignedString(primary.creationTicks()),
                "expected_before_full_sha256",digest,"counter_deltas",deltas.stream().map(RootCounterDelta::wire).toList(),"actual_native_payload_unstarted",true));
        e.rootAccounting=new RootLedgerTransaction(e.allocation,e.ledgerTransaction.readRegions(),deltas,reserve.actualMutation(),e.targetObservation,reserve.after().snapshotRef(),digest,gate,primary,start);
        return e.rootAccounting;
    }
    synchronized void verifyWindowsRootAccounting(Reservation reservation,Physical physical,RootLedgerTransaction transaction){
        Entry e=entry(reservation);checkOpen();verifyGate(transaction.gate());supervisor.verifyControllerNativeProof(transaction.evidence());
        require(e.state==State.COMMITTED&&e.physical.equals(physical)&&e.allocation.equals(transaction.allocation())&&e.rootAccounting==transaction&&e.rootAccountingCompletion==null
                &&e.delegated&&e.targetRetirement==null&&e.targetObservation.equals(transaction.originalTargetView())&&e.ledgerTransactionCompletion.equals(transaction.reserveCompletion()),"Actual root ledger accounting no longer exclusive");
    }
    synchronized void observeWindowsRootAccountingTarget(Reservation reservation,Physical physical,RootLedgerTransaction tx,Ref actualTarget){
        verifyWindowsRootAccounting(reservation,physical,tx);Entry e=entry(reservation);
        Map<String,Object> proof=targetProof(e,tx.gate(),actualTarget,"ACTUAL_NATIVE_BOOTSTRAP_ROOT_ACCOUNTING_TARGET_VIEW");
        require(e.rootAccountingTarget==null&&tx.evidence().wire().equals(proof.get("actual_root_accounting_transaction_ref"))&&tx.originalTargetView().wire().equals(proof.get("initial_target_view_ref"))&&tx.reserveCompletion().wire().equals(proof.get("actual_ledger_reservation_completion_ref"))
                &&tx.expectedBeforeSha256().equals(proof.get("before_full_backing_sha256"))&&proof.get("local_and_target_sha256") instanceof String digest&&digest.matches("[0-9a-f]{64}"),"Actual root target accounting view differs");
        e.rootAccountingTarget=actualTarget;
    }
    synchronized void finishWindowsRootAccounting(Reservation reservation,RootLedgerTransaction tx,R8WindowsRootLedgerAccounting.Result actual){
        Entry e=entry(reservation);verifyWindowsRootAccounting(reservation,e.physical,tx);
        require(e.rootAccountingTarget!=null&&e.rootAccountingTarget.equals(actual.actualTargetView())&&tx.expectedBeforeSha256().equals(actual.beforeFullSha256()),"Actual root target accounting observation unavailable");
        supervisor.verifyControllerNativeProof(actual.completion());actual.before().verifyCaptured(lease,binding.actualControllerAdmission());actual.after().verifyCaptured(lease,binding.actualControllerAdmission());
        Map<String,Object> source=supervisor.readNativeAdmissionContent(actual.completion());
        Map<String,Object> target=targetProof(e,tx.gate(),actual.actualTargetView(),"ACTUAL_NATIVE_BOOTSTRAP_ROOT_ACCOUNTING_TARGET_VIEW");
        Map<CounterKey,Long> consumed=new LinkedHashMap<>();for(RootCounterDelta delta:tx.deltas())if(delta.source()!=RootCounterSource.BOOTSTRAP_PRIMARY_THREAD)consumed.put(delta.key(),1L);
        Map<String,Object> consumedWire=new LinkedHashMap<>();consumed.forEach((key,value)->consumedWire.put(key.metric().field+"/"+key.scopeIdentity(),Long.toString(value)));
        require(consumed.equals(actual.leaseConsumed())&&actual.bootstrapPrimaryThreadConsumed()==1&&"ACTUAL_NATIVE_WINDOWS_ROOT_LEDGER_ACCOUNTING_COMPLETE".equals(source.get("kind"))
                &&binding.plan().identity().equals(source.get("identity"))&&lease.leaseId().equals(source.get("lease_id"))&&e.allocation.receipt().wire().equals(source.get("allocation_ref"))
                &&tx.evidence().wire().equals(source.get("transaction_ref"))&&tx.reserveCompletion().wire().equals(source.get("actual_ledger_reservation_completion_ref"))
                &&tx.originalTargetView().wire().equals(source.get("initial_target_view_ref"))&&actual.actualTargetView().wire().equals(source.get("actual_root_accounted_target_view_ref"))
                &&actual.before().snapshotRef().wire().equals(source.get("before_snapshot_ref"))&&actual.after().snapshotRef().wire().equals(source.get("after_snapshot_ref"))
                &&actual.beforeFullSha256().equals(source.get("before_full_backing_sha256"))&&actual.afterFullSha256().equals(source.get("actual_full_backing_sha256"))
                &&actual.afterFullSha256().equals(target.get("local_and_target_sha256"))&&tx.deltas().stream().map(RootCounterDelta::wire).toList().equals(source.get("counter_deltas"))
                &&tx.gate().evidence().wire().equals(source.get("actual_root_gate_ref"))&&tx.gate().root().birth().observation().wire().equals(source.get("actual_root_birth_ref"))
                &&consumedWire.equals(source.get("lease_owned_consumed_counters"))&&"1".equals(source.get("bootstrap_primary_thread_consumed"))
                &&Long.toUnsignedString(tx.primaryThread().threadId()).equals(source.get("actual_primary_thread_id"))&&Long.toUnsignedString(tx.primaryThread().creationTicks()).equals(source.get("actual_primary_thread_creation_ticks"))
                &&Boolean.TRUE.equals(source.get("all_other_ledger_bytes_verified_preserved"))&&Boolean.TRUE.equals(source.get("actual_native_payload_unstarted")),"Actual Windows root accounting completion differs");
        e.rootAccountingCompletion=actual.completion();
        e.observedRootAccounting=actual;
    }
    synchronized R8WindowsRootLedgerAccounting.Result observedWindowsRootAccounting(Allocation allocation){
        Entry entry=entries.get(allocation.charge());
        require(entry!=null&&allocation.equals(entry.allocation),"Actual native root accounting allocation differs");
        if(entry.observedRootAccounting!=null)supervisor.verifyControllerNativeProof(entry.observedRootAccounting.completion());
        return entry.observedRootAccounting;
    }

    /** Actual initial accounting is exported once to the native ledger; after transfer no local budget substitute may admit payload allocation. */
    synchronized Snapshot snapshot(){
        checkOpen();checkPrePayload();require(unknown==0,"Unknown native prebootstrap backing precludes live-ledger admission");List<Allocation> allocations=entries.values().stream().filter(e->e.state==State.COMMITTED).map(e->e.allocation).toList();
        Ref proof=retain("native-heap-bootstrap-accounting",Json.obj("kind","ACTUAL_NATIVE_BOOTSTRAP_HEAP_ACCOUNTING","identity",binding.plan().identity(),"lease_id",lease.leaseId(),"native_heap_limit",Long.toString(limit),"used",Long.toString(used),"reserved",Long.toString(reserved),"unknown",Long.toString(unknown),"next_identity",Long.toString(nextIdentity),"allocation_receipts",allocations.stream().map(a->a.receipt().wire()).toList(),"all_reservation_evidence",entries.values().stream().map(e->e.last.wire()).toList()));lastSnapshot=new Snapshot(used,reserved,unknown,nextIdentity,proof,allocations);return lastSnapshot;
    }
    /** Close local-only retirement before the first effect that might give a native actor access. */
    synchronized void beginDelegation(Reservation reservation,Ref actualMappingAdmission){Entry entry=entry(reservation);checkOpen();checkPrePayload();supervisor.verifyControllerNativeProof(actualMappingAdmission);require(entry.state==State.COMMITTED&&!entry.delegated&&entry.knownRetirement==null,"Actual native backing cannot be delegated");Map<String,Object> source=supervisor.readNativeAdmissionContent(actualMappingAdmission);require("ACTUAL_NATIVE_BOOTSTRAP_MAPPING_ADMISSION".equals(source.get("kind"))&&binding.plan().identity().equals(source.get("identity"))&&lease.leaseId().equals(source.get("lease_id"))&&entry.allocation.receipt().wire().equals(source.get("allocation_ref")),"Actual native mapping delegation admission differs");verifyLedgerReservationBeforeDelegation(entry,source);entry.delegated=true;entry.delegation=actualMappingAdmission;}
    synchronized void beginGatedDelegation(Reservation reservation,Ref actualMappingAdmission,R8ProtectedActorAuthority.NativeGate gate){Entry entry=entry(reservation);checkOpen();verifyGate(gate);supervisor.verifyControllerNativeProof(actualMappingAdmission);require(entry.state==State.COMMITTED&&!entry.delegated&&entry.knownRetirement==null&&entry.roleAssignment!=null,"Actual gated native backing cannot be delegated");Map<String,Object> source=supervisor.readNativeAdmissionContent(actualMappingAdmission);require("ACTUAL_NATIVE_BOOTSTRAP_MAPPING_ADMISSION".equals(source.get("kind"))&&binding.plan().identity().equals(source.get("identity"))&&lease.leaseId().equals(source.get("lease_id"))&&entry.allocation.receipt().wire().equals(source.get("allocation_ref"))&&gate.evidence().wire().equals(source.get("actual_gate_ref"))&&gate.root().birth().observation().wire().equals(source.get("actual_root_birth_ref")),"Actual gated native mapping delegation admission differs");verifyLedgerReservationBeforeDelegation(entry,source);entry.delegated=true;entry.delegation=actualMappingAdmission;}
    private void verifyLedgerReservationBeforeDelegation(Entry entry,Map<String,Object> source){if(entry.roleAssignment==null)return;Map<String,Object> role=supervisor.readNativeAdmissionContent(entry.roleAssignment);if("COMMON_LEDGER".equals(role.get("role"))){Ref completion=localLedgerTransactionCompletion(entry.reservation);require(entry.settlementTransaction==null&&completion.wire().equals(source.get("actual_ledger_reservation_completion_ref")),"Actual common ledger target delegation omitted its physically reserved active lease");}}
    synchronized void verifyBootstrapDelegation(Reservation reservation,Ref exact){Entry entry=entry(reservation);supervisor.verifyControllerNativeProof(exact);require(entry.state==State.COMMITTED&&entry.delegated&&exact.equals(entry.delegation),"Actual native mapping delegation differs");}
    synchronized void observeWindowsTargetView(Reservation reservation,Ref mappingAdmission,R8ProtectedActorAuthority.NativeGate gate,Ref actualView){Entry entry=entry(reservation);verifyBootstrapDelegation(reservation,mappingAdmission);verifyGate(gate);targetProof(entry,gate,actualView,"ACTUAL_NATIVE_BOOTSTRAP_TARGET_VIEW");require(entry.targetObservation==null&&entry.targetRetirement==null,"Actual native target view already observed or retired");entry.targetObservation=actualView;}
    synchronized void observeWindowsInitializedView(Reservation reservation,Ref mappingAdmission,R8ProtectedActorAuthority.NativeGate gate,Ref actualView){Entry entry=entry(reservation);verifyBootstrapDelegation(reservation,mappingAdmission);verifyGate(gate);Map<String,Object> proof=targetProof(entry,gate,actualView,"ACTUAL_NATIVE_BOOTSTRAP_TARGET_INITIALIZED_VIEW");require(entry.targetObservation!=null&&entry.targetInitializedObservation==null&&entry.targetRetirement==null&&entry.gatedPublication!=null&&entry.targetObservation.wire().equals(proof.get("initial_target_view_ref"))&&entry.gatedPublication.wire().equals(proof.get("actual_gated_initialization_publication_ref")),"Actual initialized native target view differs from gated publication");entry.targetInitializedObservation=actualView;}
    private Map<String,Object> targetProof(Entry entry,R8ProtectedActorAuthority.NativeGate gate,Ref actualView,String kind){supervisor.verifyControllerNativeProof(actualView);Map<String,Object> proof=supervisor.readNativeAdmissionContent(actualView);require("SUSPENDED_NATIVE_IMAGE".equals(gate.phase())&&kind.equals(proof.get("kind"))&&binding.plan().identity().equals(proof.get("identity"))&&lease.leaseId().equals(proof.get("lease_id"))&&entry.allocation.receipt().wire().equals(proof.get("allocation_ref"))&&entry.delegation.wire().equals(proof.get("mapping_admission_ref"))&&gate.root().birth().observation().wire().equals(proof.get("actual_root_birth_ref"))&&gate.evidence().wire().equals(proof.get("actual_gate_ref"))&&entry.allocation.mappingIdentity().equals(proof.get("target_mapping_identity"))&&entry.allocation.base().toString().equals(proof.get("target_region_address"))&&Long.toString(entry.allocation.mappedBytes()).equals(proof.get("target_region_bytes"))&&"PAGE_READWRITE".equals(proof.get("target_current_protection"))&&Boolean.TRUE.equals(proof.get("actual_complete_target_byte_readback"))&&Boolean.TRUE.equals(proof.get("actual_exact_same_va")),"Actual guarded Windows target backing readback differs");return proof;}
    synchronized void observeWindowsTargetRetirement(Reservation reservation,Ref actualRetirement){Entry entry=entry(reservation);supervisor.verifyControllerNativeProof(actualRetirement);Map<String,Object> proof=supervisor.readNativeAdmissionContent(actualRetirement);require(entry.delegated&&entry.targetRetirement==null&&"ACTUAL_NATIVE_BOOTSTRAP_MAPPING_RETIREMENT".equals(proof.get("kind"))&&binding.plan().identity().equals(proof.get("identity"))&&lease.leaseId().equals(proof.get("lease_id"))&&entry.allocation.receipt().wire().equals(proof.get("allocation_ref"))&&entry.delegation.wire().equals(proof.get("mapping_admission_ref"))&&Boolean.TRUE.equals(proof.get("all_references_retired"))&&(entry.targetObservation==null?Boolean.TRUE.equals(proof.get("actual_target_view_not_created")):entry.targetObservation.wire().equals(proof.get("target_view_ref"))),"Actual Windows native target reference retirement differs");entry.targetRetirement=actualRetirement;}
    synchronized void verifyWindowsTargetView(Reservation reservation,Ref exact,R8ProtectedActorAuthority.NativeGate gate){
        Entry entry=entry(reservation);
        verifyGate(gate);
        require(entry.state==State.COMMITTED&&entry.delegated&&entry.targetRetirement==null&&entry.targetObservation!=null,"Actual live Windows protected target mapping unavailable");
        boolean rootAccounted=entry.rootAccounting!=null,initialized=entry.targetInitializedObservation!=null;
        require(!rootAccounted||entry.rootAccountingCompletion!=null&&entry.rootAccountingTarget!=null,"Actual Windows common ledger root accounting is in progress");
        Ref current=rootAccounted?entry.rootAccountingTarget:initialized?entry.targetInitializedObservation:entry.targetObservation;
        require(current.equals(exact),"Actual Windows target observation is stale or belongs to another backing");
        targetProof(entry,gate,current,rootAccounted?"ACTUAL_NATIVE_BOOTSTRAP_ROOT_ACCOUNTING_TARGET_VIEW":initialized?"ACTUAL_NATIVE_BOOTSTRAP_TARGET_INITIALIZED_VIEW":"ACTUAL_NATIVE_BOOTSTRAP_TARGET_VIEW");
    }
    synchronized void verifyWindowsLiveTargetView(Allocation allocation,Ref exactRole,Ref exactView,R8ProtectedActorAuthority.LiveWindowsRoot live,Ref actualContinuity){
        require(transferred,"Actual native heap custody has not been transferred");
        supervisor.nativeActorAuthority().verifyLiveWindowsRoot(binding.plan().operationId(),live);
        Entry entry=entries.get(allocation.charge());
        require(entry!=null&&entry.state==State.COMMITTED&&allocation.equals(entry.allocation)&&entry.delegated
                &&entry.targetRetirement==null&&Objects.equals(entry.roleAssignment,exactRole),"Actual live native backing/role ownership unavailable");
        Ref current=entry.rootAccountingTarget!=null?entry.rootAccountingTarget:entry.targetInitializedObservation!=null?entry.targetInitializedObservation:entry.targetObservation;
        require(current!=null&&current.equals(exactView),"Actual live native backing refers to a different pre-payload mapping");
        supervisor.verifyControllerNativeProof(actualContinuity);
        Map<String,Object> proof=supervisor.readNativeAdmissionContent(actualContinuity);
        require("ACTUAL_NATIVE_WINDOWS_LIVE_MAPPING_CONTINUITY".equals(proof.get("kind"))
                &&binding.plan().identity().equals(proof.get("identity"))&&lease.leaseId().equals(proof.get("lease_id"))
                &&allocation.receipt().wire().equals(proof.get("allocation_ref"))&&exactRole.wire().equals(proof.get("role_ref"))&&exactView.wire().equals(proof.get("pre_payload_target_view_ref"))
                &&live.gate().evidence().wire().equals(proof.get("actual_root_gate_ref"))&&live.root().birth().observation().wire().equals(proof.get("actual_root_birth_ref"))
                &&live.startup().wire().equals(proof.get("actual_startup_ref"))&&live.resume().wire().equals(proof.get("actual_root_resume_ref"))
                &&allocation.mappingIdentity().equals(proof.get("actual_mapping_identity"))&&Boolean.TRUE.equals(proof.get("actual_retained_shared_backing_identity_verified"))
                &&Boolean.TRUE.equals(proof.get("actual_no_replacement_or_unmediated_unmap")),"Actual live native shared mapping continuity proof unavailable");
        supervisor.verifyControllerNativeProof(Ref.read(proof.get("actual_independent_continuity_source_ref")));
    }
    synchronized Snapshot initialAccounting(){require(lastSnapshot!=null&&lastSnapshot.used()==used&&lastSnapshot.reserved()==0&&reserved==0&&unknown==0&&lastSnapshot.unknown()==0&&lastSnapshot.nextIdentity()==nextIdentity,"Actual initial coherent native accounting differs from current allocation identity population");return lastSnapshot;}
    private List<Ref> actualTargetViews(Snapshot snapshot){
        List<Ref> views=new ArrayList<>();
        for(Allocation allocation:snapshot.allocations()){
            Entry entry=entries.get(allocation.charge());
            require(entry!=null&&entry.state==State.COMMITTED&&entry.allocation.equals(allocation)&&entry.delegated&&entry.delegation!=null&&entry.roleAssignment!=null&&entry.targetObservation!=null&&entry.targetRetirement==null,"Actual target observation missing for an admitted bootstrap allocation");
            Map<String,Object> assigned=supervisor.readNativeAdmissionContent(entry.roleAssignment);
            Map<String,Object> observed=supervisor.readNativeAdmissionContent(entry.targetObservation);
            require(entry.roleAssignment.wire().equals(observed.get("actual_role_assignment_ref")),"Actual target observation belongs to another startup role");
            String role=Json.text(assigned.get("role"));
            if("COMMON_LEDGER".equals(role)){
                require(entry.ledgerTransactionCompletion!=null&&entry.rootAccounting!=null&&entry.rootAccountingCompletion!=null&&entry.rootAccountingTarget!=null
                        &&entry.gatedPublication==null&&entry.targetInitializedObservation==null&&"LOCALLY_INITIALIZED".equals(observed.get("source_content")),"Actual common ledger startup root accounting proof missing");
                views.add(entry.rootAccountingTarget);
            }else if(Set.of("PRIVATE_CALL_DIRECTORY","PRIVATE_CALL_RECORDS","PRIVATE_CALL_RETENTION").contains(role)){
                // These three backings have a separate trusted native initialization after the
                // guarded ledger handoff. Their first mapping must still have remained virgin.
                require(entry.gatedPublication==null&&entry.targetInitializedObservation==null&&"FRESH_ZERO".equals(observed.get("source_content"))&&Boolean.TRUE.equals(observed.get("actual_complete_target_zero_readback")),"Actual private-call startup backing is not the admitted virgin mapping");
                views.add(entry.targetObservation);
            }else{
                require(entry.gatedPublication!=null&&entry.targetInitializedObservation!=null,"Actual startup backing lacks completed gated initialization");
                views.add(entry.targetInitializedObservation);
            }
        }
        return List.copyOf(views);
    }
    synchronized Ref publishWindowsCustody(Snapshot snapshot,R8ProtectedActorAuthority.NativeGate gate,Allocation ledger,R8NativeLocalLedgerReservation.Result reservation,R8WindowsRootLedgerAccounting.Result rootAccounting){
        checkOpen();verifyGate(gate);require("SUSPENDED_NATIVE_IMAGE".equals(gate.phase())&&snapshot.equals(initialAccounting()),"Actual native custody gate or accounting differs");Entry root=entry(reservationFor(ledger));require(root.ledgerTransactionCompletion!=null&&root.ledgerTransactionCompletion.equals(reservation.actualMutation())&&root.targetObservation!=null&&root.targetRetirement==null,"Actual common ledger target reservation observation unavailable");reservation.verify(lease,binding,reservation.receipt(),supervisor);
        Map<String,Object> target=targetProof(root,gate,root.targetObservation,"ACTUAL_NATIVE_BOOTSTRAP_TARGET_VIEW"),completion=supervisor.readNativeAdmissionContent(root.ledgerTransactionCompletion);require(root.ledgerTransactionCompletion.wire().equals(target.get("actual_ledger_reservation_completion_ref"))&&Objects.equals(completion.get("actual_full_backing_sha256"),target.get("local_and_target_sha256")),"Actual target ledger bytes differ from the verified local lease reservation");
        require(root.rootAccounting!=null&&root.rootAccounting.gate().equals(gate)&&rootAccounting.completion().equals(root.rootAccountingCompletion)&&rootAccounting.actualTargetView().equals(root.rootAccountingTarget)&&rootAccounting.beforeFullSha256().equals(target.get("local_and_target_sha256")),"Actual common ledger native root accounting lineage unavailable");
        Map<String,Object> accounted=targetProof(root,gate,root.rootAccountingTarget,"ACTUAL_NATIVE_BOOTSTRAP_ROOT_ACCOUNTING_TARGET_VIEW");
        require(root.rootAccounting.evidence().wire().equals(accounted.get("actual_root_accounting_transaction_ref"))&&rootAccounting.afterFullSha256().equals(accounted.get("local_and_target_sha256")),"Actual post-root common ledger target readback differs");
        List<Ref> views=actualTargetViews(snapshot);Ref proof=retain("native-bootstrap-ledger-custody",Json.obj("kind","ACTUAL_NATIVE_BOOTSTRAP_LEDGER_CUSTODY","identity",binding.plan().identity(),"lease_id",lease.leaseId(),"initial_accounting_ref",snapshot.actual().wire(),"actual_root_gate_ref",gate.evidence().wire(),"actual_root_birth_ref",gate.root().birth().observation().wire(),"actual_ledger_target_view_ref",root.rootAccountingTarget.wire(),"actual_ledger_reservation_target_view_ref",root.targetObservation.wire(),"actual_ledger_reservation_completion_ref",root.ledgerTransactionCompletion.wire(),"actual_root_accounting_completion_ref",root.rootAccountingCompletion.wire(),"actual_root_accounting_target_view_ref",root.rootAccountingTarget.wire(),"actual_root_accounting_before_snapshot_ref",rootAccounting.before().snapshotRef().wire(),"actual_root_accounting_after_snapshot_ref",rootAccounting.after().snapshotRef().wire(),"actual_target_view_refs",views.stream().map(Ref::wire).toList(),"actual_native_counter_readback_verified",true));transferToNative(snapshot,proof);return proof;
    }
    private void transferToNative(Snapshot snapshot,Ref actualLedgerCustody){checkOpen();supervisor.verifyControllerNativeProof(actualLedgerCustody);require(snapshot.equals(initialAccounting()),"Actual bootstrap accounting differs from the coherent native ledger handoff");List<Ref> views=actualTargetViews(snapshot);Map<String,Object> proof=supervisor.readNativeAdmissionContent(actualLedgerCustody);require("ACTUAL_NATIVE_BOOTSTRAP_LEDGER_CUSTODY".equals(proof.get("kind"))&&snapshot.actual().wire().equals(proof.get("initial_accounting_ref"))&&binding.plan().identity().equals(proof.get("identity"))&&lease.leaseId().equals(proof.get("lease_id"))&&views.stream().map(Ref::wire).toList().equals(proof.get("actual_target_view_refs"))&&Boolean.TRUE.equals(proof.get("actual_native_counter_readback_verified")),"Actual native ledger did not observe the selected bootstrap charge population");transferred=true;}

    synchronized Ref localRetirement(Reservation reservation){Entry entry=entry(reservation);checkNoNativePayload();require(!entry.delegated&&entry.state==State.COMMITTED,"Actual mapping has native references or is not known live");Ref proof=retain("native-heap-bootstrap-local-retirement",Json.obj("kind","ACTUAL_NATIVE_BOOTSTRAP_MAPPING_RETIREMENT","identity",binding.plan().identity(),"lease_id",lease.leaseId(),"allocation_ref",entry.allocation.receipt().wire(),"all_references_retired",true,"local_only_never_delegated",true));entry.knownRetirement=proof;return proof;}
    synchronized Ref gatedLocalRetirement(Reservation reservation,R8ProtectedActorAuthority.NativeGate gate){Entry entry=entry(reservation);verifyGate(gate);require(!entry.delegated&&entry.state==State.COMMITTED&&entry.knownRetirement==null,"Actual local backing has native references or retirement already attempted");Ref proof=retain("native-heap-bootstrap-gated-local-retirement",Json.obj("kind","ACTUAL_NATIVE_BOOTSTRAP_MAPPING_RETIREMENT","identity",binding.plan().identity(),"lease_id",lease.leaseId(),"allocation_ref",entry.allocation.receipt().wire(),"actual_gate_ref",gate.evidence().wire(),"actual_root_birth_ref",gate.root().birth().observation().wire(),"all_references_retired",true,"local_only_never_delegated",true));entry.knownRetirement=proof;return proof;}
    synchronized void verifyRetirement(Reservation reservation,Physical physical,Ref retirement){Entry entry=entry(reservation);require(entry.state==State.COMMITTED&&entry.physical.equals(physical)&&(entry.ledgerTransaction==null||verifiedManagedSettlement!=null),"Actual native backing retirement occurrence or native managed settlement differs");supervisor.verifyControllerNativeProof(retirement);
        if(!retirement.equals(entry.knownRetirement)){Map<String,Object> source=supervisor.readNativeAdmissionContent(retirement);require("ACTUAL_NATIVE_BOOTSTRAP_MAPPING_RETIREMENT".equals(source.get("kind"))&&binding.plan().identity().equals(source.get("identity"))&&lease.leaseId().equals(source.get("lease_id"))&&entry.allocation.receipt().wire().equals(source.get("allocation_ref"))&&Boolean.TRUE.equals(source.get("all_references_retired")),"Actual all-reference native backing retirement proof unavailable");entry.knownRetirement=retirement;}}
    synchronized void release(Reservation reservation,Physical physical,Allocation allocation,Ref retirement,Map<String,Object> actualLocalRelease){verifyRetirement(reservation,physical,retirement);Entry entry=entry(reservation);require(allocation.equals(entry.allocation)&&Boolean.TRUE.equals(actualLocalRelease.get("all_local_views_and_handles_released")),"Native backing actual local release unavailable");entry.last=retain("native-heap-bootstrap-release",Json.obj("kind","ACTUAL_NATIVE_BOOTSTRAP_HEAP_RELEASE","identity",binding.plan().identity(),"lease_id",lease.leaseId(),"allocation_ref",allocation.receipt().wire(),"retirement_ref",retirement.wire(),"actual_local_release",actualLocalRelease,"physically_retired_charge_bytes",Long.toString(allocation.chargedBytes()),"native_ledger_counter_release_pending",transferred));entry.state=State.RETIRED;used-=allocation.chargedBytes();}

    private Ref retain(String name,Object value){return supervisor.retainMetadata(name,value);}
    private Entry entry(Reservation reservation){Entry actual=entries.get(reservation.chargeId());require(actual!=null&&actual.reservation.equals(reservation),"Foreign native bootstrap heap reservation");supervisor.verifyControllerNativeProof(reservation.receipt());return actual;}
    private void checkNoNativePayload(){R8ActorLedger.Snapshot actor=supervisor.nativeActorAuthority().ledger().snapshot();require(actor.runId().equals(Json.text(binding.plan().identity().get("run_id")))&&!actor.nativeDelegated()&&!actor.unresolved()&&actor.actors().stream().noneMatch(row->row.actor().admission().intent().domain()==R8ActorLedger.Domain.NATIVE),"Protected local-only bootstrap phase is no longer established");}
    private void checkPrePayload(){checkNoNativePayload();R8ActorLedger.Snapshot actor=supervisor.nativeActorAuthority().ledger().snapshot();require(!actor.admissionsClosed()&&!actor.knownLimitViolation(),"Actual native admission gate is closed");}
    private void verifyGate(R8ProtectedActorAuthority.NativeGate gate){Objects.requireNonNull(gate);supervisor.verifyControllerNativeProof(gate.evidence());supervisor.nativeActorAuthority().verifyNativeGate(binding.plan().operationId(),gate);}
    private void checkOpen(){require(!transferred&&unknown==0&&java.time.Instant.now().isBefore(binding.grant().expiry()),"Native pre-bootstrap heap admissions are closed or unresolved");}
    private static boolean disjoint(BigInteger a,long aBytes,BigInteger b,long bBytes){return a.add(BigInteger.valueOf(aBytes)).compareTo(b)<=0||b.add(BigInteger.valueOf(bBytes)).compareTo(a)<=0;}
    private static void require(boolean condition,String message){if(!condition)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",message);}
}
