package aic;

import aic.R8GuardChannel.Ref;
import aic.R8NativeLedgerBootstrap.Allocation;
import aic.R8ProtectedNativeManagedPlan.Binding;
import aic.R8ProtectedNativeManagedPlan.Worker;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/** Supervisor-side preparation and target binding of the adopted private-call directory.
 * The local mapping reservation and target-native mapping observation are distinct occurrences. */
final class R8NativeReceiptBootstrap {
    private static final BigInteger MAX_U64=BigInteger.ONE.shiftLeft(64).subtract(BigInteger.ONE);
    private static final long INITIAL_GENERATION=1;
    private R8NativeReceiptBootstrap(){}

    enum Role { DIRECTORY, RECORDS, RETENTION }
    record EvidenceDemand(long perFileBytes,long totalArtifactBytes,long recordCount,long fileWriteBytes){
        EvidenceDemand{require(perFileBytes>0&&totalArtifactBytes>=perFileBytes&&recordCount>0&&fileWriteBytes>=perFileBytes,"Actual receipt retention evidence demand unavailable");}
        Map<String,Object> wire(){return Json.obj("per_file_bytes",s(perFileBytes),"total_artifact_bytes",s(totalArtifactBytes),"record_count",s(recordCount),"filesystem_write_bytes",s(fileWriteBytes));}
    }
    record Backing(Role role,Allocation allocation,long bytes){
        Backing{Objects.requireNonNull(role);Objects.requireNonNull(allocation);require(bytes>0&&bytes<=allocation.mappedBytes(),"Actual receipt backing extent exceeds charged physical allocation");}
        Map<String,Object> wire(){return Json.obj("role",role.name(),"allocation_ref",allocation.receipt().wire(),"allocation_id",s(allocation.allocation()),"allocation_generation",s(allocation.generation()),"charge",s(allocation.charge()),"mapping_identity",allocation.mappingIdentity(),"charged_bytes",s(allocation.chargedBytes()),"extent",s(bytes));}
    }
    record Prepared(Binding binding,Ref reservation,Ref selection,List<Ref> roleAssignments,Backing directory,Backing records,Backing retention,long capacity,
                    long directoryIdentity,long tableIdentity,long retentionAuthority,long admissionObservation,EvidenceDemand evidence,Ref evidenceReservation){
        Prepared{Objects.requireNonNull(binding);for(Object p:List.of(reservation,selection,directory,records,retention,evidence,evidenceReservation))Objects.requireNonNull(p);roleAssignments=List.copyOf(roleAssignments);require(roleAssignments.size()==3,"Actual receipt backing role assignment population differs");}
        List<Backing> backings(){return List.of(directory,records,retention);}
    }
    record Mapped(Backing backing,BigInteger targetBase,Ref delegation,Ref observed){
        Mapped{Objects.requireNonNull(backing);Objects.requireNonNull(delegation);Objects.requireNonNull(observed);address(targetBase,backing.allocation().mappedBytes());}
    }
    /** Native register values ultimately arrive from the installed protected endpoint; never embed these run-local addresses in object text. */
    record TargetGrant(Prepared prepared,Worker worker,BigInteger directory,BigInteger records,BigInteger retention,
                       long processScope,long memoryGeneration,Ref actualRetention,Ref actualAccounting,Ref observed){
        TargetGrant{for(Object p:List.of(prepared,worker,directory,records,retention,actualRetention,actualAccounting,observed))Objects.requireNonNull(p);}
    }

    static long directoryBytes(){return R8NativePrivateReceipts.directoryBytes();}
    static long recordBytes(long capacity){return R8NativePrivateReceipts.recordBytes(capacity);}

    /** Project already observed target mappings and the existing reserved identities before image release.
     * TargetGrant admission must still succeed after the common ledger/runtime publication. */
    static byte[] nativeGrant(Prepared prepared,Map<Role,Mapped> actual,int slotCount){
        require(actual.keySet().equals(java.util.EnumSet.allOf(Role.class))&&slotCount>0,"Actual receipt native mapping/retention population differs");
        for(Backing expected:prepared.backings())require(expected.equals(actual.get(expected.role()).backing()),"Actual receipt native mapping backing differs");
        Mapped directory=actual.get(Role.DIRECTORY),records=actual.get(Role.RECORDS),retention=actual.get(Role.RETENTION);
        require(disjoint(directory.targetBase(),directory.backing().bytes(),records.targetBase(),records.backing().bytes())
                &&disjoint(directory.targetBase(),directory.backing().bytes(),retention.targetBase(),retention.backing().bytes())
                &&disjoint(records.targetBase(),records.backing().bytes(),retention.targetBase(),retention.backing().bytes()),"Actual native receipt target roles overlap");
        return ByteBuffer.allocate(120).order(ByteOrder.LITTLE_ENDIAN)
                .putLong(directory.targetBase().longValue()).putLong(directory.backing().bytes()).putLong(prepared.directoryIdentity()).putLong(directory.backing().allocation().charge())
                .putLong(prepared.tableIdentity()).putLong(records.targetBase().longValue()).putLong(prepared.capacity()).putLong(records.backing().bytes()).putLong(records.backing().allocation().charge())
                .putLong(prepared.retentionAuthority()).putLong(retention.targetBase().longValue()).putLong(retention.backing().bytes()).putLong(retention.backing().allocation().charge())
                .putLong(prepared.admissionObservation()).putLong(slotCount).array();
    }

    /** Called before the complete pre-payload ledger snapshot; no mapping creation or target publication here.
     * Every supplied allocation is already charged by the same actual controller. */
    static Prepared prepare(Binding binding,R8NativeBootstrapHeap heap,R8GuardSupervisor supervisor,long capacity,
                            Allocation directory,Allocation records,Allocation retention,long retentionBytes,
                            EvidenceDemand demand,Ref actualEvidenceReservation,R8SymbolJson.Checkpoint check){
        check.check();require(binding.equals(heap.binding()),"Actual receipt bootstrap heap belongs to another action");
        require(demand.perFileBytes()<=binding.grant().profile().cap("per_file_bytes")&&demand.totalArtifactBytes()<=binding.grant().profile().cap("total_artifact_bytes")&&demand.recordCount()<=binding.grant().profile().cap("record_count")&&demand.fileWriteBytes()<=binding.grant().profile().cap("filesystem_write_bytes"),"Actual receipt retention demand exceeds approved limits");
        Backing header=new Backing(Role.DIRECTORY,directory,directoryBytes()),table=new Backing(Role.RECORDS,records,recordBytes(capacity)),drain=new Backing(Role.RETENTION,retention,retentionBytes);
        List<Backing> selected=List.of(header,table,drain);long total=0;
        for(Backing row:selected){
            check.check();heap.reservationFor(row.allocation());total=Math.addExact(total,row.allocation().chargedBytes());
            for(Backing prior:selected){if(prior==row)break;require(prior.allocation().charge()!=row.allocation().charge()&&prior.allocation().allocation()!=row.allocation().allocation()&&!prior.allocation().mappingIdentity().equals(row.allocation().mappingIdentity())&&disjoint(prior.allocation().base(),prior.allocation().mappedBytes(),row.allocation().base(),row.allocation().mappedBytes()),"Actual receipt backing allocations alias");}
        }
        require(total<=binding.grant().profile().cap("native_heap"),"Actual receipt backing exceeds native heap charge limit");
        Map<String,Object> budget=proof(supervisor,binding,heap,actualEvidenceReservation,"ACTUAL_NATIVE_PRIVATE_CALL_RETENTION_RESERVATION");
        same(budget,"retention_backing",drain.wire());same(budget,"evidence_demand",demand.wire());same(budget,"capacity",s(capacity));
        long directoryId=heap.allocateIdentity(),tableId=heap.allocateIdentity(),retentionAuthority=heap.allocateIdentity(),observation=heap.allocateIdentity();
        Ref selection=supervisor.retainMetadata("native-private-call-bootstrap-selection",Json.obj("kind","ACTUAL_NATIVE_PRIVATE_CALL_BOOTSTRAP_SELECTION","identity",binding.plan().identity(),"lease_id",heap.lease().leaseId(),"backings",selected.stream().map(Backing::wire).toList(),"capacity",s(capacity),"directory_identity",s(directoryId),"record_table_identity",s(tableId),"retention_authority",s(retentionAuthority),"admission_observation",s(observation),"retention_reservation_ref",actualEvidenceReservation.wire(),"evidence_demand",demand.wire()));
        List<Ref> assignments=new ArrayList<>();
        for(Backing row:selected){
            check.check();Ref exact=supervisor.retainMetadata("native-private-call-backing-role",Json.obj("kind","ACTUAL_NATIVE_BOOTSTRAP_ROLE_ASSIGNMENT","identity",binding.plan().identity(),"lease_id",heap.lease().leaseId(),"allocation_ref",row.allocation().receipt().wire(),"role","PRIVATE_CALL_"+row.role().name(),"selection_ref",selection.wire(),"backing",row.wire()));
            heap.assignBootstrapRole(heap.reservationFor(row.allocation()),exact);assignments.add(exact);
        }
        Ref local=supervisor.retainMetadata("native-private-call-bootstrap-reservation",Json.obj("kind","ACTUAL_NATIVE_PRIVATE_CALL_BOOTSTRAP_RESERVATION","identity",binding.plan().identity(),"lease_id",heap.lease().leaseId(),"selection_ref",selection.wire(),"role_assignment_refs",assignments.stream().map(Ref::wire).toList(),"backings",selected.stream().map(Backing::wire).toList(),"capacity",s(capacity),"directory_identity",s(directoryId),"record_table_identity",s(tableId),"retention_authority",s(retentionAuthority),"admission_observation",s(observation),"retention_reservation_ref",actualEvidenceReservation.wire(),"evidence_demand",demand.wire(),"target_native_mapping_observed",false));
        return new Prepared(binding,local,selection,assignments,header,table,drain,capacity,directoryId,tableId,retentionAuthority,observation,demand,actualEvidenceReservation);
    }

    /** Verify the installed controller's actual target mapping and live native process proofs.
     * Actual target base is read only from that independent observation. */
    static Mapped mapped(Prepared prepared,R8NativeBootstrapHeap heap,R8GuardSupervisor supervisor,Role role,
                         R8ActorLedger.ActorRecord actor,Ref mappingAdmission,Ref actualTargetMapping){
        Binding binding=prepared.binding();verifyPrepared(prepared,heap,supervisor);liveActor(binding,supervisor,actor);
        Backing backing=switch(role){case DIRECTORY->prepared.directory();case RECORDS->prepared.records();case RETENTION->prepared.retention();};
        heap.verifyBootstrapDelegation(heap.reservationFor(backing.allocation()),mappingAdmission);
        Map<String,Object> admission=proof(supervisor,binding,heap,mappingAdmission,"ACTUAL_NATIVE_BOOTSTRAP_MAPPING_ADMISSION");same(admission,"allocation_ref",backing.allocation().receipt().wire());
        Map<String,Object> observed=proof(supervisor,binding,heap,actualTargetMapping,"ACTUAL_NATIVE_PRIVATE_CALL_TARGET_MAPPING");
        same(observed,"bootstrap_reservation_ref",prepared.reservation().wire());same(observed,"backing",backing.wire());same(observed,"mapping_admission_ref",mappingAdmission.wire());same(observed,"native_process_birth_ref",actor.birth().observation().wire());
        same(observed,"native_process_prior_admission_ref",actor.priorAdmission().wire());same(observed,"native_process_id",s(actor.birth().identity().pid()));same(observed,"native_process_generation",actor.birth().identity().generation());
        same(observed,"actual_target_mapping_identity",backing.allocation().mappingIdentity());same(observed,"actual_target_mapped_bytes",s(backing.allocation().mappedBytes()));same(observed,"actual_protected_access",true);
        BigInteger base=number(observed.get("actual_target_base"));return new Mapped(backing,base,mappingAdmission,actualTargetMapping);
    }

    /** Native startup receives this independently admitted grant through its actual protected endpoint.
     * This records admission only; actual initialization, worker attachment and phase evidence are native observations. */
    static TargetGrant bindTarget(Prepared prepared,R8NativeBootstrapHeap heap,R8GuardSupervisor supervisor,
                                  R8NativeBootstrapHeap.Snapshot accounting,R8NativeLedgerBootstrap.Result ledger,R8NativeMemoryBootstrap.Result memory,
                                  R8NativeRuntimeTablesBootstrap.Result runtime,Worker worker,Mapped header,Mapped table,Mapped retention,
                                  Ref actualLedgerCustody,Ref actualRetention,R8SymbolJson.Checkpoint check){
        Binding binding=prepared.binding();verifyPrepared(prepared,heap,supervisor);check.check();
        verifyAccounting(prepared,heap,supervisor,accounting);require(runtime.admission().nextIdentity()>=accounting.nextIdentity()&&runtime.admission().admittedHeapUsed()>=accounting.used(),"Actual native root accounting omitted pre-payload receipt allocation identities or charges");
        Map<String,Object> custody=proof(supervisor,binding,heap,actualLedgerCustody,"ACTUAL_NATIVE_BOOTSTRAP_LEDGER_CUSTODY");same(custody,"initial_accounting_ref",accounting.actual().wire());same(custody,"actual_native_counter_readback_verified",true);
        R8NativeRuntimeTablesBootstrap.WorkerRoot workerRoot=Objects.requireNonNull(runtime.publication().roots().get(worker),"Actual receipt startup worker root missing");
        List<R8NativeRuntimeTablesBootstrap.WorkerSeed> candidates=runtime.admission().activeWorkers().stream().filter(w->w.worker().equals(worker)).toList();require(candidates.size()==1,"Actual receipt startup worker admission ambiguous");
        var seed=candidates.get(0);var actor=seed.physicalProcess();liveActor(binding,supervisor,actor);
        for(Ref ref:List.of(ledger.publication().observed(),memory.publication().observed(),runtime.publication().observed(),workerRoot.actualObservation(),seed.workerAdmission(),seed.nativeThreadObservation()))supervisor.verifyControllerNativeProof(ref);
        require(workerRoot.worker().equals(worker)&&workerRoot.actor()==seed.currentActor()&&workerRoot.actorGeneration()==seed.currentActorGeneration()&&workerRoot.ledger().equals(ledger.publication().ledgerAddress())&&workerRoot.memoryDirectory().equals(memory.publication().directoryAddress())&&memory.admission().domainGeneration()==memory.publication().domainGeneration()&&memory.admission().processScope()==memory.publication().processScope(),"Actual receipt startup process/worker root differs");
        List<Allocation> installed=actualRootBacking(ledger,memory,runtime);
        List<Mapped> all=List.of(header,table,retention);for(int i=0;i<all.size();i++){
            check.check();Mapped mapping=all.get(i);Role role=Role.values()[i];require(mapped(prepared,heap,supervisor,role,actor,mapping.delegation(),mapping.observed()).equals(mapping),"Actual receipt startup target mapping differs");
            for(int j=0;j<i;j++){Mapped prior=all.get(j);require(disjoint(prior.targetBase(),prior.backing().allocation().mappedBytes(),mapping.targetBase(),mapping.backing().allocation().mappedBytes()),"Actual protected receipt target mappings alias");}
            for(Allocation actual:installed)require(disjoint(actual.base(),actual.mappedBytes(),mapping.targetBase(),mapping.backing().allocation().mappedBytes())&&!actual.mappingIdentity().equals(mapping.backing().allocation().mappingIdentity())&&actual.charge()!=mapping.backing().allocation().charge(),"Actual receipt target backing aliases an installed native root");
        }
        Map<String,Object> drain=proof(supervisor,binding,heap,actualRetention,"ACTUAL_NATIVE_PRIVATE_CALL_RETENTION_ADMISSION");
        same(drain,"bootstrap_reservation_ref",prepared.reservation().wire());same(drain,"retention_reservation_ref",prepared.evidenceReservation().wire());same(drain,"retention_mapping_observation_ref",retention.observed().wire());same(drain,"retention_authority",s(prepared.retentionAuthority()));same(drain,"retention_charge",s(prepared.retention().allocation().charge()));same(drain,"evidence_demand",prepared.evidence().wire());same(drain,"native_process_birth_ref",actor.birth().observation().wire());same(drain,"process_scope",s(memory.publication().processScope()));
        Ref observed=supervisor.retainMetadata("native-private-call-target-grant",Json.obj("kind","ACTUAL_NATIVE_PRIVATE_CALL_TARGET_GRANT","identity",binding.plan().identity(),"lease_id",heap.lease().leaseId(),"bootstrap_reservation_ref",prepared.reservation().wire(),"initial_accounting_ref",accounting.actual().wire(),"native_ledger_custody_ref",actualLedgerCustody.wire(),"actual_runtime_publication_ref",runtime.publication().observed().wire(),"actual_memory_publication_ref",memory.publication().observed().wire(),"actual_worker_root_ref",workerRoot.actualObservation().wire(),"actual_root_observation_id",s(workerRoot.observationId()),"native_process_birth_ref",actor.birth().observation().wire(),"worker_id",s(worker.id()),"worker_generation",s(worker.generation()),"runtime_instance",s(binding.runtime().runtimeInstance()),"run_ledger_identity",s(binding.runtime().ledgerId()),"ledger_generation",s(binding.runtime().generation()),"authority_id",s(binding.runtime().authorityId()),"memory_domain_generation",s(memory.publication().domainGeneration()),"process_scope",s(memory.publication().processScope()),"directory_identity",s(prepared.directoryIdentity()),"directory_generation",s(INITIAL_GENERATION),"directory_base",header.targetBase().toString(),"directory_extent",s(prepared.directory().bytes()),"directory_charge",s(prepared.directory().allocation().charge()),"record_table_identity",s(prepared.tableIdentity()),"record_table_generation",s(INITIAL_GENERATION),"records_base",table.targetBase().toString(),"records_capacity",s(prepared.capacity()),"records_extent",s(prepared.records().bytes()),"records_charge",s(prepared.records().allocation().charge()),"retention_authority",s(prepared.retentionAuthority()),"retention_base",retention.targetBase().toString(),"retention_extent",s(prepared.retention().bytes()),"retention_charge",s(prepared.retention().allocation().charge()),"retention_admission_ref",actualRetention.wire(),"admission_observation",s(prepared.admissionObservation()),"mapping_observations",all.stream().map(x->x.observed().wire()).toList(),"native_directory_initialized",false));
        return new TargetGrant(prepared,worker,header.targetBase(),table.targetBase(),retention.targetBase(),memory.publication().processScope(),memory.publication().domainGeneration(),actualRetention,accounting.actual(),observed);
    }

    private static void verifyPrepared(Prepared p,R8NativeBootstrapHeap heap,R8GuardSupervisor supervisor){
        require(p.binding().equals(heap.binding()),"Foreign receipt bootstrap reservation");Map<String,Object> actual=proof(supervisor,p.binding(),heap,p.reservation(),"ACTUAL_NATIVE_PRIVATE_CALL_BOOTSTRAP_RESERVATION");same(actual,"backings",p.backings().stream().map(Backing::wire).toList());same(actual,"capacity",s(p.capacity()));same(actual,"directory_identity",s(p.directoryIdentity()));same(actual,"record_table_identity",s(p.tableIdentity()));same(actual,"retention_authority",s(p.retentionAuthority()));same(actual,"admission_observation",s(p.admissionObservation()));same(actual,"evidence_demand",p.evidence().wire());same(actual,"retention_reservation_ref",p.evidenceReservation().wire());
        same(actual,"selection_ref",p.selection().wire());same(actual,"role_assignment_refs",p.roleAssignments().stream().map(Ref::wire).toList());
        for(int i=0;i<p.backings().size();i++){
            Backing backing=p.backings().get(i);Ref role=p.roleAssignments().get(i);heap.verifyBootstrapRole(heap.reservationFor(backing.allocation()),role);
            Map<String,Object> assigned=proof(supervisor,p.binding(),heap,role,"ACTUAL_NATIVE_BOOTSTRAP_ROLE_ASSIGNMENT");same(assigned,"allocation_ref",backing.allocation().receipt().wire());same(assigned,"role","PRIVATE_CALL_"+backing.role().name());same(assigned,"selection_ref",p.selection().wire());same(assigned,"backing",backing.wire());
        }
    }
    private static List<Allocation> actualRootBacking(R8NativeLedgerBootstrap.Result ledger,R8NativeMemoryBootstrap.Result memory,R8NativeRuntimeTablesBootstrap.Result runtime){
        var l=ledger.admission();var m=memory.admission();var r=runtime.admission();List<Allocation> actual=new ArrayList<>();
        actual.add(l.ledger().allocation());for(var t:List.of(l.counters(),l.depths(),l.denials())){actual.add(t.descriptor().allocation());if(t.backing()!=null)actual.add(t.backing().allocation());}
        actual.add(m.directory().allocation());for(var t:m.tables())if(t.backing()!=null)actual.add(t.backing().allocation());
        for(var region:List.of(r.workers(),r.actors(),r.outcomes().directory(),r.outcomes().rows(),r.services().backing(),r.guard().backing()))actual.add(region.allocation());
        for(var w:r.activeWorkers()){actual.add(w.workerContext().allocation());actual.add(w.context().region().allocation());}for(var actor:r.activeActors())actual.add(actor.occurrences().allocation());
        return actual.stream().distinct().toList();
    }
    private static void verifyAccounting(Prepared p,R8NativeBootstrapHeap heap,R8GuardSupervisor supervisor,R8NativeBootstrapHeap.Snapshot a){
        Map<String,Object> actual=proof(supervisor,p.binding(),heap,a.actual(),"ACTUAL_NATIVE_BOOTSTRAP_HEAP_ACCOUNTING");same(actual,"next_identity",s(a.nextIdentity()));same(actual,"used",s(a.used()));same(actual,"reserved",s(a.reserved()));same(actual,"unknown",s(a.unknown()));same(actual,"allocation_receipts",a.allocations().stream().map(x->x.receipt().wire()).toList());
        require(a.reserved()==0&&a.unknown()==0&&a.nextIdentity()>p.admissionObservation()&&p.backings().stream().allMatch(x->a.allocations().contains(x.allocation())),"Actual complete bootstrap accounting omitted receipt backing or identity reservation");
        long used=0;for(Allocation allocation:a.allocations())used=Math.addExact(used,allocation.chargedBytes());require(used==a.used()&&used<=p.binding().grant().profile().cap("native_heap"),"Actual charged receipt accounting population differs");
    }
    private static void liveActor(Binding b,R8GuardSupervisor supervisor,R8ActorLedger.ActorRecord actor){
        require(actor.admission().runId().equals(Json.text(b.plan().identity().get("run_id")))&&actor.admission().intent().domain()==R8ActorLedger.Domain.NATIVE&&actor.terminal()==null,"Actual live guarded native process identity unavailable");
        supervisor.nativeActorAuthority().verifyInitialNativeRoot(b.plan().operationId(),actor);
        supervisor.verifyControllerNativeProof(actor.birth().observation());supervisor.verifyControllerNativeProof(actor.priorAdmission());
    }
    private static Map<String,Object> proof(R8GuardSupervisor supervisor,Binding binding,R8NativeBootstrapHeap heap,Ref ref,String kind){
        supervisor.verifyControllerNativeProof(ref);Map<String,Object> actual=supervisor.readNativeAdmissionContent(ref);same(actual,"kind",kind);same(actual,"identity",binding.plan().identity());same(actual,"lease_id",heap.lease().leaseId());return actual;
    }
    private static String s(long value){return Long.toString(value);}
    private static BigInteger number(Object value){return new BigInteger(Json.text(value));}
    private static void same(Map<String,Object> actual,String key,Object expected){require(Objects.equals(actual.get(key),expected),"Actual private receipt authority differs: "+key);}
    private static void address(BigInteger base,long extent){require(base!=null&&base.signum()>0&&base.and(BigInteger.valueOf(7)).signum()==0&&extent>0&&base.add(BigInteger.valueOf(extent)).compareTo(MAX_U64)<=0,"Actual native receipt mapped extent unavailable");}
    private static boolean disjoint(BigInteger a,long n,BigInteger b,long m){return a.add(BigInteger.valueOf(n)).compareTo(b)<=0||b.add(BigInteger.valueOf(m)).compareTo(a)<=0;}
    private static void require(boolean actual,String message){if(!actual)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",message);}
}
