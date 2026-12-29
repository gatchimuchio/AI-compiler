package aic;

import aic.R8GuardChannel.Ref;
import aic.R8NativeReceiptBootstrap.Backing;
import aic.R8NativeReceiptBootstrap.Mapped;
import aic.R8NativeReceiptBootstrap.Prepared;
import aic.R8NativeReceiptBootstrap.Role;
import java.util.Map;
import java.util.Objects;

/** Binds a virgin Windows physical view to the previously reserved private-call backing role. */
final class R8WindowsReceiptMapping {
    private R8WindowsReceiptMapping(){}

    static Mapped compose(Prepared prepared,R8NativeBootstrapHeap heap,R8GuardSupervisor supervisor,Role role,
                          R8WindowsProtectedMapping mapping,R8WindowsProtectedMapping.TargetView physical,
                          R8WindowsGuard.NativeRootGate gate,R8ActorLedger.ActorRecord root,
                          R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        Objects.requireNonNull(prepared);Objects.requireNonNull(heap);Objects.requireNonNull(supervisor);
        Objects.requireNonNull(role);Objects.requireNonNull(mapping);Objects.requireNonNull(physical);
        Objects.requireNonNull(gate);Objects.requireNonNull(root);Objects.requireNonNull(check);
        require(prepared.binding().equals(heap.binding()),"Actual receipt mapping belongs to another lease");
        Backing backing=switch(role){
            case DIRECTORY->prepared.directory();case RECORDS->prepared.records();case RETENTION->prepared.retention();
        };
        Ref assignment=prepared.roleAssignments().get(role.ordinal());
        return gate.withSuspendedRoot(root,(ownedProcess,gateRef)->{
            check.check();
            var binding=prepared.binding();
            var identity=root.birth().identity();
            require(mapping.localAllocation().equals(backing.allocation()),"Actual receipt role is not the mapped physical allocation");
            heap.verifyBootstrapRole(heap.reservationFor(backing.allocation()),assignment);
            Map<String,Object> reserved=proof(supervisor,heap,prepared.reservation(),"ACTUAL_NATIVE_PRIVATE_CALL_BOOTSTRAP_RESERVATION");
            same(reserved,"selection_ref",prepared.selection().wire());
            same(reserved,"backings",prepared.backings().stream().map(Backing::wire).toList());
            same(reserved,"role_assignment_refs",prepared.roleAssignments().stream().map(Ref::wire).toList());
            Map<String,Object> assigned=proof(supervisor,heap,assignment,"ACTUAL_NATIVE_BOOTSTRAP_ROLE_ASSIGNMENT");
            same(assigned,"allocation_ref",backing.allocation().receipt().wire());same(assigned,"role","PRIVATE_CALL_"+role.name());
            same(assigned,"selection_ref",prepared.selection().wire());same(assigned,"backing",backing.wire());
            heap.verifyBootstrapDelegation(heap.reservationFor(backing.allocation()),physical.admission());
            heap.verifyWindowsTargetView(heap.reservationFor(backing.allocation()),physical.observed(),gate.proof());
            Map<String,Object> admission=proof(supervisor,heap,physical.admission(),"ACTUAL_NATIVE_BOOTSTRAP_MAPPING_ADMISSION");
            same(admission,"allocation_ref",backing.allocation().receipt().wire());same(admission,"actual_role_assignment_ref",assignment.wire());
            same(admission,"actual_gate_ref",gateRef.wire());same(admission,"actual_root_birth_ref",root.birth().observation().wire());
            same(admission,"source_content","FRESH_ZERO");same(admission,"local_publication_ref",null);
            Ref fresh=Ref.read(admission.get("actual_fresh_local_view_ref"));
            Map<String,Object> local=proof(supervisor,heap,fresh,"ACTUAL_NATIVE_BOOTSTRAP_FRESH_LOCAL_VIEW");
            same(local,"allocation_ref",backing.allocation().receipt().wire());same(local,"actual_role_assignment_ref",assignment.wire());
            same(local,"actual_gate_ref",gateRef.wire());same(local,"actual_root_birth_ref",root.birth().observation().wire());
            same(local,"mapping_identity",backing.allocation().mappingIdentity());
            same(local,"mapped_address",backing.allocation().base().toString());same(local,"mapped_bytes",Long.toString(backing.allocation().mappedBytes()));
            same(local,"actual_complete_zero_readback",true);same(local,"local_initialization_claim_state","UNSTARTED");

            var actual=physical.actual();
            require(actual.root().equals(identity)&&actual.gateProof().equals(gateRef)
                    &&actual.address().equals(backing.allocation().base())&&actual.mappedBytes()==backing.allocation().mappedBytes()
                    &&actual.backingIdentity().equals(backing.allocation().mappingIdentity())
                    &&actual.allocationProtect()==4&&actual.currentProtect()==4&&actual.regionState()==0x1000&&actual.regionType()==0x40000,
                    "Actual guarded receipt role view geometry differs");
            same(local,"actual_local_full_backing_sha256",actual.localAndTargetSha256());
            Map<String,Object> observed=proof(supervisor,heap,physical.observed(),"ACTUAL_NATIVE_BOOTSTRAP_TARGET_VIEW");
            same(observed,"allocation_ref",backing.allocation().receipt().wire());same(observed,"mapping_admission_ref",physical.admission().wire());
            same(observed,"actual_role_assignment_ref",assignment.wire());same(observed,"actual_fresh_local_view_ref",fresh.wire());
            same(observed,"actual_gate_ref",gateRef.wire());same(observed,"actual_root_birth_ref",root.birth().observation().wire());
            same(observed,"actual_root_prior_ref",root.priorAdmission().wire());same(observed,"root_pid",Long.toString(identity.pid()));
            same(observed,"root_generation",identity.generation());same(observed,"source_content","FRESH_ZERO");
            same(observed,"target_mapping_identity",actual.backingIdentity());same(observed,"target_region_address",actual.address().toString());
            same(observed,"target_region_bytes",Long.toString(actual.mappedBytes()));
            same(observed,"target_allocation_protection","PAGE_READWRITE");same(observed,"target_current_protection","PAGE_READWRITE");
            same(observed,"target_region_state","MEM_COMMIT");same(observed,"target_region_type","MEM_MAPPED");
            same(observed,"actual_section_handle_mapping_observed",true);same(observed,"actual_exact_same_va",true);
            same(observed,"actual_complete_target_byte_readback",true);same(observed,"actual_complete_target_zero_readback",true);
            same(observed,"local_and_target_sha256",actual.localAndTargetSha256());same(observed,"actual_native_payload_unstarted",true);
            mapping.verifyFreshTarget(physical,assignment,gate,root,check);

            Ref receipt=supervisor.retainMetadata("native-private-call-windows-target-mapping",Json.obj(
                    "kind","ACTUAL_NATIVE_PRIVATE_CALL_TARGET_MAPPING","identity",binding.plan().identity(),"lease_id",heap.lease().leaseId(),
                    "bootstrap_reservation_ref",prepared.reservation().wire(),"backing",backing.wire(),"mapping_admission_ref",physical.admission().wire(),
                    "native_process_birth_ref",root.birth().observation().wire(),"native_process_prior_admission_ref",root.priorAdmission().wire(),
                    "native_process_id",Long.toString(identity.pid()),"native_process_generation",identity.generation(),
                    "actual_target_mapping_identity",actual.backingIdentity(),"actual_target_mapped_bytes",Long.toString(actual.mappedBytes()),
                    "actual_target_base",actual.address().toString(),"actual_protected_access",true,
                    "actual_physical_target_view_ref",physical.observed().wire(),"actual_fresh_local_view_ref",fresh.wire(),
                    "actual_role_assignment_ref",assignment.wire(),"actual_gate_ref",gateRef.wire(),"actual_target_zero_readback_sha256",actual.localAndTargetSha256()));
            return R8NativeReceiptBootstrap.mapped(prepared,heap,supervisor,role,root,physical.admission(),receipt);
        });
    }
    private static Map<String,Object> proof(R8GuardSupervisor supervisor,R8NativeBootstrapHeap heap,Ref ref,String kind){
        supervisor.verifyControllerNativeProof(ref);Map<String,Object> value=supervisor.readNativeAdmissionContent(ref);
        same(value,"kind",kind);same(value,"identity",heap.binding().plan().identity());same(value,"lease_id",heap.lease().leaseId());
        return value;
    }
    private static void same(Map<String,Object> actual,String key,Object expected){require(Objects.equals(actual.get(key),expected),"Actual private-call Windows mapping proof differs: "+key);}
    private static void require(boolean valid,String reason){if(!valid)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",reason);}
}
