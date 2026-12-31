package aic;

import aic.R8GuardChannel.Ref;
import aic.R8NativeLedgerBootstrap.Region;
import aic.R8NativeReceiptBootstrap.TargetGrant;
import aic.R8NativeReceiptRetention.Capture;
import aic.R8NativeReceiptRetention.Observation;
import aic.R8NativeReceiptRetention.Ticket;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/** Coherent Windows DATA capture for the existing one-shot private receipt drain. */
final class R8WindowsPrivateReceiptCapture implements R8NativeReceiptRetention.CaptureSource {
    /** Continuity is independently established before a view can be pinned. */
    record View(R8WindowsProtectedMapping mapping, Region region, Ref role, Ref targetView, Ref continuity) {
        View {
            for (Object value : List.of(mapping, region, role, targetView, continuity)) Objects.requireNonNull(value);
        }
        R8WindowsProtectedMapping.LiveReadPin pin(R8NativeBootstrapHeap heap, R8GuardSupervisor guard,
                R8ProtectedActorAuthority.LiveWindowsRoot live, R8SymbolJson.Checkpoint check)
                throws R8ExecutionGuard.GuardFailure {
            return mapping.pinLiveRead(heap, guard, region, role, targetView, live, continuity, check);
        }
    }
    record Views(R8ProtectedActorAuthority.LiveWindowsRoot live, View memoryDirectory, View directory, View records,View retention) {
        Views { for (Object value : List.of(live, memoryDirectory, directory, records,retention)) Objects.requireNonNull(value); }
    }
    /** The selected symbol and phase proofs; linked bytes are resolved from the protected launch admission. */
    record Selection(String objectId, String symbolId, List<Ref> phaseBindings,R8EvidenceStore.ContentRef image) {
        Selection(String objectId,String symbolId,List<Ref> phaseBindings){this(objectId,symbolId,phaseBindings,null);}
        Selection { Objects.requireNonNull(objectId); Objects.requireNonNull(symbolId); phaseBindings = List.copyOf(phaseBindings); }
    }
    private record Material(Ref linkRecord, Ref linkedContribution, Ref planBytes, String objectId, String symbolId,
                            List<Ref> phaseBindings,R8EvidenceStore.ContentRef image,boolean shared) { }
    private record Snapshot(long ordinal, byte[] directory, byte[] row,R8WindowsPrivatePhaseCapture.Group group) {}
    /** Retain only completed copies. A failed copy may have modified its destination partially. */
    private static final class CaptureProgress {
        byte[] directory = new byte[0], row = new byte[0], call = new byte[0];
        final List<Observation> observations = new ArrayList<>();
        boolean observed() { return directory.length != 0 || row.length != 0 || call.length != 0 || !observations.isEmpty(); }
    }

    private final R8NativeBootstrapHeap heap;
    private final R8GuardSupervisor guard;
    private final TargetGrant target;
    private final Ref reservation, admission;
    private final long reservedAcknowledgementIdentity;
    private final Views views;
    private final Selection selection;
    private final R8SymbolJson.Checkpoint check;

    R8WindowsPrivateReceiptCapture(R8NativeBootstrapHeap heap, R8GuardSupervisor guard, TargetGrant target,
            Ref reservation, Ref admission, long reservedAcknowledgementIdentity, Views views, Selection selection,
            R8SymbolJson.Checkpoint check) {
        this.heap = Objects.requireNonNull(heap);
        this.guard = Objects.requireNonNull(guard);
        this.target = Objects.requireNonNull(target);
        this.reservation = Objects.requireNonNull(reservation);
        this.admission = Objects.requireNonNull(admission);
        require(reservedAcknowledgementIdentity > 0, "Actual reserved receipt acknowledgement identity unavailable");
        this.reservedAcknowledgementIdentity = reservedAcknowledgementIdentity;
        this.views = Objects.requireNonNull(views);
        this.selection = Objects.requireNonNull(selection);
        this.check = Objects.requireNonNull(check);
    }

    @Override public R8NativeReceiptRetention.CaptureOutcome observe(TargetGrant actual, Ticket ticket,
            Ref ticketReservation, String slot, long maximumBytes, long maximumRecords,
            R8SymbolJson.Checkpoint checkpoint) {
        check.check();
        require(actual == target && checkpoint == check && target.prepared().binding().equals(heap.binding()),
                "Actual Windows receipt capture scope differs");
        Material material = linkedMaterial();
        Map<String,Object> reserved = proof(ticketReservation, "ACTUAL_NATIVE_PRIVATE_CALL_TICKET_EVIDENCE_RESERVATION");
        same(reserved, "retention_reservation_ref", reservation.wire());
        same(reserved, "target_grant_ref", target.observed().wire());
        same(reserved, "slot_artifact_id", slot);
        ticket(reserved, ticket);
        same(reserved, "actual_before_effect_reservation_observed", true);
        Map<String,Object> capacity = proof(reservation, "ACTUAL_NATIVE_PRIVATE_CALL_RETENTION_RESERVATION");
        List<Map<String,Object>> slots = Json.array(capacity.get("actual_reserved_evidence_slots")).stream()
                .map(Json::object).filter(s -> slot.equals(s.get("slot_artifact_id"))).toList();
        require(slots.size() == 1, "Actual reserved acknowledgement slot differs");
        same(slots.get(0), "acknowledgement_id", Long.toString(reservedAcknowledgementIdentity));
        same(slots.get(0), "maximum_bytes", Long.toString(maximumBytes));
        same(slots.get(0), "maximum_records", Long.toString(maximumRecords));
        require(maximumBytes > 0 && maximumRecords >= 3L + material.phaseBindings().size(),
                "Actual Windows receipt capture exceeds its reserved record population");
        long encoded = encodedBytes(R8NativePrivateReceipts.directoryBytes());
        encoded = Math.addExact(encoded, encodedBytes(R8NativePrivateReceipts.recordBytes(1)));
        encoded = Math.addExact(encoded, encodedBytes(R8NativeHelperPlans.CALL_PLAN_BYTES));
        require(encoded <= maximumBytes, "Actual native receipt exceeds its reserved byte population");
        CaptureProgress progress = new CaptureProgress();
        try {
            return observeCoherent(ticket,ticketReservation,slot,maximumBytes,material,reserved,encoded,progress);
        } catch (RuntimeException | R8ExecutionGuard.GuardFailure failure) {
            if (progress.observed()) {
                try {
                    return partial(ticket, ticketReservation, slot, progress, failure);
                } catch (RuntimeException retentionFailure) {
                    failure.addSuppressed(retentionFailure);
                }
            }
            if (failure instanceof RuntimeException runtime) throw runtime;
            var error = new AicException("E_ENFORCEMENT_UNAVAILABLE", "Actual Windows protected receipt capture is unresolved");
            error.addSuppressed(failure);
            throw error;
        }
    }

    private Capture observeCoherent(Ticket ticket,Ref ticketReservation,String slot,long maximumBytes,
            Material material,Map<String,Object> reserved,long encoded,CaptureProgress progress)
            throws R8ExecutionGuard.GuardFailure {
        Snapshot snapshot = snapshot(ticket, progress);
        byte[] dir = snapshot.directory(), row = snapshot.row();
        same(reserved, "frame_resource_reservation", R8NativeReceiptRetention.read(row, 256).toString());
        BigInteger terminalPhase = R8NativeReceiptRetention.read(row, 16);
        require((terminalPhase.equals(BigInteger.valueOf(21)) || terminalPhase.equals(BigInteger.valueOf(22)))
                        && R8NativeReceiptRetention.read(row, 1040).signum() == 0,
                "Actual Windows receipt is not an unacknowledged terminal row");
        String rowHash = Archive.sha256(row);
        BigInteger ackId = BigInteger.valueOf(reservedAcknowledgementIdentity);
        Ref planBytes = material.planBytes();
        require(planBytes.sizeBytes() == R8NativeHelperPlans.CALL_PLAN_BYTES
                        && planBytes.mediaType().equals("application/octet-stream"),
                "Actual immutable native CallPlan byte extent differs");
        byte[] expected = guard.readNativeAdmissionBytes(planBytes);
        Map<String,Object> link = guard.readNativeAdmissionContent(material.linkRecord());
        Map<String,Object> contribution = guard.readNativeAdmissionContent(material.linkedContribution());
        require("AIC.LinkRecord/2".equals(link.get("schema")) && "PASS".equals(link.get("state"))
                        && heap.binding().plan().identity().get("run_id").equals(Json.object(link.get("identity")).get("run_id"))
                        && "NATIVE_LINK_CONTRIBUTION_OBSERVATION".equals(contribution.get("kind"))
                        && "OBSERVED".equals(contribution.get("state"))
                        && Set.of("T-WX", "T-WA").contains(contribution.get("target")),
                "Actual Windows linked CallPlan provenance differs");
        var linked = R8EvidenceStore.ContentRef.read(link.get("relocation_resolution_ref"));
        var image = R8EvidenceStore.ContentRef.read(link.get("output_ref"));
        require(linked.present() && linked.sha256().equals(material.linkedContribution().sha256())
                        && linked.sizeBytes() == material.linkedContribution().sizeBytes()
                        && image.present() && image.equals(R8EvidenceStore.ContentRef.read(contribution.get("image_ref"))),
                "Actual linked CallPlan image or contribution differs from the link record");
        List<Map<String,Object>> plans = Json.array(contribution.get("immutable_private_call_plans")).stream()
                .map(Json::object).filter(p -> material.objectId().equals(p.get("object_id"))
                        && material.symbolId().equals(p.get("symbol_id"))).toList();
        require(plans.size() == 1 && "READ_ONLY_BYTES_OBSERVED".equals(plans.get(0).get("state")),
                "Actual selected linked CallPlan is not uniquely observed");
        Map<String,Object> selected = plans.get(0);
        var payload = R8EvidenceStore.ContentRef.read(selected.get("plan_bytes_ref"));
        require(payload.present() && payload.sha256().equals(planBytes.sha256())
                        && payload.sizeBytes() == planBytes.sizeBytes()
                        && payload.sha256().equals(selected.get("actual_linked_sha256"))
                        && Long.toString(planBytes.sizeBytes()).equals(selected.get("size_bytes")),
                "Actual linked CallPlan payload differs");
        long rva = R8Budget.unsigned(selected.get("image_relative_address"));
        BigInteger address = R8NativeReceiptRetention.read(row, 216);
        R8WindowsGuard.NativeRootGate gate = guard.nativeActorAuthority()
                .liveWindowsGate(heap.binding().plan().operationId(), views.live());
        R8WindowsGuard.NativeRootGate.ImagePlanObservation observed;
        try {
            observed = material.shared()?gate.observeLiveSharedImagePlan(views.live(),address,rva,material.image(),expected,check)
                    :gate.observeLiveImagePlan(views.live(),address,rva,material.image().sha256(),expected,check);
        } catch (R8ExecutionGuard.GuardFailure failure) {
            var error = new AicException("E_ENFORCEMENT_UNAVAILABLE", "Actual Windows native CallPlan image observation unavailable");
            error.addSuppressed(failure);
            throw error;
        }
        byte[] call = observed.bytes();
        progress.call = call.clone();
        require(observed.gate().equals(views.live().gate().evidence())
                        && Arrays.equals(Arrays.copyOfRange(row, 224, 256), Arrays.copyOfRange(call, 120, 152)),
                "Actual native receipt and immutable CallPlan authority digest differ");
        R8NativeReceiptRetention.verifyKnownRow(row,call,ticket,ackId);
        Ref planBinding = guard.retainMetadata("native-private-call-immutable-plan-binding", Json.obj(
                "kind", "ACTUAL_NATIVE_PRIVATE_CALL_IMMUTABLE_PLAN_BINDING", "identity", heap.binding().plan().identity(),
                "lease_id", heap.lease().leaseId(), "ticket_id", ticket.identity().toString(),
                "row_generation", ticket.generation().toString(), "target_grant_ref", target.observed().wire(),
                "native_process_birth_ref", views.live().root().birth().observation().wire(),
                "actual_root_gate_ref", observed.gate().wire(), "actual_link_record_ref", material.linkRecord().wire(),
                "actual_linked_contribution_ref", material.linkedContribution().wire(),
                "object_id", material.objectId(), "symbol_id", material.symbolId(),
                "actual_pinned_image_ref",material.image().wire(),"actual_image_kind",material.shared()?"SHARED_LIBRARY":"EXE",
                "actual_shared_image_pin_ref",material.shared()?gate.sharedImagePinEvidence().wire():null,
                "image_sha256", observed.imageSha256(), "image_file_id", observed.fileId(),
                "image_relative_address", Long.toString(observed.rva()), "actual_image_page", observed.page(),
                "actual_immutable_call_plan_address", observed.address().toString(),
                "actual_call_plan_bytes_ref", planBytes.wire(), "actual_target_sha256", Archive.sha256(call),
                "actual_target_bytes_observed", true));
        Map<String,BigInteger> required = R8NativeReceiptRetention.requiredEvidence(row);
        Set<String> seen = new HashSet<>();
        List<Observation> observations = progress.observations;
        var direct=R8WindowsPrivatePhaseCapture.observations(snapshot.group(),row,ticket,target,
                proof(target.observed(),"ACTUAL_NATIVE_PRIVATE_CALL_TARGET_GRANT"));
        for(Observation observedPhase:direct.values()){
            require(seen.add(observedPhase.field())&&observedPhase.identity().equals(required.get(observedPhase.field())),"Actual direct retained phase evidence differs");
            encoded=Math.addExact(encoded,encodedBytes(observedPhase.size()));
            require(encoded<=maximumBytes,"Actual direct receipt retention exceeds reserved byte population");
            observations.add(observedPhase);
        }
        for (Ref binding : material.phaseBindings()) {
            check.check();
            Map<String,Object> phase = proof(binding, "ACTUAL_NATIVE_PRIVATE_CALL_PHASE_EVIDENCE_BINDING");
            ticket(phase, ticket);
            same(phase, "target_grant_ref", target.observed().wire());
            String field = Json.text(phase.get("field"));
            BigInteger identity = positive(phase.get("observation_id"));
            require(seen.add(field) && identity.equals(required.get(field)),
                    "Actual native receipt phase observation differs from its row");
            String media = Json.text(phase.get("media_type"));
            Ref bytes = Ref.read(phase.get("actual_observation_bytes_ref"));
            require(media.equals(bytes.mediaType()) && bytes.sizeBytes() > 0,
                    "Actual native receipt phase byte binding differs");
            encoded = Math.addExact(encoded, encodedBytes(bytes.sizeBytes()));
            require(encoded <= maximumBytes, "Actual native receipt exceeds its reserved byte population");
            observations.add(new Observation(field, identity, media, guard.readNativeAdmissionBytes(bytes)));
        }
        require(seen.equals(required.keySet()), "Actual native receipt phase observation population is incomplete");
        observations.sort(Comparator.comparing(Observation::field));
        // The drain has claimed this slot once. Its identity was reserved before target startup.
        Ref ackReservation = guard.retainMetadata("native-private-call-acknowledgement-reservation", Json.obj(
                "kind", "ACTUAL_NATIVE_PRIVATE_CALL_ACKNOWLEDGEMENT_RESERVATION",
                "identity", heap.binding().plan().identity(), "lease_id", heap.lease().leaseId(),
                "retention_reservation_ref", reservation.wire(), "slot_artifact_id", slot,
                "ticket_evidence_reservation_ref", ticketReservation.wire(), "ticket_id", ticket.identity().toString(),
                "row_generation", ticket.generation().toString(), "row_sha256", rowHash,
                "acknowledgement_id", ackId.toString(), "actual_slot_reserved_before_target", true,
                "actual_one_shot_reservation_observed", true));
        Ref tablePublication = guard.retainMetadata("native-private-call-table-publication", Json.obj(
                "kind", "ACTUAL_NATIVE_PRIVATE_CALL_TABLE_PUBLICATION",
                "identity", heap.binding().plan().identity(), "lease_id", heap.lease().leaseId(),
                "target_grant_ref", target.observed().wire(), "directory_identity", Long.toString(target.prepared().directoryIdentity()),
                "record_table_identity", R8NativeReceiptRetention.read(dir, 80).toString(),
                "record_table_generation", R8NativeReceiptRetention.read(dir, 88).toString(),
                "records_base", R8NativeReceiptRetention.read(dir, 104).toString(),
                "records_capacity", R8NativeReceiptRetention.read(dir, 112).toString(),
                "records_extent", R8NativeReceiptRetention.read(dir, 128).toString(),
                "records_charge", R8NativeReceiptRetention.read(dir, 136).toString(),
                "actual_directory_sha256", Archive.sha256(dir), "actual_root_birth_ref", views.live().root().birth().observation().wire(),
                "actual_memory_directory_continuity_ref", views.memoryDirectory().continuity().wire(),
                "actual_directory_continuity_ref", views.directory().continuity().wire(),
                "actual_records_continuity_ref", views.records().continuity().wire(),
                "actual_records_role_ref", views.records().role().wire(),
                "actual_records_target_view_ref", views.records().targetView().wire(),
                "actual_records_allocation_ref", views.records().region().allocation().receipt().wire(),
                "actual_initial_table_observed", R8NativeReceiptRetention.read(dir, 88).equals(BigInteger.ONE)));
        Ref captured = guard.retainMetadata("native-private-call-coherent-capture", Json.obj(
                "kind", "ACTUAL_NATIVE_PRIVATE_CALL_COHERENT_CAPTURE", "identity", heap.binding().plan().identity(),
                "lease_id", heap.lease().leaseId(), "retention_reservation_ref", reservation.wire(),
                "retention_admission_ref", admission.wire(), "target_grant_ref", target.observed().wire(),
                "actual_ticket_evidence_reservation_ref", ticketReservation.wire(),
                "actual_acknowledgement_reservation_ref", ackReservation.wire(),
                "actual_table_publication_ref", tablePublication.wire(),
                "actual_immutable_plan_binding_ref", planBinding.wire(),
                "actual_phase_binding_refs", material.phaseBindings().stream().map(Ref::wire).toList(),
                "actual_retention_continuity_ref",views.retention().continuity().wire(),
                "actual_retention_group_ordinal",Long.toString(snapshot.group().ordinal()),
                "actual_retention_header_sha256",Archive.sha256(snapshot.group().retentionHeader()),
                "actual_retention_group_sha256",Archive.sha256(snapshot.group().bytes()),
                "slot_artifact_id", slot, "ticket_id", ticket.identity().toString(),
                "row_generation", ticket.generation().toString(), "acknowledgement_id", ackId.toString(),
                "row_ordinal", Long.toString(snapshot.ordinal()), "directory_identity", Long.toString(target.prepared().directoryIdentity()),
                "memory_domain_generation", Long.toString(target.memoryGeneration()),
                "record_table_identity", R8NativeReceiptRetention.read(dir, 80).toString(),
                "record_table_generation", R8NativeReceiptRetention.read(dir, 88).toString(),
                "actual_row_address", R8NativeReceiptRetention.read(dir, 104).add(BigInteger.valueOf(snapshot.ordinal())
                        .multiply(BigInteger.valueOf(row.length))).toString(),
                "records_charge", R8NativeReceiptRetention.read(dir, 136).toString(),
                "worker_id", R8NativeReceiptRetention.read(row, 24).toString(),
                "worker_generation", R8NativeReceiptRetention.read(row, 32).toString(),
                "actor_id", R8NativeReceiptRetention.read(row, 40).toString(),
                "actor_generation", R8NativeReceiptRetention.read(row, 48).toString(),
                "directory_sha256", Archive.sha256(dir), "row_sha256", rowHash,
                "call_plan_sha256", Archive.sha256(call), "actual_coherent_protected_capture", true,
                "actual_observation_population", observations.stream().map(Observation::descriptor).toList()));
        return new Capture(captured, snapshot.ordinal(), ackId, dir, row, call, observations);
    }

    private R8NativeReceiptRetention.PartialCapture partial(Ticket ticket, Ref ticketReservation, String slot,
            CaptureProgress progress, Throwable failure) {
        List<Observation> observations = progress.observations.stream().sorted(Comparator.comparing(Observation::field)).toList();
        Ref proof = guard.retainMetadata("native-private-call-partial-capture", Json.obj(
                "kind", "ACTUAL_NATIVE_PRIVATE_CALL_PARTIAL_CAPTURE", "identity", heap.binding().plan().identity(),
                "lease_id", heap.lease().leaseId(), "retention_reservation_ref", reservation.wire(),
                "target_grant_ref", target.observed().wire(), "actual_ticket_evidence_reservation_ref", ticketReservation.wire(),
                "slot_artifact_id", slot, "ticket_id", ticket.identity().toString(), "row_generation", ticket.generation().toString(),
                "actual_root_birth_ref", views.live().root().birth().observation().wire(),
                "actual_directory_continuity_ref", views.directory().continuity().wire(),
                "actual_records_continuity_ref", views.records().continuity().wire(),
                "actual_retention_continuity_ref",views.retention().continuity().wire(),
                "directory_sha256", Archive.sha256(progress.directory), "row_sha256", Archive.sha256(progress.row),
                "call_plan_sha256", Archive.sha256(progress.call), "directory_observed_bytes", Long.toString(progress.directory.length),
                "row_observed_bytes", Long.toString(progress.row.length), "call_plan_observed_bytes", Long.toString(progress.call.length),
                "actual_observation_population", observations.stream().map(Observation::descriptor).toList(),
                "failure_type", failure.getClass().getSimpleName(), "actual_coherent_protected_capture", false));
        return new R8NativeReceiptRetention.PartialCapture(proof, progress.directory, progress.row, progress.call, observations);
    }

    private static Ref guarded(R8EvidenceStore.ContentRef ref) {
        require(ref.present(), "Actual protected native link reference unavailable");
        return new Ref(ref.artifactId(), ref.sha256(), ref.sizeBytes(), ref.mediaType(), ref.location());
    }

    /** Read the same protected native admission that authorized the currently retained process. */
    private Map<String,Object> nativeAdmission() {
        Map<String,Object> row = guard.readNativeAdmissionContent(heap.binding().plan().payload());
        require("AIC.NativeAdmission/2".equals(row.get("schema"))
                && heap.binding().plan().identity().equals(row.get("identity"))
                && heap.binding().grant().target().id.equals(Json.object(row.get("target_profile")).get("id")),
                "Actual protected native launch admission differs");
        return row;
    }
    private Material linkedMaterial() {
        Map<String,Object> admitted = nativeAdmission();
        var executable = R8EvidenceStore.ContentRef.read(admitted.get("executable_or_loader_ref"));
        Map<String,Object> runner = guard.readNativeAdmissionContent(guarded(R8EvidenceStore.ContentRef.read(admitted.get("runner_ref"))));
        Map<String,Object> evidence = Json.object(runner.get("native_link_evidence"));
        var caller=R8NativeRunnerPreparation.validateLinkEvidence(evidence, executable, heap.binding().grant().target(),
                heap.binding().plan().identity(), ref -> guard.readNativeAdmissionContent(guarded(ref)));
        List<Material> candidates=new ArrayList<>();
        collectMaterial(candidates,evidence,caller.image(),false);
        if("SHARED_LIBRARY_CONSUMER".equals(admitted.get("artifact_kind"))){
            Map<String,Object> consumer=guard.readNativeAdmissionContent(guarded(R8EvidenceStore.ContentRef.read(admitted.get("consumer_ref"))));
            var shared=R8NativeRunnerPreparation.validateSharedConsumer(consumer,caller,R8EvidenceStore.ContentRef.read(admitted.get("artifact_ref")),
                    R8EvidenceStore.ContentRef.read(runner.get("abi_witness_plan_ref")),heap.binding().grant().target(),heap.binding().plan().identity(),
                    ref->guard.readNativeAdmissionContent(guarded(ref)));
            collectMaterial(candidates,Json.object(consumer.get("shared_link_evidence")),shared.image(),true);
        }
        require(candidates.size()==1,"Actual selected protected linked CallPlan is absent or ambiguous across admitted images");
        return candidates.get(0);
    }
    private void collectMaterial(List<Material> candidates,Map<String,Object> evidence,R8EvidenceStore.ContentRef image,boolean shared){
        if(selection.image()!=null&&!selection.image().equals(image))return;
        Ref link = guarded(R8EvidenceStore.ContentRef.read(evidence.get("link_record_ref")));
        Ref contribution = guarded(R8EvidenceStore.ContentRef.read(evidence.get("contribution_ref")));
        Map<String,Object> catalog = guard.readNativeAdmissionContent(contribution);
        List<Map<String,Object>> plans = Json.array(catalog.get("immutable_private_call_plans")).stream()
                .map(Json::object).filter(p -> selection.objectId().equals(p.get("object_id"))
                        && selection.symbolId().equals(p.get("symbol_id"))
                        && "READ_ONLY_BYTES_OBSERVED".equals(p.get("state"))).toList();
        require(plans.size()<=1,"Actual selected protected linked CallPlan is not unique within its image");
        if(!plans.isEmpty()){
            Ref bytes=guarded(R8EvidenceStore.ContentRef.read(plans.get(0).get("plan_bytes_ref")));
            candidates.add(new Material(link,contribution,bytes,selection.objectId(),selection.symbolId(),selection.phaseBindings(),image,shared));
        }
    }

    /** Capture the header and unique row while the same native directory gate is held. */
    private Snapshot snapshot(Ticket ticket, CaptureProgress progress) throws R8ExecutionGuard.GuardFailure {
        var p = target.prepared();
        Map<String,Object> targetProof=proof(target.observed(),"ACTUAL_NATIVE_PRIVATE_CALL_TARGET_GRANT");
        Map<String,Object> memoryProof=proof(Ref.read(targetProof.get("actual_memory_publication_ref")),"ACTUAL_NATIVE_MEMORY_DIRECTORY_PUBLICATION");
        Region memoryRegion=views.memoryDirectory().region();
        same(memoryProof,"directory_address",memoryRegion.address().toString());
        same(memoryProof,"directory_charge",Long.toString(memoryRegion.charge()));
        same(memoryProof,"process_scope",Long.toString(target.processScope()));
        same(memoryProof,"domain_generation",Long.toString(target.memoryGeneration()));
        require(Json.array(memoryProof.get("initialized_target_views")).contains(views.memoryDirectory().targetView().wire()),
                "Actual native receipt gate does not belong to the initialized memory directory");
        require(views.directory().region().allocation().equals(p.directory().allocation())
                        && views.directory().region().address().equals(target.directory())
                        && views.directory().region().bytes() == p.directory().bytes()
                        && views.directory().role().equals(p.roleAssignments().get(0)),
                "Actual persistent Windows receipt directory backing differs");
        require(views.retention().region().allocation().equals(p.retention().allocation())
                        &&views.retention().region().address().equals(target.retention())
                        &&views.retention().region().bytes()==p.retention().bytes()
                        &&views.retention().role().equals(p.roleAssignments().get(2))
                        &&Json.array(targetProof.get("mapping_observations")).contains(views.retention().targetView().wire()),
                "Actual persistent Windows retention backing differs");
        int headerBytes = Math.toIntExact(R8NativePrivateReceipts.directoryBytes());
        int rowBytes = Math.toIntExact(R8NativePrivateReceipts.recordBytes(1));
        Region recordRegion = views.records().region();
        var recordAllocation = recordRegion.allocation();
        require(recordRegion.address().equals(recordAllocation.base()) && recordRegion.bytes() % rowBytes == 0
                && recordRegion.bytes() <= heap.binding().grant().profile().cap("native_heap"),
                "Actual selected Windows receipt table backing geometry differs");
        long capacity = recordRegion.bytes() / rowBytes;
        boolean initial = recordAllocation.equals(p.records().allocation());
        Map<String,Object> assignment = proof(views.records().role(), "ACTUAL_NATIVE_BOOTSTRAP_ROLE_ASSIGNMENT");
        same(assignment, "role", "PRIVATE_CALL_RECORDS");
        same(assignment, "selection_ref", p.selection().wire());
        same(assignment, "allocation_ref", recordAllocation.receipt().wire());
        same(assignment, "backing", new R8NativeReceiptBootstrap.Backing(R8NativeReceiptBootstrap.Role.RECORDS,
                recordAllocation, recordRegion.bytes()).wire());
        if (initial) {
            require(recordRegion.address().equals(target.records()) && recordRegion.bytes() == p.records().bytes()
                    && views.records().role().equals(p.roleAssignments().get(1)), "Actual initial Windows receipt table backing differs");
        } else {
            require(capacity > p.capacity() && recordAllocation.charge() != p.records().allocation().charge()
                    && !recordAllocation.mappingIdentity().equals(p.records().allocation().mappingIdentity())
                    && disjoint(recordRegion.address(), recordRegion.bytes(), target.records(), p.records().bytes()),
                    "Actual grown Windows receipt table is not distinct from the initial table");
        }
        byte[] directory = new byte[headerBytes], row = new byte[rowBytes], prefix = new byte[24];
        ByteBuffer header = ByteBuffer.wrap(directory).order(ByteOrder.LITTLE_ENDIAN);
        ByteBuffer first = ByteBuffer.wrap(prefix).order(ByteOrder.LITTLE_ENDIAN);
        long magic = ByteBuffer.wrap(new byte[]{65, 73, 67, 80, 67, 68, 49, 0}).order(ByteOrder.LITTLE_ENDIAN).getLong();
        long ticketId = ticket.identity().longValue(), ticketGeneration = ticket.generation().longValue();
        long gate = views.memoryDirectory().region().address().add(BigInteger.valueOf(
                R8NativeSidecars.fieldOffset("MemoryDirectoryPrefix", "directory_lock"))).longValue();
        byte[] gateHeader=new byte[R8NativeSidecars.stride("MemoryDirectoryPrefix")];
        long memoryMagic=ByteBuffer.wrap(new byte[]{65,73,67,77,69,77,49,0}).order(ByteOrder.LITTLE_ENDIAN).getLong();
        long ordinal = -1;
        R8WindowsPrivatePhaseCapture.Group group;
        try (var memory = views.memoryDirectory().pin(heap, guard, views.live(), check);
             var dir = views.directory().pin(heap, guard, views.live(), check);
             var records = views.records().pin(heap, guard, views.live(), check);
             var retention = views.retention().pin(heap,guard,views.live(),check)) {
            while (!memory.tryAcquireDirectory()) {
                check.check();
                Thread.onSpinWait();
            }
            try {
                memory.copyInto(memory,0,gateHeader,0,gateHeader.length);
                ByteBuffer root=ByteBuffer.wrap(gateHeader).order(ByteOrder.LITTLE_ENDIAN);
                require(root.getLong(0)==memoryMagic&&root.getLong(8)==1&&root.getLong(16)==gateHeader.length
                        &&root.getLong(24)==heap.binding().runtime().runtimeInstance()&&root.getLong(32)==target.memoryGeneration()
                        &&root.getLong(40)==target.processScope()&&root.getLong(56)==1&&root.getLong(64)==19
                        &&root.getLong(72)==memoryRegion.charge(),"Actual held native memory directory gate identity differs");
                dir.copyInto(memory, 0, directory, 0, headerBytes);
                progress.directory = directory.clone();
                require(header.getLong(0) == magic
                                && header.getLong(8) == ((long) headerBytes << 32 | 1)
                                && header.getLong(16) == heap.binding().runtime().runtimeInstance()
                                && header.getLong(24) == heap.binding().runtime().ledgerId()
                                && header.getLong(32) == heap.binding().runtime().generation()
                                && header.getLong(40) == heap.binding().runtime().authorityId()
                                && header.getLong(48) == target.memoryGeneration()
                                && header.getLong(56) == p.directoryIdentity() && header.getLong(64) == 1
                                && header.getLong(72) == p.directory().allocation().charge()
                                && header.getLong(96) == target.processScope()
                                && header.getLong(104) == recordRegion.address().longValue()
                                && header.getLong(112) == capacity && header.getLong(120) == rowBytes
                                && header.getLong(128) == recordRegion.bytes()
                                && header.getLong(136) == recordAllocation.charge()
                                && header.getLong(144) == gate && header.getLong(152) == p.retentionAuthority()
                                && header.getLong(160) == p.retention().allocation().charge(),
                        "Actual Windows receipt directory or selected table differs");
                require(initial ? header.getLong(80) == p.tableIdentity() && header.getLong(88) == 1
                        : header.getLong(80) != 0 && Long.compareUnsigned(header.getLong(88), 1) > 0,
                        "Actual Windows receipt table identity/generation differs from the selected backing");
                for (long i = 0; i < capacity; i++) {
                    check.check();
                    long offset = Math.multiplyExact(i, (long) rowBytes);
                    records.copyInto(memory, offset, prefix, 0, prefix.length);
                    if (first.getLong(0) != ticketId) continue;
                    require(ordinal < 0 && first.getLong(8) == ticketGeneration,
                            "Actual Windows receipt ticket is duplicated or has another generation");
                    ordinal = i;
                    progress.row = prefix.clone();
                    records.copyInto(memory, offset, row, 0, rowBytes);
                    progress.row = row.clone();
                }
                require(ordinal >= 0, "Actual Windows receipt ticket is absent");
                group=retentionGroup(memory,retention,ticketId);
            } finally {
                memory.releaseDirectory();
            }
            memory.verifyAfter(check);
            dir.verifyAfter(check);
            records.verifyAfter(check);
            retention.verifyAfter(check);
        }
        return new Snapshot(ordinal, directory, row,group);
    }

    private R8WindowsPrivatePhaseCapture.Group retentionGroup(R8WindowsProtectedMapping.LiveReadPin memory,
            R8WindowsProtectedMapping.LiveReadPin retention,long ticketId)throws R8ExecutionGuard.GuardFailure{
        var p=target.prepared();
        int headerBytes=R8WindowsPrivatePhaseCapture.HEADER,rowBytes=R8WindowsPrivatePhaseCapture.ROW;
        byte[] header=new byte[headerBytes],prefix=new byte[rowBytes],selected=null;
        retention.copyInto(memory,0,header,0,header.length);
        ByteBuffer h=ByteBuffer.wrap(header).order(ByteOrder.LITTLE_ENDIAN);
        require(h.getLong(0)==0x0031544552434941L&&h.getLong(8)==1&&h.getLong(16)==p.retention().bytes()
                &&h.getLong(24)==heap.binding().runtime().runtimeInstance()&&h.getLong(32)==heap.binding().runtime().ledgerId()
                &&h.getLong(40)==heap.binding().runtime().generation()&&h.getLong(48)==heap.binding().runtime().authorityId()
                &&h.getLong(56)==p.retentionAuthority()&&h.getLong(64)==p.retention().allocation().charge()&&h.getLong(88)==2,
                "Actual native protected retention header differs");
        long used=h.getLong(80),slots=h.getLong(72),selectedOrdinal=-1,claimed=0;
        require(slots>0&&used>=0&&used<=(p.retention().bytes()-headerBytes)/rowBytes,"Actual native protected retention bounds differ");
        for(long ordinal=0;ordinal<used;){
            check.check();long offset=Math.addExact(headerBytes,Math.multiplyExact(ordinal,(long)rowBytes));
            retention.copyInto(memory,offset,prefix,0,prefix.length);ByteBuffer row=ByteBuffer.wrap(prefix).order(ByteOrder.LITTLE_ENDIAN);
            long kind=row.getLong(8);
            if(kind==4){
                require(++claimed<=slots&&R8WindowsPrivatePhaseCapture.GROUP_ROWS<=used-ordinal&&row.getLong(0)!=0,"Actual retained ticket group boundaries differ");
                if(row.getLong(72)==ticketId){
                    require(selected==null,"Actual retained ticket group is duplicated");
                    selected=new byte[R8WindowsPrivatePhaseCapture.GROUP_BYTES];
                    retention.copyInto(memory,offset,selected,0,selected.length);selectedOrdinal=ordinal;
                }
                ordinal+=R8WindowsPrivatePhaseCapture.GROUP_ROWS;
            }else{
                require(kind>=1&&kind<=3&&row.getLong(0)!=0&&row.getLong(16)==2,"Actual native startup retention row differs");
                ordinal++;
            }
        }
        require(selected!=null,"Actual protected ticket retention group unavailable");
        return new R8WindowsPrivatePhaseCapture.Group(selectedOrdinal,header,selected);
    }

    private static boolean disjoint(BigInteger first, long firstBytes, BigInteger next, long nextBytes) {
        return first.add(BigInteger.valueOf(firstBytes)).compareTo(next) <= 0
                || next.add(BigInteger.valueOf(nextBytes)).compareTo(first) <= 0;
    }

    private Map<String,Object> proof(Ref ref, String kind) {
        guard.verifyControllerNativeProof(ref);
        Map<String,Object> value = guard.readNativeAdmissionContent(ref);
        same(value, "kind", kind);
        same(value, "identity", heap.binding().plan().identity());
        same(value, "lease_id", heap.lease().leaseId());
        return value;
    }
    private static void ticket(Map<String,Object> value, Ticket ticket) {
        same(value, "ticket_id", ticket.identity().toString());
        same(value, "row_generation", ticket.generation().toString());
    }
    private static BigInteger positive(Object value) {
        BigInteger result = new BigInteger(Json.text(value));
        require(result.signum() > 0 && result.bitLength() <= 64, "Actual unsigned native receipt identity differs");
        return result;
    }
    private static long encodedBytes(long bytes) { return Math.multiplyExact(Math.addExact(bytes, 2) / 3, 4); }
    private static void same(Map<String,Object> value, String field, Object expected) {
        require(Objects.equals(value.get(field), expected), "Actual Windows receipt evidence differs: " + field);
    }
    private static void require(boolean condition, String message) {
        if (!condition) throw new AicException("E_ENFORCEMENT_UNAVAILABLE", message);
    }
}
