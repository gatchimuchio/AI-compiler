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
    record Views(R8ProtectedActorAuthority.LiveWindowsRoot live, View memoryDirectory, View directory, View records) {
        Views { for (Object value : List.of(live, memoryDirectory, directory, records)) Objects.requireNonNull(value); }
    }
    /** Controller-produced observations, each independently bound to the actual native occurrence. */
    record Material(Ref tablePublication, Ref acknowledgementReservation, Ref immutablePlanBinding,
                    List<Ref> phaseBindings) {
        Material {
            for (Object value : List.of(tablePublication, acknowledgementReservation, immutablePlanBinding))
                Objects.requireNonNull(value);
            phaseBindings = List.copyOf(phaseBindings);
        }
    }
    private record Snapshot(long ordinal, byte[] directory, byte[] row) {}

    private final R8NativeBootstrapHeap heap;
    private final R8GuardSupervisor guard;
    private final TargetGrant target;
    private final Ref reservation, admission;
    private final Views views;
    private final Material material;
    private final R8SymbolJson.Checkpoint check;

    R8WindowsPrivateReceiptCapture(R8NativeBootstrapHeap heap, R8GuardSupervisor guard, TargetGrant target,
            Ref reservation, Ref admission, Views views, Material material, R8SymbolJson.Checkpoint check) {
        this.heap = Objects.requireNonNull(heap);
        this.guard = Objects.requireNonNull(guard);
        this.target = Objects.requireNonNull(target);
        this.reservation = Objects.requireNonNull(reservation);
        this.admission = Objects.requireNonNull(admission);
        this.views = Objects.requireNonNull(views);
        this.material = Objects.requireNonNull(material);
        this.check = Objects.requireNonNull(check);
    }

    @Override public R8NativeReceiptRetention.CaptureOutcome observe(TargetGrant actual, Ticket ticket,
            Ref ticketReservation, String slot, long maximumBytes, long maximumRecords,
            R8SymbolJson.Checkpoint checkpoint) {
        check.check();
        require(actual == target && checkpoint == check && target.prepared().binding().equals(heap.binding()),
                "Actual Windows receipt capture scope differs");
        Map<String,Object> reserved = proof(ticketReservation, "ACTUAL_NATIVE_PRIVATE_CALL_TICKET_EVIDENCE_RESERVATION");
        same(reserved, "retention_reservation_ref", reservation.wire());
        same(reserved, "target_grant_ref", target.observed().wire());
        same(reserved, "slot_artifact_id", slot);
        ticket(reserved, ticket);
        same(reserved, "actual_before_effect_reservation_observed", true);
        require(maximumBytes > 0 && maximumRecords >= 3L + material.phaseBindings().size(),
                "Actual Windows receipt capture exceeds its reserved record population");
        long encoded = encodedBytes(R8NativePrivateReceipts.directoryBytes());
        encoded = Math.addExact(encoded, encodedBytes(R8NativePrivateReceipts.recordBytes(1)));
        encoded = Math.addExact(encoded, encodedBytes(R8NativeHelperPlans.CALL_PLAN_BYTES));
        require(encoded <= maximumBytes, "Actual native receipt exceeds its reserved byte population");
        Snapshot snapshot;
        try {
            snapshot = snapshot(ticket);
        } catch (R8ExecutionGuard.GuardFailure failure) {
            var error = new AicException("E_ENFORCEMENT_UNAVAILABLE", "Actual Windows protected receipt capture is unresolved");
            error.addSuppressed(failure);
            throw error;
        }
        byte[] dir = snapshot.directory(), row = snapshot.row();
        same(reserved, "frame_resource_reservation", R8NativeReceiptRetention.read(row, 256).toString());
        BigInteger terminalPhase = R8NativeReceiptRetention.read(row, 16);
        require((terminalPhase.equals(BigInteger.valueOf(21)) || terminalPhase.equals(BigInteger.valueOf(22)))
                        && R8NativeReceiptRetention.read(row, 1040).signum() == 0,
                "Actual Windows receipt is not an unacknowledged terminal row");
        String rowHash = Archive.sha256(row);
        Map<String,Object> ack = proof(material.acknowledgementReservation(),
                "ACTUAL_NATIVE_PRIVATE_CALL_ACKNOWLEDGEMENT_RESERVATION");
        ticket(ack, ticket);
        same(ack, "ticket_evidence_reservation_ref", ticketReservation.wire());
        same(ack, "row_sha256", rowHash);
        same(ack, "actual_one_shot_reservation_observed", true);
        BigInteger ackId = positive(ack.get("acknowledgement_id"));
        Map<String,Object> plan = proof(material.immutablePlanBinding(),
                "ACTUAL_NATIVE_PRIVATE_CALL_IMMUTABLE_PLAN_BINDING");
        ticket(plan, ticket);
        same(plan, "target_grant_ref", target.observed().wire());
        same(plan, "native_process_birth_ref", views.live().root().birth().observation().wire());
        same(plan, "actual_immutable_call_plan_address", R8NativeReceiptRetention.read(row, 216).toString());
        same(plan, "actual_target_bytes_observed", true);
        Ref planBytes = Ref.read(plan.get("actual_call_plan_bytes_ref"));
        require(planBytes.sizeBytes() == R8NativeHelperPlans.CALL_PLAN_BYTES
                        && planBytes.mediaType().equals("application/octet-stream"),
                "Actual immutable native CallPlan byte extent differs");
        byte[] call = guard.readNativeAdmissionBytes(planBytes);
        require(Arrays.equals(Arrays.copyOfRange(row, 224, 256), Arrays.copyOfRange(call, 120, 152)),
                "Actual native receipt and immutable CallPlan authority digest differ");
        Map<String,BigInteger> required = R8NativeReceiptRetention.requiredEvidence(row);
        Set<String> seen = new HashSet<>();
        List<Observation> observations = new ArrayList<>();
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
        Map<String,Object> table = proof(material.tablePublication(), "ACTUAL_NATIVE_PRIVATE_CALL_TABLE_PUBLICATION");
        same(table, "target_grant_ref", target.observed().wire());
        same(table, "directory_identity", Long.toString(target.prepared().directoryIdentity()));
        same(table, "record_table_identity", R8NativeReceiptRetention.read(dir, 80).toString());
        same(table, "record_table_generation", R8NativeReceiptRetention.read(dir, 88).toString());
        same(table, "records_base", R8NativeReceiptRetention.read(dir, 104).toString());
        same(table, "records_capacity", R8NativeReceiptRetention.read(dir, 112).toString());
        same(table, "records_extent", R8NativeReceiptRetention.read(dir, 128).toString());
        same(table, "records_charge", R8NativeReceiptRetention.read(dir, 136).toString());
        Ref captured = guard.retainMetadata("native-private-call-coherent-capture", Json.obj(
                "kind", "ACTUAL_NATIVE_PRIVATE_CALL_COHERENT_CAPTURE", "identity", heap.binding().plan().identity(),
                "lease_id", heap.lease().leaseId(), "retention_reservation_ref", reservation.wire(),
                "retention_admission_ref", admission.wire(), "target_grant_ref", target.observed().wire(),
                "actual_ticket_evidence_reservation_ref", ticketReservation.wire(),
                "actual_acknowledgement_reservation_ref", material.acknowledgementReservation().wire(),
                "actual_table_publication_ref", material.tablePublication().wire(),
                "actual_immutable_plan_binding_ref", material.immutablePlanBinding().wire(),
                "actual_phase_binding_refs", material.phaseBindings().stream().map(Ref::wire).toList(),
                "slot_artifact_id", slot, "ticket_id", ticket.identity().toString(),
                "row_generation", ticket.generation().toString(), "acknowledgement_id", ackId.toString(),
                "row_ordinal", Long.toString(snapshot.ordinal()), "directory_identity", Long.toString(target.prepared().directoryIdentity()),
                "memory_domain_generation", Long.toString(target.memoryGeneration()),
                "record_table_identity", R8NativeReceiptRetention.read(dir, 80).toString(),
                "record_table_generation", R8NativeReceiptRetention.read(dir, 88).toString(),
                "actual_row_address", target.records().add(BigInteger.valueOf(snapshot.ordinal())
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

    /** Capture the header and unique row while the same native directory gate is held. */
    private Snapshot snapshot(Ticket ticket) throws R8ExecutionGuard.GuardFailure {
        var p = target.prepared();
        require(views.directory().region().allocation().equals(p.directory().allocation())
                        && views.directory().region().address().equals(target.directory())
                        && views.directory().region().bytes() == p.directory().bytes()
                        && views.directory().role().equals(p.roleAssignments().get(0))
                        && views.records().region().allocation().equals(p.records().allocation())
                        && views.records().region().address().equals(target.records())
                        && views.records().region().bytes() == p.records().bytes()
                        && views.records().role().equals(p.roleAssignments().get(1)),
                "Actual initial Windows receipt backing differs");
        int headerBytes = Math.toIntExact(R8NativePrivateReceipts.directoryBytes());
        int rowBytes = Math.toIntExact(R8NativePrivateReceipts.recordBytes(1));
        byte[] directory = new byte[headerBytes], row = new byte[rowBytes], prefix = new byte[24];
        ByteBuffer header = ByteBuffer.wrap(directory).order(ByteOrder.LITTLE_ENDIAN);
        ByteBuffer first = ByteBuffer.wrap(prefix).order(ByteOrder.LITTLE_ENDIAN);
        long magic = ByteBuffer.wrap(new byte[]{65, 73, 67, 80, 67, 68, 49, 0}).order(ByteOrder.LITTLE_ENDIAN).getLong();
        long ticketId = ticket.identity().longValue(), ticketGeneration = ticket.generation().longValue();
        long gate = views.memoryDirectory().region().address().add(BigInteger.valueOf(
                R8NativeSidecars.fieldOffset("MemoryDirectoryPrefix", "directory_lock"))).longValue();
        long ordinal = -1;
        try (var memory = views.memoryDirectory().pin(heap, guard, views.live(), check);
             var dir = views.directory().pin(heap, guard, views.live(), check);
             var records = views.records().pin(heap, guard, views.live(), check)) {
            while (!memory.tryAcquireDirectory()) {
                check.check();
                Thread.onSpinWait();
            }
            try {
                dir.copyInto(memory, 0, directory, 0, headerBytes);
                require(header.getLong(0) == magic
                                && header.getLong(8) == ((long) headerBytes << 32 | 1)
                                && header.getLong(56) == p.directoryIdentity() && header.getLong(64) == 1
                                && header.getLong(72) == p.directory().allocation().charge()
                                && header.getLong(80) == p.tableIdentity() && header.getLong(88) == 1
                                && header.getLong(96) == target.processScope()
                                && header.getLong(104) == target.records().longValue()
                                && header.getLong(112) == p.capacity() && header.getLong(120) == rowBytes
                                && header.getLong(128) == p.records().bytes()
                                && header.getLong(136) == p.records().allocation().charge()
                                && header.getLong(144) == gate && header.getLong(152) == p.retentionAuthority()
                                && header.getLong(160) == p.retention().allocation().charge(),
                        "Actual Windows receipt directory or initial table changed");
                for (long i = 0; i < p.capacity(); i++) {
                    long offset = Math.multiplyExact(i, (long) rowBytes);
                    records.copyInto(memory, offset, prefix, 0, prefix.length);
                    if (first.getLong(0) != ticketId) continue;
                    require(ordinal < 0 && first.getLong(8) == ticketGeneration,
                            "Actual Windows receipt ticket is duplicated or has another generation");
                    ordinal = i;
                    records.copyInto(memory, offset, row, 0, rowBytes);
                }
                require(ordinal >= 0, "Actual Windows receipt ticket is absent");
            } finally {
                memory.releaseDirectory();
            }
            memory.verifyAfter(check);
            dir.verifyAfter(check);
            records.verifyAfter(check);
        }
        return new Snapshot(ordinal, directory, row);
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
