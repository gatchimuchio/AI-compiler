package aic;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.EnumMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.ToLongFunction;

/**
 * D20 pre-consumption managed accounting. A single instance serializes the reference
 * evaluator's admissions. Native lowering uses the same ledger geometry and transitions
 * in protected process-shared backing. A Java monitor is not a native host guard.
 * Evidence-ref arguments refer to observations already established by the trusted
 * producer. They do not establish identity, physical containment or actual release.
 * Completed step/retirement evidence is retained by the caller's evidence producer,
 * rather than accumulating one Java object for every historical operation.
 */
final class R8ManagedMeter {
    static final int LEDGER_HEADER_BYTES = 152;
    static final int STEP_GATE_OFFSET = 56;
    static final int COUNTER_RECORD_BYTES = 72;
    static final int FRAME_DEPTH_RECORD_BYTES = 48;
    static final int DENIAL_CELL_RECORD_BYTES = 72;
    static final long LEDGER_MAGIC_LE = 0x003144454c434941L; // ASCII AICLED1 + NUL
    static final long STEP_MASK = 0xffff_ffffL;
    private static final long DENIAL_SLOT_MASK = 0xff_ffffL;
    private static final long CLOSED_BIT = Long.MIN_VALUE;

    enum Metric {
        NATIVE_HEAP(1, "native_heap", 268_435_456, false),
        NATIVE_THREADS(2, "native_threads", 16, false),
        CHILD_COUNT(3, "child_count", 16, true),
        PROCESS_TREE_LIMIT(4, "process_tree_limit", 32, true),
        STDOUT_BYTES(5, "stdout_bytes", 8_388_608, true),
        STDERR_BYTES(6, "stderr_bytes", 8_388_608, true),
        IO_BYTES(7, "io_bytes", 67_108_864, true),
        FILESYSTEM_WRITE_BYTES(8, "filesystem_write_bytes", 536_870_912, true),
        PER_PATH_FILE_COUNT(9, "per_path_file_count", 1_024, true),
        TOTAL_FILE_COUNT(10, "total_file_count", 4_096, true),
        NETWORK_REQUEST_COUNT(11, "network_request_count", 6, true),
        NETWORK_IN_BYTES(12, "network_in_bytes", 16_777_216, true),
        NETWORK_OUT_BYTES(13, "network_out_bytes", 16_777_216, true);

        final int code;
        final String field;
        final long maximum;
        final boolean cumulative;

        Metric(int code, String field, long maximum, boolean cumulative) {
            this.code = code;
            this.field = field;
            this.maximum = maximum;
            this.cumulative = cumulative;
        }

        boolean actorMetric() {
            return this == NATIVE_THREADS || this == CHILD_COUNT || this == PROCESS_TREE_LIMIT;
        }
    }

    enum GateReason {
        STEP_LIMIT(1), AUTHORIZATION_EXPIRED(2), HOST_STOP(3), CPU_LIMIT(4), RSS_LIMIT(5),
        HEAP_LIMIT(6), THREAD_LIMIT(7), OTHER_GUARD_STOP(8);
        final int code;
        GateReason(int code) { this.code = code; }
    }

    enum Observation { ADMITTED, KNOWN, UNKNOWN }
    private enum State { ISSUED, RESERVED, LIVE, UNKNOWN, RETIRED }
    private enum ReservationState { OPEN, UNKNOWN, CLOSED }

    record Limits(long steps, long framesPerThread, Map<Metric, Long> counters) {
        Limits {
            bounded(steps, 100_000_000, "native_steps");
            bounded(framesPerThread, 1_024, "native_stack_depth");
            counters = Map.copyOf(counters);
            for (Metric metric : Metric.values()) {
                Long value = counters.get(metric);
                if (value == null) throw invalid("Missing " + metric.field);
                bounded(value, metric.maximum, metric.field);
            }
        }

        static Limits fromCaps(ToLongFunction<String> cap) {
            Objects.requireNonNull(cap);
            EnumMap<Metric, Long> values = new EnumMap<>(Metric.class);
            for (Metric metric : Metric.values()) values.put(metric, cap.applyAsLong(metric.field));
            return new Limits(cap.applyAsLong("native_steps"), cap.applyAsLong("native_stack_depth"), values);
        }
    }

    record RunIdentity(long runtimeInstance, long ledgerId, long generation, long authorityId) {
        RunIdentity {
            positive(runtimeInstance, "runtime instance");
            positive(ledgerId, "run ledger identity");
            positive(generation, "ledger generation");
            positive(authorityId, "authority identity");
        }
    }

    /** Stable canonical pre-optimization site; edge is required for an actual phi occurrence. */
    record Site(String module, String function, String block, String node, String edge) {
        Site {
            nonempty(module, "module"); nonempty(function, "function");
            nonempty(block, "block"); nonempty(node, "node");
            if (edge != null) nonempty(edge, "edge");
        }
    }

    static final class ProcessKey {
        private final R8ManagedMeter owner;
        final long id;
        final long generation;
        private final ProcessKey parent;
        private final boolean directChild;
        private State state = State.ISSUED;
        private String observationRef;

        private ProcessKey(R8ManagedMeter owner, long id, ProcessKey parent, boolean directChild) {
            this.owner = owner; this.id = id; this.generation = 1;
            this.parent = parent; this.directChild = directChild;
        }
    }

    static final class WorkerKey {
        private final R8ManagedMeter owner;
        final long id;
        final long generation;
        final ProcessKey process;
        private final Counter depth;
        private final ArrayDeque<Charge> activeFrames = new ArrayDeque<>();
        private long occurrenceSequence;
        private int pendingSteps;
        private boolean entryFrameAdmitted;
        private State state = State.ISSUED;
        private String observationRef;

        private WorkerKey(R8ManagedMeter owner, long id, ProcessKey process) {
            this.owner = owner; this.id = id; this.generation = 1; this.process = process;
            this.depth = new Counter(owner.limits.framesPerThread());
        }
    }

    record Actor(WorkerKey worker, long actorId, long generation) {
        Actor {
            Objects.requireNonNull(worker);
            positive(actorId, "actor identity"); positive(generation, "actor generation");
        }
    }

    /** scopeIdentity is the run identity, except for the separately admitted path counter. */
    record CounterKey(Metric metric, long scopeIdentity) {
        CounterKey { Objects.requireNonNull(metric); positive(scopeIdentity, "counter scope"); }
    }

    /** All worst-case demands are admitted together, including bounded FFI actors and frames. */
    record Demand(Map<CounterKey, Long> counters, Map<WorkerKey, Long> frames,
                  List<ProcessKey> processes, List<WorkerKey> workers) {
        Demand {
            counters = checkedAmounts(counters);
            frames = checkedAmounts(frames);
            processes = List.copyOf(processes);
            workers = List.copyOf(workers);
        }
        static Demand counters(Map<CounterKey, Long> counters) {
            return new Demand(counters, Map.of(), List.of(), List.of());
        }
        static Demand frames(WorkerKey worker, long count) {
            return new Demand(Map.of(), Map.of(worker, count), List.of(), List.of());
        }
    }

    static final class Reservation {
        private final R8ManagedMeter owner;
        final long id;
        final Actor actor;
        final Site site;
        private final Map<CounterKey, Long> remaining;
        private final Map<WorkerKey, Long> frameRemaining;
        private final Set<ProcessKey> processes;
        private final Set<WorkerKey> workers;
        private ReservationState state = ReservationState.OPEN;
        private String observationRef;

        private Reservation(R8ManagedMeter owner, long id, Actor actor, Site site,
                            Map<CounterKey, Long> amounts, Demand demand) {
            this.owner = owner; this.id = id; this.actor = actor; this.site = site;
            remaining = new LinkedHashMap<>(amounts);
            frameRemaining = new LinkedHashMap<>(demand.frames());
            processes = new LinkedHashSet<>(demand.processes());
            workers = new LinkedHashSet<>(demand.workers());
        }
    }

    /** Exact actual committed part; release once only after physical deallocation/frame retirement. */
    static final class Charge {
        private final R8ManagedMeter owner;
        final long id;
        final long reservationId;
        final Map<CounterKey, Long> actualCounters;
        final Map<WorkerKey, Long> actualFrames;
        final String observationRef;
        private boolean released;
        private boolean releaseUnknown;
        private String releaseObservationRef;

        private Charge(R8ManagedMeter owner, long id, long reservationId,
                       Map<CounterKey, Long> actualCounters, Map<WorkerKey, Long> actualFrames,
                       String observationRef) {
            this.owner = owner; this.id = id; this.reservationId = reservationId;
            this.actualCounters = Map.copyOf(actualCounters); this.actualFrames = Map.copyOf(actualFrames);
            this.observationRef = observationRef;
        }
    }

    static final class Step {
        private final R8ManagedMeter owner;
        final long admissionOrdinal;
        final long occurrenceSequence;
        final Actor actor;
        final Site site;
        private Observation observation = Observation.ADMITTED;
        private String evidenceRef;

        private Step(R8ManagedMeter owner, long admissionOrdinal, long occurrenceSequence, Actor actor, Site site) {
            this.owner = owner; this.admissionOrdinal = admissionOrdinal;
            this.occurrenceSequence = occurrenceSequence; this.actor = actor; this.site = site;
        }

        synchronized Observation observation() { return observation; }
        synchronized String evidenceRef() { return evidenceRef; }
    }

    record Denial(GateReason reason, Actor actor, Site site, long eventSequence,
                  long remainingSteps, String diagnostic, String evidenceRef, long gateWord) {}
    static final class AdmissionStopped extends RuntimeException {
        final Denial denial;
        private AdmissionStopped(Denial denial) {
            super(denial.diagnostic());
            this.denial = denial;
        }
    }
    record CounterSnapshot(long limit, long used, long reserved, long unknownHold) {}
    record FrameSnapshot(long workerId, long generation, CounterSnapshot depth) {}
    record ActorSnapshot(long id, long generation, long processId, String state, String observationRef) {}
    record PendingStep(long ordinal, long occurrenceSequence, Actor actor, Site site) {}
    record ReservationSnapshot(long id, Actor actor, Site site, String state,
                               Map<CounterKey, Long> remaining, Map<Long, Long> frameRemaining,
                               List<Long> pendingProcessIds, List<Long> pendingWorkerIds, String observationRef) {}
    record ChargeSnapshot(long id, long reservationId, Map<CounterKey, Long> counters,
                          Map<Long, Long> frames, String observationRef, boolean releaseUnknown,
                          String releaseObservationRef) {}
    record Snapshot(RunIdentity identity, long gateWord, long admittedSteps, Denial denial,
                    Map<CounterKey, CounterSnapshot> counters, List<FrameSnapshot> frames,
                    List<ActorSnapshot> actors, List<PendingStep> pendingSteps,
                    List<ReservationSnapshot> reservations, List<ChargeSnapshot> liveCharges,
                    long unknownStepObservations, long nextIdentity) {}

    private static final class Counter {
        final long limit;
        long used, reserved, unknown;
        Counter(long limit) { this.limit = limit; }
        long remaining() { return limit - used - reserved - unknown; }
        CounterSnapshot snapshot() { return new CounterSnapshot(limit, used, reserved, unknown); }
    }

    private final Limits limits;
    private final RunIdentity identity;
    private final R8ActorLedger.NativeAdmission actualActors;
    private final Map<CounterKey, Counter> counters = new LinkedHashMap<>();
    private final Set<ProcessKey> managedProcesses = new LinkedHashSet<>();
    private final Set<WorkerKey> managedWorkers = new LinkedHashSet<>();
    private final Map<Long, Step> pendingSteps = new LinkedHashMap<>();
    private final Map<Long, Reservation> pendingReservations = new LinkedHashMap<>();
    private final Map<Long, Charge> liveCharges = new LinkedHashMap<>();
    private final ProcessKey root;
    private final WorkerKey mainWorker;
    private final Reservation bootstrap;
    private long nextIdentity = 1;
    private long gateWord;
    private long unknownStepObservations;
    private Denial denial;
    private boolean bootstrapAdmitted;

    /** Reserve the initial controlled process, main thread and maximum heap backing before start. */
    R8ManagedMeter(Limits limits, RunIdentity identity, long bootstrapHeapMaximum) {
        this(limits, identity, bootstrapHeapMaximum, Map.of());
    }

    /**
     * The run controller delegates cumulative counters exclusively after preceding stages quiesce.
     * Prior actual cumulative consumption (including model network and per-root entries) is retained.
     * Outstanding prior reservations or unknown observations must be reconciled before native start.
     */
    R8ManagedMeter(Limits limits, RunIdentity identity, long bootstrapHeapMaximum,
                   Map<CounterKey, CounterSnapshot> prior) {
        this(limits,identity,bootstrapHeapMaximum,prior,null);
    }

    /** The native runtime receives one exclusive actor admission from the
     * common run ledger after the actual native root incarnation is observed. */
    R8ManagedMeter(Limits limits,RunIdentity identity,long bootstrapHeapMaximum,
                   Map<CounterKey,CounterSnapshot> prior,R8ActorLedger.NativeAdmission actualActors) {
        this.limits = Objects.requireNonNull(limits);
        this.identity = Objects.requireNonNull(identity);
        this.actualActors=actualActors;
        gateWord = initialGateWord(limits.steps());
        for (Metric metric : Metric.values()) if (metric != Metric.PER_PATH_FILE_COUNT)
            counters.put(runKey(metric), new Counter(limits.counters().get(metric)));
        for (Map.Entry<CounterKey, CounterSnapshot> entry : orderedCounters(prior).entrySet()) {
            CounterKey key = entry.getKey(); CounterSnapshot previous = entry.getValue();
            checkKey(key);
            if (!key.metric().cumulative || key.metric().actorMetric())
                throw invalid("Initial consumption is only for previously controlled cumulative I/O");
            if (previous.limit() != limits.counters().get(key.metric()) || previous.used() < 0
                    || previous.used() > previous.limit() || previous.reserved() < 0 || previous.unknownHold() < 0
                    || previous.reserved() > previous.limit() - previous.used()
                    || previous.unknownHold() > previous.limit() - previous.used() - previous.reserved())
                throw invalid("Invalid prior resource counter observation");
            if (previous.reserved() != 0 || previous.unknownHold() != 0)
                throw new AicException("E_PERMISSION", "Prior resource accounting is unresolved before native admission");
            if (previous.used() != 0) counter(key).used = previous.used();
        }
        Map<CounterKey, Long> priorUsed = new LinkedHashMap<>();
        prior.forEach((key, previous) -> priorUsed.put(key, previous.used()));
        validateCoupledCounters(priorUsed);
        if(actualActors!=null){
            R8ActorLedger.MeterPrior observed=actualActors.claim(limits.counters().get(Metric.PROCESS_TREE_LIMIT),
                    limits.counters().get(Metric.CHILD_COUNT),identity);
            // The native root's actual process birth is charged by bootstrap
            // once; its separately observed physical launch is in the prior
            // child count, not a second semantic child operation.
            counter(runKey(Metric.PROCESS_TREE_LIMIT)).used=observed.processCount();
            counter(runKey(Metric.CHILD_COUNT)).used=observed.childCount();
        }
        root = new ProcessKey(this, newIdentity(), null, false);
        mainWorker = new WorkerKey(this, newIdentity(), root);
        Demand initial = new Demand(Map.of(runKey(Metric.NATIVE_HEAP), bootstrapHeapMaximum),
                Map.of(), List.of(root), List.of(mainWorker));
        bootstrap = reserveInternal(null, null, initial);
    }

    ProcessKey rootProcess() { return root; }
    WorkerKey mainWorker() { return mainWorker; }
    Reservation bootstrapReservation() { return bootstrap; }

    CounterKey runKey(Metric metric) {
        if (metric == Metric.PER_PATH_FILE_COUNT) throw invalid("Path counter needs a verified path identity");
        return new CounterKey(metric, identity.ledgerId());
    }

    CounterKey pathKey(long verifiedPathIdentity) { return new CounterKey(Metric.PER_PATH_FILE_COUNT, verifiedPathIdentity); }

    synchronized ProcessKey planProcess(ProcessKey parent, boolean directChild) {
        ensureOpen(); own(parent);
        if (parent == root && !directChild) throw invalid("An initial root child is a direct child start");
        if (parent.state != State.LIVE && parent.state != State.ISSUED && parent.state != State.RESERVED)
            throw invalid("Parent process is not admissible");
        return new ProcessKey(this, newIdentity(), parent, directChild);
    }

    synchronized WorkerKey planWorker(ProcessKey process) {
        ensureOpen(); own(process);
        if (process.state != State.LIVE && process.state != State.ISSUED && process.state != State.RESERVED)
            throw invalid("Process is not admissible");
        return new WorkerKey(this, newIdentity(), process);
    }

    synchronized Step admitStep(Actor actor, Site site) {
        requireActor(actor); Objects.requireNonNull(site); ensureOpen();
        if (actor.worker().depth.used == 0)
            throw new AicException("E_PERMISSION", "Semantic operation requires an admitted active frame");
        long sequence = nextOccurrence(actor.worker());
        long remaining = remainingSteps(gateWord);
        if (remaining == 0) {
            close(GateReason.STEP_LIMIT, actor, site, sequence, "E_LIMIT:native_steps", null);
            throw limit("native_steps");
        }
        long ordinal = limits.steps() - remaining + 1;
        // The lock linearizes this transition. The corresponding native CAS changes only the low 32 bits.
        Step step = new Step(this, ordinal, sequence, actor, site);
        pendingSteps.put(ordinal, step);
        actor.worker().pendingSteps++;
        gateWord = remaining - 1;
        return step;
    }

    synchronized void observeStep(Step step, Observation observation, String evidenceRef) {
        Objects.requireNonNull(step); Objects.requireNonNull(observation); nonempty(evidenceRef, "step observation");
        if (step.owner != this || pendingSteps.get(step.admissionOrdinal) != step || observation == Observation.ADMITTED)
            throw invalid("Step is not pending on this ledger");
        synchronized (step) {
            step.observation = observation;
            step.evidenceRef = evidenceRef;
        }
        pendingSteps.remove(step.admissionOrdinal);
        step.actor.worker().pendingSteps--;
        if (observation == Observation.UNKNOWN) {
            unknownStepObservations++;
            close(GateReason.OTHER_GUARD_STOP, step.actor, step.site, step.occurrenceSequence,
                    "UNKNOWN:semantic_step_observation", evidenceRef);
        }
    }

    synchronized Reservation reserve(Actor actor, Site site, Demand demand) {
        requireActor(actor); Objects.requireNonNull(site); ensureOpen();
        Step occurrence = null;
        for (Step candidate : pendingSteps.values()) {
            if (candidate.actor.equals(actor) && candidate.site.equals(site)) {
                if (occurrence != null) throw invalid("Ambiguous occurrence; use the exact step admission");
                occurrence = candidate;
            }
        }
        if (occurrence == null) throw invalid("User resource admission requires a charged semantic occurrence");
        return reserve(occurrence, demand);
    }

    synchronized Reservation reserve(Step occurrence, Demand demand) {
        Objects.requireNonNull(occurrence); ensureOpen();
        if (occurrence.owner != this || pendingSteps.get(occurrence.admissionOrdinal) != occurrence)
            throw invalid("Resource admission requires the exact live semantic occurrence");
        requireActor(occurrence.actor);
        return reserveChecked(occurrence.actor, occurrence.site, demand);
    }

    /** Initial root/native worker entry is a mechanical frame operation with no semantic step. */
    synchronized Reservation reserveEntryFrame(Actor actor, Site entrySite) {
        return reserveEntryFrame(actor,entrySite,0);
    }
    synchronized Reservation reserveEntryFrame(Actor actor,Site entrySite,long referenceFrameBytes) {
        requireActor(actor); Objects.requireNonNull(entrySite); ensureOpen();
        if(referenceFrameBytes<0)throw invalid("Negative reference frame reservation");
        WorkerKey worker = actor.worker();
        if (worker.entryFrameAdmitted || worker.occurrenceSequence != 0 || worker.depth.used != 0
                || worker.depth.reserved != 0 || worker.depth.unknown != 0)
            throw invalid("Worker entry frame is already admitted or reserved");
        Reservation receipt = reserveChecked(actor, entrySite, referenceFrameBytes==0?Demand.frames(worker,1):new Demand(Map.of(runKey(Metric.NATIVE_HEAP),referenceFrameBytes),Map.of(worker,1L),List.of(),List.of()));
        worker.entryFrameAdmitted = true;
        return receipt;
    }

    /** Trusted entry descriptor storage is mechanical and cannot introduce a semantic occurrence. */
    synchronized Reservation reserveEntryMetadata(Actor actor,Site entrySite,long bytes) {
        requireActor(actor);Objects.requireNonNull(entrySite);ensureOpen();
        if(bytes<0)throw invalid("Negative entry metadata reservation");
        WorkerKey worker=actor.worker();
        if(!worker.entryFrameAdmitted||worker.depth.used==0||worker.depth.unknown!=0||worker.occurrenceSequence!=0||worker.pendingSteps!=0)
            throw invalid("Actual initial admitted entry frame without semantic activity required");
        return reserveChecked(actor,entrySite,Demand.counters(Map.of(runKey(Metric.NATIVE_HEAP),bytes)));
    }

    /** A trusted supervisor settlement may reserve descriptor bytes under the actual live worker without a new semantic step. */
    synchronized Reservation reserveSupervisorMetadata(Actor actor,Site originSite,long bytes) {
        requireActor(actor);Objects.requireNonNull(originSite);ensureOpen();
        if(bytes<=0)throw invalid("Positive actual supervisor metadata reservation required");
        return reserveChecked(actor,originSite,Demand.counters(Map.of(runKey(Metric.NATIVE_HEAP),bytes)));
    }

    private Reservation reserveChecked(Actor actor, Site site, Demand demand) {
        try {
            return reserveInternal(actor, site, Objects.requireNonNull(demand));
        } catch (AicException failure) {
            if (failure.code().equals("E_LIMIT") && denial == null)
                close(GateReason.OTHER_GUARD_STOP, actor, site, sequence(actor), failure.code() + ":" + failure.getMessage(), null);
            throw failure;
        }
    }

    private Reservation reserveInternal(Actor actor, Site site, Demand demand) {
        validateActorPlan(demand);
        Map<CounterKey, Long> amounts = new LinkedHashMap<>(demand.counters());
        for (CounterKey key : amounts.keySet()) {
            checkKey(key);
            if (key.metric().actorMetric()) throw invalid("Actor counts require explicit actor identities");
        }
        addAmount(amounts, runKey(Metric.NATIVE_THREADS), demand.workers().size());
        addAmount(amounts, runKey(Metric.PROCESS_TREE_LIMIT), demand.processes().size());
        long direct = demand.processes().stream().filter(process -> process.directChild).count();
        addAmount(amounts, runKey(Metric.CHILD_COUNT), direct);
        amounts = orderedCounters(amounts);
        for (Map.Entry<CounterKey, Long> entry : amounts.entrySet()) {
            Counter counter = counters.get(entry.getKey());
            long available = counter == null ? limits.counters().get(entry.getKey().metric()) : counter.remaining();
            if (entry.getValue() > available) denyMetric(actor, site, entry.getKey().metric());
        }
        for (Map.Entry<WorkerKey, Long> entry : orderedFrames(demand.frames()).entrySet()) {
            if (entry.getValue() > entry.getKey().depth.remaining()) {
                close(GateReason.OTHER_GUARD_STOP, actor, site, sequence(actor), "E_LIMIT:native_stack_depth", null);
                throw limit("native_stack_depth");
            }
        }
        Reservation result = new Reservation(this, newIdentity(), actor, site, amounts, demand);
        // All dimensions have been checked under the same lock; no resource has been consumed yet.
        amounts.forEach((key, amount) -> counter(key).reserved += amount);
        demand.frames().forEach((worker, amount) -> worker.depth.reserved += amount);
        for (ProcessKey process : demand.processes()) {
            process.state = State.RESERVED;
            managedProcesses.add(process);
        }
        for (WorkerKey worker : demand.workers()) {
            worker.state = State.RESERVED;
            managedWorkers.add(worker);
        }
        pendingReservations.put(result.id, result);
        return result;
    }

    private void validateActorPlan(Demand demand) {
        Set<ProcessKey> processes = new LinkedHashSet<>(demand.processes());
        Set<WorkerKey> workers = new LinkedHashSet<>(demand.workers());
        if (processes.size() != demand.processes().size() || workers.size() != demand.workers().size())
            throw invalid("Duplicate process or worker reservation");
        for (ProcessKey process : processes) {
            own(process);
            if (process.state != State.ISSUED) throw invalid("Process identity already reserved or used");
            if (process.parent != null && process.parent.state != State.LIVE && !processes.contains(process.parent))
                throw invalid("Process parent must be live or reserved in the same admission");
            if (workers.stream().noneMatch(worker -> worker.process == process))
                throw invalid("Each started process needs an admitted main thread");
        }
        for (WorkerKey worker : workers) {
            own(worker);
            if (worker.state != State.ISSUED) throw invalid("Worker identity already reserved or used");
            if (worker.process.state != State.LIVE && !processes.contains(worker.process))
                throw invalid("Worker process must be live or reserved in the same admission");
        }
        for (WorkerKey worker : demand.frames().keySet()) {
            own(worker);
            if (worker.state != State.LIVE && !workers.contains(worker)) throw invalid("Frame worker is not admitted");
        }
        validateCoupledCounters(demand.counters());
    }

    /** Broker observation, never a request to start a process. */
    synchronized void observeProcessStarted(Reservation reservation, ProcessKey process, String evidenceRef) {
        pending(reservation); own(process); nonempty(evidenceRef, "process birth evidence");
        if(process==root&&actualActors!=null&&!actualActors.rootBirthEvidence().artifactId().equals(evidenceRef))
            observedActorMismatch(reservation,"Actual native root birth identity differs",evidenceRef);
        if (!reservation.processes.contains(process) || !awaiting(process.state, reservation.state))
            observedActorMismatch(reservation, "Process had no outstanding admission", evidenceRef);
        if (process.parent != null && process.parent.state != State.LIVE)
            observedActorMismatch(reservation, "Parent process birth is not established", evidenceRef);
        commitAmount(reservation, runKey(Metric.PROCESS_TREE_LIMIT), 1);
        if (process.directChild) commitAmount(reservation, runKey(Metric.CHILD_COUNT), 1);
        reservation.processes.remove(process);
        process.state = State.LIVE; process.observationRef = evidenceRef;
    }

    synchronized void observeWorkerStarted(Reservation reservation, WorkerKey worker, String evidenceRef) {
        pending(reservation); own(worker); nonempty(evidenceRef, "worker birth evidence");
        if (!reservation.workers.contains(worker) || !awaiting(worker.state, reservation.state)
                || worker.process.state != State.LIVE)
            observedActorMismatch(reservation, "Worker or its process had no established admission", evidenceRef);
        commitAmount(reservation, runKey(Metric.NATIVE_THREADS), 1);
        reservation.workers.remove(worker);
        worker.state = State.LIVE; worker.observationRef = evidenceRef;
    }

    /**
     * Settle a proven actual part of a prior reservation. Unsettled capacity remains held.
     * A FOREIGN/actor/allocator wrapper must enforce this reservation before its action.
     */
    synchronized Charge observeCommitted(Reservation reservation, Map<CounterKey, Long> actualCounters,
                                         Map<WorkerKey, Long> actualFrames, String evidenceRef) {
        pending(reservation); nonempty(evidenceRef, "actual resource evidence");
        try {
            actualCounters = checkedAmounts(actualCounters); actualFrames = checkedAmounts(actualFrames);
        } catch (RuntimeException failure) {
            holdUnknown(reservation, evidenceRef);
            throw failure;
        }
        for (Map.Entry<CounterKey, Long> entry : actualCounters.entrySet()) {
            checkKey(entry.getKey());
            if (entry.getKey().metric().actorMetric())
                observedActorMismatch(reservation, "Actor birth requires exact identity observation", evidenceRef);
            if (entry.getValue() > reservation.remaining.getOrDefault(entry.getKey(), 0L))
                observedOverrun(reservation, entry.getKey().metric().field, evidenceRef);
        }
        try {
            validateCoupledCounters(actualCounters);
        } catch (AicException failure) {
            // An observed result with missing coupled counters cannot discharge its held reservation.
            holdUnknown(reservation, evidenceRef);
            throw failure;
        }
        for (Map.Entry<WorkerKey, Long> entry : actualFrames.entrySet()) {
            WorkerKey worker = entry.getKey(); own(worker);
            if (worker.state != State.LIVE || entry.getValue() > reservation.frameRemaining.getOrDefault(worker, 0L))
                observedOverrun(reservation, "native_stack_depth", evidenceRef);
        }
        Charge charge = new Charge(this, newIdentity(), reservation.id, actualCounters, actualFrames, evidenceRef);
        actualCounters.forEach((key, amount) -> commitAmount(reservation, key, amount));
        actualFrames.forEach((worker, amount) -> {
            transferToUsed(worker.depth, amount, reservation.state);
            subtract(reservation.frameRemaining, worker, amount);
            if (amount != 0) {
                worker.activeFrames.addLast(charge);
                worker.entryFrameAdmitted = true;
            }
        });
        if (!actualFrames.isEmpty() || actualCounters.keySet().stream().anyMatch(key -> !key.metric().cumulative))
            liveCharges.put(charge.id, charge);
        return charge;
    }

    /** Release only proven unused remainder, never the already consumed cumulative amounts. */
    synchronized void finishKnownUnused(Reservation reservation, String evidenceRef) {
        pending(reservation); nonempty(evidenceRef, "unused reservation evidence");
        reservation.remaining.forEach((key, value) -> releaseRemainder(counter(key), value, reservation.state));
        reservation.frameRemaining.forEach((worker, value) -> releaseRemainder(worker.depth, value, reservation.state));
        for (WorkerKey worker : reservation.workers) {
            worker.state = State.RETIRED; worker.observationRef = evidenceRef;
            managedWorkers.remove(worker);
        }
        for (ProcessKey process : reservation.processes) {
            process.state = State.RETIRED; process.observationRef = evidenceRef;
            managedProcesses.remove(process);
        }
        reservation.remaining.clear(); reservation.frameRemaining.clear();
        reservation.workers.clear(); reservation.processes.clear();
        reservation.state = ReservationState.CLOSED; reservation.observationRef = evidenceRef;
        if (reservation == bootstrap && root.state == State.LIVE && mainWorker.state == State.LIVE)
            bootstrapAdmitted = true;
        pendingReservations.remove(reservation.id);
        counters.entrySet().removeIf(entry -> entry.getKey().metric() == Metric.PER_PATH_FILE_COUNT
                && entry.getValue().remaining() == entry.getValue().limit);
    }

    synchronized void holdUnknown(Reservation reservation, String evidenceRef) {
        pending(reservation); nonempty(evidenceRef, "unknown reservation evidence");
        if (reservation.state == ReservationState.UNKNOWN) return;
        reservation.remaining.forEach((key, value) -> transferToUnknown(counter(key), value));
        reservation.frameRemaining.forEach((worker, value) -> transferToUnknown(worker.depth, value));
        reservation.processes.forEach(process -> process.state = State.UNKNOWN);
        reservation.workers.forEach(worker -> worker.state = State.UNKNOWN);
        reservation.state = ReservationState.UNKNOWN; reservation.observationRef = evidenceRef;
        close(GateReason.OTHER_GUARD_STOP, reservation.actor, reservation.site, sequence(reservation.actor),
                "UNKNOWN:managed_reservation", evidenceRef);
    }

    /** Only exact confirmed release of this live charge. Frame retirement is LIFO per actual worker. */
    synchronized void releaseConfirmed(Charge charge, String evidenceRef) {
        retireCharge(charge, null, evidenceRef);
    }

    /** Reuse a proven retired extent inside the same still-open bounded foreign reservation. */
    synchronized void recycleConfirmed(Charge charge, Reservation reservation, String evidenceRef) {
        pending(reservation);
        if (reservation.state != ReservationState.OPEN || reservation.id != charge.reservationId)
            throw invalid("Cannot recycle an extent into a different or uncertain reservation");
        retireCharge(charge, reservation, evidenceRef);
    }

    private void retireCharge(Charge charge, Reservation recycle, String evidenceRef) {
        Objects.requireNonNull(charge); nonempty(evidenceRef, "resource retirement evidence");
        if (charge.owner != this || charge.released) throw invalid("Live charge already released or foreign");
        for (Map.Entry<WorkerKey, Long> entry : charge.actualFrames.entrySet()) {
            if (entry.getValue() != 0 && entry.getKey().activeFrames.peekLast() != charge)
                throw invalid("Frame retirement does not match the active frame");
            checkRetirable(entry.getKey().depth, entry.getValue(), charge.releaseUnknown);
        }
        charge.actualCounters.forEach((key, value) -> {
            if (!key.metric().cumulative) checkRetirable(counter(key), value, charge.releaseUnknown);
        });
        charge.actualCounters.forEach((key, value) -> {
            if (!key.metric().cumulative) {
                Counter count = counter(key);
                retireAmount(count, value, charge.releaseUnknown, recycle != null);
                if (recycle != null) addAmount(recycle.remaining, key, value);
            }
        });
        charge.actualFrames.forEach((worker, value) -> {
            if (value != 0) worker.activeFrames.removeLast();
            retireAmount(worker.depth, value, charge.releaseUnknown, recycle != null);
            if (recycle != null) addAmount(recycle.frameRemaining, worker, value);
        });
        charge.released = true;
        charge.releaseObservationRef = evidenceRef;
        liveCharges.remove(charge.id);
    }

    synchronized void holdReleaseUnknown(Charge charge, String evidenceRef) {
        Objects.requireNonNull(charge); nonempty(evidenceRef, "unknown release evidence");
        if (charge.owner != this || charge.released || !liveCharges.containsKey(charge.id))
            throw invalid("No matching live charge");
        if (charge.releaseUnknown) return;
        charge.actualCounters.forEach((key, value) -> {
            if (!key.metric().cumulative) {
                Counter count = counter(key);
                count.used -= value;
                count.unknown += value;
            }
        });
        charge.actualFrames.forEach((worker, value) -> {
            worker.depth.used -= value;
            worker.depth.unknown += value;
        });
        charge.releaseUnknown = true;
        charge.releaseObservationRef = evidenceRef;
        close(GateReason.OTHER_GUARD_STOP, null, null, 0, "UNKNOWN:managed_release", evidenceRef);
    }

    synchronized void observeWorkerTerminated(WorkerKey worker, String evidenceRef) {
        own(worker); nonempty(evidenceRef, "worker termination evidence");
        if (worker.state != State.LIVE || !worker.activeFrames.isEmpty() || worker.pendingSteps != 0
                || worker.depth.used != 0 || worker.depth.reserved != 0 || worker.depth.unknown != 0)
            throw invalid("Worker retirement requires reconciled frame and occurrence observations");
        counter(runKey(Metric.NATIVE_THREADS)).used--;
        worker.state = State.RETIRED; worker.observationRef = evidenceRef;
        managedWorkers.remove(worker);
    }

    synchronized void observeProcessTerminated(ProcessKey process, String evidenceRef) {
        own(process); nonempty(evidenceRef, "process termination evidence");
        if (process.state != State.LIVE || managedWorkers.stream().anyMatch(worker -> worker.process == process))
            throw invalid("Process retirement requires actual worker termination evidence");
        process.state = State.RETIRED; process.observationRef = evidenceRef;
        managedProcesses.remove(process); // cumulative tree identity count is deliberately not returned
    }

    /** Reconcile the exclusive native actor slice using this actual ledger's
     * observed totals, and independent physical actor/lifecycle evidence. */
    synchronized void reconcileActualActors(R8GuardChannel.Ref actualTranscript) {
        Objects.requireNonNull(actualTranscript);
        if(actualActors==null)throw invalid("No actual native actor ledger delegation");
        Counter processes=counter(runKey(Metric.PROCESS_TREE_LIMIT));
        Counter children=counter(runKey(Metric.CHILD_COUNT));
        if(processes.reserved!=0||processes.unknown!=0||children.reserved!=0||children.unknown!=0
                ||!managedProcesses.isEmpty()||!managedWorkers.isEmpty()){
            actualActors.unknown(actualTranscript);
            throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual native actor quiescence or settlement unresolved");
        }
        actualActors.reconcile(actualTranscript,processes.used,children.used);
    }

    /** Actual host/supervisor event may close the common admission gate, preserving the first winner. */
    synchronized Denial stop(GateReason reason, Actor actor, Site site, String diagnostic, String evidenceRef) {
        Objects.requireNonNull(reason); nonempty(diagnostic, "stop diagnostic");
        nonempty(evidenceRef, "stop observation");
        if (actor != null) own(actor.worker());
        return close(reason, actor, site, sequence(actor), diagnostic, evidenceRef);
    }

    synchronized Snapshot snapshot() {
        Map<CounterKey, CounterSnapshot> values = new LinkedHashMap<>();
        counters.forEach((key, count) -> values.put(key, count.snapshot()));
        List<FrameSnapshot> depths = new ArrayList<>();
        List<ActorSnapshot> actors = new ArrayList<>();
        for (ProcessKey process : managedProcesses)
            actors.add(new ActorSnapshot(process.id, process.generation, process.id, process.state.name(), process.observationRef));
        for (WorkerKey worker : managedWorkers) {
            depths.add(new FrameSnapshot(worker.id, worker.generation, worker.depth.snapshot()));
            actors.add(new ActorSnapshot(worker.id, worker.generation, worker.process.id, worker.state.name(), worker.observationRef));
        }
        List<PendingStep> occurrences = pendingSteps.values().stream()
                .map(step -> new PendingStep(step.admissionOrdinal, step.occurrenceSequence, step.actor, step.site)).toList();
        List<ReservationSnapshot> reservations = pendingReservations.values().stream().map(reservation ->
                new ReservationSnapshot(reservation.id, reservation.actor, reservation.site, reservation.state.name(),
                        immutableMap(reservation.remaining), frameIds(reservation.frameRemaining),
                        reservation.processes.stream().map(process -> process.id).toList(),
                        reservation.workers.stream().map(worker -> worker.id).toList(), reservation.observationRef)).toList();
        List<ChargeSnapshot> charges = liveCharges.values().stream().map(charge ->
                new ChargeSnapshot(charge.id, charge.reservationId, charge.actualCounters, frameIds(charge.actualFrames),
                        charge.observationRef, charge.releaseUnknown, charge.releaseObservationRef)).toList();
        return new Snapshot(identity, gateWord, limits.steps() - remainingSteps(gateWord), denial,
                immutableMap(values), List.copyOf(depths), List.copyOf(actors), occurrences,
                reservations, charges, unknownStepObservations, nextIdentity);
    }

    static long initialGateWord(long limit) { bounded(limit, STEP_MASK, "step gate"); return limit; }
    static long remainingSteps(long word) { return word & STEP_MASK; }
    static boolean isClosed(long word) { return (word & CLOSED_BIT) != 0; }
    static int denialSlot(long word) { return (int) ((word >>> 32) & DENIAL_SLOT_MASK) - 1; }
    static int denialReasonCode(long word) { return (int) ((word >>> 56) & 0x7f); }

    static long closedGateWord(long remaining, int slotOrdinal, GateReason reason) {
        bounded(remaining, STEP_MASK, "remaining steps");
        if (slotOrdinal < 0 || slotOrdinal >= DENIAL_SLOT_MASK) throw invalid("Invalid denial slot");
        return CLOSED_BIT | ((long) reason.code << 56) | ((long) (slotOrdinal + 1) << 32) | remaining;
    }

    private Denial close(GateReason reason, Actor actor, Site site, long sequence, String diagnostic, String evidenceRef) {
        if (denial != null) return denial;
        long remaining = remainingSteps(gateWord);
        // The synchronized reference ledger has a single winner slot. Native workers use their preallocated slots.
        gateWord = closedGateWord(remaining, 0, reason);
        denial = new Denial(reason, actor, site, sequence, remaining, diagnostic, evidenceRef, gateWord);
        return denial;
    }

    private void denyMetric(Actor actor, Site site, Metric metric) {
        GateReason reason = switch (metric) {
            case NATIVE_HEAP -> GateReason.HEAP_LIMIT;
            case NATIVE_THREADS -> GateReason.THREAD_LIMIT;
            default -> GateReason.OTHER_GUARD_STOP;
        };
        close(reason, actor, site, sequence(actor), "E_LIMIT:" + metric.field, null);
        throw limit(metric.field);
    }

    private void observedOverrun(Reservation reservation, String field, String evidenceRef) {
        close(GateReason.OTHER_GUARD_STOP, reservation.actor, reservation.site, sequence(reservation.actor),
                "E_LIMIT:observed_unreserved_" + field, evidenceRef);
        holdUnknown(reservation, evidenceRef);
        throw limit("observed unreserved " + field);
    }

    private void observedActorMismatch(Reservation reservation, String detail, String evidenceRef) {
        close(GateReason.OTHER_GUARD_STOP, reservation.actor, reservation.site, sequence(reservation.actor),
                "E_PERMISSION:observed_unadmitted_actor", evidenceRef);
        holdUnknown(reservation, evidenceRef);
        throw new AicException("E_PERMISSION", detail);
    }

    private Counter counter(CounterKey key) {
        checkKey(key);
        return counters.computeIfAbsent(key, ignored -> new Counter(limits.counters().get(key.metric())));
    }

    private void checkKey(CounterKey key) {
        Objects.requireNonNull(key);
        if (key.metric() != Metric.PER_PATH_FILE_COUNT && key.scopeIdentity() != identity.ledgerId())
            throw invalid("Counter belongs to a different run ledger");
    }

    private void commitAmount(Reservation reservation, CounterKey key, long amount) {
        if (amount > reservation.remaining.getOrDefault(key, 0L)) throw invalid("Missing held counter amount");
        transferToUsed(counter(key), amount, reservation.state);
        subtract(reservation.remaining, key, amount);
    }

    private static void transferToUsed(Counter counter, long amount, ReservationState state) {
        releaseRemainder(counter, amount, state);
        counter.used += amount;
    }

    private static void releaseRemainder(Counter counter, long amount, ReservationState state) {
        if (state == ReservationState.UNKNOWN) counter.unknown -= amount;
        else counter.reserved -= amount;
    }

    private static void transferToUnknown(Counter counter, long amount) {
        counter.reserved -= amount;
        counter.unknown += amount;
    }

    private static void retireAmount(Counter counter, long amount, boolean unknown, boolean recycle) {
        if (unknown) {
            if (amount > counter.unknown) throw invalid("Unknown charge no longer accounted");
            counter.unknown -= amount;
        } else {
            if (amount > counter.used) throw invalid("Live charge no longer accounted");
            counter.used -= amount;
        }
        if (recycle) counter.reserved += amount;
    }

    private static void checkRetirable(Counter counter, long amount, boolean unknown) {
        if (amount > (unknown ? counter.unknown : counter.used)) throw invalid("Charge no longer accounted");
    }

    private void validateCoupledCounters(Map<CounterKey, Long> amounts) {
        long totalFiles = amounts.getOrDefault(runKey(Metric.TOTAL_FILE_COUNT), 0L);
        long pathFiles = amounts.entrySet().stream()
                .filter(entry -> entry.getKey().metric() == Metric.PER_PATH_FILE_COUNT)
                .mapToLong(Map.Entry::getValue).reduce(0, R8ManagedMeter::checkedSum);
        // An authorized creation can belong to more than one approved root subtree.
        // The broker proves the actual covering roots and counts unique creation in the aggregate.
        if (pathFiles < totalFiles || amounts.entrySet().stream().anyMatch(entry ->
                entry.getKey().metric() == Metric.PER_PATH_FILE_COUNT && entry.getValue() > totalFiles))
            throw invalid("File entries require matching authorized-root and aggregate counts");
        long output = checkedSum(amounts.getOrDefault(runKey(Metric.STDOUT_BYTES), 0L),
                amounts.getOrDefault(runKey(Metric.STDERR_BYTES), 0L));
        if (output > amounts.getOrDefault(runKey(Metric.IO_BYTES), 0L))
            throw invalid("Raw stdout and stderr require matching aggregate I/O accounting");
    }

    private void pending(Reservation reservation) {
        Objects.requireNonNull(reservation);
        if (reservation.owner != this || reservation.state == ReservationState.CLOSED)
            throw invalid("Reservation is closed or belongs to a different ledger");
    }

    private static boolean awaiting(State state, ReservationState reservation) {
        return state == State.RESERVED && reservation == ReservationState.OPEN
                || state == State.UNKNOWN && reservation == ReservationState.UNKNOWN;
    }

    private void own(ProcessKey process) {
        if (process == null || process.owner != this) throw invalid("Foreign process identity");
    }

    private void own(WorkerKey worker) {
        if (worker == null || worker.owner != this) throw invalid("Foreign worker identity");
    }

    private void requireActor(Actor actor) {
        Objects.requireNonNull(actor); own(actor.worker());
        if (!bootstrapAdmitted)
            throw new AicException("E_PERMISSION", "Native bootstrap admission is not established");
        if (actor.worker().state != State.LIVE || actor.worker().process.state != State.LIVE)
            throw invalid("Actor is not on an observed admitted worker");
    }

    private void ensureOpen() {
        if (isClosed(gateWord)) throw new AdmissionStopped(denial);
    }

    private long newIdentity() {
        if (nextIdentity == Long.MAX_VALUE) {
            close(GateReason.OTHER_GUARD_STOP, null, null, 0, "E_LIMIT:ledger_identity", null);
            throw limit("ledger_identity");
        }
        return nextIdentity++;
    }

    private static long nextOccurrence(WorkerKey worker) {
        if (worker.occurrenceSequence == Long.MAX_VALUE) throw limit("worker occurrence sequence");
        return ++worker.occurrenceSequence;
    }

    private static long sequence(Actor actor) { return actor == null ? 0 : actor.worker().occurrenceSequence; }

    private static <K> Map<K, Long> checkedAmounts(Map<K, Long> amounts) {
        Objects.requireNonNull(amounts);
        Map<K, Long> result = new LinkedHashMap<>();
        amounts.forEach((key, amount) -> {
            Objects.requireNonNull(key); Objects.requireNonNull(amount);
            if (amount < 0) throw invalid("Negative reservation or actual extent");
            if (amount != 0) result.put(key, amount);
        });
        return immutableMap(result);
    }

    private static <V> Map<CounterKey, V> orderedCounters(Map<CounterKey, V> amounts) {
        Map<CounterKey, V> result = new LinkedHashMap<>();
        amounts.entrySet().stream().sorted(Comparator
                .comparingInt((Map.Entry<CounterKey, V> entry) -> entry.getKey().metric().code)
                .thenComparingLong(entry -> entry.getKey().scopeIdentity()))
                .forEach(entry -> result.put(entry.getKey(), entry.getValue()));
        return result;
    }

    private static <V> Map<WorkerKey, V> orderedFrames(Map<WorkerKey, V> amounts) {
        Map<WorkerKey, V> result = new LinkedHashMap<>();
        amounts.entrySet().stream().sorted(Comparator.comparingLong(entry -> entry.getKey().id))
                .forEach(entry -> result.put(entry.getKey(), entry.getValue()));
        return result;
    }

    private static Map<Long, Long> frameIds(Map<WorkerKey, Long> amounts) {
        Map<Long, Long> byId = new LinkedHashMap<>();
        orderedFrames(amounts).forEach((worker, amount) -> byId.put(worker.id, amount));
        return immutableMap(byId);
    }

    private static <K, V> Map<K, V> immutableMap(Map<K, V> values) {
        return Collections.unmodifiableMap(new LinkedHashMap<>(values));
    }

    private static <K> void addAmount(Map<K, Long> amounts, K key, long value) {
        if (value != 0) amounts.merge(key, value, R8ManagedMeter::checkedSum);
    }

    private static <K> void subtract(Map<K, Long> amounts, K key, long value) {
        if (value == 0) return;
        long remaining = amounts.get(key) - value;
        if (remaining == 0) amounts.remove(key); else amounts.put(key, remaining);
    }

    private static long checkedSum(long a, long b) {
        if (a < 0 || b < 0 || a > Long.MAX_VALUE - b) throw limit("resource extent overflow");
        return a + b;
    }

    private static void bounded(long value, long maximum, String name) {
        if (value < 0 || value > maximum) throw invalid("Invalid adopted limit for " + name);
    }

    private static void positive(long value, String label) {
        if (value <= 0) throw invalid("Invalid " + label);
    }

    private static void nonempty(String value, String label) {
        if (value == null || value.isBlank()) throw invalid("Missing " + label);
    }

    private static AicException limit(String metric) { return new AicException("E_LIMIT", "Managed resource limit: " + metric); }
    private static AicException invalid(String detail) { return new AicException("E_SCHEMA", detail); }
}
