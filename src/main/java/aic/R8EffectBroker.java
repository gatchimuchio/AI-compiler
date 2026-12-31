package aic;

import java.math.BigDecimal;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;

/** DI20, actual provider-resolved external effect admission and the common run reservation ledger. */
final class R8EffectBroker {
    private static final String PROTOCOL_SCHEMA = "DP20_RevisedProviderProtocol.schema.json";

    enum Operation {
        READ_INPUT, WRITE_STAGING, MODEL_INTAKE, MODEL_GENERATE, MODEL_EDIT, MODEL_REPAIR,
        MODEL_DISPATCH, LINK, SIGN, EXECUTE, NATIVE_THREAD, NATIVE_CHILD, FOREIGN_CALL,
        OS_SERVICE, OBSERVE_EFFECT, INSPECT, VERIFY
    }
    private enum State { RESERVED, ACTIVATING, INTENT, STARTED, COMPLETED, PARTIAL, UNSTARTED, UNKNOWN, SETTLED }
    enum ManagedMode { PROTECTED_NATIVE, REFERENCE_ONLY }

    record Plan(R8GuardChannel.Ref ref, String sessionId, Map<String, Object> identity,
                Map<String,Object> attempt, String operationId, String actorId, Operation operation,
                R8GuardChannel.Ref binding, R8GuardChannel.Ref authorization,
                R8GuardChannel.Ref resourceProfile, Map<String,Object> effectPermission,
                R8GuardChannel.Ref payload, R8GuardChannel.Ref targetOrService,
                R8GuardChannel.Ref reservationPlan, List<R8GuardChannel.Ref> rootScopes,
                List<String> requiredControls, String expiresAt) {
        Plan {
            Objects.requireNonNull(ref); nonempty(sessionId); identity = Map.copyOf(identity);
            attempt = Map.copyOf(attempt); effectPermission = Map.copyOf(effectPermission);
            nonempty(operationId); nonempty(actorId); Objects.requireNonNull(operation);
            rootScopes = List.copyOf(rootScopes); requiredControls = List.copyOf(requiredControls);
            Instant.parse(expiresAt);
        }
        static Plan read(R8GuardChannel.Ref ref, Map<String, Object> m, String sessionId) {
            R8Schema.ofAsset(PROTOCOL_SCHEMA).validate("ActionPlan", m);
            return new Plan(ref, sessionId, Json.object(m.get("identity")), Json.object(m.get("attempt_id")), text(m,"operation_id"),
                    text(m,"actor_id"), Operation.valueOf(text(m,"operation_kind")), R8EffectBroker.ref(m,"binding_ref"),
                    R8EffectBroker.ref(m,"authorization_ref"), R8EffectBroker.ref(m,"resource_profile_ref"), Json.object(m.get("effect_permission_ref")),
                    R8EffectBroker.ref(m,"typed_payload_ref"), R8EffectBroker.ref(m,"target_or_service_ref"), R8EffectBroker.ref(m,"resource_reservation_plan_ref"),
                    Json.array(m.get("root_scope_refs")).stream().map(R8GuardChannel.Ref::read).toList(),
                    Json.array(m.get("required_control_ids")).stream().map(Json::text).toList(), text(m,"expires_at"));
        }
        String attemptId() { return "KNOWN".equals(attempt.get("state")) ? Json.text(attempt.get("value")) : null; }
        R8GuardChannel.Ref effectPermissionRef() { return "KNOWN".equals(effectPermission.get("state")) ? R8GuardChannel.Ref.read(effectPermission.get("value")) : null; }
    }

    record RootNeed(R8GuardChannel.Ref scope, R8Policy.RootAccess access, Path path, boolean existing) {
        RootNeed { Objects.requireNonNull(scope); Objects.requireNonNull(access); exactPath(path); }
    }
    record EndpointNeed(String providerId, String endpoint, Map<String, Object> modelProfile) {
        EndpointNeed { nonempty(providerId); nonempty(endpoint); modelProfile = Map.copyOf(modelProfile); }
    }
    record EffectKey(String effectId, String serviceId, String resourceId) {
        EffectKey { nonempty(effectId); nonempty(serviceId); if (resourceId != null) nonempty(resourceId); }
    }
    record Usage(long uses, long bytes) {
        Usage { if (uses < 0 || bytes < 0) throw invalid("Negative actual effect usage"); }
    }
    /** Rooted file entry reservation. writeSlot selects an artifact output with
     * a guarded write receipt; typed service effects use their actual service
     * receipts and the same cumulative rooted file ledger. access governs permission. */
    record FileAllowance(String slotId, Path path, R8Policy.RootAccess access, boolean existing,
                         Set<String> coveringRoots, long maximumEntries, boolean writeSlot) {
        FileAllowance {
            nonempty(slotId); exactPath(path); Objects.requireNonNull(access);
            coveringRoots = Set.copyOf(coveringRoots);
            if (coveringRoots.isEmpty() || maximumEntries < 0 || writeSlot && access == R8Policy.RootAccess.READ_ONLY)
                throw invalid("Invalid rooted file allowance");
        }
    }

    /** A trusted, exclusively delegated slice of an already-held common run reservation. */
    interface CounterSlice {
        R8Budget budget();
        Map<String, Long> bounds();
        BigDecimal costBound();
        void observe(String field, long actualDelta);
        default void observeAllocated(String field,long actualDelta,long allocated) {
            if(actualDelta!=allocated)throw invalid("Counter source does not support separately observed unreserved consumption");
            observe(field,actualDelta);
        }
        default void releaseKnownUnused(Map<String,Long> unused,BigDecimal unusedCost) {
            throw invalid("Counter source does not support independently proved unused release");
        }
        void settle(R8Budget.Settlement state, BigDecimal actualCost);
        default void settleBoundedModelBill(BigDecimal knownCost,BigDecimal unsettledUpper){
            throw invalid("Counter source does not support bounded model billing uncertainty");
        }
    }

    /** Actual native implementation supplies a protected shared-ledger reservation, not a Java stand-in. */
    interface ManagedPlan {
        ManagedMode mode();
        Set<String> cumulativeFields();
        /** Exact independently approved lease-local cumulative ceilings held by this managed authority. */
        default Map<String,Long> bounds(){return Map.of();}
        ManagedHold reserve(Lease lease, long absoluteDeadlineNanos);
    }
    interface ManagedHold {
        void observe(ManagedObservation observation, String observationId);
        void finishKnownUnused(String settlementId);
        void holdUnknown(String observationId);
    }
    record ManagedObservation(R8GuardChannel.Ref actualLedgerEvidence, ReferenceDelta referenceDelta,
                              Map<String,Long> cumulativeCounters, Map<String,Long> cumulativeFileEntries) {
        ManagedObservation {
            if (actualLedgerEvidence == null && referenceDelta == null) throw invalid("Managed observation is absent");
            cumulativeCounters=amounts(cumulativeCounters); cumulativeFileEntries=amounts(cumulativeFileEntries);
        }
    }
    record ReferenceDelta(List<R8ManagedMeter.ProcessKey> processBirths, List<R8ManagedMeter.WorkerKey> workerBirths,
                          Map<R8ManagedMeter.CounterKey, Long> committed, Map<R8ManagedMeter.WorkerKey, Long> frames,
                          List<R8ManagedMeter.Charge> released, List<R8ManagedMeter.Charge> recycled,
                          List<R8ManagedMeter.WorkerKey> workerRetirements, List<R8ManagedMeter.ProcessKey> processRetirements) {
        ReferenceDelta {
            processBirths = List.copyOf(processBirths); workerBirths = List.copyOf(workerBirths);
            committed = amounts(committed); frames = amounts(frames); released = List.copyOf(released);
            recycled = List.copyOf(recycled); workerRetirements = List.copyOf(workerRetirements); processRetirements = List.copyOf(processRetirements);
        }
    }

    /** Exact reference evaluator connection only; never admitted as actual protected native control. */
    static final class ReferenceManagedPlan implements ManagedPlan {
        private final R8ManagedMeter meter;
        private final R8ManagedMeter.Step step;
        private final R8ManagedMeter.Demand demand;
        private final Map<String,R8ManagedMeter.Charge> observedCharges=new LinkedHashMap<>();
        ReferenceManagedPlan(R8ManagedMeter meter, R8ManagedMeter.Step step, R8ManagedMeter.Demand demand) {
            this.meter = Objects.requireNonNull(meter); this.step = Objects.requireNonNull(step); this.demand = Objects.requireNonNull(demand);
        }
        @Override public ManagedMode mode() { return ManagedMode.REFERENCE_ONLY; }
        synchronized R8ManagedMeter.Charge chargeForObservation(String id) { return observedCharges.get(id); }
        @Override public Set<String> cumulativeFields() {
            Set<String> result = new HashSet<>();
            for (R8ManagedMeter.CounterKey key : demand.counters().keySet()) if (key.metric().cumulative) result.add(key.metric().field);
            return Set.copyOf(result);
        }
        @Override public ManagedHold reserve(Lease lease, long deadline) {
            requireDeadline(deadline);
            R8ManagedMeter.Reservation r = meter.reserve(step, demand);
            return new ManagedHold() {
                @Override public void observe(ManagedObservation observation, String id) {
                    ReferenceDelta d = Objects.requireNonNull(observation.referenceDelta());
                    d.processBirths().forEach(process -> meter.observeProcessStarted(r, process, id));
                    d.workerBirths().forEach(worker -> meter.observeWorkerStarted(r, worker, id));
                    if (!d.committed().isEmpty() || !d.frames().isEmpty()) {
                        synchronized(ReferenceManagedPlan.this) {
                            if (observedCharges.containsKey(id)) throw invalid("Duplicate reference allocation observation");
                            observedCharges.put(id,meter.observeCommitted(r,d.committed(),d.frames(),id));
                        }
                    }
                    d.released().forEach(charge -> meter.releaseConfirmed(charge, id));
                    d.recycled().forEach(charge -> meter.recycleConfirmed(charge, r, id));
                    d.workerRetirements().forEach(worker -> meter.observeWorkerTerminated(worker, id));
                    d.processRetirements().forEach(process -> meter.observeProcessTerminated(process, id));
                }
                @Override public void finishKnownUnused(String id) { meter.finishKnownUnused(r, id); }
                @Override public void holdUnknown(String id) { meter.holdUnknown(r, id); }
            };
        }
    }

    /** All values resolve from the actual trusted action/payload/resource refs, before any effect. */
    record ReservationPlan(String guardIdentity, R8Policy.Action permission, EndpointNeed endpoint,
                           List<RootNeed> roots, Map<String, Long> counters, BigDecimal maximumCost,
                           List<FileAllowance> files, Map<EffectKey, Usage> effects,
                           CounterSlice delegatedCounters, ManagedPlan managed) {
        ReservationPlan {
            nonempty(guardIdentity); Objects.requireNonNull(permission); roots = List.copyOf(roots);
            counters = amounts(counters); Objects.requireNonNull(maximumCost);
            if (maximumCost.signum() < 0) throw invalid("Negative effect cost bound");
            files = List.copyOf(files); effects = copyMap(effects);
            if (counters.containsKey("total_file_count") || counters.containsKey("per_path_file_count"))
                throw invalid("File count requires exact root allowance");
            if (delegatedCounters != null && (!counters.equals(delegatedCounters.bounds())
                    || maximumCost.compareTo(delegatedCounters.costBound()) != 0)) throw invalid("Delegated counter slice differs from plan");
            if (managed != null) {
                Set<String> overlap = new HashSet<>(managed.cumulativeFields()); overlap.retainAll(counters.keySet());
                if (!overlap.isEmpty()) throw invalid("Duplicated native and global accounting");
                if(managed.mode()==ManagedMode.PROTECTED_NATIVE&&!amounts(managed.bounds()).keySet().equals(managed.cumulativeFields()))throw invalid("Protected native cumulative bounds are not exact");
                if (managed.cumulativeFields().contains("total_file_count") != managed.cumulativeFields().contains("per_path_file_count"))
                    throw invalid("Managed file count requires both total and per-root accounting");
            }
        }
        boolean filesManaged() { return managed!=null && managed.cumulativeFields().contains("total_file_count"); }
        long bound(String field){Long global=counters.get(field);return global!=null?global:managed==null?0L:managed.bounds().getOrDefault(field,0L);}
    }

    /** Monotonic actual counters are cumulative within this lease (not inferred from a reply or final file size). */
    record Observation(String observationId, String runId, String operationId, String actionId, String leaseId,
                       String actorId, String guardIdentity, long sequence, R8GuardChannel.Effect effect,
                       Map<String, Long> actualCounters, Map<String, Long> actualFileEntries,
                       Map<EffectKey, Usage> actualEffects, List<R8GuardedWriteReceipt> writes, ManagedObservation managed) {
        Observation {
            for (String s : List.of(observationId, runId, operationId, actionId, leaseId, actorId, guardIdentity)) nonempty(s);
            if (sequence < 0) throw invalid("Invalid effect observation sequence"); Objects.requireNonNull(effect);
            actualCounters = amounts(actualCounters); actualFileEntries = amounts(actualFileEntries);
            actualEffects = copyMap(actualEffects); writes = List.copyOf(writes);
        }
    }
    record ModelBillBound(BigDecimal knownCost,BigDecimal unsettledUpper){
        ModelBillBound{if(knownCost.signum()<0||unsettledUpper.signum()<=0)throw invalid("Invalid bounded model bill");}
    }
    record SettlementObservation(String observationId, String runId, String operationId, String actionId,
                                 String leaseId, String actorId, String guardIdentity, String terminalObservationId,
                                 R8GuardChannel.Effect effect, boolean unusedProved, BigDecimal actualCost,ModelBillBound billBound) {
        SettlementObservation(String observationId,String runId,String operationId,String actionId,String leaseId,String actorId,
                              String guardIdentity,String terminalObservationId,R8GuardChannel.Effect effect,boolean unusedProved,BigDecimal actualCost){
            this(observationId,runId,operationId,actionId,leaseId,actorId,guardIdentity,terminalObservationId,effect,unusedProved,actualCost,null);
        }
        SettlementObservation {
            for (String s : List.of(observationId,runId,operationId,actionId,leaseId,actorId,guardIdentity,terminalObservationId)) nonempty(s);
            Objects.requireNonNull(effect);
            if (actualCost != null && actualCost.signum() < 0) throw invalid("Negative actual cost");
            if(billBound!=null&&(actualCost!=null||!unusedProved||effect!=R8GuardChannel.Effect.COMPLETED&&effect!=R8GuardChannel.Effect.PARTIAL))
                throw invalid("Bounded bill needs known terminal effect and independent unused capacity proof");
        }
    }

    /** The actual product-side broker adapter verifies private scope and observes the authorized effect. */
    interface Provider {
        default void attachBroker(R8EffectBroker actual){ }
        ReservationPlan prepare(Plan plan, R8Policy.Grant grant, long absoluteDeadlineNanos);
        Observation start(Lease lease, ReservationPlan reservation, long absoluteDeadlineNanos);
        Observation observe(Lease lease, R8GuardChannel.Ref eventRef, R8GuardChannel.Effect expected);
        SettlementObservation finalizeSettlement(Lease lease, R8GuardChannel.Ref settlementRef);
        default R8GuardChannel.Ref observeNativeProcess(Lease lease,String phase,long deadline){throw invalid("Actual native process observation provider unavailable");}
        default R8GuardChannel.Ref observeModel(Lease lease,long deadline){throw invalid("Actual model observation provider unavailable");}
        void closeAdmissions(String reason);
    }

    static final class Lease {
        private final R8EffectBroker owner;
        final String id;
        final Plan plan;
        final ReservationPlan reservation;
        private R8GuardChannel.Ref reservationRef;
        private CounterSlice counters;
        private ManagedHold managed;
        private R8NativeBudgetBridge nativeBudget;
        private final Map<String, R8Budget.FileReservation> files = new LinkedHashMap<>();
        private final Map<String, Long> actualCounters = new LinkedHashMap<>(), actualFiles = new LinkedHashMap<>();
        private final Map<String, Long> childHeld = new LinkedHashMap<>();
        private final Set<ModelDispatchSlice> modelSlices = new HashSet<>();
        private BigDecimal childCostHeld=BigDecimal.ZERO, childCostUsed=BigDecimal.ZERO,childCostUnsettled=BigDecimal.ZERO;
        private final Map<String,Long> releasedCounters=new LinkedHashMap<>();
        private BigDecimal releasedCost=BigDecimal.ZERO;
        private final Map<String, Long> managedCounters = new LinkedHashMap<>(), managedFiles = new LinkedHashMap<>();
        private R8GuardChannel.Ref managedEvidence;
        private final Map<EffectKey, Usage> actualEffects = new LinkedHashMap<>();
        private final Map<String, R8GuardedWriteReceipt> writes = new LinkedHashMap<>();
        private State state = State.RESERVED;
        private long lastSequence = -1;
        private String terminalObservationId;
        private String settlementObservationId;
        private BigDecimal actualCost;
        private ModelBillBound billBound;
        private Boolean unusedProved;
        private boolean intentObserved, settling, settled, unknown, knownViolation;
        private boolean nativeProcessActivation;
        private String nativeProcessGuardIdentity;
        private R8ExecutionGuard.Outcome nativeProcessOutcome;
        private boolean localActivationUnstarted;
        private R8GuardChannel.Ref localActivationEvidence;
        private R8GuardChannel.Effect terminalEffect;

        R8NativeBudgetBridge.Prior nativeBudgetPrior(){if(nativeBudget==null)throw invalid("Actual common native quota reservation unavailable");return nativeBudget.prior();}

        /** Only the admitted provider activation may consume this one native process start. */
        void claimNativeProcessActivation(R8Policy.Action permission,String runId,String operationId){
            synchronized(owner){
                owner.own(this);
                if(state!=State.ACTIVATING||nativeProcessActivation||unknown||settled||reservation.permission()!=permission
                        ||!runId.equals(plan.identity().get("run_id"))||!operationId.equals(plan.operationId()))
                    throw invalid("Native process activation is outside its single actual effect lease");
                nativeProcessActivation=true;
            }
        }

        void bindNativeProcessTerminal(R8ExecutionGuard.Outcome outcome){
            synchronized(owner){
                owner.own(this);
                if(!nativeProcessActivation||nativeProcessOutcome!=null||outcome==null||!outcome.started()
                        ||!plan.operationId().equals(outcome.operationId())||!plan.identity().get("run_id").equals(outcome.runId())
                        ||outcome.stop()==null||!outcome.stop().complete()||!outcome.stop().quiescent())
                    throw invalid("Native terminal guard domain proof unavailable");
                Map<String,Object> actual=Json.object(outcome.stop().evidence().get("effectBroker"));
                same(outcome.runId(),actual.get("runId"),"native domain run");same(outcome.operationId(),actual.get("operationId"),"native domain operation");
                String guard=Json.text(actual.get("guardIdentity"));nonempty(guard);
                nativeProcessGuardIdentity=guard;nativeProcessOutcome=outcome;
            }
        }

        void requireNativeSlot(String runId,R8PrivateStage.Reservation slot){
            synchronized(owner){
                owner.own(this);
                if(state!=State.ACTIVATING||!nativeProcessActivation||!plan.identity().get("run_id").equals(runId))
                    throw invalid("Native staging slot is outside its active global reservation");
                FileAllowance allowance=reservation.files().stream().filter(file->file.slotId().equals(slot.slot())).findFirst()
                        .orElseThrow(()->invalid("Native write slot has no pre-reserved file allowance"));
                if(!allowance.writeSlot()||allowance.existing()||!allowance.path().equals(slot.path())||slot.maximumEntries()>allowance.maximumEntries()
                        ||slot.maximumBytes()>reservation.bound("total_artifact_bytes")
                        ||slot.maximumWriteBytes()>reservation.bound("filesystem_write_bytes"))
                    throw invalid("Native staging slot differs from exact broker reservation");
            }
        }

        void requireSettledNativeWrite(R8PrivateStage.Reservation slot,R8ExecutionGuard.Outcome outcome,R8GuardedWriteReceipt receipt){
            synchronized(owner){
                owner.own(this);
                if(!settled||unknown||knownViolation||terminalEffect!=R8GuardChannel.Effect.COMPLETED||nativeProcessOutcome!=outcome
                        ||receipt==null||!receipt.equals(writes.get(slot.slot()))||!receipt.path().equals(slot.path())
                        ||!Objects.equals(nativeProcessGuardIdentity,receipt.producerGuardIdentity()))
                    throw invalid("Actual native artifact write has no complete settled broker evidence");
            }
        }
        void requireSettledNativeUnstarted(){
            synchronized(owner){owner.own(this);if(!settled||unknown||terminalEffect!=R8GuardChannel.Effect.PROVED_UNSTARTED)throw invalid("Native action lacks proved-unstarted settlement");}
        }
        void requireSettledNativeAbsent(R8PrivateStage.Reservation slot){
            synchronized(owner){owner.own(this);Map<String,Long> entries=reservation.filesManaged()?managedFiles:actualFiles;if(!settled||unknown||knownViolation||!Set.of(R8GuardChannel.Effect.COMPLETED,R8GuardChannel.Effect.PARTIAL).contains(terminalEffect)
                    ||!entries.containsKey(slot.slot())||entries.get(slot.slot())!=0||writes.containsKey(slot.slot()))throw invalid("Native output lacks exact settled zero-creation evidence");}
        }

        private Lease(R8EffectBroker owner, String id, Plan plan, ReservationPlan reservation) {
            this.owner = owner; this.id = id; this.plan = plan; this.reservation = reservation;
        }
    }
    record Reserved(Lease lease, Map<String, Object> reservationEvidence) {
        Reserved { reservationEvidence = copyMap(reservationEvidence); }
    }
    record SettlementResult(R8GuardChannel.Effect effect, Map<String, Object> evidence) {
        SettlementResult { evidence = copyMap(evidence); }
    }
    static final class BrokerFailure extends RuntimeException {
        final Lease lease; final boolean unknown;
        BrokerFailure(Lease lease, boolean unknown, String message) { super(message); this.lease = lease; this.unknown = unknown; }
    }
    /** A producer may report a known overrun after actually recording the full observed amount. */
    static final class ObservedViolation extends RuntimeException {
        ObservedViolation(String message) { super(message); }
    }

    private static final class EffectCounter {
        final long maxUses, maxBytes;
        final boolean irreversible;
        long uses, bytes, heldUses, heldBytes;
        EffectCounter(R8Policy.EffectPermit permit) { maxUses = permit.maxUses(); maxBytes = permit.maxBytes(); irreversible=permit.irreversible(); }
    }

    private final Map<String, Object> identity;
    private final R8GuardChannel.Ref binding, authorization, resourceProfile;
    private final R8Policy.Grant grant;
    private final R8Budget budget;
    private final Provider provider;
    private final AtomicBoolean admissionsClosed = new AtomicBoolean();
    private final Map<String, Lease> leases = new LinkedHashMap<>();
    private final Set<R8GuardChannel.Ref> attemptedPlans = new HashSet<>();
    private final Map<String, EffectCounter> effectCounters = new LinkedHashMap<>();
    private final Map<String, Observation> observations = new LinkedHashMap<>();
    private final Map<String,R8GuardedWriteReceipt> physicalWriteObservations = new LinkedHashMap<>();
    private final Set<String> settlements = new HashSet<>();
    private volatile String closeReason;
    private volatile boolean protectionRequestFailed;
    private long nextLease = 1;

    R8EffectBroker(Map<String, Object> identity, R8GuardChannel.Ref binding, R8GuardChannel.Ref authorization,
                   R8GuardChannel.Ref resourceProfile, R8Policy.Grant grant, R8Budget budget, Provider provider) {
        this.identity = Map.copyOf(identity); R8Schema.ofAsset(PROTOCOL_SCHEMA).validate("RunIdentity", identity);
        this.binding = Objects.requireNonNull(binding); this.authorization = Objects.requireNonNull(authorization);
        this.resourceProfile = Objects.requireNonNull(resourceProfile); this.grant = Objects.requireNonNull(grant);
        this.budget = Objects.requireNonNull(budget); this.provider = Objects.requireNonNull(provider);
        same(grant.taskId(), text(identity,"task_id"), "grant task");
        same(Long.toString(grant.revision()), text(identity,"request_revision"), "grant revision");
        same(grant.authorizationDigest(), authorization.sha256(), "actual authorization digest");
        if (grant.profile() != budget.profile()) throw invalid("Budget must use accepted grant resource profile");
        provider.attachBroker(this);
    }

    Reserved reserve(R8GuardChannel.Ref actionRef, Map<String,Object> metadata, String sessionId, long deadline) {
        requireDeadline(deadline); ensureOpen();
        Plan plan = Plan.read(actionRef, metadata, sessionId);
        same(identity, plan.identity(), "action run identity"); same(binding, plan.binding(), "action guard binding");
        same(authorization, plan.authorization(), "action authorization"); same(resourceProfile, plan.resourceProfile(), "action resource profile");
        checkExpiry(plan);
        // Trusted provider resolves and checks the exact immutable payload, effect grant, reservation plan and OS controls.
        ReservationPlan prepared = Objects.requireNonNull(provider.prepare(plan, grant, deadline));
        validatePlan(plan, prepared);
        synchronized (this) {
            requireDeadline(deadline); ensureOpen(); checkExpiry(plan);
            if (!attemptedPlans.add(actionRef)) throw invalid("Action plan already submitted");
            if (nextLease == Long.MAX_VALUE) throw new AicException("E_LIMIT", "Effect lease identity exhausted");
            Lease lease = new Lease(this, text(identity,"run_id") + "-effect-" + nextLease++, plan, prepared);
            Map<String, Usage> effectBounds = preflightEffects(plan, prepared);
            synchronized (budget) {
                boolean managedAttempted=false;
                try {
                    if (prepared.delegatedCounters() instanceof ModelDispatchSlice slice) {
                        if (slice.claimed || slice.settled || slice.parent.unknown || slice.parent.settled)
                            throw invalid("Physical dispatch slice no longer admitted");
                        slice.claimed=true;
                    }
                    lease.counters = prepared.delegatedCounters() != null ? prepared.delegatedCounters()
                            : ownedCounters(prepared.counters(), prepared.maximumCost());
                    if (!prepared.filesManaged()) for (FileAllowance file : prepared.files())
                        lease.files.put(file.slotId(), budget.reserveFileEntries(file.coveringRoots(), file.maximumEntries()));
                    if (prepared.managed() != null) {
                        if(prepared.managed().mode()==ManagedMode.PROTECTED_NATIVE)lease.nativeBudget=R8NativeBudgetBridge.reserve(budget,lease);
                        managedAttempted=true;
                        ManagedHold actual=Objects.requireNonNull(prepared.managed().reserve(lease, deadline));
                        lease.managed=lease.nativeBudget==null?actual:lease.nativeBudget.connect(actual);
                    }
                    if (admissionsClosed.get()) throw new AicException("E_PERMISSION", "Effect admission gate closed");
                    effectBounds.forEach((key, usage) -> {
                        EffectCounter count = effectCounters.get(key);
                        count.heldUses += usage.uses(); count.heldBytes += usage.bytes();
                    });
                    leases.put(lease.id, lease);
                } catch (RuntimeException error) {
                    if (managedAttempted && lease.managed==null) {
                        // A protected provider might have reserved actual quota before losing its receipt.
                        leases.put(lease.id,lease);markUnknown(lease,"Protected managed admission observation unavailable");
                        throw new BrokerFailure(lease,true,"Protected managed admission unresolved");
                    }
                    // No user action has been dispatched: only confirmed unstarted, already acquired slices can be returned.
                    try { cancelBeforeDispatch(lease, "failed effect admission " + lease.id); }
                    catch (RuntimeException unavailable) { lease.unknown = true; lease.state = State.UNKNOWN; leases.put(lease.id, lease); closeAdmissions("Effect reservation rollback unresolved"); }
                    throw error;
                }
            }
            return new Reserved(lease, reservationEvidence(lease));
        }
    }

    private CounterSlice ownedCounters(Map<String,Long> demand, BigDecimal cost) {
        R8Budget.Reservation actual = budget.reserve(demand, cost);
        return new CounterSlice() {
            @Override public R8Budget budget() { return budget; }
            @Override public Map<String,Long> bounds() { return demand; }
            @Override public BigDecimal costBound() { return cost; }
            @Override public void observe(String field,long delta) {
                try { budget.observeConsumption(actual, field, delta); }
                catch(AicException failure) {
                    if (budget.limitViolated()) throw new ObservedViolation(failure.getMessage());
                    throw failure;
                }
            }
            @Override public void observeAllocated(String field,long delta,long allocated) {
                if(allocated<0||delta<allocated)throw invalid("Invalid actual allocated counter extent");
                if(allocated!=0)observe(field,allocated);
                if(delta>allocated)try{budget.observeBeyondAllocated(actual,field,delta-allocated);}
                catch(AicException failure){if(budget.limitViolated())throw new ObservedViolation(failure.getMessage());throw failure;}
            }
            @Override public void releaseKnownUnused(Map<String,Long> unused,BigDecimal unusedCost) {
                budget.releaseKnownUnused(actual,unused,unusedCost);
            }
            @Override public void settle(R8Budget.Settlement state, BigDecimal actualCost) {
                try { budget.settle(actual,state,actualCost); }
                catch(AicException failure) {
                    if (actualCost!=null && budget.limitViolated()) throw new ObservedViolation(failure.getMessage());
                    throw failure;
                }
            }
            @Override public void settleBoundedModelBill(BigDecimal knownCost,BigDecimal unsettledUpper){
                budget.settleBoundedModelBill(actual,knownCost,unsettledUpper);
            }
        };
    }

    /** Allocate one actual physical dispatch from the logical attempt's already-held two-slot budget. */
    synchronized CounterSlice modelDispatchSlice(Lease logicalAttempt, EndpointNeed endpoint, Map<String,Long> bounds, BigDecimal costBound) {
        own(logicalAttempt);ensureOpen();checkExpiry(logicalAttempt.plan);
        if (!remoteLogical(logicalAttempt) || logicalAttempt.unknown || logicalAttempt.settled
                || !Set.of(State.INTENT,State.STARTED).contains(logicalAttempt.state)) throw invalid("No active logical model attempt");
        Objects.requireNonNull(endpoint);
        same(logicalAttempt.reservation.endpoint().providerId(),endpoint.providerId(),"Physical provider");
        same(logicalAttempt.reservation.endpoint().modelProfile(),endpoint.modelProfile(),"Physical model profile");
        grant.requireEndpoint(logicalAttempt.reservation.permission(),endpoint.providerId(),endpoint.endpoint(),endpoint.modelProfile());
        bounds=amounts(bounds);Objects.requireNonNull(costBound);
        if (costBound.signum()<0 || bounds.containsKey("model_logical_attempts")
                || bounds.getOrDefault("model_physical_requests",0L)!=1 || bounds.getOrDefault("network_request_count",0L)!=1)
            throw invalid("Physical dispatch slice must contain one physical and one network request");
        for (Map.Entry<String,Long> e:bounds.entrySet()) {
            Long admitted=logicalAttempt.reservation.counters().get(e.getKey());
            if (admitted!=null) admitted-=logicalAttempt.releasedCounters.getOrDefault(e.getKey(),0L);
            long used=logicalAttempt.actualCounters.getOrDefault(e.getKey(),0L),held=logicalAttempt.childHeld.getOrDefault(e.getKey(),0L);
            if (admitted==null || used>admitted || held>admitted-used || e.getValue()>admitted-used-held)
                throw new AicException("E_LIMIT","Logical attempt's physical slice exhausted");
        }
        if (logicalAttempt.childCostUsed.add(logicalAttempt.childCostHeld).add(logicalAttempt.childCostUnsettled).add(costBound).compareTo(logicalAttempt.reservation.maximumCost().subtract(logicalAttempt.releasedCost))>0)
            throw new AicException("E_LIMIT","Logical attempt's cost slice exhausted");
        ModelDispatchSlice slice=new ModelDispatchSlice(logicalAttempt,endpoint,bounds,costBound);
        bounds.forEach((field,n)->logicalAttempt.childHeld.merge(field,n,R8EffectBroker::sum));
        logicalAttempt.childCostHeld=logicalAttempt.childCostHeld.add(costBound);
        logicalAttempt.modelSlices.add(slice);return slice;
    }

    private final class ModelDispatchSlice implements CounterSlice {
        private final Lease parent;
        private final EndpointNeed endpoint;
        private final Map<String,Long> bounds;
        private final BigDecimal maxCost;
        private final Map<String,Long> actual=new LinkedHashMap<>();
        private boolean claimed, settled, countsReleased;
        ModelDispatchSlice(Lease parent,EndpointNeed endpoint,Map<String,Long> bounds,BigDecimal maxCost) { this.parent=parent;this.endpoint=endpoint;this.bounds=bounds;this.maxCost=maxCost; }
        @Override public R8Budget budget() { return budget; }
        @Override public Map<String,Long> bounds() { return bounds; }
        @Override public BigDecimal costBound() { return maxCost; }
        @Override public void observe(String field,long delta) {
            synchronized(R8EffectBroker.this) {
                if (!claimed || settled || countsReleased || parent.unknown || delta<0 || !bounds.containsKey(field)) throw invalid("Inactive model dispatch slice");
                long before=actual.getOrDefault(field,0L),remaining=Math.max(0,bounds.get(field)-before);
                long held=Math.min(delta,remaining);
                parent.childHeld.put(field,parent.childHeld.get(field)-held);
                actual.put(field,sum(before,delta));parent.actualCounters.merge(field,delta,R8EffectBroker::sum);
                try { parent.counters.observeAllocated(field,delta,held); }
                catch (ObservedViolation violation) { parent.knownViolation=true;throw violation; }
                if (delta>remaining) { parent.knownViolation=true;closeAdmissions("Actual physical dispatch exceeded its allocated slice");writeSliceViolation(); }
            }
        }
        private void writeSliceViolation() { throw new ObservedViolation("Observed dispatch slice overrun"); }
        /** A terminal actual accounting receipt (or proof of no start) fixes unused counts. */
        private void releaseCounts(boolean permanent) {
            if (countsReleased) return;
            Map<String,Long> unused=new LinkedHashMap<>();
            bounds.forEach((field,n)->unused.put(field,Math.max(0,n-actual.getOrDefault(field,0L))));
            if (permanent) {
                parent.counters.releaseKnownUnused(unused,BigDecimal.ZERO);
                unused.forEach((field,n)->parent.releasedCounters.merge(field,n,R8EffectBroker::sum));
            }
            unused.forEach((field,n)->parent.childHeld.put(field,parent.childHeld.get(field)-n));
            countsReleased=true;
        }

        private void releaseUnclaimed(boolean permanent) {
            if (claimed || settled) throw invalid("Physical dispatch was transferred or settled");
            releaseCounts(permanent);
            if (permanent) {
                parent.counters.releaseKnownUnused(Map.of(),maxCost);
                parent.releasedCost=parent.releasedCost.add(maxCost);
            }
            parent.childCostHeld=parent.childCostHeld.subtract(maxCost);
            settled=true;
        }

        @Override public void settle(R8Budget.Settlement result,BigDecimal cost) {
            synchronized(R8EffectBroker.this) {
                if (settled) throw invalid("Model dispatch slice already settled");
                if (result==R8Budget.Settlement.UNKNOWN) {
                    settled=true;markUnknown(parent,"A physical dispatch remains unknown");return;
                }
                if (cost==null || cost.signum()<0 || result==R8Budget.Settlement.PROVEN_UNSENT && (!actual.isEmpty() || cost.signum()!=0))
                    throw invalid("Model dispatch settlement lacks actual use/cost evidence");
                releaseCounts(true);
                BigDecimal unusedCost=maxCost.subtract(cost).max(BigDecimal.ZERO);
                parent.counters.releaseKnownUnused(Map.of(),unusedCost);
                parent.releasedCost=parent.releasedCost.add(unusedCost);
                parent.childCostHeld=parent.childCostHeld.subtract(maxCost);parent.childCostUsed=parent.childCostUsed.add(cost);
                settled=true;
                if (cost.compareTo(maxCost)>0) { parent.knownViolation=true;closeAdmissions("Actual physical dispatch cost exceeds its slice");writeSliceViolation(); }
            }
        }
        @Override public void settleBoundedModelBill(BigDecimal knownCost,BigDecimal unsettledUpper){
            synchronized(R8EffectBroker.this){
                if(!claimed||settled||knownCost.signum()!=0||unsettledUpper.compareTo(maxCost)!=0)
                    throw invalid("Physical model billing hold differs from the actual reservation ceiling");
                releaseCounts(true);
                parent.childCostHeld=parent.childCostHeld.subtract(maxCost);
                parent.childCostUnsettled=parent.childCostUnsettled.add(unsettledUpper);
                settled=true;
            }
        }
    }

    private static boolean remoteLogical(Lease lease) {
        return lease.reservation.endpoint()!=null && lease.plan.operation()!=Operation.MODEL_DISPATCH;
    }

    private void cancelBeforeDispatch(Lease lease, String evidence) {
        if (lease.managed != null) lease.managed.finishKnownUnused(evidence);
        for (R8Budget.FileReservation file : lease.files.values()) budget.settleFileEntries(file, R8Budget.Settlement.PROVEN_UNSENT);
        if (lease.counters != null) lease.counters.settle(R8Budget.Settlement.PROVEN_UNSENT, BigDecimal.ZERO);
    }

    private void validatePlan(Plan plan, ReservationPlan prepared) {
        R8Policy.Action expected = switch (plan.operation()) {
            case READ_INPUT -> R8Policy.Action.READ_INPUT;
            case WRITE_STAGING -> R8Policy.Action.WRITE_STAGING;
            case MODEL_INTAKE -> R8Policy.Action.MODEL_INTAKE;
            case MODEL_GENERATE -> R8Policy.Action.MODEL_GENERATE;
            case MODEL_EDIT -> R8Policy.Action.MODEL_EDIT;
            case MODEL_REPAIR -> R8Policy.Action.MODEL_REPAIR;
            case MODEL_DISPATCH -> prepared.permission();
            case LINK -> R8Policy.Action.LINK;
            case SIGN -> R8Policy.Action.SIGN;
            case EXECUTE, NATIVE_THREAD, NATIVE_CHILD, FOREIGN_CALL, OS_SERVICE -> R8Policy.Action.EXECUTE;
            case OBSERVE_EFFECT -> R8Policy.Action.OBSERVE_EFFECT;
            case INSPECT -> R8Policy.Action.INSPECT;
            case VERIFY -> R8Policy.Action.VERIFY;
        };
        same(expected, prepared.permission(), "actual action permission"); grant.require(expected);
        if (plan.operation() == Operation.MODEL_DISPATCH && !Set.of(R8Policy.Action.MODEL_INTAKE, R8Policy.Action.MODEL_GENERATE,
                R8Policy.Action.MODEL_EDIT, R8Policy.Action.MODEL_REPAIR).contains(expected)) throw invalid("Dispatch must belong to the actual model phase");
        boolean model = Set.of(R8Policy.Action.MODEL_INTAKE, R8Policy.Action.MODEL_GENERATE, R8Policy.Action.MODEL_EDIT,
                R8Policy.Action.MODEL_REPAIR).contains(expected);
        if (model && plan.attemptId() == null) throw invalid("Model action requires known attempt identity");
        if (prepared.endpoint() != null) {
            if (!model) throw invalid("Model endpoint on non-model action");
            EndpointNeed endpoint = prepared.endpoint();
            grant.requireEndpoint(expected, endpoint.providerId(), endpoint.endpoint(), endpoint.modelProfile());
            if (plan.operation() == Operation.MODEL_DISPATCH) {
                if (prepared.delegatedCounters() == null
                        || prepared.counters().getOrDefault("model_physical_requests", 0L) < 1
                        || prepared.counters().getOrDefault("network_request_count", 0L) < 1)
                    throw new AicException("E_ENFORCEMENT_UNAVAILABLE", "Physical model dispatch needs an actual slice of the pre-reserved attempt");
            } else if (prepared.counters().getOrDefault("model_logical_attempts", 0L) < 1
                    || prepared.counters().getOrDefault("model_physical_requests", 0L) < 2
                    || prepared.counters().getOrDefault("network_request_count", 0L) < 2) {
                throw new AicException("E_LIMIT", "Remote logical attempt requires both physical request reservations before first send");
            }
        }
        if (prepared.delegatedCounters() != null && prepared.delegatedCounters().budget() != budget)
            throw invalid("Counter slice is not from this run's actual budget");
        if (prepared.delegatedCounters() instanceof ModelDispatchSlice slice) {
            synchronized(this) {
                own(slice.parent);
                if (slice.claimed || slice.settled || plan.operation()!=Operation.MODEL_DISPATCH) throw invalid("Foreign or already used physical slice");
                same(slice.parent.plan.attemptId(),plan.attemptId(),"physical dispatch attempt");
                same(slice.endpoint,prepared.endpoint(),"physical dispatch endpoint");
            }
        }
        Set<R8GuardChannel.Ref> rootRefs = new HashSet<>();
        for (RootNeed root : prepared.roots()) {
            rootRefs.add(root.scope());
            grant.requireRoot(root.access(), root.path(), root.existing());
        }
        if (rootRefs.size() != plan.rootScopes().size() || !rootRefs.equals(Set.copyOf(plan.rootScopes())))
            throw invalid("Resolved root scope does not match immutable action plan");
        Set<String> slots = new HashSet<>();
        for (FileAllowance file : prepared.files()) {
            if (!slots.add(file.slotId())) throw invalid("Duplicate metered slot");
            same(grant.coveringRootIdentities(file.access(), file.path(), file.existing()), file.coveringRoots(), "actual covering roots");
        }
        if (!prepared.effects().isEmpty() && plan.effectPermissionRef() == null)
            throw new AicException("E_PERMISSION", "Actual effect permission missing");
        if (Set.of(Operation.NATIVE_THREAD,Operation.NATIVE_CHILD,Operation.FOREIGN_CALL,Operation.OS_SERVICE).contains(plan.operation())
                && (prepared.effects().isEmpty() || plan.effectPermissionRef()==null))
            throw new AicException("E_PERMISSION","Native service requires exact authorized effect and resource scope");
        if (Set.of(Operation.EXECUTE, Operation.NATIVE_THREAD, Operation.NATIVE_CHILD, Operation.FOREIGN_CALL, Operation.OS_SERVICE).contains(plan.operation())
                && (prepared.managed() == null || prepared.managed().mode() != ManagedMode.PROTECTED_NATIVE))
            throw new AicException("E_ENFORCEMENT_UNAVAILABLE", "Actual protected native ledger/actor admission is unavailable");
        if (prepared.managed() != null && prepared.managed().mode() == ManagedMode.REFERENCE_ONLY)
            throw new AicException("E_PERMISSION", "Reference accounting cannot authorize a real external effect");
    }

    private Map<String, Usage> preflightEffects(Plan plan, ReservationPlan reservation) {
        Map<String, Usage> combined = new LinkedHashMap<>();
        reservation.effects().forEach((key, bound) -> {
            R8Policy.EffectPermit permit = grant.requireEffect(key.effectId(), key.serviceId(), plan.operationId(), key.resourceId());
            EffectCounter count = effectCounters.computeIfAbsent(key.effectId(), ignored -> new EffectCounter(permit));
            if (count.maxUses != permit.maxUses() || count.maxBytes != permit.maxBytes() || count.irreversible!=permit.irreversible()) throw invalid("Effect grant changed within run");
            combined.merge(key.effectId(), bound, (a,b) -> new Usage(sum(a.uses(),b.uses()),sum(a.bytes(),b.bytes())));
        });
        combined.forEach((key, need) -> {
            EffectCounter count = effectCounters.get(key);
            if (count.uses > count.maxUses || count.heldUses > count.maxUses-count.uses || need.uses() > count.maxUses-count.uses-count.heldUses
                    || count.bytes > count.maxBytes || count.heldBytes > count.maxBytes-count.bytes || need.bytes() > count.maxBytes-count.bytes-count.heldBytes)
                throw new AicException("E_LIMIT", "Actual effect use/byte reservation exhausted");
        });
        return combined;
    }

    synchronized Map<String,Object> bindReservation(Lease lease, R8GuardChannel.Ref reservationRef) {
        own(lease); Objects.requireNonNull(reservationRef);
        if (lease.reservationRef != null) throw invalid("Reservation reference already bound");
        // The supervisor writes the exact reservation evidence to its protected, verified artifact store.
        byte[] exact=Json.bytes(reservationEvidence(lease));
        if (reservationRef.sizeBytes()!=exact.length || !reservationRef.sha256().equals(sha(exact)))
            throw invalid("Reservation evidence reference is not bound to actual admitted counters");
        lease.reservationRef = reservationRef;
        return leaseWire(lease);
    }

    /** Local fact: an allocated physical slice was never transferred to a new dispatch lease. */
    synchronized void cancelUnclaimedModelSlice(CounterSlice counterSlice) {
        if (!(counterSlice instanceof ModelDispatchSlice slice) || slice.claimed || slice.settled
                || !slice.parent.modelSlices.contains(slice)) throw invalid("Model dispatch slice is not an unclaimed local reservation");
        own(slice.parent);slice.releaseUnclaimed(false);
    }

    /** Permanently abandons a never-transferred physical slot after actual count/route failure. */
    synchronized void releaseProvenUnsentModelSlice(CounterSlice counterSlice) {
        if (!(counterSlice instanceof ModelDispatchSlice slice) || slice.claimed || slice.settled
                || !slice.parent.modelSlices.contains(slice)) throw invalid("No independent untransferred dispatch proof");
        own(slice.parent);slice.releaseUnclaimed(true);
    }

    /** No user action preceded this abandonment; evidence producer still settles the held reservation. */
    synchronized Observation abandonBeforeStart(Lease lease) {
        own(lease);
        if (lease.state!=State.RESERVED || lease.unknown) throw invalid("Effect is not a proven unstarted reservation");
        Observation actual=localUnstarted(lease);
        apply(lease,actual);return actual;
    }

    synchronized Lease lease(Map<String,Object> wire) {
        R8Schema.ofAsset(PROTOCOL_SCHEMA).validate("EffectLease", wire);
        Lease lease = leases.get(text(wire,"lease_id")); own(lease);
        same(lease.plan.sessionId(), text(wire,"session_id"), "lease session");
        same(lease.plan.binding(), ref(wire,"binding_ref"), "lease binding");
        same(lease.plan.ref(), ref(wire,"action_plan_ref"), "lease action plan");
        same(lease.reservationRef, ref(wire,"reservation_ref"), "lease reservation");
        same(lease.plan.actorId(), text(wire,"actor_id"), "lease actor"); same(lease.plan.operationId(), text(wire,"operation_id"), "lease operation");
        same(lease.plan.expiresAt(), text(wire,"expires_at"), "lease expiry");
        return lease;
    }

    synchronized Map<String,Object> leaseWire(Lease lease) {
        own(lease);
        if (lease.reservationRef == null) throw invalid("Reservation evidence is not bound");
        String state = lease.unknown ? "UNKNOWN" : lease.settled
                ? lease.terminalEffect == R8GuardChannel.Effect.PROVED_UNSTARTED ? "RELEASED_UNSTARTED" : "COMPLETED"
                : lease.state == State.RESERVED ? "RESERVED" : "ACTIVE";
        Map<String,Object> wire=Json.obj("schema","AIC.GuardEffectLease/1","lease_id",lease.id,
                "session_id",lease.plan.sessionId(),"binding_ref",binding.wire(),"action_plan_ref",lease.plan.ref().wire(),
                "reservation_ref",lease.reservationRef.wire(),"actor_id",lease.plan.actorId(),"operation_id",lease.plan.operationId(),
                "expires_at",lease.plan.expiresAt(),"state",state);
        R8Schema.ofAsset(PROTOCOL_SCHEMA).validate("EffectLease",wire);
        return copyMap(wire);
    }

    /** One actual admitted activation. Provider returns independently observed intent/start/terminal evidence. */
    Observation start(Lease lease, R8GuardChannel.Ref actionRef, long deadline) {
        synchronized (this) {
            own(lease); ensureOpen(); requireDeadline(deadline); checkExpiry(lease.plan);
            grant.require(lease.reservation.permission()); same(lease.plan.ref(), actionRef, "activated action plan");
            if (lease.reservationRef == null || lease.state != State.RESERVED) throw invalid("Unbound or already used activation");
            lease.state=State.ACTIVATING;
        }
        if (deadline-System.nanoTime()<=0 || admissionsClosed.get() || !Instant.now().isBefore(Instant.parse(lease.plan.expiresAt()))) {
            // This broker has not invoked the provider, so this local no-dispatch observation is exact.
            synchronized(this) {
                lease.localActivationUnstarted=true;
                Observation unstarted=localUnstarted(lease);
                apply(lease,unstarted);return unstarted;
            }
        }
        Observation actual;
        try { actual=Objects.requireNonNull(provider.start(lease,lease.reservation,deadline)); }
        catch (RuntimeException failure) { throw lost(lease,"Effect start outcome unavailable"); }
        synchronized (this) {
            if (!Set.of(R8GuardChannel.Effect.START_INTENT,R8GuardChannel.Effect.START_OBSERVED,
                    R8GuardChannel.Effect.PROVED_UNSTARTED,R8GuardChannel.Effect.UNKNOWN).contains(actual.effect()))
                throw lost(lease,"Provider start did not return an admissible actual observation");
            apply(lease,actual); return actual;
        }
    }

    private Observation localUnstarted(Lease lease) {
        return new Observation(lease.id+"-before-dispatch",text(identity,"run_id"),lease.plan.operationId(),
                lease.plan.ref().artifactId(),lease.id,lease.plan.actorId(),lease.reservation.guardIdentity(),0,
                R8GuardChannel.Effect.PROVED_UNSTARTED,Map.of(),Map.of(),Map.of(),List.of(),null);
    }

    synchronized void bindLocalActivationEvidence(Lease lease,R8GuardChannel.Ref actual){
        own(lease);if(lease.localActivationUnstarted){if(lease.localActivationEvidence!=null||lease.state!=State.UNSTARTED)throw invalid("Local activation proof already bound or state differs");lease.localActivationEvidence=Objects.requireNonNull(actual);}
    }

    Observation report(Lease lease,R8GuardChannel.Ref eventRef,R8GuardChannel.Effect expected) {
        synchronized (this) { own(lease); if (lease.settled || lease.unknown) throw invalid("Terminal lease observation requires separate reconciliation"); }
        Observation actual;
        try { actual=Objects.requireNonNull(provider.observe(lease,eventRef,expected)); }
        catch (RuntimeException failure) { throw lost(lease,"Actual effect observation unavailable"); }
        synchronized(this) {
            if (actual.effect()!=expected) throw lost(lease,"Actual effect observation differs from reported kind");
            apply(lease,actual);return actual;
        }
    }

    R8GuardChannel.Ref observeNativeProcess(Lease lease,String phase,long deadline){
        synchronized(this){
            own(lease);requireDeadline(deadline);
            if(!Set.of(Operation.LINK,Operation.SIGN,Operation.EXECUTE,Operation.VERIFY).contains(lease.plan.operation()))throw invalid("Native observation requires an actual native operation lease");
            if("TERMINAL".equals(phase)){if(!Set.of(State.STARTED,State.UNSTARTED).contains(lease.state)||lease.settled)throw invalid("Native terminal observation is outside its active lease");}
            else if("RESULT".equals(phase)){if(!lease.settled||lease.unknown||lease.knownViolation)throw invalid("Native result requires actual settled effect");}
            else throw invalid("Unknown native observation phase");
        }
        if(lease.localActivationUnstarted)return Objects.requireNonNull(lease.localActivationEvidence);
        return Objects.requireNonNull(provider.observeNativeProcess(lease,phase,deadline));
    }
    R8GuardChannel.Ref observeModel(Lease lease,long deadline){
        synchronized(this){
            own(lease);requireDeadline(deadline);
            if(!Set.of(Operation.MODEL_DISPATCH,Operation.MODEL_INTAKE,Operation.MODEL_GENERATE,Operation.MODEL_EDIT,Operation.MODEL_REPAIR).contains(lease.plan.operation())
                    ||!Set.of(State.STARTED,State.UNSTARTED).contains(lease.state)||lease.settled)throw invalid("Model terminal observation is outside actual active lease");
        }
        if(lease.localActivationUnstarted)return Objects.requireNonNull(lease.localActivationEvidence);
        return Objects.requireNonNull(provider.observeModel(lease,deadline));
    }

    private void apply(Lease lease, Observation actual) {
        try {
            checkObservation(lease, actual);
            if (observations.containsKey(actual.observationId()) || actual.sequence() <= lease.lastSequence)
                throw invalid("Duplicate or out-of-order actual effect observation");
            checkTransition(lease, actual.effect());
            checkMonotonic(lease, actual);
        } catch (RuntimeException failure) { throw lost(lease, "Actual observation correlation unavailable"); }

        // The actual observation is retained even when it establishes an overrun.
        observations.put(actual.observationId(), actual); lease.lastSequence = actual.sequence();
        boolean violation = false, incomplete = false;
        for (Map.Entry<String,Long> entry : actual.actualCounters().entrySet()) {
            String field=entry.getKey(); long delta=entry.getValue()-lease.actualCounters.getOrDefault(field,0L);
            lease.actualCounters.put(field,entry.getValue());
            if (!lease.reservation.counters().containsKey(field)) { violation=true; incomplete=true; continue; }
            if (delta != 0) {
                try { lease.counters.observe(field,delta); }
                catch (ObservedViolation failure) { violation=true; }
                catch (RuntimeException failure) { incomplete=true; }
                if (remoteLogical(lease) && Set.of("model_physical_requests","network_request_count").contains(field)) violation=true;
            }
        }
        for (Map.Entry<String,Long> entry : actual.actualFileEntries().entrySet()) {
            String slot=entry.getKey();long delta=entry.getValue()-lease.actualFiles.getOrDefault(slot,0L);
            lease.actualFiles.put(slot,entry.getValue());
            R8Budget.FileReservation file=lease.files.get(slot);
            if (file==null) { violation=true; incomplete=true; continue; }
            if (delta != 0) {
                try { budget.consumeFileEntries(file,delta); }
                catch (RuntimeException failure) { if (budget.limitViolated()) violation=true; else incomplete=true; }
            }
        }
        for (Map.Entry<EffectKey,Usage> entry : actual.actualEffects().entrySet()) {
            EffectKey key=entry.getKey(); Usage total=entry.getValue();
            Usage previous=lease.actualEffects.getOrDefault(key,new Usage(0,0)), bound=lease.reservation.effects().get(key);
            lease.actualEffects.put(key,total);
            if (bound==null) { violation=true; incomplete=true; continue; }
            EffectCounter count=effectCounters.get(key.effectId());
            long uses=total.uses()-previous.uses(), bytes=total.bytes()-previous.bytes();
            count.heldUses-=Math.min(uses,Math.max(0,bound.uses()-previous.uses()));
            count.heldBytes-=Math.min(bytes,Math.max(0,bound.bytes()-previous.bytes()));
            try { count.uses=sum(count.uses,uses); count.bytes=sum(count.bytes,bytes); }
            catch (RuntimeException failure) { violation=true; incomplete=true; }
            if (total.uses()>bound.uses() || total.bytes()>bound.bytes() || count.uses>count.maxUses || count.bytes>count.maxBytes) violation=true;
        }
        if (actual.managed()!=null) {
            if (lease.managed==null) { violation=true; incomplete=true; }
            else try {
                ManagedObservation m=actual.managed();
                if (m.actualLedgerEvidence()==null || !lease.reservation.managed().cumulativeFields().containsAll(m.cumulativeCounters().keySet()))
                    throw invalid("Managed observation lacks protected scope or declared metrics");
                if (!lease.reservation.filesManaged() && !m.cumulativeFileEntries().isEmpty()) throw invalid("Duplicated managed file observation");
                lease.managedCounters.putAll(m.cumulativeCounters()); lease.managedFiles.putAll(m.cumulativeFileEntries());
                lease.managedEvidence=m.actualLedgerEvidence();
                lease.managed.observe(m,actual.observationId());
            } catch (ObservedViolation failure) { violation=true; }
            catch (RuntimeException failure) { incomplete=true; }
        }
        try { checkWrites(lease,actual); }
        catch (RuntimeException failure) { incomplete=true; }
        updateState(lease,actual);
        if (actual.effect()==R8GuardChannel.Effect.START_OBSERVED && lease.plan.operation()==Operation.MODEL_DISPATCH
                && lease.reservation.endpoint()!=null && (lease.actualCounters.getOrDefault("model_physical_requests",0L)!=1
                || lease.actualCounters.getOrDefault("network_request_count",0L)!=1)) violation=true;
        if (violation) {
            lease.knownViolation=true; closeAdmissions("Actual known effect reservation violation");
        }
        if (incomplete) throw lost(lease,"Actual effect accounting cannot be reconciled");
        if (lease.counters instanceof ModelDispatchSlice slice
                && (actual.effect()==R8GuardChannel.Effect.PROVED_UNSTARTED
                || Set.of(R8GuardChannel.Effect.COMPLETED,R8GuardChannel.Effect.PARTIAL).contains(actual.effect())
                && lease.actualCounters.keySet().containsAll(lease.reservation.counters().keySet()))) {
            // Terminal network accounting fixes unused capacity even when actual billing remains unresolved.
            slice.releaseCounts(true);
        }
        if (actual.effect()==R8GuardChannel.Effect.UNKNOWN) markUnknown(lease,actual.observationId());
    }

    private static void checkObservation(Lease lease,Observation actual) {
        same(lease.plan.identity().get("run_id"),actual.runId(),"effect run");
        same(lease.plan.operationId(),actual.operationId(),"effect operation");
        same(lease.plan.ref().artifactId(),actual.actionId(),"effect action identity");
        same(lease.id,actual.leaseId(),"effect lease"); same(lease.plan.actorId(),actual.actorId(),"effect actor");
        same(lease.reservation.guardIdentity(),actual.guardIdentity(),"effect producer guard");
    }

    private static void checkTransition(Lease lease,R8GuardChannel.Effect effect) {
        if (lease.settled || lease.unknown || lease.settling) throw invalid("Effect is already terminal or being settled");
        boolean allowed=switch(effect) {
            case START_INTENT -> lease.state==State.ACTIVATING || lease.state==State.INTENT && !lease.intentObserved;
            case START_OBSERVED -> lease.state==State.ACTIVATING || lease.state==State.INTENT;
            case COMPLETED,PARTIAL -> lease.state==State.STARTED;
            case PROVED_UNSTARTED -> Set.of(State.RESERVED,State.ACTIVATING,State.INTENT).contains(lease.state);
            case UNKNOWN -> true;
            case NOT_APPLICABLE -> false;
        };
        if (!allowed) throw invalid("Actual effect observation does not follow the admitted transition");
    }

    private static void checkMonotonic(Lease lease,Observation actual) {
        actual.actualCounters().forEach((key,value)-> {
            if (value<lease.actualCounters.getOrDefault(key,0L)) throw invalid("Regressed actual cumulative counter");
        });
        actual.actualFileEntries().forEach((key,value)-> {
            if (value<lease.actualFiles.getOrDefault(key,0L)) throw invalid("Regressed actual file count");
        });
        actual.actualEffects().forEach((key,value)-> {
            Usage before=lease.actualEffects.getOrDefault(key,new Usage(0,0));
            if (value.uses()<before.uses() || value.bytes()<before.bytes()) throw invalid("Regressed actual effect usage");
        });
        if (actual.managed()!=null) {
            actual.managed().cumulativeCounters().forEach((key,value)-> {
                if (value<lease.managedCounters.getOrDefault(key,0L)) throw invalid("Regressed actual managed counter");
            });
            actual.managed().cumulativeFileEntries().forEach((key,value)-> {
                if (value<lease.managedFiles.getOrDefault(key,0L)) throw invalid("Regressed actual managed file count");
            });
        }
        if (actual.effect()==R8GuardChannel.Effect.START_INTENT || actual.effect()==R8GuardChannel.Effect.PROVED_UNSTARTED) {
            if (anyActual(lease.actualCounters,lease.actualFiles,lease.actualEffects) || anyActual(actual.actualCounters(),actual.actualFileEntries(),actual.actualEffects())
                    || !actual.writes().isEmpty() || lease.managedCounters.values().stream().anyMatch(n->n!=0) || lease.managedFiles.values().stream().anyMatch(n->n!=0)
                    || actual.managed()!=null && (actual.managed().referenceDelta()!=null || actual.managed().cumulativeCounters().values().stream().anyMatch(n->n!=0)
                    || actual.managed().cumulativeFileEntries().values().stream().anyMatch(n->n!=0))) throw invalid("No-start observation contains actual effects");
        }
    }

    private static boolean anyActual(Map<String,Long> counts,Map<String,Long> files,Map<EffectKey,Usage> effects) {
        return counts.values().stream().anyMatch(n->n!=0) || files.values().stream().anyMatch(n->n!=0)
                || effects.values().stream().anyMatch(u->u.uses()!=0 || u.bytes()!=0);
    }

    private void checkWrites(Lease lease,Observation actual) {
        for (R8GuardedWriteReceipt write:actual.writes()) {
            same(actual.runId(),write.runId(),"write run");same(actual.operationId(),write.operationId(),"write operation");
            same(actual.actionId(),write.actionId(),"write action");same(actual.leaseId(),write.leaseId(),"write lease");
            // Native processes have their own observed OS domain under the same admitted run lease.
            // Only bindNativeProcessTerminal can establish that identity from the actual guarded outcome.
            same(lease.nativeProcessGuardIdentity==null?actual.guardIdentity():lease.nativeProcessGuardIdentity,write.producerGuardIdentity(),"write guard");
            FileAllowance slot=lease.reservation.files().stream().filter(f->f.slotId().equals(write.slotId()) && f.writeSlot()).findFirst()
                    .orElseThrow(()->invalid("Observed write outside actual slot reservation"));
            same(slot.path(),write.path(),"actual write path");
            R8GuardedWriteReceipt recorded=physicalWriteObservations.putIfAbsent(write.observationId(),write);
            if (recorded!=null && !recorded.equals(write)) throw invalid("Physical write observation identity was reused");
            R8GuardedWriteReceipt before=lease.writes.get(slot.slotId());
            if (before!=null) {
                if (write.physicalWriteOperations()<before.physicalWriteOperations() || write.physicalWriteBytes()<before.physicalWriteBytes()
                        || write.cumulativeCreatedEntries()<before.cumulativeCreatedEntries()) throw invalid("Regressed actual write observation");
                if (!Objects.equals(write.fileEntryIdentity(),before.fileEntryIdentity()) && write.state()!=R8GuardedWriteReceipt.State.UNKNOWN
                        && write.cumulativeCreatedEntries()==before.cumulativeCreatedEntries()) throw invalid("File replacement lacks actual creation count");
            }
            lease.writes.put(slot.slotId(),write);
            Map<String,Long> entries=lease.reservation.filesManaged()?lease.managedFiles:lease.actualFiles;
            if (write.cumulativeCreatedEntries()!=entries.getOrDefault(slot.slotId(),0L)) throw invalid("Actual write creation count differs from root ledger");
            if (write.state()==R8GuardedWriteReceipt.State.UNKNOWN && actual.effect()!=R8GuardChannel.Effect.UNKNOWN)
                throw invalid("Unknown write cannot discharge a known effect");
        }
        // If delegation is native, its protected ledger owns those cumulative bytes, not R8Budget.
        long writes=lease.writes.values().stream().mapToLong(R8GuardedWriteReceipt::physicalWriteBytes).reduce(0,R8EffectBroker::sum);
        long accounted=lease.reservation.managed()!=null && lease.reservation.managed().cumulativeFields().contains("filesystem_write_bytes")
                ? lease.managedCounters.getOrDefault("filesystem_write_bytes",0L) : lease.actualCounters.getOrDefault("filesystem_write_bytes",0L);
        if (writes>accounted) throw invalid("Actual cumulative writes are missing from resource ledger");
    }

    private static void updateState(Lease lease,Observation actual) {
        switch(actual.effect()) {
            case START_INTENT -> { if (lease.state==State.INTENT) lease.intentObserved=true; lease.state=State.INTENT; }
            case START_OBSERVED -> lease.state=State.STARTED;
            case COMPLETED -> lease.state=State.COMPLETED;
            case PARTIAL -> lease.state=State.PARTIAL;
            case PROVED_UNSTARTED -> lease.state=State.UNSTARTED;
            case UNKNOWN -> lease.state=State.UNKNOWN;
            case NOT_APPLICABLE -> throw invalid("No actual effect observation");
        }
        if (Set.of(State.COMPLETED,State.PARTIAL,State.UNSTARTED,State.UNKNOWN).contains(lease.state)) {
            lease.terminalObservationId=actual.observationId();lease.terminalEffect=actual.effect();
        }
    }

    SettlementResult settle(Lease lease,R8GuardChannel.Ref settlementRef) {
        synchronized(this) {
            own(lease);
            if (lease.unknown) return new SettlementResult(R8GuardChannel.Effect.UNKNOWN,leaseEvidence(lease));
            if (lease.settled || lease.settling || !Set.of(State.COMPLETED,State.PARTIAL,State.UNSTARTED).contains(lease.state))
                throw invalid("No known outstanding terminal effect to settle");
            lease.settling=true;
        }
        SettlementObservation actual;
        try {
            if(lease.localActivationUnstarted){
                same(lease.localActivationEvidence,settlementRef,"actual local no-activation proof");
                actual=new SettlementObservation(lease.id+"-local-unstarted-settlement",text(identity,"run_id"),lease.plan.operationId(),lease.plan.ref().artifactId(),lease.id,lease.plan.actorId(),lease.reservation.guardIdentity(),lease.terminalObservationId,R8GuardChannel.Effect.PROVED_UNSTARTED,true,BigDecimal.ZERO);
            }else actual=Objects.requireNonNull(provider.finalizeSettlement(lease,settlementRef));
        }
        catch(RuntimeException failure) { throw lost(lease,"Actual settlement proof unavailable"); }
        synchronized(this) {
            try {
                checkSettlement(lease,actual);
                lease.settlementObservationId=actual.observationId();lease.actualCost=actual.actualCost();lease.billBound=actual.billBound();lease.unusedProved=actual.unusedProved();
                if (actual.effect()==R8GuardChannel.Effect.UNKNOWN || !actual.unusedProved()) {
                    markUnknown(lease,actual.observationId());
                    return new SettlementResult(R8GuardChannel.Effect.UNKNOWN,leaseEvidence(lease));
                }
                R8Budget.Settlement result=actual.effect()==R8GuardChannel.Effect.PROVED_UNSTARTED
                        ? R8Budget.Settlement.PROVEN_UNSENT : R8Budget.Settlement.KNOWN_COMPLETE;
                synchronized(budget) {
                    // Only observed known unused reservations return; known consumption remains charged.
                    if (lease.managed!=null) lease.managed.finishKnownUnused(actual.observationId());
                    for (R8Budget.FileReservation file:lease.files.values()) budget.settleFileEntries(file,result);
                    try { if(actual.billBound()!=null)lease.counters.settleBoundedModelBill(actual.billBound().knownCost(),actual.billBound().unsettledUpper());else lease.counters.settle(result,actual.actualCost()); }
                    catch(ObservedViolation violation) { lease.knownViolation=true;closeAdmissions("Actual observed settlement overrun"); }
                    lease.reservation.effects().forEach((key,bound)-> {
                        Usage observed=lease.actualEffects.getOrDefault(key,new Usage(0,0));EffectCounter count=effectCounters.get(key.effectId());
                        count.heldUses-=Math.max(0,bound.uses()-observed.uses());count.heldBytes-=Math.max(0,bound.bytes()-observed.bytes());
                    });
                }
                lease.state=State.SETTLED;lease.settled=true;lease.settling=false;
                return new SettlementResult(actual.effect(),leaseEvidence(lease));
            } catch(RuntimeException failure) {
                if (budget.limitViolated()) lease.knownViolation=true;
                throw lost(lease,"Effect settlement incomplete");
            }
        }
    }

    private void checkSettlement(Lease lease,SettlementObservation actual) {
        same(text(identity,"run_id"),actual.runId(),"settlement run");same(lease.plan.operationId(),actual.operationId(),"settlement operation");
        same(lease.plan.ref().artifactId(),actual.actionId(),"settlement action");same(lease.id,actual.leaseId(),"settlement lease");
        same(lease.plan.actorId(),actual.actorId(),"settlement actor");same(lease.reservation.guardIdentity(),actual.guardIdentity(),"settlement guard");
        same(lease.terminalObservationId,actual.terminalObservationId(),"terminal effect observation");
        if (observations.containsKey(actual.observationId()) || !settlements.add(actual.observationId())) throw invalid("Duplicate actual settlement");
        if (actual.effect()==R8GuardChannel.Effect.UNKNOWN) return;
        same(lease.terminalEffect,actual.effect(),"settlement outcome");
        if(actual.billBound()!=null){
            if(!remoteLogical(lease)&&lease.plan.operation()!=Operation.MODEL_DISPATCH)throw invalid("Non-model action cannot hold bounded bill");
            if(actual.billBound().knownCost().add(actual.billBound().unsettledUpper()).compareTo(lease.reservation.maximumCost().subtract(lease.releasedCost))>0)
                throw invalid("Bounded bill exceeds retained model reservation");
        }else if (actual.actualCost()==null) throw invalid("Actual cost or known zero is required");
        if (!actual.unusedProved()) return;
        if (lease.modelSlices.stream().anyMatch(slice->!slice.settled) ||
                (actual.billBound()==null?lease.childCostUnsettled.signum()!=0||actual.actualCost().compareTo(lease.childCostUsed)<0:
                 remoteLogical(lease)&&(actual.billBound().knownCost().compareTo(lease.childCostUsed)!=0||actual.billBound().unsettledUpper().compareTo(lease.childCostUnsettled)!=0)))
            throw invalid("Logical attempt cannot settle before actual dispatch slice settlement and cost reconciliation");
        if (actual.effect()==R8GuardChannel.Effect.PROVED_UNSTARTED) {
            if (anyActual(lease.actualCounters,lease.actualFiles,lease.actualEffects) || actual.actualCost().signum()!=0
                    || lease.managedCounters.values().stream().anyMatch(n->n!=0) || lease.managedFiles.values().stream().anyMatch(n->n!=0))
                throw invalid("Proved-unstarted effect has actual consumption");
        } else {
            if (!lease.actualCounters.keySet().containsAll(lease.reservation.counters().keySet())
                    || !lease.actualFiles.keySet().containsAll(lease.files.keySet())
                    || !lease.actualEffects.keySet().containsAll(lease.reservation.effects().keySet()))
                throw invalid("Terminal actual count coverage is incomplete");
            Map<String,Long> entries=lease.reservation.filesManaged()?lease.managedFiles:lease.actualFiles;
            if (lease.managed!=null && (lease.managedEvidence==null
                    || !lease.managedCounters.keySet().containsAll(lease.reservation.managed().cumulativeFields())))
                throw invalid("Terminal protected managed ledger proof is incomplete");
            for (FileAllowance file:lease.reservation.files()) {
                if (!entries.containsKey(file.slotId())) throw invalid("Missing actual rooted file count");
                if (file.writeSlot() && entries.get(file.slotId())>0 && !lease.writes.containsKey(file.slotId()))
                    throw invalid("Created write slot has no actual guarded write evidence");
            }
        }
    }

    private BrokerFailure lost(Lease lease,String reason) {
        synchronized(this) { markUnknown(lease,reason); }
        return new BrokerFailure(lease,true,reason);
    }

    private void markUnknown(Lease lease,String evidence) {
        if (lease.unknown) return;
        // No lease ever received these slots: the provider could not have initiated the associated dispatch.
        for (ModelDispatchSlice slice:lease.modelSlices)
            if (!slice.claimed && !slice.settled) slice.releaseUnclaimed(true);
        lease.unknown=true;lease.state=State.UNKNOWN;lease.settling=false;
        closeAdmissions("Actual effect or settlement unresolved");
        // Keep any still-available reservations held. Already independently settled slices cannot be refunded twice.
        synchronized(budget) {
            if (lease.managed!=null) try { lease.managed.holdUnknown(evidence); } catch(RuntimeException ignored) { /* retained unless proven otherwise */ }
            else if(lease.nativeBudget!=null)try{lease.nativeBudget.unknown();}catch(RuntimeException ignored){/* actual native reservation may already have started */}
            for (R8Budget.FileReservation file:lease.files.values()) try { budget.settleFileEntries(file,R8Budget.Settlement.UNKNOWN); }
                catch(RuntimeException ignored) { /* terminal receipt or unknown is retained */ }
            if (lease.counters!=null) try { lease.counters.settle(R8Budget.Settlement.UNKNOWN,null); }
                catch(RuntimeException ignored) { /* no credit on observation failure */ }
        }
    }

    void closeAdmissions(String reason) {
        nonempty(reason);
        if (admissionsClosed.compareAndSet(false,true)) {
            closeReason=reason;
            try { provider.closeAdmissions(reason); }
            catch(RuntimeException unavailable) { protectionRequestFailed=true; }
        }
    }

    synchronized boolean allSettled() { return !protectionRequestFailed && leases.values().stream().allMatch(l->l.settled&&!l.unknown); }
    synchronized boolean knownViolation() { return budget.limitViolated() || leases.values().stream().anyMatch(l->l.knownViolation); }
    synchronized boolean uncertain() { return protectionRequestFailed || leases.values().stream().anyMatch(l->l.unknown); }
    synchronized Observation actualObservation(String observationId) { return observations.get(observationId); }
    synchronized Map<String,Object> snapshot() {
        List<Map<String,Object>> held=leases.values().stream().map(this::leaseEvidence).toList();
        Map<String,Object> effect=new LinkedHashMap<>();
        effectCounters.forEach((key,c)->effect.put(key,Json.obj("used_uses",Long.toString(c.uses),"used_bytes",Long.toString(c.bytes),
                "held_uses",Long.toString(c.heldUses),"held_bytes",Long.toString(c.heldBytes),"irreversible",c.irreversible)));
        return Json.obj("identity",identity,"admissions_closed",admissionsClosed.get(),"close_reason",closeReason==null?R8GuardChannel.na("Open"):R8GuardChannel.known(closeReason),
                "protective_request_failed",protectionRequestFailed,"all_settled",allSettled(),"known_violation",knownViolation(),"uncertain",uncertain(),
                "leases",held,"effect_counters",effect,"budget",budget.snapshot());
    }

    private Map<String,Object> reservationEvidence(Lease lease) {
        List<Object> effects=new ArrayList<>();
        lease.reservation.effects().forEach((key,value)->effects.add(Json.obj("effect_id",key.effectId(),"service_id",key.serviceId(),
                "resource_id",key.resourceId()==null?R8GuardChannel.na("Unscoped resource"):R8GuardChannel.known(key.resourceId()),
                "uses",Long.toString(value.uses()),"bytes",Long.toString(value.bytes()))));
        List<Object> files=lease.reservation.files().stream().map(file->(Object)Json.obj("slot",file.slotId(),"path",file.path().toString(),
                "covering_roots",file.coveringRoots().stream().sorted().toList(),"maximum_entries",Long.toString(file.maximumEntries()))).toList();
        return Json.obj("identity",identity,"lease_id",lease.id,"operation_id",lease.plan.operationId(),"action_plan_ref",lease.plan.ref().wire(),
                "actor_id",lease.plan.actorId(),"guard_identity",lease.reservation.guardIdentity(),"reserved_counters",decimalMap(lease.reservation.counters()),
                "reserved_cost_usd",lease.reservation.maximumCost().toPlainString(),"reserved_file_entries",files,"reserved_effects",effects,
                "counter_source",lease.reservation.delegatedCounters()==null?"RUN_BUDGET":"DELEGATED_RUN_BUDGET_SLICE",
                "managed_source",lease.reservation.managed()==null?"NOT_APPLICABLE":lease.reservation.managed().mode().name());
    }

    private Map<String,Object> leaseEvidence(Lease lease) {
        List<Object> effects=new ArrayList<>();lease.actualEffects.forEach((key,value)->effects.add(Json.obj("effect_id",key.effectId(),"service_id",key.serviceId(),
                "resource_id",key.resourceId()==null?R8GuardChannel.na("Unscoped resource"):R8GuardChannel.known(key.resourceId()),
                "uses",Long.toString(value.uses()),"bytes",Long.toString(value.bytes()))));
        return Json.obj("lease_id",lease.id,"action_plan_ref",lease.plan.ref().wire(),"operation_id",lease.plan.operationId(),
                "actor_id",lease.plan.actorId(),"guard_identity",lease.reservation.guardIdentity(),"binding_ref",binding.wire(),
                "reservation_ref",lease.reservationRef==null?R8GuardChannel.unknown("Reservation reference unavailable"):R8GuardChannel.known(lease.reservationRef.wire()),
                "state",lease.state.name(),"terminal_observation_id",lease.terminalObservationId==null?R8GuardChannel.unknown("No terminal observation"):R8GuardChannel.known(lease.terminalObservationId),"known_violation",lease.knownViolation,
                "terminal_effect",lease.terminalEffect==null?R8GuardChannel.unknown("No terminal observation"):R8GuardChannel.known(lease.terminalEffect.name()),
                "settlement_observation_id",lease.settlementObservationId==null?R8GuardChannel.unknown("No settlement observation"):R8GuardChannel.known(lease.settlementObservationId),
                "actual_cost_usd",lease.actualCost==null?R8GuardChannel.unknown("Actual cost not settled"):R8GuardChannel.known(lease.actualCost.toPlainString()),
                "known_cost_portion_usd",lease.billBound==null?R8GuardChannel.na("No bounded unsettled bill"):R8GuardChannel.known(lease.billBound.knownCost().toPlainString()),
                "unsettled_cost_upper_usd",lease.billBound==null?R8GuardChannel.na("No bounded unsettled bill"):R8GuardChannel.known(lease.billBound.unsettledUpper().toPlainString()),
                "unused_reservation_proved",lease.unusedProved==null?R8GuardChannel.unknown("Unused reservation evidence unavailable"):R8GuardChannel.known(lease.unusedProved),
                "unknown",lease.unknown,"released_unused_counters",decimalMap(lease.releasedCounters),"released_unused_cost_usd",lease.releasedCost.toPlainString(),"actual_counters",decimalMap(lease.actualCounters),"actual_file_entries",decimalMap(lease.actualFiles),
                "actual_managed_counters",decimalMap(lease.managedCounters),"actual_managed_file_entries",decimalMap(lease.managedFiles),
                "actual_effects",effects,
                "actual_write_observations",lease.writes.values().stream().map(R8GuardedWriteReceipt::evidence).toList());
    }

    private void checkExpiry(Plan plan) {
        Instant expiry=Instant.parse(plan.expiresAt());
        if (expiry.isAfter(grant.expiry()) || !Instant.now().isBefore(expiry)) throw new AicException("E_DEADLINE","Action expiry is not within actual grant");
    }
    private static void requireDeadline(long deadline) { if (deadline-System.nanoTime()<=0) throw new AicException("E_DEADLINE","Effect deadline reached"); }
    private void ensureOpen() { if (admissionsClosed.get()) throw new AicException("E_PERMISSION","Effect admission closed"); }
    private void own(Lease lease) { if (lease==null || lease.owner!=this || leases.get(lease.id)!=lease) throw invalid("Unknown or foreign effect lease"); }
    private static void same(Object expected,Object actual,String label) { if (!Objects.equals(expected,actual)) throw invalid(label+" differs"); }
    private static void nonempty(String s) { if (s==null||s.isEmpty()) throw invalid("Required effect identity absent"); }
    private static void exactPath(Path p) { if (p==null || !p.isAbsolute() || !p.normalize().equals(p)) throw invalid("Exact absolute effect path required"); }
    private static String text(Map<String,Object> m,String k) { return Json.text(m.get(k)); }
    private static R8GuardChannel.Ref ref(Map<String,Object> m,String k) { return R8GuardChannel.Ref.read(m.get(k)); }
    private static String sha(byte[] bytes) {
        try { return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes)); }
        catch (NoSuchAlgorithmException impossible) { throw new IllegalStateException(impossible); }
    }
    private static AicException invalid(String reason) { return new AicException("E_SCHEMA",reason); }
    private static long sum(long a,long b) { if (a<0||b<0||b>Long.MAX_VALUE-a) throw new AicException("E_LIMIT","Effect count overflow");return a+b; }
    private static <K,V> Map<K,V> copyMap(Map<K,V> m) {
        Map<K,V> result=new LinkedHashMap<>();m.forEach((key,value)->result.put(Objects.requireNonNull(key),Objects.requireNonNull(value)));
        return Collections.unmodifiableMap(result);
    }
    private static <K> Map<K,Long> amounts(Map<K,Long> m) {
        Map<K,Long> result=copyMap(m);if (result.values().stream().anyMatch(n->n<0)) throw invalid("Negative counter amount");return result;
    }
    private static Map<String,String> decimalMap(Map<String,Long> m) {
        Map<String,String> result=new LinkedHashMap<>();m.forEach((key,value)->result.put(key,Long.toString(value)));return Collections.unmodifiableMap(result);
    }

    private R8EffectBroker() { throw new AssertionError(); }
}
