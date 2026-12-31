package aic;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Adopted R8 resource bounds and a conservative, per-run reservation ledger. */
final class R8Budget {
    private static final Set<String> COUNTERS = Set.of(
            "aggregate_input_bytes", "total_artifact_bytes", "model_logical_attempts",
            "model_physical_requests", "model_input_tokens", "model_output_tokens",
            "stdout_bytes", "stderr_bytes", "io_bytes", "filesystem_write_bytes",
            "network_in_bytes", "network_out_bytes", "network_request_count", "total_file_count");

    static final class Profile {
        private final Map<String,Long> caps;
        private final Map<String,Map<String,Long>> stages;
        private final Map<String,Long> aggregate;
        private final long streamCap;
        private final String streamSeekability;
        private final BigDecimal modelCost;

        private Profile(Map<String,Long> caps, Map<String,Map<String,Long>> stages,
                        Map<String,Long> aggregate, long streamCap, String streamSeekability, BigDecimal modelCost) {
            this.caps = Map.copyOf(caps);
            this.stages = Map.copyOf(stages);
            this.aggregate = Map.copyOf(aggregate);
            this.streamCap = streamCap;
            this.streamSeekability = streamSeekability;
            this.modelCost = modelCost;
        }

        static Profile reference() {
            Map<String,Object> source = R8Product.current().objectAsset("DP20_ReferenceResourceProfile.json");
            Map<String,Object> fields = Json.object(source.get("static_values"));
            return parse(fields, null, new BigDecimal("0.50"));
        }

        static Profile from(Map<String,Object> fields) {
            R8Schema.ofAsset("DP20_AuthorizationResource.draft.schema.json").validate("ResourceProfile", fields);
            Map<String,Object> wire = R8Product.current().objectAsset("DP20_AuthorizationResource.draft.schema.json");
            Map<String,Object> defs = Json.object(wire.get("$defs"));
            List<Object> required = Json.array(Json.object(defs.get("ResourceProfile")).get("required"));
            if (required.size() != 52 || !fields.keySet().equals(Set.copyOf(required)))
                throw new AicException("E_SCHEMA", "ResourceProfile exact 52 fields required");
            Profile reference = reference();
            Map<String,Object> model = Json.object(fields.get("model_cost"));
            BigDecimal cost = model.containsKey("ceiling") ? decimal(model.get("ceiling")) : BigDecimal.ZERO;
            if (model.containsKey("ceiling") && (!"USD".equals(model.get("currency"))
                    || !model.keySet().equals(Set.of("currency", "ceiling", "price_snapshot_ref"))
                    || cost.compareTo(reference.modelCost) > 0))
                throw new AicException("E_LIMIT", "Unapproved model cost ceiling");
            if (!model.containsKey("ceiling") && !notApplicable(model))
                throw new AicException("E_SCHEMA", "Invalid model cost scope");
            Instant.parse(Json.text(fields.get("authorization_expiry")));
            Json.object(fields.get("approval_ref"));
            Json.array(fields.get("filesystem_roots"));
            Json.array(fields.get("allowed_ops"));
            return parse(fields, reference, cost);
        }

        private static final Set<String> NUMERIC = Set.of(
                "per_file_bytes","aggregate_input_bytes","record_count","parse_depth","max_identifiers",
                "max_modules","max_functions","max_blocks","max_nodes","max_constants","max_types",
                "compile_wall_time","compile_cpu_time","compile_peak_memory","artifact_bytes",
                "total_artifact_bytes","native_wall_time","native_cpu_time","native_memory","native_heap",
                "native_threads","native_stack_depth","native_steps","child_count","process_tree_limit",
                "stdout_bytes","stderr_bytes","io_bytes","filesystem_write_bytes","model_logical_attempts",
                "model_physical_requests","model_input_tokens","model_output_tokens","model_wall_time",
                "commit_start_deadline","per_path_file_count","total_file_count","network_in_bytes",
                "network_out_bytes","network_request_count");

        private static Profile parse(Map<String,Object> f, Profile ref, BigDecimal cost) {
            Map<String,Long> caps = new LinkedHashMap<>();
            for (String name : NUMERIC) {
                Long v = limit(f.get(name));
                if (v != null) {
                    if (ref != null && v > ref.cap(name)) throw exceeded(name);
                    caps.put(name, v);
                }
            }
            Map<String,Map<String,Long>> stages = new LinkedHashMap<>();
            for (String group : List.of("per_stage_wall","per_stage_cpu","per_stage_memory")) {
                Map<String,Object> stage = Json.object(f.get(group));
                if (stage.size() != R8Product.Stage.values().length)
                    throw new AicException("E_SCHEMA", "Stage limits require all 14 stages");
                Map<String,Long> values = new LinkedHashMap<>();
                for (R8Product.Stage s : R8Product.Stage.values()) {
                    Long value = limit(stage.get(s.name()));
                    if (value != null) {
                        if (ref != null && value > ref.stageCap(group,s)) throw exceeded(group);
                        values.put(s.name(), value);
                    }
                }
                stages.put(group, Map.copyOf(values));
            }
            Map<String,Object> ag = Json.object(f.get("aggregate_stage_budgets"));
            if (!ag.keySet().equals(Set.of("wall_ms","cpu_ms","memory_bytes","artifact_bytes")))
                throw new AicException("E_SCHEMA", "Invalid aggregate limits");
            Map<String,Long> aggregate = new LinkedHashMap<>();
            for (String k : ag.keySet()) {
                long v = unsigned(ag.get(k));
                if (v == 0 || ref != null && v > ref.aggregate(k)) throw exceeded(k);
                aggregate.put(k,v);
            }
            Map<String,Object> stream = Json.object(f.get("stream_seekability_and_byte_cap"));
            if (!stream.keySet().equals(Set.of("byte_cap","seekability","read_rule","overflow_diagnostic","io_failure_diagnostic"))
                    || !Set.of("SEEKABLE","NON_SEEKABLE","EITHER").contains(stream.get("seekability"))
                    || !"BOUNDED_CAP_PLUS_ONE".equals(stream.get("read_rule"))
                    || !"E_LIMIT".equals(stream.get("overflow_diagnostic"))
                    || !"E_INPUT".equals(stream.get("io_failure_diagnostic")))
                throw new AicException("E_SCHEMA","Invalid stream policy");
            long streamCap = unsigned(stream.get("byte_cap"));
            if (streamCap == 0 || ref != null && streamCap > ref.streamCap)
                throw exceeded("stream byte cap");
            if (caps.containsKey("per_file_bytes") && streamCap > caps.get("per_file_bytes"))
                throw exceeded("stream/file bound");
            return new Profile(caps, stages, aggregate, streamCap, Json.text(stream.get("seekability")), cost);
        }

        long cap(String field) {
            Long value = caps.get(field);
            if (value == null) throw new AicException("E_LIMIT", "Required resource limit unavailable: " + field);
            return value;
        }

        /** Static target layout only: the adopted upper bound remains meaningful when native execution
         * is expressly outside the current grant. Actual execution continues to require cap(). */
        long compilationNativeCap(String field) {
            if(!Set.of("native_memory","native_stack_depth","native_heap","native_threads","native_steps").contains(field))
                throw new AicException("E_SCHEMA","Not a static native resource bound: "+field);
            Long actual=caps.get(field);return actual==null?reference().cap(field):actual;
        }

        long stageCap(String group, R8Product.Stage stage) {
            Long value = stages.getOrDefault(group, Map.of()).get(stage.name());
            if (value == null) throw new AicException("E_LIMIT", "Stage limit unavailable: " + stage);
            return value;
        }

        long aggregate(String field) {
            Long v = aggregate.get(field);
            if (v == null) throw new AicException("E_LIMIT", "Aggregate limit unavailable: " + field);
            return v;
        }

        long streamCap() { return streamCap; }
        String streamSeekability() { return streamSeekability; }
        BigDecimal modelCost() { return modelCost; }
        Map<String,Long> numericLimits() { return caps; }
        Map<String,Long> stageLimits(String group) { return stages.getOrDefault(group,Map.of()); }
        Map<String,Long> aggregateLimits() { return aggregate; }
    }

    static final class CohortBudget {
        private final BigDecimal limit;
        private BigDecimal held = BigDecimal.ZERO, spent = BigDecimal.ZERO;
        CohortBudget(BigDecimal limit) {
            if (limit.signum() < 0 || limit.compareTo(new BigDecimal("30.00")) > 0)
                throw exceeded("cohort cost");
            this.limit = limit;
        }
        synchronized void reserve(BigDecimal value) {
            if (spent.add(held).add(value).compareTo(limit) > 0) throw exceeded("cohort cost");
            held = held.add(value);
        }
        synchronized void settle(BigDecimal reserved, BigDecimal actual) {
            held = held.subtract(reserved);
            spent = spent.add(actual);
        }
    }

    enum Settlement { KNOWN_COMPLETE, PROVEN_UNSENT, UNKNOWN }
    static final class Reservation {
        private final R8Budget owner;
        private final Map<String,Long> remaining;
        private final Map<String,Long> consumed = new LinkedHashMap<>();
        private BigDecimal heldCostBound;
        private Settlement settlement;
        private Reservation(R8Budget owner, Map<String,Long> values, BigDecimal costBound) {
            this.owner = owner;
            this.remaining = new LinkedHashMap<>(values);
            this.heldCostBound = costBound;
        }
    }

    private final Profile profile;
    private final CohortBudget cohort;
    private final Map<String,Long> used = new HashMap<>(), reserved = new HashMap<>();
    private final Set<Reservation> activeReservations = new java.util.HashSet<>();
    private final Map<String,Long> filesByRootUsed = new HashMap<>(), filesByRootReserved = new HashMap<>();
    private final Map<R8Product.Stage,long[]> stageMeasurements = new EnumMap<>(R8Product.Stage.class);
    private long totalMeasuredCpu;
    private long compilerWall, modelWall, nativeWall, compilerCpu, nativeCpu;
    private final long runStart = System.nanoTime();
    private BigDecimal reservedCost = BigDecimal.ZERO, usedCost = BigDecimal.ZERO;
    private boolean uncertain;
    private StageTicket activeStage;

    R8Budget(Profile profile) { this(profile, null); }

    R8Budget(Profile profile, CohortBudget cohort) {
        this.profile = profile;
        this.cohort = cohort;
    }

    Profile profile() { return profile; }
    long remainingRunWallMs() { return Math.max(0,profile.aggregate("wall_ms")-elapsed(runStart)); }

    synchronized Reservation reserve(Map<String,Long> demand, BigDecimal maxCost) {
        if (uncertain || violation) throw new AicException("E_LIMIT","Resource admission suspended");
        if (maxCost == null || maxCost.signum() < 0
                || usedCost.add(reservedCost).add(maxCost).compareTo(profile.modelCost()) > 0)
            throw exceeded("model cost");
        for (Map.Entry<String,Long> entry : demand.entrySet()) {
            String key = entry.getKey();
            long amount = entry.getValue();
            if (!COUNTERS.contains(key) || amount < 0) throw new AicException("E_SCHEMA","Invalid additive reservation");
            if (amount > remaining(key)) throw exceeded(key);
        }
        if (cohort != null) cohort.reserve(maxCost);
        for (Map.Entry<String,Long> entry : demand.entrySet())
            reserved.merge(entry.getKey(), entry.getValue(), Math::addExact);
        reservedCost = reservedCost.add(maxCost);
        Reservation result = new Reservation(this, demand, maxCost);
        activeReservations.add(result);
        return result;
    }

    synchronized long remaining(String field) {
        long cap = profile.cap(field), taken = used.getOrDefault(field,0L);
        return taken >= cap ? 0 : Math.max(0,cap-taken-reserved.getOrDefault(field,0L));
    }
    synchronized BigDecimal remainingModelCost(){return profile.modelCost().subtract(usedCost).subtract(reservedCost).max(BigDecimal.ZERO);}

    synchronized void consume(Reservation r, String field, long amount) {
        requireActive(r);
        if (amount < 0 || !r.remaining.containsKey(field) || amount > r.remaining.get(field))
            throw exceeded(field);
        if (amount == 0) return;
        r.remaining.put(field, r.remaining.get(field)-amount);
        reserved.put(field,reserved.get(field)-amount);
        used.merge(field,amount,Math::addExact);
        r.consumed.merge(field,amount,Math::addExact);
    }

    /** Releases only capacity independently proved unused before any unknown settlement. */
    synchronized void releaseKnownUnused(Reservation r, Map<String,Long> unused, BigDecimal unusedCost) {
        requireActive(r);
        if (unusedCost == null || unusedCost.signum() < 0 || unusedCost.compareTo(r.heldCostBound) > 0)
            throw new AicException("E_SCHEMA","Invalid unused cost release");
        for (Map.Entry<String,Long> entry : unused.entrySet()) {
            Long held = r.remaining.get(entry.getKey());
            if (held == null || entry.getValue() < 0 || entry.getValue() > held)
                throw new AicException("E_SCHEMA","Unused capacity exceeds actual remaining reservation");
        }
        unused.forEach((field,amount) -> {
            r.remaining.put(field,r.remaining.get(field)-amount);
            reserved.put(field,reserved.get(field)-amount);
        });
        r.heldCostBound = r.heldCostBound.subtract(unusedCost);
        reservedCost = reservedCost.subtract(unusedCost);
        if (cohort != null) cohort.settle(unusedCost,BigDecimal.ZERO);
    }

    synchronized void settle(Reservation r, Settlement outcome, BigDecimal actualCost) {
        requireActive(r);
        if (outcome == Settlement.UNKNOWN) {
            uncertain = true;
            r.settlement = outcome;
            return;
        }
        if (actualCost == null || actualCost.signum() < 0
                || outcome == Settlement.PROVEN_UNSENT && (!r.consumed.isEmpty() || actualCost.signum() != 0)) {
            uncertain = true;
            r.settlement = Settlement.UNKNOWN;
            throw new AicException("E_LIMIT","Actual reservation settlement unestablished");
        }
        for (Map.Entry<String,Long> entry : r.remaining.entrySet())
            reserved.put(entry.getKey(),reserved.get(entry.getKey())-entry.getValue());
        reservedCost = reservedCost.subtract(r.heldCostBound);
        usedCost = usedCost.add(actualCost);
        if (cohort != null) cohort.settle(r.heldCostBound, actualCost);
        r.settlement = outcome;
        activeReservations.remove(r);
        if (actualCost.compareTo(r.heldCostBound) > 0) { violation = true; throw exceeded("observed model cost"); }
    }

    /** A completed, independently bounded model operation can release unused non-cost
     * capacity while its actual bill remains unavailable. Keep the whole unresolved
     * charge ceiling against both run and cohort; never record it as a paid charge. */
    synchronized void settleBoundedModelBill(Reservation r,BigDecimal knownCost,BigDecimal unsettledUpper) {
        requireActive(r);
        if(knownCost.signum()<0||unsettledUpper.signum()<=0||knownCost.add(unsettledUpper).compareTo(r.heldCostBound)>0)
            throw new AicException("E_LIMIT","Actual bounded model billing settlement exceeds reservation");
        for(Map.Entry<String,Long> entry:r.remaining.entrySet())
            reserved.put(entry.getKey(),reserved.get(entry.getKey())-entry.getValue());
        BigDecimal released=r.heldCostBound.subtract(unsettledUpper);
        reservedCost=reservedCost.subtract(released);
        usedCost=usedCost.add(knownCost);
        if(cohort!=null)cohort.settle(released,knownCost);
        r.settlement=Settlement.KNOWN_COMPLETE;
        activeReservations.remove(r);
    }

    private void requireActive(Reservation r) {
        if (r == null || r.owner != this || r.settlement != null || !activeReservations.contains(r))
            throw new IllegalStateException("Inactive or foreign reservation");
    }

    static final class FileReservation {
        private final Reservation total;
        private final Set<String> roots;
        private long remaining;
        private FileReservation(Reservation total, Set<String> roots, long count) {
            this.total = total;
            this.roots = Set.copyOf(roots);
            this.remaining = count;
        }
    }

    synchronized FileReservation reserveFileEntries(String stableRootIdentity,long count) {
        return reserveFileEntries(Set.of(stableRootIdentity),count);
    }

    synchronized long remainingFileEntries(Set<String> coveringRootIdentities) {
        if(coveringRootIdentities.isEmpty())throw new AicException("E_SCHEMA","Actual covering root identities required");
        long remaining=remaining("total_file_count");
        for(String root:coveringRootIdentities){
            long cap=profile.cap("per_path_file_count"),used=filesByRootUsed.getOrDefault(root,0L),held=filesByRootReserved.getOrDefault(root,0L);
            remaining=Math.min(remaining,used>=cap?0L:Math.max(0L,cap-used-held));
        }
        return remaining;
    }

    synchronized FileReservation reserveFileEntries(Set<String> coveringRootIdentities,long count) {
        if (coveringRootIdentities.isEmpty() || count < 0)
            throw new AicException("E_SCHEMA","File reservation needs actual covering root identities");
        for (String root : coveringRootIdentities) {
            if (root.isEmpty()) throw new AicException("E_SCHEMA","Empty root identity");
            long cap = profile.cap("per_path_file_count");
            long usedCount = filesByRootUsed.getOrDefault(root,0L);
            long held = filesByRootReserved.getOrDefault(root,0L);
            if (usedCount > cap || held > cap-usedCount || count > cap-usedCount-held)
                throw exceeded("per_path_file_count");
        }
        Reservation total = reserve(Map.of("total_file_count",count),BigDecimal.ZERO);
        for (String root : coveringRootIdentities) filesByRootReserved.merge(root,count,Math::addExact);
        return new FileReservation(total,coveringRootIdentities,count);
    }

    synchronized void consumeFileEntries(FileReservation r,long actualCount) {
        requireActive(r.total);
        if (actualCount < 0) throw new AicException("E_SCHEMA","Negative actual file count");
        long held = Math.min(r.remaining,actualCount);
        r.remaining -= held;
        for (String root:r.roots) {
            filesByRootReserved.put(root,filesByRootReserved.get(root)-held);
            filesByRootUsed.merge(root,actualCount,Math::addExact);
        }
        observeConsumption(r.total,"total_file_count",actualCount);
    }

    synchronized void settleFileEntries(FileReservation r,Settlement outcome) {
        requireActive(r.total);
        settle(r.total,outcome,outcome == Settlement.UNKNOWN ? null : BigDecimal.ZERO);
        if (outcome != Settlement.UNKNOWN) {
            for (String root:r.roots) filesByRootReserved.put(root,filesByRootReserved.get(root)-r.remaining);
            r.remaining=0;
        }
    }

    static final class StageTicket {
        private final R8Budget owner;
        private final R8Product.Stage stage;
        private final long started = System.nanoTime();
        private StageTicket(R8Budget owner,R8Product.Stage stage) {
            this.owner = owner;
            this.stage = stage;
        }
    }

    record Allowance(long wallMs,long cpuMs,long rssBytes) {}

    synchronized Allowance allowance(R8Product.Stage stage) {
        if (uncertain || violation) throw exceeded("stage admission");
        long[] prior=stageMeasurements.getOrDefault(stage,new long[3]);
        boolean nativeStage=stage==R8Product.Stage.EXECUTE;
        boolean modelStage=stage==R8Product.Stage.MODEL_PREPARE || stage==R8Product.Stage.MODEL_INVOKE
                || stage==R8Product.Stage.EXTRACT;
        long wallGroup = nativeStage ? profile.cap("native_wall_time")-nativeWall
                : modelStage ? profile.cap("model_wall_time")-modelWall
                : profile.cap("compile_wall_time")-compilerWall;
        long cpuGroup = nativeStage ? profile.cap("native_cpu_time")-nativeCpu
                : profile.cap("compile_cpu_time")-compilerCpu;
        long wall=Math.min(Math.min(profile.stageCap("per_stage_wall",stage)-prior[0],wallGroup),
                profile.aggregate("wall_ms")-elapsed(runStart));
        long cpu=Math.min(Math.min(profile.stageCap("per_stage_cpu",stage)-prior[1],cpuGroup),
                profile.aggregate("cpu_ms")-totalMeasuredCpu);
        long rss=Math.min(Math.min(profile.stageCap("per_stage_memory",stage),
                profile.cap(nativeStage?"native_memory":"compile_peak_memory")),profile.aggregate("memory_bytes"));
        if(wall<=0||cpu<=0||rss<=0)throw exceeded("remaining stage capacity");
        return new Allowance(wall,cpu,rss);
    }

    synchronized StageTicket startStage(R8Product.Stage stage) {
        if (activeStage != null || uncertain || violation)
            throw new AicException("E_LIMIT","Stage admission unavailable");
        if (elapsed(runStart) >= profile.aggregate("wall_ms")) throw new AicException("E_DEADLINE","Run wall limit");
        allowance(stage);
        activeStage = new StageTicket(this, stage);
        return activeStage;
    }

    synchronized void finishStage(StageTicket ticket, long cpuMs, long peakMemoryBytes, boolean complete) {
        if (ticket == null || ticket.owner != this || ticket != activeStage)
            throw new IllegalStateException("Unknown stage ticket");
        long wall = elapsed(ticket.started);
        activeStage = null;
        boolean valid = cpuMs >= 0 && peakMemoryBytes >= 0;
        if (valid) {
            long[] stage = stageMeasurements.computeIfAbsent(ticket.stage,k -> new long[3]);
            stage[0] = Math.addExact(stage[0],wall);
            stage[1] = Math.addExact(stage[1],cpuMs);
            stage[2] = Math.max(stage[2],peakMemoryBytes);
            totalMeasuredCpu = Math.addExact(totalMeasuredCpu,cpuMs);
            if (ticket.stage == R8Product.Stage.EXECUTE) {
                nativeWall = Math.addExact(nativeWall,wall);
                nativeCpu = Math.addExact(nativeCpu,cpuMs);
                violation |= nativeWall > profile.cap("native_wall_time")
                        || nativeCpu > profile.cap("native_cpu_time")
                        || peakMemoryBytes > profile.cap("native_memory");
            } else {
                compilerCpu = Math.addExact(compilerCpu,cpuMs);
                if (ticket.stage == R8Product.Stage.MODEL_PREPARE
                        || ticket.stage == R8Product.Stage.MODEL_INVOKE
                        || ticket.stage == R8Product.Stage.EXTRACT) {
                    modelWall = Math.addExact(modelWall,wall);
                    violation |= modelWall > profile.cap("model_wall_time");
                } else {
                    compilerWall = Math.addExact(compilerWall,wall);
                    violation |= compilerWall > profile.cap("compile_wall_time");
                }
                violation |= compilerCpu > profile.cap("compile_cpu_time")
                        || peakMemoryBytes > profile.cap("compile_peak_memory");
            }
            violation |= stage[0] > profile.stageCap("per_stage_wall",ticket.stage)
                    || stage[1] > profile.stageCap("per_stage_cpu",ticket.stage)
                    || stage[2] > profile.stageCap("per_stage_memory",ticket.stage)
                    || elapsed(runStart) > profile.aggregate("wall_ms")
                    || totalMeasuredCpu > profile.aggregate("cpu_ms")
                    || peakMemoryBytes > profile.aggregate("memory_bytes");
        } else {
            uncertain = true;
        }
        if (!complete) uncertain = true;
        if (uncertain) throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Required stage measurement incomplete");
        if (violation) throw exceeded("observed stage resources");
    }

    void requireCommitStart() {
        if (deadlineReached()) throw new AicException("E_DEADLINE","Commit start deadline expired");
    }

    boolean deadlineReached() {
        return elapsed(runStart) >= profile.cap("commit_start_deadline");
    }

    synchronized void observeConsumption(Reservation r,String field,long actual) {
        requireActive(r);
        if (actual < 0 || !r.remaining.containsKey(field)) {
            uncertain = true;
            throw new AicException("E_LIMIT","Actual counter identity unavailable");
        }
        long held = r.remaining.get(field);
        if (actual <= held) {
            consume(r,field,actual);
        } else {
            consume(r,field,held);
            used.merge(field,actual-held,Math::addExact);
            r.consumed.merge(field,actual-held,Math::addExact);
            violation = true;
            throw exceeded("observed " + field);
        }
    }

    /** Records an observed physical-slice overrun without consuming another dispatch's held slots. */
    synchronized void observeBeyondAllocated(Reservation r,String field,long actual) {
        requireActive(r);
        if (actual <= 0 || !r.remaining.containsKey(field)) throw new AicException("E_SCHEMA","Invalid observed unreserved consumption");
        used.merge(field,actual,Math::addExact);
        r.consumed.merge(field,actual,Math::addExact);
        violation=true;
        throw exceeded("observed " + field);
    }

    private boolean violation;
    synchronized boolean evidenceComplete() { return !uncertain && activeStage == null && activeReservations.isEmpty(); }
    synchronized boolean limitViolated() { return violation; }

    synchronized Map<String,Object> snapshot() {
        Map<String,Object> out = new LinkedHashMap<>();
        out.put("used",Map.copyOf(used));
        out.put("reserved",Map.copyOf(reserved));
        out.put("active_reservations",activeReservations.size());
        out.put("files_by_root_used",Map.copyOf(filesByRootUsed));
        out.put("files_by_root_reserved",Map.copyOf(filesByRootReserved));
        out.put("cost_used_usd",usedCost.toPlainString());
        out.put("cost_reserved_usd",reservedCost.toPlainString());
        out.put("actual_known_violation",violation);
        out.put("uncertain",uncertain);
        out.put("wall_ms",elapsed(runStart));
        return Map.copyOf(out);
    }

    void checkLimit(String field,long actual) {
        if (actual < 0 || actual > profile.cap(field)) throw exceeded(field);
    }

    private static long elapsed(long start) { return (System.nanoTime()-start)/1_000_000L; }

    private static Long limit(Object x) {
        if (x instanceof String) return unsigned(x);
        Map<String,Object> obj = Json.object(x);
        if (notApplicable(obj)) return null;
        throw new AicException("E_SCHEMA","Invalid resource limit");
    }

    private static boolean notApplicable(Map<String,Object> x) {
        return x.keySet().equals(Set.of("state","reason","scope")) && "NOT_APPLICABLE".equals(x.get("state"))
                && x.get("reason") instanceof String reason && !reason.isEmpty()
                && x.get("scope") instanceof String scope && !scope.isEmpty();
    }

    static long unsigned(Object x) {
        String s = Json.text(x);
        if (!s.matches("0|[1-9][0-9]*")) throw new AicException("E_SCHEMA","Invalid unsigned limit");
        try { return Long.parseLong(s); }
        catch (NumberFormatException e) { throw exceeded("unsigned limit"); }
    }

    static BigDecimal decimal(Object x) {
        String s = Json.text(x);
        if (!s.matches("(0|[1-9][0-9]*)([.][0-9]{1,6})?"))
            throw new AicException("E_SCHEMA","Invalid cost");
        return new BigDecimal(s);
    }

    private static AicException exceeded(String field) {
        return new AicException("E_LIMIT","Resource ceiling exceeded or unavailable: "+field);
    }
}
