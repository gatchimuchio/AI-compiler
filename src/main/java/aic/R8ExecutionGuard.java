package aic;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/** Trusted execution boundary. The provider must arm containment before payload start. */
final class R8ExecutionGuard {
    enum Domain { COMPILER, NATIVE }
    enum Status { COMPLETE, BLOCKED, LIMIT_EXCEEDED, TIMEOUT, UNKNOWN, FAILED }

    record Spec(String runId, String operationId, Domain domain, List<String> argv,
                Path workingDirectory, Path stdin, Path stdout, Path stderr,
                Map<String,String> environment, Path approvedRoot, long wallMs,
                long cpuMs, long rssBytes, int processLimit, long outputLimit,
                Set<String> allowedEffects, Map<String,Object> control) {
        Spec {
            Objects.requireNonNull(runId);
            Objects.requireNonNull(operationId);
            Objects.requireNonNull(domain);
            argv = List.copyOf(argv);
            environment = Map.copyOf(environment);
            allowedEffects = Set.copyOf(allowedEffects);
            control = Map.copyOf(control);
            if (runId.isEmpty() || operationId.isEmpty() || argv.isEmpty()
                    || !Path.of(argv.get(0)).isAbsolute() || wallMs <= 0 || cpuMs <= 0
                    || wallMs > Long.MAX_VALUE/1_000_000L || cpuMs > Long.MAX_VALUE/1_000_000L
                    || rssBytes <= 0 || processLimit <= 0 || outputLimit <= 0)
                throw new IllegalArgumentException("Invalid guard specification");
            for (Path p : List.of(workingDirectory, stdout, stderr, approvedRoot)) {
                if (!p.isAbsolute() || !p.equals(p.normalize()))
                    throw new IllegalArgumentException("Guard paths must be absolute and normalized");
            }
            if (!workingDirectory.startsWith(approvedRoot) || !stdout.startsWith(approvedRoot)
                    || !stderr.startsWith(approvedRoot) || stdout.equals(stderr)
                    || stdin != null && (!stdin.isAbsolute() || !stdin.equals(stdin.normalize())))
                throw new IllegalArgumentException("Invalid guarded paths");
        }
    }

    record Preflight(boolean ready, String reason, Map<String,Object> evidence) {
        Preflight { Objects.requireNonNull(reason); evidence = Map.copyOf(evidence); }
    }

    record Sample(long monotonicNs, long cpuMs, long rssBytes, int processCount,
                  List<Long> processIds, boolean complete, Map<String,Object> evidence) {
        Sample { processIds = List.copyOf(processIds); evidence = Map.copyOf(evidence); }
    }

    record Stop(boolean quiescent, boolean complete, Map<String,Object> evidence) {
        Stop { evidence = Map.copyOf(evidence); }
    }

    record WholeRun(String runId, long cpuMs, long peakRssBytes, boolean complete,
                    boolean quiescent, boolean violation, Map<String,Object> evidence) {
        WholeRun { evidence = Map.copyOf(evidence); }
    }

    static final class GuardFailure extends Exception {
        private final String code;
        private final boolean startedUnknown;
        GuardFailure(String code, String message, boolean startedUnknown) {
            super(message);
            this.code = Objects.requireNonNull(code);
            this.startedUnknown = startedUnknown;
        }
        String code() { return code; }
        boolean startedUnknown() { return startedUnknown; }
    }

    interface Provider {
        Preflight preflight(Spec spec);
        default Pending arm(Spec spec) throws GuardFailure {
            throw new GuardFailure("E_ENFORCEMENT_UNAVAILABLE","Actual pre-resume guard arming unavailable",false);
        }
        Session start(Spec spec) throws GuardFailure;
        default Stop protectUnknownStart(Spec spec) throws GuardFailure {
            return new Stop(false,false,Map.of("reason","Exact started identity not available to provider"));
        }
        default WholeRun finalizeRun(String runId, long cpuMs, long rssBytes) throws GuardFailure {
            return new WholeRun(runId, 0, 0, false, false, false,
                    Map.of("reason", "Independent whole-run measurement not supplied"));
        }
    }

    interface Pending extends AutoCloseable {
        Map<String,Object> evidence();
        default WorkerPipe workerPipe() { return null; }
        Session release() throws GuardFailure;
        Stop stop() throws GuardFailure;
        @Override void close();
    }

    interface Session extends AutoCloseable {
        default WorkerPipe workerPipe() { return null; }
        Sample sample() throws GuardFailure;
        boolean exited() throws GuardFailure;
        int exitCode() throws GuardFailure;
        default Map<String,Object> terminalExitEvidence(){return Map.of("kind","UNKNOWN","reason","Native OS termination category unavailable");}
        Stop stop() throws GuardFailure;
        @Override void close();
    }

    record WorkerPipe(R8GuardChannel.Transport transport,long pid,String processGeneration,
                      Map<String,Object> evidence) {
        WorkerPipe {
            Objects.requireNonNull(transport);
            if (pid<=0||processGeneration==null||processGeneration.isBlank()||evidence==null||evidence.isEmpty())
                throw new IllegalArgumentException("Actual worker pipe peer identity required");
            evidence=Map.copyOf(evidence);
        }
    }

    static final class Outcome {
        private final Spec spec;
        private final Status status;
        private final boolean started;
        private final Integer exitCode;
        private final List<Sample> samples;
        private final Stop stop;
        private final Map<String,Object> evidence;

        private Outcome(Spec spec, Status status, boolean started, Integer exitCode,
                        List<Sample> samples, Stop stop, Map<String,Object> evidence) {
            this.spec = spec;
            this.status = status;
            this.started = started;
            this.exitCode = exitCode;
            this.samples = List.copyOf(samples);
            this.stop = stop;
            this.evidence = Map.copyOf(evidence);
        }
        Status status() { return status; }
        boolean started() { return started; }
        String operationId() { return spec.operationId(); }
        Domain domain() { return spec.domain(); }
        String runId() { return spec.runId(); }
        Integer exitCode() { return exitCode; }
        List<Sample> samples() { return samples; }
        Stop stop() { return stop; }
        Map<String,Object> evidence() { return evidence; }
    }

    static final class PublicationProof {
        private final String runId;
        private final Status status;
        private final String reason;
        private final Map<String,Object> evidence;
        private final WholeRun wholeRun;
        private PublicationProof(String runId, Status status, String reason, Map<String,Object> evidence) {
            this(runId,status,reason,evidence,null);
        }
        private PublicationProof(String runId, Status status, String reason, Map<String,Object> evidence,WholeRun wholeRun) {
            this.runId = runId;
            this.status = status;
            this.reason = reason;
            this.evidence = Map.copyOf(evidence);
            this.wholeRun=wholeRun;
        }
        String runId() { return runId; }
        Status status() { return status; }
        Map<String,Object> evidence() { return evidence; }
        WholeRun wholeRun(){return wholeRun;}
        void requireEligible() {
            if (status != Status.COMPLETE)
                throw new AicException(status == Status.LIMIT_EXCEEDED ? "E_LIMIT" : "E_ENFORCEMENT_UNAVAILABLE", reason);
        }
    }

    private static final long PERIOD_NS = 250_000_000L;
    private static final long MAX_GAP_NS = 500_000_000L;
    private static final long MAX_SWEEP_NS = 200_000_000L;
    private static final long MAX_STOP_NS = 5_000_000_000L;
    private static final long MAX_STOP_SIGNAL_NS = 100_000_000L;

    private R8ExecutionGuard() {}

    /** OS per-file guard bound for pre-reserved native artifact slots, independently of stream ceilings. */
    static long fileExtentLimit(Spec spec){
        if(!(spec.control().get("actualNativeEffectLease") instanceof R8EffectBroker.Lease lease))return spec.outputLimit();
        if(!(spec.control().get("actualNativeOutputSlots") instanceof List<?> slots)||!(spec.control().get("grant") instanceof R8Policy.Grant grant))throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual native file-slot authority unavailable");
        long maximum=spec.outputLimit();for(Object value:slots){if(!(value instanceof R8NativeProcessBrokerProvider.Output output))throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual native output slot shape differs");maximum=Math.max(maximum,output.extent());}
        if(maximum>Math.max(grant.profile().cap("artifact_bytes"),spec.outputLimit())||maximum>Math.max(lease.reservation.counters().getOrDefault("total_artifact_bytes",0L),spec.outputLimit()))throw new AicException("E_LIMIT","Actual native file extent exceeds reservation");
        return maximum;
    }

    interface MonitorControl {
        void started(Sample firstSample);
        default void released(Session session) {}
        default void armedForRelease(Pending actual) throws GuardFailure {}
        default boolean nativeStartupRequired(){return false;}
        default R8GuardChannel.Ref beforeNativeRelease(Pending actual)throws GuardFailure{throw new GuardFailure("E_ENFORCEMENT_UNAVAILABLE","Actual pre-payload startup producer unavailable",false);}
        void observed(Sample sample);
        boolean stopRequested();
    }

    static Outcome execute(Provider provider, Spec spec) {
        return execute(provider, spec, null);
    }

    static Outcome execute(Provider provider, Spec spec, MonitorControl control) {
        return execute(provider,spec,control,null);
    }

    static Outcome execute(Provider provider, Spec spec, MonitorControl control, Pending pending) {
        return execute(provider,spec,control,pending,Long.MAX_VALUE,false);
    }

    /** Native tool/consumer payloads are released only from actual armed controls before their start deadline. */
    static Outcome executeNative(Provider provider,Spec spec,MonitorControl control,long startDeadline){
        return execute(provider,spec,control,null,startDeadline,true);
    }

    private static Outcome execute(Provider provider, Spec spec, MonitorControl control, Pending pending,
                                   long startDeadline,boolean requireArmed){
        Map<String,Object> evidence = new LinkedHashMap<>();
        List<Sample> samples = new ArrayList<>();
        Preflight preflight;
        try {
            preflight = pending==null ? provider.preflight(spec)
                    : new Preflight(true,"Actual previously armed controls",pending.evidence());
        } catch (RuntimeException | LinkageError e) {
            return new Outcome(spec, Status.BLOCKED, false, null, samples, null,
                    Map.of("reason", "Actual host preflight unavailable", "exception", e.getClass().getName()));
        }
        evidence.put("preflight", preflight.evidence());
        if (!preflight.ready()) {
            evidence.put("reason", preflight.reason());
            return new Outcome(spec, Status.BLOCKED, false, null, samples, null, evidence);
        }

        Session session;
        long began = System.nanoTime();
        try {
            if(requireArmed){
                if(startDeadline-began<=0||control.stopRequested()){
                    evidence.put("reason","Native action deadline or admission closed before actual guard arm");
                    return new Outcome(spec,Status.BLOCKED,false,null,samples,null,evidence);
                }
                evidence.put("native_arm_attempted",true);pending=provider.arm(spec);evidence.put("armed",pending.evidence());
                if(startDeadline-System.nanoTime()<=0||control.stopRequested()){
                    Stop actual=pending.stop();pending.close();evidence.put("reason","Native payload release prevented after guard arm");
                    return new Outcome(spec,actual.complete()&&actual.quiescent()?Status.BLOCKED:Status.UNKNOWN,false,null,samples,actual,evidence);
                }
                try{control.armedForRelease(pending);}catch(GuardFailure|RuntimeException failure){
                    Stop actual=pending.stop();pending.close();evidence.put("reason","Actual armed operation evidence unavailable before payload release");
                    return new Outcome(spec,actual.complete()&&actual.quiescent()?Status.BLOCKED:Status.UNKNOWN,false,null,samples,actual,evidence);
                }
                if(control.nativeStartupRequired()){
                    evidence.put("native_startup_attempted",true);
                    try{
                        R8GuardChannel.Ref startup=Objects.requireNonNull(control.beforeNativeRelease(pending));evidence.put("actual_native_startup_endpoint_ref",startup.wire());
                        if(startDeadline-System.nanoTime()<=0||control.stopRequested())throw new GuardFailure("E_DEADLINE","Native payload release prevented after actual startup preparation",true);
                        evidence.put("actual_native_startup_completed_before_release",true);
                    }catch(GuardFailure|RuntimeException|LinkageError failure){
                        evidence.put("reason","Actual native startup or release admission unresolved");
                        if(failure instanceof GuardFailure guard)evidence.put("code",guard.code());
                        evidence.put("exception",failure.getClass().getName());
                        Stop actual=stopPendingStartup(pending,provider,spec,evidence);
                        return new Outcome(spec,Status.UNKNOWN,false,null,samples,actual,evidence);
                    }
                }
            }
            session = pending==null ? provider.start(spec) : pending.release();
        } catch (GuardFailure e) {
            evidence.put("code", e.code());
            evidence.put("reason", e.getMessage());
            if(Boolean.TRUE.equals(evidence.get("native_startup_attempted"))){
                Stop actual=stopPendingStartup(pending,provider,spec,evidence);
                return new Outcome(spec,Status.UNKNOWN,e.startedUnknown(),null,samples,actual,evidence);
            }
            if(pending!=null)try{pending.close();}catch(RuntimeException ignored){}
            Stop protective = e.startedUnknown() ? protectiveStop(provider,spec,evidence) : null;
            return new Outcome(spec, e.startedUnknown() ? Status.UNKNOWN : Status.BLOCKED,
                    e.startedUnknown(), null, samples, protective, evidence);
        } catch (RuntimeException | LinkageError e) {
            evidence.put("reason", "Start outcome not established");
            if(Boolean.TRUE.equals(evidence.get("native_startup_attempted")))return new Outcome(spec,Status.UNKNOWN,true,null,samples,stopPendingStartup(pending,provider,spec,evidence),evidence);
            if(pending!=null)try{pending.close();}catch(RuntimeException ignored){}
            return new Outcome(spec, Status.UNKNOWN, true, null, samples, protectiveStop(provider,spec,evidence), evidence);
        }

        Status status = Status.COMPLETE;
        Integer exitCode = null;
        Stop stop = null;
        boolean violation = false;
        boolean interrupted = false;
        long previousCpu = -1;
        long previousTime = Long.MIN_VALUE;
        long next = began;
        try {
            if (control!=null) control.released(session);
            while (true) {
                long sweepStart = System.nanoTime();
                Sample sample = session.sample();
                long observed = System.nanoTime();
                samples.add(sample);
                long wallUpper = actualLong(sample.evidence(),"wallNsUpper");
                long measuredCpu = actualLong(sample.evidence(),"measuredCpuNs");
                boolean valid = sample.complete() && sample.cpuMs() >= 0 && sample.rssBytes() >= 0
                        && wallUpper >= 0 && measuredCpu >= 0
                        && sample.processCount() >= 0 && sample.cpuMs() >= previousCpu
                        && sample.processIds().size() == sample.processCount()
                        && new HashSet<>(sample.processIds()).size() == sample.processCount()
                        && observed - sweepStart <= MAX_SWEEP_NS
                        && (previousTime == Long.MIN_VALUE || sample.monotonicNs() > previousTime
                        && sample.monotonicNs() - previousTime <= MAX_GAP_NS);
                if (sample.cpuMs() > spec.cpuMs() || sample.rssBytes() > spec.rssBytes()
                        || sample.processCount() > spec.processLimit()
                        || wallUpper > spec.wallMs()*1_000_000L
                        || measuredCpu > spec.cpuMs()*1_000_000L
                        || (observed - began) / 1_000_000L > spec.wallMs()
                        || Boolean.TRUE.equals(sample.evidence().get("resource_violation"))) violation = true;
                if (!valid) { status = Status.UNKNOWN; break; }
                if (violation) { status = Status.LIMIT_EXCEEDED; break; }
                if (control != null) {
                    control.observed(sample);
                    if (samples.size() == 1) control.started(sample);
                    if (control.stopRequested()) {
                        status = Status.FAILED;
                        evidence.put("reason", "Protective stop requested by trusted supervisor");
                        break;
                    }
                }
                previousCpu = sample.cpuMs();
                previousTime = sample.monotonicNs();
                if (session.exited()) {
                    exitCode = session.exitCode();
                    evidence.put("terminal_exit",session.terminalExitEvidence());
                    break;
                }
                next += PERIOD_NS;
                long remaining = next - System.nanoTime();
                if (remaining > 0) Thread.sleep(remaining / 1_000_000L, (int)(remaining % 1_000_000L));
            }
        } catch (InterruptedException e) {
            interrupted = true;
            status = Status.UNKNOWN;
            evidence.put("reason", "Monitoring interrupted after start");
        } catch (GuardFailure | RuntimeException e) {
            status = Status.UNKNOWN;
            evidence.put("reason", "Required post-start monitoring evidence unavailable");
        } finally {
            interrupted |= Thread.interrupted();
            long stopStart = System.nanoTime();
            try {
                stop = session.stop();
                violation |= Boolean.TRUE.equals(stop.evidence().get("resource_violation"));
                long finalCpu = actualLong(stop.evidence(),"finalMeasuredCpuNs");
                long finalWall = actualLong(stop.evidence(),"wallNsUpper");
                long latency = actualLong(stop.evidence(),"stopSignalLatencyNs");
                violation |= finalCpu > spec.cpuMs()*1_000_000L || finalWall > spec.wallMs()*1_000_000L;
                if (!stop.complete() || !stop.quiescent() || finalCpu < 0 || finalWall < 0
                        || latency < 0 || latency > MAX_STOP_SIGNAL_NS || System.nanoTime() - stopStart > MAX_STOP_NS)
                    status = Status.UNKNOWN;
                else if (violation && status != Status.UNKNOWN) status = Status.LIMIT_EXCEEDED;
            } catch (GuardFailure | RuntimeException e) {
                status = Status.UNKNOWN;
                evidence.put("stop_failure", e.getClass().getName());
            } finally {
                try { session.close(); }
                catch (RuntimeException e) {
                    evidence.put("close_failure", e.getClass().getName());
                    status = Status.UNKNOWN;
                }
                if (interrupted) Thread.currentThread().interrupt();
            }
        }
        evidence.put("observed_resource_violation", violation);
        evidence.put("status", status.name());
        return new Outcome(spec, status, true, exitCode, samples, stop, evidence);
    }

    private static Stop stopPendingStartup(Pending pending,Provider provider,Spec spec,Map<String,Object> evidence){
        Stop actual=null;
        if(pending!=null){
            try{actual=pending.stop();}catch(GuardFailure|RuntimeException|LinkageError stopFailure){evidence.put("pending_stop_exception",stopFailure.getClass().getName());}
            try{pending.close();}catch(RuntimeException|LinkageError closeFailure){evidence.put("pending_close_exception",closeFailure.getClass().getName());}
        }
        if(actual!=null){evidence.put("actual_pending_startup_stop",actual.evidence());if(actual.complete()&&actual.quiescent())return actual;}
        Stop protective=protectiveStop(provider,spec,evidence);return protective!=null?protective:actual;
    }
    private static Stop protectiveStop(Provider provider, Spec spec, Map<String,Object> evidence) {
        boolean interrupted = Thread.interrupted();
        try {
            Stop result = provider.protectUnknownStart(spec);
            evidence.put("protective_stop",result.evidence());
            return result;
        } catch (GuardFailure | RuntimeException e) {
            evidence.put("protective_stop","UNKNOWN");
            return null;
        } finally {
            if (interrupted) Thread.currentThread().interrupt();
        }
    }

    private static long actualLong(Map<String,Object> evidence,String key) {
        Object value=evidence.get(key);
        if (value instanceof Long n) return n;
        if (value instanceof Integer n) return n.longValue();
        if (value instanceof String s && s.matches("0|[1-9][0-9]*")) {
            try { return Long.parseLong(s); } catch(NumberFormatException e) { return -1; }
        }
        return -1;
    }

    static PublicationProof publicationProof(Provider provider, String runId, Set<String> requiredOperationIds,
                                              List<Outcome> outcomes, long maxCpuMs, long maxRssBytes) {
        Set<String> observed = new HashSet<>();
        Map<String,Object> evidence = new LinkedHashMap<>();
        boolean started = false, unknown = false, violation = false, blocked = false;
        for (Outcome outcome : outcomes) {
            started |= outcome.started();
            unknown |= !runId.equals(outcome.runId()) || !observed.add(outcome.operationId())
                    || outcome.status() == Status.UNKNOWN || outcome.started()
                    && (outcome.samples().isEmpty() || outcome.stop() == null
                    || !outcome.stop().complete() || !outcome.stop().quiescent());
            violation |= outcome.status() == Status.LIMIT_EXCEEDED
                    || Boolean.TRUE.equals(outcome.evidence().get("observed_resource_violation"));
            blocked |= !outcome.started() || outcome.status() == Status.BLOCKED
                    || outcome.status() == Status.FAILED || outcome.status() == Status.TIMEOUT;
            evidence.put(outcome.operationId(), outcome.evidence());
        }
        if (!started)
            return new PublicationProof(runId, Status.BLOCKED, "Required work did not start", evidence);
        if (requiredOperationIds.isEmpty() || !observed.equals(requiredOperationIds)) unknown = true;
        try {
            WholeRun whole = provider.finalizeRun(runId, maxCpuMs, maxRssBytes);
            evidence.put("whole_run", whole.evidence());
            unknown |= !runId.equals(whole.runId()) || !whole.complete() || !whole.quiescent()
                    || whole.cpuMs() < 0 || whole.peakRssBytes() < 0;
            violation |= whole.violation() || whole.cpuMs() > maxCpuMs || whole.peakRssBytes() > maxRssBytes;
            evidence.put("known_resource_violation", violation);
            Status status = unknown ? Status.UNKNOWN : violation ? Status.LIMIT_EXCEEDED
                    : blocked ? Status.BLOCKED : Status.COMPLETE;
            return new PublicationProof(runId, status, status == Status.COMPLETE ? "Eligible" : "Resource publication gate denied", evidence,whole);
        } catch (GuardFailure | RuntimeException e) {
            evidence.put("known_resource_violation", violation);
            return new PublicationProof(runId, Status.UNKNOWN, "Required whole-run final observation unavailable", evidence);
        }
    }
}
