package aic;

import static aic.Archive.known;
import static aic.Archive.notApplicable;
import static aic.Archive.notCreated;
import static aic.Archive.unknown;
import static aic.Json.obj;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Supplier;

final class RunState {
    private static final String ARTIFACT_PENDING = "artifact was not produced";
    private static final String CHECK = "REQUEST_CHECK";
    private static final String COMMIT = "RESULT_COMMIT";
    final Map<String, Object> request;
    final Wire.Execution execution;
    final Archive archive;
    final long startedNanos;
    final Map<String, Map<String, Object>> stages = new LinkedHashMap<>();
    final List<Map<String, Object>> attempts = new ArrayList<>();
    final Map<String, Long> stageStart = new LinkedHashMap<>();
    final Map<String, Long> stageBytes = new LinkedHashMap<>();
    Map<String, Object> requestRef = absent();
    Map<String, Object> symbolRef = absent();
    Map<String, Object> buildRef = absent();
    Map<String, Object> consumerRef = absent();
    Map<String, Object> generationRef = absent();
    Map<String, Object> modelCandidateRef = absent();
    Map<String, Object> extractedRef = absent();
    Map<String, Object> originalEditBase = absent();
    Map<String, Object> repairCandidate = absent();
    Map<String, Object> symbolOracle = oracle("symbol_semantics", "no native observation");
    Map<String, Object> requestOracle = oracle("request_semantics", "no native observation");
    List<Map<String, Object>> relations = List.of();
    boolean modelStarted;
    private Map<String, Object> originalRequestRef = absent();
    private long sequence;
    private Failure externalOutcomeUnknown;
    private AttemptSelection previousSelection;

    RunState(Map<String, Object> request, Wire.Execution execution, Archive archive, long startedNanos) {
        this.request = request;
        this.execution = execution;
        this.archive = archive;
        this.startedNanos = startedNanos;
        for (String stage : Wire.STAGES) stages.put(stage, notRun(stage));
    }

    record Step<T>(T value, List<Map<String, Object>> refs) {}

    private record AttemptSelection(Map<String, Object> symbol, Map<String, Object> build,
            Map<String, Object> consumer, Map<String, Object> symbolOracle, Map<String, Object> requestOracle,
            List<Map<String, Object>> relations) {}

    static void authorizeStorage(Wire.Execution execution) {
        execution.stage(CHECK);
        execution.stage(COMMIT);
        RequestPlan.confirmHost(execution);
    }

    static <T> Step<T> step(T value) {
        return new Step<>(value, List.of());
    }

    static <T> Step<T> step(T value, Map<String, Object> ref) {
        return new Step<>(value, List.of(ref));
    }

    static final class Failure extends RuntimeException {
        final String stage;
        final String status;
        final String code;
        final String diagnosticClass;
        final Map<String, Object> diagnostic;
        private final List<Map<String, Object>> evidence = new ArrayList<>();

        Failure(String stage, String status, String code, String diagnosticClass, String message) {
            super(message);
            this.stage = stage;
            this.status = status;
            this.code = code;
            this.diagnosticClass = diagnosticClass;
            diagnostic = obj("stage", stage, "phase", notApplicable("no validation phase"),
                    "code", code, "native_code", notApplicable("outer diagnostic"), "class", diagnosticClass,
                    "message", message, "source_ref", absent(), "span", notApplicable("no source location"),
                    "subject_ids", List.of(), "expected", notApplicable("no separate expected value"),
                    "observed", notApplicable("no separate observed value"),
                    "repair_scope", notApplicable("no repair scope"), "retry_class", notApplicable("no retry classified"));
        }

        Failure evidence(Map<String, Object> ref) {
            evidence.add(ref);
            return this;
        }

        String overall() {
            return switch (status) {
                case "UNKNOWN" -> "INTERRUPTED_UNKNOWN";
                case "FAIL" -> "FAILED";
                case "REJECTED", "UNSUPPORTED" -> "REJECTED";
                case "BLOCKED" -> "BLOCKED";
                case "LIMIT" -> stage.equals("REQUEST_CHECK") ? "REJECTED" : "INCONCLUSIVE";
                default -> "INCONCLUSIVE";
            };
        }
    }

    static Failure from(String stage, AicException failure) {
        return from(stage, failure, !CHECK.equals(stage));
    }

    private static Failure from(String stage, AicException failure, boolean inProgress) {
        String code = failure.code;
        String status;
        String kind;
        switch (code) {
            case "E_JSON", "E_REQUEST_SCHEMA", "E_RESPONSE_FORMAT" -> {
                if (code.equals("E_JSON")) code = "E_REQUEST_SCHEMA";
                status = "REJECTED";
                kind = "INVALID";
            }
            case "E_PROFILE_MISMATCH", "E_REQUEST_CONFLICT" -> {
                status = "REJECTED";
                kind = "CONFLICT";
            }
            case "E_ARTIFACT_CONFLICT" -> {
                status = inProgress ? "FAIL" : "REJECTED";
                kind = "CONFLICT";
            }
            case "E_PRESERVATION_MISMATCH" -> {
                status = "FAIL";
                kind = "CONFLICT";
            }
            case "E_ACTION_NOT_ALLOWED" -> {
                status = "REJECTED";
                kind = "UNSUPPORTED";
            }
            case "E_PROFILE_UNKNOWN", "E_TARGET", "E_VERSION", "E_MODEL_CONFIG", "E_CAPABILITY_UNSUPPORTED" -> {
                status = "UNSUPPORTED";
                kind = "UNSUPPORTED";
            }
            case "E_ENFORCEMENT_UNAVAILABLE", "E_MODEL_UNAVAILABLE", "E_TOOL_MISSING", "E_ARTIFACT_MISSING" -> {
                status = "BLOCKED";
                kind = "ENVIRONMENT";
            }
            case "E_REQUIRED_UNRESOLVED" -> {
                status = "BLOCKED";
                kind = "INCONCLUSIVE";
            }
            case "E_DEADLINE", "E_TIMEOUT" -> {
                status = "TIMEOUT";
                kind = "LIMIT";
            }
            case "E_LIMIT", "E_RESOURCE_LIMIT" -> {
                status = "LIMIT";
                kind = "LIMIT";
            }
            case "E_ARTIFACT_MISMATCH", "E_ARTIFACT_HASH", "E_OUTPUT", "E_RESULT_COMMIT" -> {
                status = "FAIL";
                kind = "OUTPUT";
            }
            case "E_EXTERNAL_OUTCOME_UNKNOWN" -> {
                status = "UNKNOWN";
                kind = "INCONCLUSIVE";
            }
            default -> {
                status = stage.equals("PARSE_VALIDATE") || stage.equals("REQUEST_CHECK") ? "REJECTED" : "FAIL";
                kind = status.equals("REJECTED") ? "INVALID" : "EXECUTION";
            }
        }
        return new Failure(stage, status, code, kind, failure.getMessage());
    }

    <T> T stage(String name, List<Map<String, Object>> refs, Supplier<Step<T>> work) {
        execution.stage(name);
        long start = System.nanoTime();
        stageStart.put(name, start);
        remaining(name);
        long first = ++sequence;
        String startedAt = Instant.now().toString();
        try {
            event(name, first, obj("kind", "START", "at", startedAt));
        } catch (AicException e) {
            throw from(name, e, true);
        }
        Step<T> step = null;
        Failure failure = null;
        try {
            step = work.get();
            remaining(name);
        } catch (Failure e) {
            failure = e;
        } catch (AicException e) {
            failure = from(name, e, true);
        }
        noteExternalOutcome(failure);
        String status = failure == null ? "PASS" : failure.status;
        long last = ++sequence;
        String endedAt = Instant.now().toString();
        Object endEvent = known(Wire.u64(last));
        List<Map<String, Object>> diagnostics = new ArrayList<>();
        if (failure != null) diagnostics.add(failure.diagnostic);
        try {
            event(name, last, obj("kind", "END", "at", endedAt, "status", status));
        } catch (AicException e) {
            var recording = from(name, e, true);
            diagnostics.add(recording.diagnostic);
            endEvent = unknown("stage end event could not be persisted");
            if (failure == null) failure = recording;
        }
        var outputs = new ArrayList<Map<String, Object>>();
        if (step != null) outputs.addAll(step.refs());
        if (failure != null) outputs.addAll(failure.evidence);
        if (failure != null && CHECK.equals(name) && Wire.present(originalRequestRef)
                && !outputs.contains(originalRequestRef)) {
            outputs.add(originalRequestRef);
        }
        stages.put(name, obj("run_id", archive.runId(), "attempt_id", stageAttempt(name), "stage", name,
                "input_refs", refs, "output_refs", outputs,
                "event_seq_start", known(Wire.u64(first)), "event_seq_end", endEvent,
                "started_at", known(startedAt), "ended_at", known(endedAt),
                "status", failure == null ? "PASS" : failure.status, "diagnostics", diagnostics));
        if (failure != null) throw failure;
        return step.value();
    }

    void noteExternalOutcome(Failure failure) {
        if (failure != null && failure.status.equals("UNKNOWN") && externalOutcomeUnknown == null) {
            externalOutcomeUnknown = failure;
        }
    }

    Map<String, Object> keepOriginalRequest(byte[] bytes, String mediaType) {
        originalRequestRef = put(CHECK, "original-request.txt", mediaType, bytes);
        return originalRequestRef;
    }

    private void event(String stage, long id, Map<String, Object> event) {
        archive.appendEvent(id, Json.bytes(obj("run_id", archive.runId(), "attempt_id", stageAttempt(stage),
                "stage", stage, "event_seq", Wire.u64(id), "event", event)));
    }

    private Map<String, Object> stageAttempt(String stage) {
        return modelStarted && !List.of("REQUEST_CHECK", "RESULT_COMMIT").contains(stage)
                ? known(attemptId()) : notApplicable("run stage");
    }

    String attemptId() {
        return archive.runId() + "-" + Integer.toHexString(attempts.size());
    }

    private Map<String, Object> notRun(String name) {
        var absent = notApplicable("stage did not start");
        return obj("run_id", archive.runId(), "attempt_id", absent, "stage", name, "input_refs", List.of(),
                "output_refs", List.of(), "event_seq_start", absent, "event_seq_end", absent,
                "started_at", absent, "ended_at", absent, "status", "NOT_RUN", "diagnostics", List.of());
    }

    long remaining(String stage) {
        long available = remainingAllowance(stage);
        if (available <= 0) {
            throw new Failure(stage, "TIMEOUT", "E_DEADLINE", "LIMIT", "stage deadline expired");
        }
        return available;
    }

    private long remainingAllowance(String stage) {
        long now = System.nanoTime();
        long local = Wire.limit(execution.stage(stage).get("wall_ms"))
                - (now - stageStart.getOrDefault(stage, now)) / 1_000_000;
        return Math.min(remainingRunAllowance(now), local);
    }

    private long remainingRunAllowance(long now) {
        return execution.wallMs() - (now - startedNanos) / 1_000_000;
    }

    long outputBytes(String stage) {
        return Wire.limit(execution.stage(stage).get("max_output_bytes"));
    }

    Native.Limits nativeLimits(String stage) {
        return new Native.Limits(remaining(stage), outputBytes(stage));
    }

    Map<String, Object> put(String stage, String name, String media, byte[] bytes) {
        remaining(stage);
        return putArtifact(stage, name, media, bytes);
    }

    // Closing an already observed process does not authorize further stage work.
    Map<String, Object> putObservation(String stage, String name, String media, byte[] bytes) {
        if (remainingRunAllowance(System.nanoTime()) <= 0) {
            throw new Failure(stage, "TIMEOUT", "E_DEADLINE", "LIMIT", "run deadline expired while recording the observation");
        }
        return putArtifact(stage, name, media, bytes);
    }

    Map<String, Object> jsonObservation(String stage, String name, Object value) {
        return putObservation(stage, name, "application/json", Json.bytes(value));
    }

    private Map<String, Object> putArtifact(String stage, String name, String media, byte[] bytes) {
        if (bytes.length > artifactBytesRemaining(stage)) {
            throw new Failure(stage, "LIMIT", "E_RESOURCE_LIMIT", "LIMIT", "stage artifact allowance exhausted");
        }
        String slot = attempts.isEmpty() || List.of(CHECK, COMMIT).contains(stage)
                ? name : "attempt-" + Integer.toHexString(attempts.size()) + "-" + name;
        try {
            var reference = archive.put(slot, media, bytes);
            stageBytes.merge(stage, (long) bytes.length, Long::sum);
            return reference;
        } catch (AicException e) {
            throw from(stage, e, true);
        }
    }

    private long artifactBytesRemaining(String stage) {
        var bounds = execution.stage(stage);
        long max = outputBytes(stage);
        if (bounds.containsKey("max_total_artifact_bytes")) {
            max = Math.min(max, Wire.limit(bounds.get("max_total_artifact_bytes")));
        }
        return max - stageBytes.getOrDefault(stage, 0L);
    }

    Map<String, Object> json(String stage, String name, Object value) {
        return put(stage, name, "application/json", Json.bytes(value));
    }

    private void retainAttempt(String terminal) {
        String id = attemptId();
        var parent = attempts.isEmpty() ? notApplicable("first attempt")
                : known(attempts.get(attempts.size() - 1).get("attempt_id"));
        attempts.add(obj("attempt_id", id, "index", Integer.toString(attempts.size()),
                "kind", attempts.isEmpty() ? "INITIAL" : "REPAIR_AFTER_FAILURE",
                "requested_operation", request.get("operation"), "parent_attempt_id", parent,
                "generation_ref", generationRef, "original_edit_base", originalEditBase,
                "repair_candidate_ref", repairCandidate, "stage_results",
                Wire.STAGES.subList(1, 9).stream().map(stages::get).toList(), "terminal_status", terminal));
    }

    void startRepair(Failure prior, Map<String, Object> candidate) {
        if (!modelStarted) throw prior;
        previousSelection = new AttemptSelection(symbolRef, buildRef, consumerRef, symbolOracle, requestOracle, relations);
        retainAttempt(prior.overall());
        modelStarted = false;
        repairCandidate = candidate;
        generationRef = absent();
        modelCandidateRef = absent();
        extractedRef = absent();
        symbolRef = absent();
        buildRef = absent();
        consumerRef = absent();
        relations = List.of();
        symbolOracle = oracle("symbol_semantics", "no native observation for repair");
        requestOracle = oracle("request_semantics", "no native observation for repair");
        for (String stage : Wire.STAGES.subList(1, 9)) {
            stages.put(stage, notRun(stage));
            stageBytes.remove(stage);
        }
    }

    Runner.Outcome finish(String command, String overall, Failure failure) {
        noteExternalOutcome(failure);
        overall = restorePreviousAttempt(overall);
        if (externalOutcomeUnknown != null) overall = "INTERRUPTED_UNKNOWN";
        List<Map<String, Object>> diagnostics = new ArrayList<>();
        if (externalOutcomeUnknown != null) diagnostics.add(externalOutcomeUnknown.diagnostic);
        if (failure != null && externalOutcomeUnknown != failure) diagnostics.add(failure.diagnostic);
        try {
            startCommit(command);
            byte[] bytes = Json.bytes(result(overall));
            var committed = archive.commit(bytes, artifactBytesRemaining(COMMIT),
                    () -> remaining(COMMIT), () -> remainingAllowance(COMMIT) <= 0);
            return Runner.response(command, committed, overall, diagnostics);
        } catch (AicException e) {
            return commitFailure(command, overall, diagnostics, from(COMMIT, e, true));
        } catch (Failure e) {
            return commitFailure(command, overall, diagnostics, e);
        }
    }

    private String restorePreviousAttempt(String overall) {
        if (modelStarted || previousSelection == null) return overall;
        var previous = attempts.get(attempts.size() - 1);
        for (Object value : Wire.list(previous, "stage_results")) {
            var stage = Json.object(value);
            stages.put(Wire.str(stage, "stage"), stage);
        }
        symbolRef = previousSelection.symbol();
        buildRef = previousSelection.build();
        consumerRef = previousSelection.consumer();
        symbolOracle = previousSelection.symbolOracle();
        requestOracle = previousSelection.requestOracle();
        relations = previousSelection.relations();
        String prior = Wire.str(previous, "terminal_status");
        return terminalPriority(prior) > terminalPriority(overall) ? prior : overall;
    }

    private void startCommit(String command) {
        stageStart.put(COMMIT, System.nanoTime());
        remaining(COMMIT);
        String startedAt = Instant.now().toString();
        long first = ++sequence;
        event(COMMIT, first, obj("kind", "START", "at", startedAt));
        var origin = json(COMMIT, Archive.ORIGIN, archive.origin(command));
        var pending = unknown("the publication outcome is determined by the final manifest");
        stages.put(COMMIT, obj("run_id", archive.runId(), "attempt_id", notApplicable("run stage"),
                "stage", COMMIT, "input_refs", List.of(requestRef), "output_refs", List.of(origin),
                "event_seq_start", known(Wire.u64(first)), "event_seq_end", pending,
                "started_at", known(startedAt), "ended_at", pending, "status", "UNKNOWN", "diagnostics", List.of()));
    }

    private static Runner.Outcome commitFailure(String command, String prior,
            List<Map<String, Object>> diagnostics, Failure failure) {
        diagnostics.add(failure.diagnostic);
        String commit = failure.overall();
        String overall = terminalPriority(prior) > terminalPriority(commit) ? prior : commit;
        return Runner.response(command, notCreated("result publication could not be confirmed: " + failure.code),
                overall, diagnostics);
    }

    private static int terminalPriority(String status) {
        return switch (status) {
            case "INTERRUPTED_UNKNOWN" -> 5;
            case "FAILED" -> 4;
            case "REJECTED" -> 3;
            case "BLOCKED" -> 2;
            case "INCONCLUSIVE" -> 1;
            default -> 0;
        };
    }

    private Map<String, Object> result(String overall) {
        Object selected = modelStarted ? known(attemptId())
                : attempts.isEmpty() ? notApplicable("no model attempt began")
                : known(attempts.get(attempts.size() - 1).get("attempt_id"));
        if (modelStarted) retainAttempt(overall);
        List<String> unresolved = new ArrayList<>();
        for (Object item : Wire.list(request, "clauses")) {
            var clause = Json.object(item);
            Object id = clause.get("clause_id");
            if (Wire.yes(clause.get("required")) && (!overall.equals("VERIFIED_WITHIN_SCOPE")
                    || relations.stream().noneMatch(r -> id.equals(r.get("clause_id"))
                    && "REPRESENTED".equals(r.get("relation_status"))))) {
                unresolved.add((String) id);
            }
        }
        boolean interrupted = overall.equals("INTERRUPTED_UNKNOWN");
        return obj("schema", "AIC.Result/1", "task_id", request.get("task_id"),
                "request_revision", request.get("request_revision"), "run_id", archive.runId(),
                "request_ref", requestRef, "attempts", attempts, "selected_attempt_id", selected,
                "stage_results", stages.values(), "selected_symbol_ref", symbolRef, "build_ref", buildRef,
                "consumer_ref", consumerRef, "symbol_semantics", symbolOracle, "request_semantics", requestOracle,
                "unresolved_clauses", unresolved, "artifacts", archive.artifacts(),
                "limits_applied", known(execution.limits()), "overall_status", overall,
                "resume_condition", known(obj("reason", interrupted ? "reconcile the outstanding provider outcome"
                        : "inspect this immutable run and available artifacts", "required_inputs", List.of(requestRef),
                        "allowed_actions", interrupted ? List.of("INSPECT_ARTIFACTS", "RECONCILE_EXTERNAL_OUTCOME")
                                : List.of("INSPECT_ARTIFACTS"))));
    }

    static Map<String, Object> absent() {
        return notCreated(ARTIFACT_PENDING);
    }

    static Map<String, Object> oracle(String id, String reason) {
        return obj("schema", "AIC.OracleReport/1", "oracle_id", id, "version", "1",
                "source_ref", notCreated(reason), "method", notApplicable(reason), "independence", notApplicable(reason),
                "domain", notApplicable(reason), "input_bank_ref", notCreated(reason), "expected_ref", notCreated(reason),
                "observed_ref", notCreated(reason), "assertions", List.of(), "verdict", "NOT_RUN", "limits", List.of(reason));
    }
}
