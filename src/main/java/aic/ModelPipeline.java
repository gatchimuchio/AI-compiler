package aic;

import static aic.Archive.known;
import static aic.Archive.notApplicable;
import static aic.Archive.notCreated;
import static aic.Archive.unknown;
import static aic.Json.obj;
import static aic.RunState.absent;
import static aic.RunState.step;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

final class ModelPipeline {
    private static final String REQUEST = "REQUEST_CHECK";
    private static final String MODEL = "MODEL";
    private static final String EXTRACT = "EXTRACT";
    private static final String RELATION = "INTENT_RELATION";
    private static final String VALIDATE = "PARSE_VALIDATE";
    private static final List<String> VALIDATION_PHASES = List.of(
            "ENCODING", "LEX", "PARSE", "CAPACITY", "TYPE", "CFG", "SSA", "PHI", "TARGET");
    private static final Set<String> RELATION_STATUSES = Set.of(
            "REPRESENTED", "CONTRADICTED", "UNREPRESENTED", "UNKNOWN", "NOT_APPLICABLE");

    private record RepairScope(Core.Module base, Map<String, Object> contract, String source) {}
    private record ModelOutput(byte[] content, Map<String, Object> scopeRef) {}
    private record Candidate(byte[] source, List<Map<String, Object>> relations) {}
    private record Extracted(Candidate candidate, Map<String, Object> ref) {}
    private record ModelRelation(String clauseId, List<String> symbolIds, String status, String evidence) {}
    private record Symbol(Map<String, Object> ref, Map<String, Object> metadata) {}
    private record Validated(Core.Module module, Map<String, Object> irRef) {}

    private ModelPipeline() {}

    static void preflight(RunState state, RequestPlan plan, ModelAdapter adapter) {
        OpenAi.Config config = config(state, plan, Wire.str(state.request, "operation"), adapter);
        if (!budget(state).canBegin(httpSlots(adapter))) {
            throw resource(REQUEST, "insufficient model attempt or HTTP send allowance");
        }
        try {
            adapter.validate(config, plan.messages);
        } catch (OpenAi.Failure failure) {
            String status = failure.kind() == OpenAi.Kind.UNSUPPORTED ? "UNSUPPORTED" : "REJECTED";
            String kind = failure.kind() == OpenAi.Kind.UNSUPPORTED ? "UNSUPPORTED" : "INVALID";
            var result = failure.kind() == OpenAi.Kind.LIMIT ? resource(REQUEST, failure.getMessage())
                    : failure(REQUEST, status, "E_MODEL_CONFIG", kind, failure.getMessage());
            result.diagnostic.put("native_code", known(failure.code()));
            throw result;
        }
    }

    static String execute(RunState state, RequestPlan plan, ModelAdapter adapter, Runner.BuildBackend backend) {
        String requestedOperation = Wire.str(state.request, "operation");
        String operation = requestedOperation;
        var policy = state.execution.repair();
        ModelBudget budget = budget(state);
        var baseDiagnostic = originalBaseDiagnostic(state, plan);
        var originalMessages = new ArrayList<>(plan.messages);
        if (baseDiagnostic != null) {
            var diagnostic = Json.object(baseDiagnostic.get("diagnostic"));
            originalMessages.add(new OpenAi.Message("user", Json.stringify(obj("operation", "REPAIR",
                    "format_version", plan.format.version(), "base_diagnostic_code", diagnostic.get("code"),
                    "base_diagnostic_span", promptSpan(diagnostic.get("span")),
                    "allowed_edit_scope", plan.editContract.get("allowed_changes"),
                    "preserved_conditions", plan.editContract.get("preserved_conditions")))));
        }
        List<OpenAi.Message> messages = originalMessages;
        RepairScope scope = null;
        while (true) {
            RunState.Failure failure;
            try {
                return runAttempt(state, plan, operation, messages, scope, baseDiagnostic, adapter, budget, backend);
            } catch (RunState.Failure error) {
                failure = error;
            }
            if (!repairAllowed(state, plan, failure, requestedOperation) || !budget.canBegin(httpSlots(adapter))) throw failure;
            Map<String, Object> candidateRef = Wire.present(state.extractedRef)
                    ? state.extractedRef : state.modelCandidateRef;
            String previousSource;
            try {
                previousSource = Wire.utf8(Archive.readRef(state.archive.dir(), candidateRef, Wire.SOURCE_BYTES));
                if (requestedOperation.equals("GENERATE")) {
                    if (!Wire.present(state.extractedRef)) throw failure;
                    if (scope == null) {
                        Core.Module base = plan.format.parse(previousSource.getBytes(StandardCharsets.UTF_8));
                        var contract = obj("base_symbol", candidateRef, "base_version", plan.format.version(),
                                "allowed_changes", policy.get("allowed_edit_scope"),
                                "preserved_conditions", List.of(), "rename", Map.of());
                        Core.checkEdit(base, null, contract, "REPAIR");
                        scope = new RepairScope(base, contract, previousSource);
                    }
                }
            } catch (AicException error) {
                throw failure;
            }
            state.startRepair(failure, candidateRef);
            operation = "REPAIR";
            messages = new ArrayList<>(originalMessages);
            Object scopeSource = scope == null ? notApplicable("the original request contains the edit base")
                    : Wire.same(Wire.ref(scope.contract().get("base_symbol")), candidateRef)
                            ? notApplicable("the previous candidate is the scope base") : known(scope.source());
            messages.add(new OpenAi.Message("user", Json.stringify(obj(
                    "operation", operation, "previous_candidate", previousSource, "format_version", plan.format.version(),
                    "diagnostic_code", failure.code, "native_code", failure.diagnostic.get("native_code"),
                    "span", promptSpan(failure.diagnostic.get("span")), "allowed_edit_scope", policy.get("allowed_edit_scope"),
                    "preserved_clauses", policy.get("preserved_clauses"), "additional_scope_base_source", scopeSource))));
        }
    }

    private static ModelBudget budget(RunState state) {
        return new ModelBudget(Wire.limit(state.execution.stage(MODEL).get("max_attempts")), state.execution.calls());
    }

    private static int httpSlots(ModelAdapter adapter) { return adapter == OpenAi.INSTANCE ? 2 : 0; }

    private static Map<String, Object> originalBaseDiagnostic(RunState state, RequestPlan plan) {
        AicException sourceError = plan.editBaseDiagnostic;
        if (sourceError == null) return null;
        var source = state.originalEditBase;
        byte[] bytes = Archive.readRef(state.archive.dir(), source, Wire.SOURCE_BYTES);
        var diagnosis = withValidationSource(failure(REQUEST, "REJECTED", sourceError.code, "INVALID",
                sourceError.getMessage()), sourceError, bytes, source).diagnostic;
        return obj("schema", "AIC.RepairBaseDiagnostic/1", "base_symbol", source,
                "base_version", plan.format.version(), "allowed_changes", plan.editContract.get("allowed_changes"),
                "preserved_conditions", plan.editContract.get("preserved_conditions"), "diagnostic", diagnosis);
    }

    private static Object promptSpan(Object wrapper) {
        Object value = Wire.value(wrapper);
        if (value == null) return wrapper;
        var span = new java.util.LinkedHashMap<>(Json.object(value));
        span.remove("source_ref");
        return known(span);
    }

    private static boolean repairAllowed(RunState state, RequestPlan plan, RunState.Failure failure, String operation) {
        boolean candidateFailure = Set.of(EXTRACT, VALIDATE).contains(failure.stage)
                && Set.of("REJECTED", "FAIL", "UNSUPPORTED").contains(failure.status)
                && Set.of("INVALID", "CONFLICT", "UNSUPPORTED").contains(failure.diagnosticClass);
        boolean requestFailure = failure.code.equals("E_ORACLE_MISMATCH")
                && "PASS".equals(state.symbolOracle.get("verdict")) && "FAIL".equals(state.requestOracle.get("verdict"));
        if ((!candidateFailure && !requestFailure) || !Wire.present(state.modelCandidateRef)
                || !Wire.strings(plan.model, "capabilities").contains("REPAIR")) return false;

        var policy = state.execution.repair();
        var base = Wire.ref(policy.get("base_symbol_ref"));
        boolean authorized = plan.editContract == null
                ? operation.equals("GENERATE") && "NOT_CREATED".equals(base.get("availability"))
                        && !Wire.list(policy, "allowed_edit_scope").isEmpty()
                : Wire.same(base, Wire.ref(plan.editContract.get("base_symbol")))
                        && policy.get("allowed_edit_scope").equals(plan.editContract.get("allowed_changes"));
        long index = state.attempts.size();
        var preserved = Wire.strings(policy, "preserved_clauses");
        return authorized && index < Wire.limit(policy.get("max_repair_attempts"))
                && (System.nanoTime() - state.startedNanos) / 1_000_000 < state.execution.wallMs()
                && Wire.strings(policy, "allowed_failure_classes").contains(failure.diagnosticClass)
                && Wire.same(Wire.ref(policy.get("model_profile")), Wire.ref(state.request.get("model_profile")))
                && Wire.list(state.request, "clauses").stream().map(Json::object)
                        .allMatch(clause -> !Wire.yes(clause.get("required")) || preserved.contains(clause.get("clause_id")));
    }

    private static String runAttempt(RunState state, RequestPlan plan, String operation,
            List<OpenAi.Message> messages, RepairScope scope, Map<String, Object> baseDiagnostic,
            ModelAdapter adapter, ModelBudget budget, Runner.BuildBackend backend) {
        var modelRefs = new ArrayList<>(List.of(plan.modelRef, plan.originalRef));
        if (Wire.present(state.repairCandidate)) modelRefs.add(state.repairCandidate);
        if (Wire.present(state.originalEditBase)) modelRefs.add(state.originalEditBase);
        ModelOutput model = state.stage(MODEL, modelRefs,
                () -> generate(state, plan, operation, messages, scope, baseDiagnostic, adapter, budget));
        Extracted extracted = state.stage(EXTRACT, List.of(state.generationRef), () -> extract(state, plan, model.content()));
        Symbol symbol = state.stage(RELATION, List.of(extracted.ref(), plan.originalRef),
                () -> relate(state, plan, extracted, scope));
        var validationInputs = new ArrayList<>(List.of(symbol.ref()));
        if (scope != null) {
            validationInputs.add(Wire.ref(scope.contract().get("base_symbol")));
            validationInputs.add(model.scopeRef());
        }
        Validated validated = state.stage(VALIDATE, validationInputs,
                () -> validate(state, plan, operation, scope, extracted, symbol));
        return Runner.buildAndObserve(state, plan, validated.module(), validated.irRef(), backend);
    }

    private static OpenAi.Config config(RunState state, RequestPlan plan, String operation, ModelAdapter adapter) {
        var model = plan.model;
        var connection = Wire.map(model, "connection");
        boolean remote = adapter == OpenAi.INSTANCE;
        boolean validConnection = remote
                ? "REAL_REMOTE".equals(model.get("mode")) && "REMOTE".equals(connection.get("kind"))
                        && "openai".equals(connection.get("provider_id"))
                : adapter.origin() != ModelAdapter.Origin.REAL_REMOTE && "FIXTURE".equals(model.get("mode"))
                        && "FIXTURE".equals(connection.get("kind"));
        if (!adapter.id().equals(model.get("adapter_id")) || !"1".equals(model.get("version")) || !validConnection) {
            throw failure(REQUEST, "UNSUPPORTED", "E_PROFILE_UNKNOWN", "UNSUPPORTED",
                    "model profile does not match the selected adapter");
        }
        if (!model.get("profile_id").equals(Wire.value(state.execution.profile(), "allowed_model"))) {
            throw failure(REQUEST, "REJECTED", "E_ACTION_NOT_ALLOWED", "UNSUPPORTED",
                    "execution profile does not authorize this model profile");
        }
        var capabilities = Wire.strings(model, "capabilities");
        if (!capabilities.contains(operation) || !Wire.map(model, "template_parameters").isEmpty()) {
            throw failure(REQUEST, "UNSUPPORTED", "E_MODEL_CONFIG", "UNSUPPORTED",
                    "this template has no parameters and the model must declare the requested operation");
        }
        boolean structured = plan.format.extraction().equals("SOURCE_AND_RELATIONS");
        if (structured && !capabilities.contains("STRUCTURED_RESPONSE")) {
            throw failure(REQUEST, "UNSUPPORTED", "E_MODEL_CONFIG", "UNSUPPORTED",
                    "the selected extraction rule requires STRUCTURED_RESPONSE");
        }
        Object credential = Wire.value(model, "credential_ref");
        if (remote && credential == null) {
            throw failure(MODEL, "BLOCKED", "E_MODEL_UNAVAILABLE", "ENVIRONMENT", "credential reference is not known");
        }
        var limits = state.execution.stage(MODEL);
        if (!limits.keySet().containsAll(List.of("max_input_tokens", "max_output_tokens", "max_attempts"))) {
            throw rejected(REQUEST, "E_REQUEST_SCHEMA", "MODEL requires input, output and attempt limits");
        }
        long input = Wire.limit(limits.get("max_input_tokens"));
        long output = Wire.limit(limits.get("max_output_tokens"));
        if (Wire.limit(limits.get("max_attempts")) == 0 || input == 0 || output < (remote ? 16 : 1)) {
            throw resource(REQUEST, "MODEL limits cannot support the selected adapter");
        }
        Object declaredContext = Wire.value(model, "context_limit");
        if (declaredContext == null) {
            throw failure(REQUEST, "BLOCKED", "E_REQUIRED_UNRESOLVED", "INCONCLUSIVE",
                    "model context capacity is not known");
        }
        long context = Wire.decimal(declaredContext);
        // Positive host-range reservations sum to at most u64::MAX - 1.
        if (Long.compareUnsigned(input + output, context) > 0) {
            throw resource(REQUEST, "input plus output reservation exceeds the declared context");
        }
        var sampling = Wire.list(model, "sampling").stream().map(Json::object)
                .map(setting -> new OpenAi.Sampling(Wire.str(setting, "name"), setting.get("value"),
                        Wire.yes(setting.get("applicable")))).toList();
        return new OpenAi.Config(remote ? Wire.str(connection, "endpoint") : null,
                Wire.str(model, "model_id"), remote ? Json.text(credential) : null,
                state.remaining(MODEL), input, output, state.outputBytes(MODEL), structured, sampling);
    }

    private static RunState.Step<ModelOutput> generate(RunState state, RequestPlan plan, String operation,
            List<OpenAi.Message> messages, RepairScope scope, Map<String, Object> baseDiagnostic,
            ModelAdapter adapter, ModelBudget ledger) {
        OpenAi.Config config = config(state, plan, operation, adapter);
        boolean remote = adapter == OpenAi.INSTANCE;
        ModelAdapter.Prepared prepared;
        try {
            // Check local configuration and credentials before storing derived prompt bytes or starting an attempt.
            prepared = adapter.prepare(config, messages, Path.of("").toAbsolutePath());
        } catch (SecurityException e) {
            throw failure(MODEL, "BLOCKED", "E_MODEL_UNAVAILABLE", "ENVIRONMENT",
                    "cannot access the configured credential environment");
        } catch (OpenAi.Failure provider) {
            throw providerFailure(provider);
        }
        var refs = new ArrayList<Map<String, Object>>();
        var prompt = state.json(MODEL, "prompt-messages.json", messages.stream()
                .map(message -> obj("role", message.role(), "content", message.content())).toList());
        refs.add(prompt);
        var scopeRef = absent();
        if (scope != null) {
            var scopeRecord = new java.util.LinkedHashMap<>(scope.contract());
            scopeRecord.put("schema", "AIC.RepairScope/1");
            scopeRef = state.json(MODEL, "repair-scope.json", scopeRecord);
            refs.add(scopeRef);
        }
        if (baseDiagnostic != null) refs.add(state.json(MODEL, "repair-base-diagnostic.json", baseDiagnostic));

        int slots = httpSlots(adapter);
        if (!ledger.canBegin(slots)) throw resource(MODEL, "insufficient model attempt or HTTP send allowance");
        long remaining = state.remaining(MODEL);
        ModelBudget.Attempt attempt = ledger.begin(slots);
        state.modelStarted = true;
        String startedAt = OpenAi.timestampNow();
        OpenAi.Generation observed = null;
        OpenAi.Failure adapterFailure = null;
        Map<String, Object> accounting;
        try {
            observed = prepared.generate(attempt, remaining);
        } catch (OpenAi.Failure failure) {
            adapterFailure = failure;
        } finally {
            accounting = ledger.finish(attempt);
        }
        Long input = observed == null ? null : reportedTokens(observed.usageInputTokens());
        Long output = observed == null ? null : reportedTokens(observed.usageOutputTokens());
        RunState.Failure error = adapterFailure != null ? providerFailure(adapterFailure)
                : observed == null ? failure(MODEL, "FAIL", "E_MODEL_TRANSPORT", "EXECUTION", "adapter returned no observation")
                        : generationFailure(config, observed, input, output);
        byte[] candidate = error == null && observed != null && "completed".equals(observed.status())
                && observed.candidateContent() != null
                ? observed.candidateContent().getBytes(StandardCharsets.UTF_8) : new byte[0];
        Long counted = remote ? attempt.tokenCount().inputTokens() : observed == null ? null : observed.preflightInputTokens();
        var observation = obj("schema", "AIC.ModelObservation/1", "run_id", state.archive.runId(),
                "attempt_id", state.attemptId(), "origin", adapter.origin().name(),
                "model_profile_ref", plan.modelRef, "accounting", accounting,
                "preflight_input_tokens", measured(counted, "adapter did not report an input token count"),
                "response_id", measuredText(observed == null ? null : observed.requestId(), "provider response id was not obtained"),
                "http_request_id", measuredText(remote ? attempt.generation().requestId() : null, "provider request id was not obtained"));
        if (error != null) error.diagnostic.put("observed", known(observation));

        try {
            refs.add(state.json(MODEL, "provider-observation.json", observation));
            byte[] raw = adapterFailure != null ? adapterFailure.rawResponse() : observed == null ? null : observed.rawResponse();
            boolean providerJson = remote && observed != null && !"invalid_envelope".equals(observed.status());
            var rawRef = raw == null ? absent() : state.put(MODEL, providerJson ? "provider-response.json" : "provider-response.bin",
                    providerJson ? "application/json" : "application/octet-stream", raw);
            if (Wire.present(rawRef)) refs.add(rawRef);
            if (candidate.length != 0) {
                state.modelCandidateRef = state.put(MODEL, "model-content.txt", "text/plain; charset=utf-8", candidate);
                refs.add(state.modelCandidateRef);
            }
            String modelId = observed != null && observed.modelId() != null ? observed.modelId() : config.modelId();
            var usage = input == null && output == null ? unknown("provider usage was not obtained")
                    : known(obj("input_tokens", measured(input, "provider did not report input usage"),
                            "output_tokens", measured(output, "provider did not report output usage"),
                            "total_tokens", measured(combined(input, output), "total provider usage is not known")));
            var report = obj("schema", "AIC.GenerationRecord/1", "run_id", state.archive.runId(),
                    "attempt_id", state.attemptId(), "model_id", modelId,
                    "provider_id", remote ? known("openai") : notApplicable("no live provider in this attempt"),
                    "model_revision", measuredText(observed == null ? null : observed.modelRevision(), "model revision was not obtained"),
                    "local_or_remote", remote ? known("REMOTE") : notApplicable("no live model transport in this attempt"),
                    "template_ref", plan.templateRef, "template_parameters", plan.model.get("template_parameters"),
                    "prompt_messages_ref", prompt, "formatted_input_ref", notCreated("provider-formatted prompt is not exposed"),
                    "sampling", plan.model.get("sampling"), "seed", notApplicable("no seed is sent by this adapter"),
                    "tokenizer_id", unknown("adapter count is recorded separately from tokenizer identity"),
                    "context_limit", plan.model.get("context_limit"), "max_output_limit", Wire.u64(config.maxOutputTokens()),
                    "started_at", known(observed != null && observed.startedAt() != null ? observed.startedAt() : startedAt),
                    "ended_at", error != null && "UNKNOWN".equals(error.status) ? unknown("provider outcome is unconfirmed")
                            : known(observed != null && observed.endedAt() != null ? observed.endedAt() : OpenAi.timestampNow()),
                    "status", error == null ? "PASS" : error.status, "raw_response_ref", rawRef,
                    "candidate_content_ref", state.modelCandidateRef, "extraction_rule", plan.format.extraction(), "usage", usage,
                    "finish_reason", measuredText(observed == null ? null : observed.finishReason(), "finish reason was not obtained"),
                    "error", error == null ? notApplicable("no provider error") : known(error.diagnostic));
            state.generationRef = state.json(MODEL, "generation.json", report);
            refs.add(state.generationRef);
        } catch (AicException | RunState.Failure evidenceFailure) {
            if (error == null) throw evidenceFailure;
            error.diagnostic.put("expected", unknown("some model evidence could not be persisted within the run bounds"));
        }
        if (error != null) {
            refs.forEach(error::evidence);
            throw error;
        }
        return new RunState.Step<>(new ModelOutput(candidate, scopeRef), refs);
    }

    private static RunState.Failure generationFailure(OpenAi.Config config, OpenAi.Generation observation,
            Long input, Long output) {
        if (observation.status() == null) return null;
        return switch (observation.status()) {
            case "completed" -> {
                boolean exceeds = input != null && Long.compareUnsigned(input, config.maxInputTokens()) > 0
                        || output != null && Long.compareUnsigned(output, config.maxOutputTokens()) > 0
                        || observation.preflightInputTokens() != null && observation.preflightInputTokens() > config.maxInputTokens();
                yield exceeds ? resource(MODEL, "provider reported usage above the model reservation") : null;
            }
            case "invalid_envelope" -> null;
            case "queued", "in_progress", "unknown" -> failure(MODEL, "UNKNOWN", "E_EXTERNAL_OUTCOME_UNKNOWN",
                    "INCONCLUSIVE", "provider did not report a terminal generation outcome");
            case "incomplete" -> "max_output_tokens".equals(observation.finishReason())
                    ? resource(MODEL, "provider stopped at the output token bound")
                    : failure(MODEL, "FAIL", "E_MODEL_TRANSPORT", "EXECUTION", "provider generation was incomplete");
            default -> failure(MODEL, "FAIL", "E_MODEL_TRANSPORT", "EXECUTION", "provider reported a failed generation");
        };
    }

    private static RunState.Failure providerFailure(OpenAi.Failure provider) {
        String message = provider.getMessage();
        var result = switch (provider.kind()) {
            case BLOCKED -> failure(MODEL, "BLOCKED", "E_MODEL_UNAVAILABLE", "ENVIRONMENT", message);
            case REJECTED -> rejected(MODEL, "E_MODEL_CONFIG", message);
            case UNSUPPORTED -> failure(MODEL, "UNSUPPORTED", "E_CAPABILITY_UNSUPPORTED", "UNSUPPORTED", message);
            case LIMIT -> resource(MODEL, message);
            case TIMEOUT -> failure(MODEL, "TIMEOUT", "E_DEADLINE", "LIMIT", message);
            case FAILED -> failure(MODEL, "FAIL", "E_MODEL_TRANSPORT", "EXECUTION", message);
            case INTERRUPTED_UNKNOWN -> failure(MODEL, "UNKNOWN", "E_EXTERNAL_OUTCOME_UNKNOWN", "INCONCLUSIVE", message);
        };
        result.diagnostic.put("native_code", known(provider.code()));
        return result;
    }

    private static Long reportedTokens(String decimal) {
        if (decimal == null) return null;
        try {
            return Wire.decimal(decimal);
        } catch (AicException error) {
            return null;
        }
    }

    private static Long combined(Long input, Long output) {
        if (input == null || output == null) return null;
        long sum = input + output;
        return Long.compareUnsigned(sum, input) < 0 ? null : sum;
    }

    private static Map<String, Object> measured(Long tokens, String reason) {
        return tokens == null ? unknown(reason) : known(Wire.u64(tokens));
    }

    private static Map<String, Object> measuredText(String value, String reason) {
        return value == null ? unknown(reason) : known(value);
    }

    private static RunState.Step<Extracted> extract(RunState state, RequestPlan plan, byte[] modelContent) {
        if (modelContent.length == 0) throw rejected(EXTRACT, "E_RESPONSE_FORMAT", "model returned no candidate content");
        var clauses = Wire.list(state.request, "clauses").stream().map(Json::object)
                .map(clause -> Wire.str(clause, "clause_id")).toList();
        Candidate candidate = plan.format.extraction().equals("SOURCE_AND_RELATIONS")
                ? structuredCandidate(modelContent, clauses) : new Candidate(modelContent, relationRecords(clauses, List.of()));
        if (candidate.source().length > Math.min(state.outputBytes(EXTRACT), Wire.SOURCE_BYTES)) {
            throw resource(EXTRACT, "candidate exceeds the explicit source bound");
        }
        var raw = state.put(EXTRACT, plan.format.fileName(), plan.format.media(), candidate.source());
        state.extractedRef = raw;
        return step(new Extracted(candidate, raw), raw);
    }

    private static Candidate structuredCandidate(byte[] modelContent, List<String> clauses) {
        try {
            var packet = Wire.fields(Json.parse(modelContent), "source relations", "");
            List<ModelRelation> relations = new ArrayList<>();
            for (Object item : Wire.list(packet, "relations")) {
                var relation = Wire.fields(item, "clause_id symbol_ids relation_status evidence", "");
                relations.add(new ModelRelation(Wire.str(relation, "clause_id"), Wire.strings(relation, "symbol_ids"),
                        Wire.choice(relation.get("relation_status"), RELATION_STATUSES), Wire.str(relation, "evidence")));
            }
            return new Candidate(Wire.str(packet, "source").getBytes(StandardCharsets.UTF_8), relationRecords(clauses, relations));
        } catch (AicException error) {
            throw rejected(EXTRACT, "E_RESPONSE_FORMAT", "structured candidate does not match the selected extraction rule");
        }
    }

    private static RunState.Step<Symbol> relate(RunState state, RequestPlan plan, Extracted extracted, RepairScope scope) {
        var records = extracted.candidate().relations();
        var relationRef = state.json(RELATION, "intent-relations.json", records);
        state.relations = records;
        var metadata = obj("schema", "AIC.SymbolArtifact/1", "format_id", plan.format.id(),
                "format_version", plan.format.version(), "raw_source", extracted.ref(),
                "semantic_profile", plan.semanticRef, "intent_relation_ref", relationRef);
        if (plan.editBase != null) metadata.put("edit_base", state.originalEditBase);
        if (scope != null) metadata.put("edit_base", Wire.ref(scope.contract().get("base_symbol")));
        var ref = state.json(RELATION, "symbol.json", metadata);
        state.symbolRef = ref;
        return new RunState.Step<>(new Symbol(ref, metadata), List.of(relationRef, ref));
    }

    private static List<Map<String, Object>> relationRecords(List<String> clauses, List<ModelRelation> supplied) {
        var knownClauses = Set.copyOf(clauses);
        Map<String, ModelRelation> records = new HashMap<>();
        for (ModelRelation relation : supplied) {
            if (!knownClauses.contains(relation.clauseId()) || relation.status().equals("REPRESENTED")
                    && (relation.symbolIds().isEmpty() || blankEvidence(relation.evidence()))) {
                throw rejected(EXTRACT, "E_RESPONSE_FORMAT", "relationship has unknown clause or lacks evidence");
            }
            if (records.putIfAbsent(relation.clauseId(), relation) != null) {
                throw rejected(EXTRACT, "E_RESPONSE_FORMAT", "duplicate clause relationship");
            }
        }
        return clauses.stream().map(clause -> {
            ModelRelation relation = records.get(clause);
            if (relation == null) {
                return obj("clause_id", clause, "symbol_ids_or_spans", List.of(), "relation_status", "UNKNOWN",
                        "method", unknown("no clause-to-symbol relation was obtained"),
                        "evidence", notApplicable("no relation evidence"),
                        "unrepresented_residual", unknown("representation has not been established"));
            }
            return obj("clause_id", clause, "symbol_ids_or_spans", relation.symbolIds().stream()
                            .map(id -> obj("kind", "ID", "id", id)).toList(),
                    "relation_status", relation.status(), "method", known("MODEL_ASSERTION"),
                    "evidence", blankEvidence(relation.evidence()) ? unknown("no evidence supplied") : known(relation.evidence()),
                    "unrepresented_residual", relation.status().equals("REPRESENTED") ? notApplicable("none claimed by model")
                            : unknown("model did not report representation"));
        }).toList();
    }

    private static boolean blankEvidence(String value) {
        return value.codePoints().allMatch(ch -> Character.isSpaceChar(ch) || ch >= '\t' && ch <= '\r' || ch == 0x85);
    }

    private static RunState.Step<Validated> validate(RunState state, RequestPlan plan, String operation,
            RepairScope scope, Extracted extracted, Symbol symbol) {
        Core.Module module = null;
        RunState.Failure error = null;
        String failedPhase = null;
        byte[] source = extracted.candidate().source();
        try {
            module = plan.format.parse(source);
            Core.validate(module);
        } catch (AicException failure) {
            error = validationFailure(failure, source, extracted.ref());
            failedPhase = validationPhase(failure.code);
        }
        var ir = error == null ? state.json(VALIDATE, "validated-ir.json", Core.snapshot(module)) : absent();
        var phases = new ArrayList<Map<String, Object>>();
        for (String phase : VALIDATION_PHASES) {
            String status = error == null ? "PASS" : phase.equals(failedPhase) ? error.status : "NOT_RUN";
            phases.add(obj("phase", phase, "status", status));
        }
        var reportValue = obj("schema", "AIC.ValidationReport/1", "symbol_ref", symbol.ref(),
                "format_profile_ref", plan.formatRef, "semantic_profile_ref", plan.semanticRef, "target_profile_ref", plan.targetRef,
                "phase_results", phases, "validated_ir_ref", ir);
        byte[] canonical = null;
        if (error == null) {
            try {
                checkRelationIdentities(state, symbol, module);
                if (plan.editBase != null) checkPreservation(state, plan.editBase, module, plan.editContract, operation);
                if (scope != null) checkPreservation(state, scope.base(), module, scope.contract(), "REPAIR");
                canonical = plan.format.canonical(module);
            } catch (RunState.Failure failure) {
                error = failure;
            } catch (AicException failure) {
                error = validationFailure(failure, source, extracted.ref());
            }
        }
        reportValue.put("diagnostics", error == null ? List.of() : List.of(error.diagnostic));
        if (error != null) {
            if (Wire.present(ir)) error.evidence(ir);
            try {
                error.evidence(state.json(VALIDATE, "validation.json", reportValue));
            } catch (AicException | RunState.Failure evidenceFailure) {
                error.diagnostic.put("expected", unknown("the validation report could not be persisted within the run bounds"));
            }
            throw error;
        }
        var report = state.json(VALIDATE, "validation.json", reportValue);
        var normalized = state.put(VALIDATE, "symbol-canonical", plan.format.media(), canonical);
        var normProfile = state.json(VALIDATE, "normalization-profile.json", obj("schema", "AIC.NormalizationProfile/1",
                "id", plan.format.candidate() ? "AIC-J-0.2-candidate.1-canonical" : "AIC-0.2-canonical",
                "version", "1", "losses", List.of("comments", "blank lines", "whitespace", "literal spelling")));
        var metadata = symbol.metadata();
        metadata.put("normalized_source", normalized);
        metadata.put("normalization_profile", normProfile);
        state.symbolRef = state.json(VALIDATE, "symbol-validated.json", metadata);
        return new RunState.Step<>(new Validated(module, ir), List.of(report, ir, normalized, state.symbolRef));
    }

    private static void checkRelationIdentities(RunState state, Symbol symbol, Core.Module module) {
        for (var relation : state.relations) {
            for (Object value : Wire.list(relation, "symbol_ids_or_spans")) {
                var location = Json.object(value);
                if (!"ID".equals(location.get("kind"))) continue;
                String id = Wire.str(location, "id");
                if (Core.resolves(module, id)) continue;
                String code = id.startsWith("^") ? "E_UNDEFINED_BLOCK" : id.startsWith("%") ? "E_UNDEFINED_VALUE" : "E_SYNTAX";
                var error = rejected(VALIDATE, code, "a declared symbol relationship refers to an undefined identity");
                error.diagnostic.put("subject_ids", List.of(id));
                error.diagnostic.put("source_ref", symbol.metadata().get("intent_relation_ref"));
                throw error;
            }
        }
    }

    private static void checkPreservation(RunState state, Core.Module base, Core.Module candidate,
            Map<String, Object> contract, String operation) {
        try {
            Core.checkEdit(base, candidate, contract, operation);
        } catch (AicException failure) {
            var error = editFailure(failure);
            state.requestOracle.put("verdict", "FAIL");
            assertion(state, "FAIL", "candidate exceeds the approved edit scope");
            try {
                var evidence = state.json(VALIDATE, "edit-preservation.json", state.requestOracle);
                error.diagnostic.put("observed", known(evidence));
                error.evidence(evidence);
            } catch (AicException | RunState.Failure evidenceFailure) {
                error.diagnostic.put("observed", unknown("the edit assertion could not be persisted within the run bounds"));
            }
            throw error;
        }
        assertion(state, "PASS", "candidate complies with the declared structural edit contract");
    }

    static RunState.Failure validationFailure(AicException error, byte[] bytes, Map<String, Object> source) {
        var result = switch (error.code) {
            case "E_DEADLINE", "E_TIMEOUT" -> failure(VALIDATE, "TIMEOUT", "E_DEADLINE", "LIMIT", error.getMessage());
            case "E_LIMIT" -> failure(VALIDATE, "LIMIT", error.code, "LIMIT", error.getMessage());
            case "E_UNSUPPORTED_OP", "E_VERSION", "E_UNSUPPORTED_VERSION", "E_SERIALIZATION_UNREPRESENTABLE" ->
                    failure(VALIDATE, "UNSUPPORTED", error.code, "UNSUPPORTED", error.getMessage());
            default -> rejected(VALIDATE, error.code, error.getMessage());
        };
        return withValidationSource(result, error, bytes, source);
    }

    static RunState.Failure withValidationSource(RunState.Failure result, AicException error,
            byte[] bytes, Map<String, Object> source) {
        result.diagnostic.put("native_code", known(error.code));
        result.diagnostic.put("source_ref", source);
        if (!Set.of("E_CAPABILITY_UNSUPPORTED", "E_REQUEST_CONFLICT", "E_PRESERVATION_MISMATCH").contains(error.code)) {
            result.diagnostic.put("phase", known(validationPhase(error.code)));
        }
        var span = diagnosticSpan(error, bytes, source);
        if (span != null) result.diagnostic.put("span", known(span));
        return result;
    }

    private static String validationPhase(String code) {
        return switch (code) {
            case "E_ENCODING" -> "ENCODING";
            case "E_LIMIT" -> "CAPACITY";
            case "E_TYPE" -> "TYPE";
            case "E_CFG", "E_UNDEFINED_BLOCK", "E_UNREACHABLE" -> "CFG";
            case "E_PHI" -> "PHI";
            case "E_SSA", "E_DOMINANCE", "E_DUPLICATE_ID", "E_UNDEFINED_VALUE" -> "SSA";
            case "E_TARGET" -> "TARGET";
            case "E_LEX" -> "LEX";
            default -> "PARSE";
        };
    }

    private static Map<String, Object> diagnosticSpan(AicException error, byte[] source, Map<String, Object> ref) {
        if (error.line < 1 || error.column < 1) return null;
        int prefix = 0;
        for (int line = 1; line < error.line; line++) {
            while (prefix < source.length && source[prefix] != '\n') prefix++;
            if (prefix == source.length) return null;
            prefix++;
        }
        long start = prefix + (long) error.column - 1;
        if (start > source.length) return null;
        for (int offset = prefix; offset < start; offset++) {
            if (source[offset] == '\n') return null;
        }
        // Malformed input can itself contain a stray continuation byte at the encoding error.
        if (!"E_ENCODING".equals(error.code) && start < source.length && (source[(int) start] & 0xc0) == 0x80) return null;
        return obj("source_ref", ref, "start_byte", Wire.u64(start), "end_byte", Wire.u64(start),
                "line", Wire.u64(error.line), "column", Wire.u64(error.column), "column_unit", "UTF8_BYTE");
    }

    private static void assertion(RunState state, String verdict, String explanation) {
        var assertions = new ArrayList<>(Wire.list(state.requestOracle, "assertions"));
        assertions.add(obj("assertion_id", "edit_preservation", "required", true, "verdict", verdict, "explanation", explanation));
        state.requestOracle.put("assertions", assertions);
    }

    private static RunState.Failure editFailure(AicException error) {
        String message = error.getMessage();
        String kind = switch (error.code) {
            case "E_CAPABILITY_UNSUPPORTED", "E_SERIALIZATION_UNREPRESENTABLE", "E_UNSUPPORTED_VERSION",
                    "E_UNSUPPORTED_OP" -> "UNSUPPORTED";
            case "E_REQUEST_CONFLICT", "E_PRESERVATION_MISMATCH" -> "CONFLICT";
            case "E_LIMIT" -> "LIMIT";
            default -> "INVALID";
        };
        String status = switch (kind) {
            case "CONFLICT" -> "FAIL";
            case "UNSUPPORTED" -> "UNSUPPORTED";
            default -> "REJECTED";
        };
        var result = failure(VALIDATE, status, error.code, kind, message);
        if (Set.of("E_CAPABILITY_UNSUPPORTED", "E_REQUEST_CONFLICT", "E_PRESERVATION_MISMATCH").contains(error.code)) {
            int suffix = message.lastIndexOf(" (");
            if (suffix >= 0 && message.endsWith(")")) {
                int separator = message.indexOf('.', suffix + 2);
                if (separator > 0) {
                    result.diagnostic.put("subject_ids", List.of(message.substring(suffix + 2, separator)));
                    result.diagnostic.put("repair_scope", known(message.substring(separator + 1, message.length() - 1)));
                    result.diagnostic.put("message", message.substring(0, suffix));
                }
            }
        } else {
            result.diagnostic.put("native_code", known(error.code));
        }
        return result;
    }

    private static RunState.Failure rejected(String stage, String code, String message) {
        return failure(stage, "REJECTED", code, "INVALID", message);
    }

    private static RunState.Failure resource(String stage, String message) {
        return failure(stage, "LIMIT", "E_RESOURCE_LIMIT", "LIMIT", message);
    }

    private static RunState.Failure failure(String stage, String status, String code, String kind, String message) {
        return new RunState.Failure(stage, status, code, kind, message);
    }
}
