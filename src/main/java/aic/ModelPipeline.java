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
    private record Candidate(byte[] source, List<ModelRelation> relations) {}
    private record Extracted(Candidate candidate, Map<String, Object> ref) {}
    private record ModelRelation(String clauseId, List<String> symbolIds, String status, String evidence) {}
    private record Symbol(Map<String, Object> ref, Map<String, Object> metadata) {}
    private record Validated(Core.Module module, Map<String, Object> irRef) {}

    private ModelPipeline() {}

    static void preflight(RunState state, RequestPlan plan) {
        OpenAi.Config config = config(state, plan, Wire.str(state.request, "operation"));
        try {
            OpenAi.validateConfig(config, plan.messages);
        } catch (OpenAi.Failure failure) {
            throw rejected(REQUEST, "E_MODEL_CONFIG", "the declared OpenAI model settings are invalid or unsupported");
        }
    }

    static String execute(RunState state, RequestPlan plan) {
        String requestedOperation = Wire.str(state.request, "operation");
        String operation = requestedOperation;
        var policy = state.execution.repair();
        List<OpenAi.Message> messages = plan.messages;
        RepairScope scope = null;
        while (true) {
            RunState.Failure failure;
            try {
                return runAttempt(state, plan, operation, messages, scope);
            } catch (RunState.Failure error) {
                failure = error;
            }
            if (!repairAllowed(state, plan, failure, requestedOperation)) throw failure;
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
            messages = new ArrayList<>(plan.messages);
            Object scopeSource = scope == null ? notApplicable("the original request contains the edit base")
                    : Wire.same(Wire.ref(scope.contract().get("base_symbol")), candidateRef)
                            ? notApplicable("the previous candidate is the scope base") : known(scope.source());
            messages.add(new OpenAi.Message("user", Json.stringify(obj(
                    "operation", operation, "previous_candidate", previousSource, "format_version", plan.format.version(),
                    "diagnostic_code", failure.code, "native_code", failure.diagnostic.get("native_code"),
                    "span", failure.diagnostic.get("span"), "allowed_edit_scope", policy.get("allowed_edit_scope"),
                    "preserved_clauses", policy.get("preserved_clauses"), "additional_scope_base_source", scopeSource))));
        }
    }

    private static boolean repairAllowed(RunState state, RequestPlan plan, RunState.Failure failure, String operation) {
        boolean candidateFailure = Set.of(EXTRACT, VALIDATE).contains(failure.stage)
                && Set.of("REJECTED", "FAIL", "UNSUPPORTED").contains(failure.status);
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
        long attempts = index + 2;
        long maxAttempts = Wire.limit(state.execution.stage(MODEL).get("max_attempts"));
        var preserved = Wire.strings(policy, "preserved_clauses");
        return authorized && index < Wire.limit(policy.get("max_repair_attempts"))
                && attempts <= maxAttempts && attempts <= state.execution.calls() / 2
                && (System.nanoTime() - state.startedNanos) / 1_000_000 < state.execution.wallMs()
                && Wire.strings(policy, "allowed_failure_classes").contains(failure.diagnosticClass)
                && Wire.same(Wire.ref(policy.get("model_profile")), Wire.ref(state.request.get("model_profile")))
                && Wire.list(state.request, "clauses").stream().map(Json::object)
                        .allMatch(clause -> !Wire.yes(clause.get("required")) || preserved.contains(clause.get("clause_id")));
    }

    private static String runAttempt(RunState state, RequestPlan plan, String operation,
            List<OpenAi.Message> messages, RepairScope scope) {
        var modelRefs = new ArrayList<>(List.of(plan.modelRef, plan.originalRef));
        if (Wire.present(state.repairCandidate)) modelRefs.add(state.repairCandidate);
        byte[] model = state.stage(MODEL, modelRefs, () -> generate(state, plan, operation, messages));
        Extracted extracted = state.stage(EXTRACT, List.of(state.generationRef), () -> extract(state, plan, model));
        Symbol symbol = state.stage(RELATION, List.of(extracted.ref(), plan.originalRef),
                () -> relate(state, plan, extracted));
        var validationInputs = new ArrayList<>(List.of(symbol.ref()));
        if (scope != null) validationInputs.add(Wire.ref(scope.contract().get("base_symbol")));
        Validated validated = state.stage(VALIDATE, validationInputs,
                () -> validate(state, plan, operation, scope, extracted, symbol));
        return Runner.buildAndObserve(state, plan, validated.module(), validated.irRef());
    }

    private static OpenAi.Config config(RunState state, RequestPlan plan, String operation) {
        var model = plan.model;
        var connection = Wire.map(model, "connection");
        if (!"openai-responses".equals(model.get("adapter_id")) || !"1".equals(model.get("version"))
                || !"REAL_REMOTE".equals(model.get("mode")) || !"REMOTE".equals(connection.get("kind"))
                || !"openai".equals(connection.get("provider_id"))) {
            throw failure(REQUEST, "UNSUPPORTED", "E_PROFILE_UNKNOWN", "UNSUPPORTED",
                    "only the OpenAI Responses remote adapter is registered");
        }
        if (!model.get("profile_id").equals(Wire.value(state.execution.profile(), "allowed_model"))) {
            throw rejected(REQUEST, "E_ACTION_NOT_ALLOWED", "execution profile does not authorize this model profile");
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
        if (credential == null) {
            throw failure(MODEL, "BLOCKED", "E_MODEL_UNAVAILABLE", "ENVIRONMENT", "credential reference is not known");
        }
        var limits = state.execution.stage(MODEL);
        if (!limits.keySet().containsAll(List.of("max_input_tokens", "max_output_tokens", "max_attempts"))) {
            throw rejected(REQUEST, "E_REQUEST_SCHEMA", "MODEL requires input, output and attempt limits");
        }
        long input = Wire.limit(limits.get("max_input_tokens"));
        long output = Wire.limit(limits.get("max_output_tokens"));
        if (Wire.limit(limits.get("max_attempts")) == 0 || input == 0 || output < 16) {
            throw resource(REQUEST, "MODEL limits cannot support a Responses request");
        }
        Object declaredContext = Wire.value(model, "context_limit");
        if (declaredContext == null) {
            throw failure(REQUEST, "BLOCKED", "E_REQUIRED_UNRESOLVED", "ENVIRONMENT",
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
        return new OpenAi.Config(Wire.str(connection, "endpoint"), Wire.str(model, "model_id"), Json.text(credential),
                state.remaining(MODEL), input, output, state.outputBytes(MODEL), structured, sampling);
    }

    private static RunState.Step<byte[]> generate(RunState state, RequestPlan plan, String operation,
            List<OpenAi.Message> messages) {
        OpenAi.Config config = config(state, plan, operation);
        var prompt = state.json(MODEL, "prompt-messages.json", messages.stream()
                .map(message -> obj("role", message.role(), "content", message.content())).toList());
        Path credentialDirectory;
        try {
            credentialDirectory = Path.of("").toAbsolutePath();
        } catch (SecurityException e) {
            throw failure(MODEL, "BLOCKED", "E_MODEL_UNAVAILABLE", "ENVIRONMENT",
                    "cannot resolve local credential directory");
        }
        state.modelStarted = true;
        var report = obj("schema", "AIC.GenerationRecord/1", "run_id", state.archive.runId(),
                "attempt_id", state.attemptId(), "model_id", plan.model.get("model_id"), "provider_id", known("openai"),
                "model_revision", unknown("provider did not disclose a model revision"), "local_or_remote", known("REMOTE"),
                "template_ref", plan.templateRef, "template_parameters", plan.model.get("template_parameters"),
                "prompt_messages_ref", prompt, "formatted_input_ref", notCreated("provider-formatted prompt is not exposed"),
                "sampling", plan.model.get("sampling"), "seed", notApplicable("no seed is sent by this adapter"),
                "tokenizer_id", unknown("provider count is known separately from tokenizer identity"),
                "context_limit", plan.model.get("context_limit"), "max_output_limit", Wire.u64(config.maxOutputTokens()),
                "started_at", unknown("transport timestamp unavailable"), "ended_at", unknown("transport timestamp unavailable"),
                "status", "NOT_RUN", "raw_response_ref", absent(), "candidate_content_ref", absent(),
                "extraction_rule", plan.format.extraction(), "usage", unknown("provider usage was not obtained"),
                "finish_reason", unknown("provider finish reason was not obtained"), "error", notApplicable("no provider error"));
        OpenAi.Generation observed = null;
        RunState.Failure error = null;
        try {
            observed = OpenAi.generate(config, messages, credentialDirectory);
        } catch (OpenAi.Failure provider) {
            if (provider.rawResponse() != null) {
                report.put("raw_response_ref", state.put(MODEL, "provider-response.bin", "application/octet-stream",
                        provider.rawResponse()));
            }
            error = providerFailure(provider);
        }

        byte[] candidate = new byte[0];
        if (observed != null) {
            report.put("raw_response_ref", state.put(MODEL, "provider-response.json", "application/json", observed.rawResponse()));
            report.put("model_id", observed.modelId());
            report.put("started_at", known(observed.startedAt()));
            report.put("ended_at", known(observed.endedAt()));
            report.put("finish_reason", measuredText(observed.finishReason(), "not reported by provider"));
            Long input = reportedTokens(observed.usageInputTokens());
            Long output = reportedTokens(observed.usageOutputTokens());
            if (input != null || output != null) {
                report.put("usage", known(obj("input_tokens", measured(input, "provider did not report input usage"),
                        "output_tokens", measured(output, "provider did not report output usage"),
                        "total_tokens", measured(combined(input, output), "total provider usage is not known"))));
            }
            error = generationFailure(config, observed, input, output);
            if (error == null && observed.candidateContent() != null) {
                candidate = observed.candidateContent().getBytes(StandardCharsets.UTF_8);
            }
        }
        if (error == null) {
            report.put("status", "PASS");
            if (candidate.length != 0) {
                state.modelCandidateRef = state.put(MODEL, "model-content.txt", "text/plain; charset=utf-8", candidate);
                report.put("candidate_content_ref", state.modelCandidateRef);
            }
        } else {
            report.put("status", error.status);
            report.put("error", known(error.diagnostic));
        }
        if (observed != null) {
            state.json(MODEL, "provider-observation.json", obj("preflight_input_tokens", Wire.u64(observed.preflightInputTokens()),
                    "response_id", measuredText(observed.requestId(), "not reported"),
                    "http_request_id", measuredText(observed.httpRequestId(), "not reported")));
        }
        state.generationRef = state.json(MODEL, "generation.json", report);
        if (error != null) throw error;
        return step(candidate, state.generationRef);
    }

    private static RunState.Failure generationFailure(OpenAi.Config config, OpenAi.Generation observation,
            Long input, Long output) {
        return switch (observation.status()) {
            case "completed" -> {
                boolean exceeds = input != null && Long.compareUnsigned(input, config.maxInputTokens()) > 0
                        || output != null && Long.compareUnsigned(output, config.maxOutputTokens()) > 0;
                yield exceeds ? resource(MODEL, "provider reported usage above the model reservation") : null;
            }
            case "queued", "in_progress", "unknown" -> failure(MODEL, "UNKNOWN", "E_EXTERNAL_OUTCOME_UNKNOWN",
                    "INCONCLUSIVE", "provider did not report a terminal generation outcome");
            case "incomplete" -> failure(MODEL, "INCONCLUSIVE", "E_MODEL_TRANSPORT", "INCONCLUSIVE",
                    "provider generation was incomplete");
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
        Candidate candidate = plan.format.extraction().equals("SOURCE_AND_RELATIONS")
                ? structuredCandidate(modelContent) : new Candidate(modelContent, List.of());
        if (candidate.source().length > Math.min(state.outputBytes(EXTRACT), Wire.SOURCE_BYTES)) {
            throw resource(EXTRACT, "candidate exceeds the explicit source bound");
        }
        var raw = state.put(EXTRACT, plan.format.fileName(), plan.format.media(), candidate.source());
        state.extractedRef = raw;
        return step(new Extracted(candidate, raw), raw);
    }

    private static Candidate structuredCandidate(byte[] modelContent) {
        try {
            var packet = Wire.fields(Json.parse(modelContent), "source relations", "");
            List<ModelRelation> relations = new ArrayList<>();
            for (Object item : Wire.list(packet, "relations")) {
                var relation = Wire.fields(item, "clause_id symbol_ids relation_status evidence", "");
                relations.add(new ModelRelation(Wire.str(relation, "clause_id"), Wire.strings(relation, "symbol_ids"),
                        Wire.choice(relation.get("relation_status"), RELATION_STATUSES), Wire.str(relation, "evidence")));
            }
            return new Candidate(Wire.str(packet, "source").getBytes(StandardCharsets.UTF_8), relations);
        } catch (AicException error) {
            throw rejected(EXTRACT, "E_RESPONSE_FORMAT", "structured candidate does not match the selected extraction rule");
        }
    }

    private static RunState.Step<Symbol> relate(RunState state, RequestPlan plan, Extracted extracted) {
        var clauses = Wire.list(state.request, "clauses").stream().map(Json::object)
                .map(clause -> Wire.str(clause, "clause_id")).toList();
        var records = relationRecords(clauses, extracted.candidate().relations());
        var relationRef = state.json(RELATION, "intent-relations.json", records);
        state.relations = records;
        var metadata = obj("schema", "AIC.SymbolArtifact/1", "format_id", plan.format.id(),
                "format_version", plan.format.version(), "raw_source", extracted.ref(),
                "semantic_profile", plan.semanticRef, "intent_relation_ref", relationRef);
        if (plan.editBase != null) metadata.put("edit_base", state.originalEditBase);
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
                throw rejected(RELATION, "E_RESPONSE_FORMAT", "relationship has unknown clause or lacks evidence");
            }
            if (records.putIfAbsent(relation.clauseId(), relation) != null) {
                throw rejected(RELATION, "E_RESPONSE_FORMAT", "duplicate clause relationship");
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
            error = validationFailure(failure, extracted.ref());
            failedPhase = validationPhase(failure.code);
            error.diagnostic.put("phase", known(failedPhase));
            var span = diagnosticSpan(failure, source, extracted.ref());
            if (span != null) error.diagnostic.put("span", known(span));
        }
        var ir = error == null ? state.json(VALIDATE, "validated-ir.json", Core.snapshot(module)) : absent();
        var phases = new ArrayList<Map<String, Object>>();
        for (String phase : VALIDATION_PHASES) {
            String status = error == null ? "PASS" : phase.equals(failedPhase) ? error.status : "NOT_RUN";
            phases.add(obj("phase", phase, "status", status));
        }
        var report = state.json(VALIDATE, "validation.json", obj("schema", "AIC.ValidationReport/1", "symbol_ref", symbol.ref(),
                "format_profile_ref", plan.formatRef, "semantic_profile_ref", plan.semanticRef, "target_profile_ref", plan.targetRef,
                "phase_results", phases, "diagnostics", error == null ? List.of() : List.of(error.diagnostic), "validated_ir_ref", ir));
        if (error != null) throw error;
        for (var relation : state.relations) {
            for (Object value : Wire.list(relation, "symbol_ids_or_spans")) {
                var location = Json.object(value);
                if ("ID".equals(location.get("kind")) && !Core.resolves(module, Wire.str(location, "id"))) {
                    throw rejected(VALIDATE, "E_RESPONSE_FORMAT", "a declared symbol relationship refers to an undefined identity");
                }
            }
        }
        if (plan.editBase != null) {
            try {
                Core.checkEdit(plan.editBase, module, plan.editContract, operation);
            } catch (AicException failure) {
                state.requestOracle.put("verdict", "FAIL");
                assertion(state, "FAIL", "candidate exceeds the approved edit scope");
                throw editFailure(failure);
            }
            assertion(state, "PASS", "candidate complies with the declared structural edit contract");
        }
        if (scope != null) {
            try {
                Core.checkEdit(scope.base(), module, scope.contract(), "REPAIR");
            } catch (AicException failure) {
                throw editFailure(failure);
            }
        }
        byte[] canonical;
        try {
            canonical = plan.format.canonical(module);
        } catch (AicException failure) {
            throw validationFailure(failure, extracted.ref());
        }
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

    private static RunState.Failure validationFailure(AicException error, Map<String, Object> source) {
        var result = switch (error.code) {
            case "E_DEADLINE", "E_TIMEOUT" -> failure(VALIDATE, "TIMEOUT", "E_DEADLINE", "LIMIT", error.getMessage());
            case "E_LIMIT" -> failure(VALIDATE, "LIMIT", error.code, "LIMIT", error.getMessage());
            case "E_UNSUPPORTED_OP", "E_VERSION", "E_UNSUPPORTED_VERSION" ->
                    failure(VALIDATE, "UNSUPPORTED", error.code, "UNSUPPORTED", error.getMessage());
            default -> rejected(VALIDATE, error.code, error.getMessage());
        };
        result.diagnostic.put("native_code", known(error.code));
        result.diagnostic.put("source_ref", source);
        return result;
    }

    private static String validationPhase(String code) {
        return switch (code) {
            case "E_ENCODING" -> "ENCODING";
            case "E_LIMIT" -> "CAPACITY";
            case "E_TYPE" -> "TYPE";
            case "E_CFG" -> "CFG";
            case "E_PHI" -> "PHI";
            case "E_SSA" -> "SSA";
            case "E_TARGET" -> "TARGET";
            case "E_LEX" -> "LEX";
            default -> "PARSE";
        };
    }

    private static Map<String, Object> diagnosticSpan(AicException error, byte[] source, Map<String, Object> ref) {
        if (error.line < 1 || error.column < 1) return null;
        int prefix = 0;
        for (int line = 1; line < error.line && prefix < source.length; line++) {
            while (prefix < source.length && source[prefix++] != '\n') {
                // Keep byte offsets in the original source, including CRLF and UTF-8.
            }
        }
        long start = prefix + (long) error.column - 1;
        if (start > source.length) return null;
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
