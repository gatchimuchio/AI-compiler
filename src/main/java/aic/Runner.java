package aic;

import static aic.Archive.known;
import static aic.Archive.notApplicable;
import static aic.Archive.notCreated;
import static aic.Archive.unknown;
import static aic.Json.obj;
import static aic.RunState.absent;

import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

final class Runner {
    private static final String LINK = "LINK";
    private static final String EXECUTE = "EXECUTE";
    private static final String ORACLE = "ORACLE";
    private static final String INTERPRETER_METHOD = "AIC interpreter";
    private static final String INTERPRETER_PROVENANCE = "reference evaluator shares parser, IR and validator";
    private static final BuildBackend GNU_BACKEND = (module, targetProfile, assembler, workDirectory, limits) ->
            Native.build(module, Wire.str(targetProfile, "id"), assembler, workDirectory, limits);

    /** Accepts validated IR and returns an object checked against the selected producer profile. */
    @FunctionalInterface
    interface BuildBackend {
        Native.Build build(Core.Module module, Map<String, Object> targetProfile, Path assembler,
                           Path workDirectory, Native.Limits limits);
    }

    record Outcome(Map<String, Object> response, int exitCode) {}
    record OraclePlan(Map<String, Object> record, List<Long> expected, Map<String, Object> planRef,
                      Map<String, Object> expectedRef, Map<String, StructureExpectation.Check> structure) {}
    record NativePlan(Path linker, List<Long> inputs, Map<String, Object> bankRef, Map<String, Object> linkerProfile,
                      Map<String, Object> consumerProfile, Map<String, Object> hostRef,
                      OraclePlan symbol, OraclePlan request) {}
    private record Built(byte[] object, Map<String, Object> ref) {}
    private record Linked(Native.Link result, Map<String, Object> binary, Map<String, Object> record,
                          List<Map<String, Object>> inputs) {}
    private record Observed(List<Long> outputs, Map<String, Object> ref) {}

    private Runner() {}

    static Outcome response(String command, Map<String, Object> result, String status,
                            List<Map<String, Object>> diagnostics) {
        int exitCode = switch (status) {
            case "VERIFIED_WITHIN_SCOPE" -> 0;
            case "REJECTED" -> 2;
            case "FAILED" -> 3;
            case "BLOCKED" -> 4;
            case "INCONCLUSIVE", "COMPILED_UNVERIFIED" -> 5;
            case "INTERRUPTED_UNKNOWN" -> 6;
            default -> throw new IllegalArgumentException(status);
        };
        return new Outcome(obj("schema", "AIC.CommandResponse/1", "command", command.toLowerCase(Locale.ROOT), "result", result,
                "overall_status", status, "diagnostics", diagnostics), exitCode);
    }

    static Outcome failure(String command, RunState.Failure failure) {
        return response(command, absent(), failure.overall(), List.of(failure.diagnostic));
    }

    static Outcome run(Path requestPath, Path resultDirectory) {
        return run(requestPath, resultDirectory, OpenAi.INSTANCE);
    }

    static Outcome run(Path requestPath, Path resultDirectory, ModelAdapter adapter) {
        return run(requestPath, resultDirectory, adapter, GNU_BACKEND);
    }

    static Outcome run(Path requestPath, Path resultDirectory, ModelAdapter adapter, BuildBackend backend) {
        long began = System.nanoTime();
        RequestPlan.confirmNativeHost();
        Path root = requestPath.toAbsolutePath().normalize().getParent();
        byte[] source = Archive.readFile(requestPath, Wire.RECORD_BYTES);
        var request = Wire.request(source);
        byte[] policy = RequestPlan.profile(root, request, "execution_profile");
        var execution = Wire.execution(policy);
        RunState.authorizeStorage(execution);
        var archive = Archive.create(Path.of(Wire.str(execution.profile(), "allowed_output_root")),
                resultDirectory, execution.artifactBytes());
        var state = new RunState(request, execution, archive, began);
        String overall;
        RunState.Failure error = null;
        try {
            state.requestRef = state.put("REQUEST_CHECK", "request.json", "application/json", source);
            var plan = state.stage("REQUEST_CHECK", List.of(state.requestRef), () -> {
                var proposed = RequestPlan.read(state, root, policy);
                ModelPipeline.preflight(state, proposed, adapter);
                return new RunState.Step<>(proposed, List.of(proposed.originalRef, proposed.formatRef,
                        proposed.targetRef, proposed.referenceSnapshotsRef, proposed.modelRef, proposed.semanticRef));
            });
            overall = ModelPipeline.execute(state, plan, adapter, backend);
        } catch (RunState.Failure failure) {
            error = failure;
            overall = failure.overall();
        } catch (AicException failure) {
            error = RunState.from("REQUEST_CHECK", failure);
            overall = error.overall();
        } catch (InvalidPathException failure) {
            error = new RunState.Failure("REQUEST_CHECK", "REJECTED", "E_REQUEST_SCHEMA", "INVALID", "invalid path");
            overall = error.overall();
        }
        return state.finish("RUN", overall, error);
    }

    static Map<String, Object> readResult(Path path) {
        return Json.object(Json.parse(Archive.readResult(path, Wire.RECORD_BYTES)));
    }

    static Outcome inspect(Path path) {
        byte[] bytes = Archive.readResult(path, Wire.RECORD_BYTES);
        var result = Json.object(Json.parse(bytes));
        Path resolved = path.toAbsolutePath().normalize();
        Object applied = Wire.value(result, "limits_applied");
        long max = applied == null ? Wire.RECORD_BYTES : Wire.limit(Json.object(applied).get("total_artifact_bytes"));
        List<Map<String, Object>> availability = new ArrayList<>();
        List<Map<String, Object>> findings = new ArrayList<>();
        List<Map<String, Object>> diagnostics = new ArrayList<>();
        for (Object item : Wire.list(result, "artifacts")) {
            var finding = Archive.inspectRef(resolved.getParent(), Wire.ref(item), max);
            availability.add(finding.current());
            if (finding.hashFinding() != null) {
                var hash = finding.hashFinding();
                findings.add(hash);
                if ("MISSING".equals(hash.get("status"))) {
                    var failure = new RunState.Failure("REQUEST_CHECK", "BLOCKED", "E_ARTIFACT_MISSING",
                            "ENVIRONMENT", "recorded artifact no longer has retrievable bytes");
                    failure.diagnostic.put("source_ref", finding.current());
                    diagnostics.add(failure.diagnostic);
                }
            }
        }
        var ref = Archive.present(Wire.str(result, "run_id") + ":result.json", "application/json", bytes, resolved.toString());
        String status = Wire.choice(result.get("overall_status"), Wire.OVERALL);
        var response = response("INSPECT", ref, status, diagnostics).response();
        response.put("inspection", obj("original_status", status, "current_artifact_availability", availability,
                "hash_findings", findings));
        response.put("extensions", obj("aic.commit_observation", Archive.commitObservation(resolved)));
        return new Outcome(response, 0);
    }

    static String buildAndObserve(RunState state, RequestPlan plan, Core.Module module, Map<String, Object> irRef,
                                  BuildBackend backend) {
        String stage = "BUILD";
        Built built = state.stage(stage, List.of(irRef, plan.nativePlan.hostRef(), plan.targetRef, plan.referenceSnapshotsRef), () -> {
            final Native.Build generated;
            try {
                generated = backend.build(module, plan.targetProfile, plan.assembler, state.archive.dir(),
                        state.nativeLimits(stage));
            } catch (AicException e) {
                throw nativeToolFailure(state, stage, "assembler", e, irRef);
            }
            var assembly = state.put(stage, "output.s", "text/x-asm", generated.assembly());
            var object = state.put(stage, "output.o", "application/x-elf", generated.object());
            var stdout = state.put(stage, "assembler.stdout", "application/octet-stream", generated.stdout());
            var stderr = state.put(stage, "assembler.stderr", "application/octet-stream", generated.stderr());
            var provenance = BuildProvenance.capture(state, stage);
            Map<String, Object> environment = new LinkedHashMap<>();
            generated.environment().forEach((name, value) -> environment.put(name, known(value)));
            var tool = generated.assembler();
            var record = obj("schema", "AIC.BuildRecord/1",
                    "compiler_source_commit", provenance.sourceCommit(), "dirty_diff_ref", provenance.dirtyDiff(),
                    "compiler_binary_sha256", provenance.binaryHash(), "build_toolchain", provenance.toolchain(),
                    "semantic_input_ref", irRef, "validated_profile_refs",
                    obj("format_profile_ref", plan.formatRef, "semantic_profile_ref", plan.semanticRef,
                            "target_profile_ref", plan.targetRef, "reference_snapshots_ref", plan.referenceSnapshotsRef),
                    "host_profile_ref", plan.nativePlan.hostRef(),
                    "tool_executable_path", tool.path().toString(), "tool_version", known(tool.version()),
                    "tool_sha256", known(tool.sha256()), "argv", generated.argv(), "relevant_environment", known(environment),
                    "assembly_ref", assembly, "object_ref", object, "status", "PASS", "diagnostics", List.of());
            state.buildRef = state.json(stage, "build.json", record);
            return new RunState.Step<>(new Built(generated.object(), object), List.of(assembly, object, state.buildRef, stdout, stderr));
        });
        return observe(state, module, built.object(), built.ref(), plan.nativePlan, plan.editBase, state.originalEditBase);
    }

    static String observe(RunState state, Core.Module module, byte[] object, Map<String, Object> objectRef, NativePlan plan,
                          Core.Module originalEditBase, Map<String, Object> originalEditBaseRef) {
        if (plan.inputs() == null || plan.linker() == null) return "COMPILED_UNVERIFIED";
        Linked linked = state.stage(LINK, List.of(objectRef, plan.linkerProfile(), plan.hostRef()), () -> {
            final Native.Link link;
            try {
                link = Native.link(object, Wire.str(objectRef, "sha256"), plan.linker(), state.archive.dir(), state.nativeLimits(LINK));
            } catch (AicException e) {
                throw nativeToolFailure(state, LINK, "link", e, objectRef);
            }
            var binary = state.put(LINK, "consumer.elf", "application/x-elf", link.binary());
            var harness = state.put(LINK, "consumer.cpp", "text/x-c++", link.harness());
            var probe = state.put(LINK, "abi-probe.S", "text/x-asm", link.abiProbe());
            state.put(LINK, "link.stdout", "application/octet-stream", link.stdout());
            state.put(LINK, "link.stderr", "application/octet-stream", link.stderr());
            var inputs = List.of(objectRef, harness, probe);
            var record = state.json(LINK, "link.json", obj("schema", "AIC.LinkRecord/1",
                    "tool_executable_path", link.linker().path().toString(), "tool_version", link.linker().version(),
                    "tool_sha256", link.linker().sha256(), "argv", link.argv(),
                    "relevant_environment", link.environment(), "link_inputs", inputs,
                    "consumer_binary_ref", binary, "object_ref", objectRef));
            return new RunState.Step<>(new Linked(link, binary, record, inputs), List.of(binary, harness, probe, record));
        });
        Observed observed = state.stage(EXECUTE, List.of(linked.binary(), plan.bankRef(), plan.consumerProfile()), () -> {
            final Native.Execution run;
            try {
                run = Native.execute(linked.result().binary(), Wire.str(linked.binary(), "sha256"), plan.inputs(),
                        state.archive.dir(), state.nativeLimits(EXECUTE));
            } catch (AicException e) {
                throw nativeFailure(EXECUTE, e, linked.binary());
            }
            return recordConsumer(state, objectRef, plan, linked, run);
        });
        var oracleInputs = new ArrayList<>(List.of(state.symbolRef, plan.bankRef(), observed.ref()));
        if (plan.symbol() != null) oracleInputs.addAll(List.of(plan.symbol().planRef(), plan.symbol().expectedRef()));
        if (plan.request() != null) {
            oracleInputs.addAll(List.of(plan.request().planRef(), plan.request().expectedRef()));
            if (Wire.present(originalEditBaseRef) && plan.request().structure().values().stream()
                    .anyMatch(StructureExpectation.EditResult.class::isInstance)) oracleInputs.add(originalEditBaseRef);
        }
        return state.stage(ORACLE, oracleInputs, () -> oracles(state, module, observed, plan, originalEditBase));
    }

    private static RunState.Step<Observed> recordConsumer(RunState state, Map<String, Object> objectRef,
            NativePlan plan, Linked linked, Native.Execution run) {
        var diagnostic = run.diagnostic() == null ? null : nativeFailure(EXECUTE, run.diagnostic(), linked.binary());
        var exitObservation = obj("observed_exit", run.exitKind(), "termination_confirmed", run.terminationObserved());
        var refs = new ArrayList<Map<String, Object>>();
        Map<String, Object> observedRef = notCreated("consumer was not started");
        try {
            refs.add(state.jsonObservation(EXECUTE, "consumer-exit.json", exitObservation));
            boolean started = !run.exitKind().equals("NOT_STARTED");
            var stdout = started ? state.putObservation(EXECUTE, "consumer.stdout", "application/octet-stream", run.stdout())
                    : notCreated("consumer was not started");
            var stderr = started ? state.putObservation(EXECUTE, "consumer.stderr", "application/octet-stream", run.stderr())
                    : notCreated("consumer was not started");
            if (started) {
                observedRef = state.jsonObservation(EXECUTE, "observed-outputs.json", run.decoded().stream().map(Wire::u64).toList());
                refs.add(observedRef);
            }
            var decoder = state.jsonObservation(EXECUTE, "decoder.json", obj("schema", "AIC.DecoderProfile/1",
                    "id", "u64-canonical-lines", "version", "1"));
            var record = consumerRecord(state, objectRef, plan, linked, run);
            record.put("stdout", stdout);
            record.put("stderr", stderr);
            record.put("decoder_profile", decoder);
            record.put("status", diagnostic == null ? "PASS" : diagnostic.status);
            state.consumerRef = state.jsonObservation(EXECUTE, "consumer.json", record);
            refs.add(state.consumerRef);
        } catch (RunState.Failure recording) {
            if (diagnostic == null) throw recording;
            exitObservation.put("recording_diagnostic", recording.diagnostic);
        }
        if (diagnostic != null) {
            diagnostic.diagnostic.put("observed", known(exitObservation));
            refs.forEach(diagnostic::evidence);
            throw diagnostic;
        }
        return new RunState.Step<>(new Observed(run.decoded(), observedRef), refs);
    }

    private static Map<String, Object> consumerRecord(RunState state, Map<String, Object> objectRef,
            NativePlan plan, Linked linked, Native.Execution run) {
        String exit = switch (run.exitKind()) {
            case "SUCCESS", "NON_ZERO" -> "CODE";
            case "TIMEOUT" -> "TIMEOUT";
            case "NOT_STARTED" -> "NOT_STARTED";
            default -> "UNKNOWN";
        };
        String abi = switch (run.abiObservation()) {
            case "PASSED" -> "PASS";
            case "REGISTER_OR_STACK_FAILURE", "CONTROL_STATE_FAILURE" -> "FAIL";
            default -> "NOT_RUN";
        };
        List<Map<String, Object>> values = new ArrayList<>();
        for (int i = 0; i < Math.min(run.decoded().size(), plan.inputs().size()); i++) {
            values.add(obj("input", Wire.u64(plan.inputs().get(i)), "output", Wire.u64(run.decoded().get(i))));
        }
        return obj("schema", "AIC.ConsumerRecord/1", "object_ref", objectRef, "linker_profile", plan.linkerProfile(),
                "link_inputs", linked.inputs(), "link_argv", linked.result().argv(), "consumer_binary_ref", linked.binary(),
                "execution_host", plan.hostRef(), "execution_mode", "NATIVE", "input_bank_ref", plan.bankRef(),
                "budget", state.execution.stage(EXECUTE), "exit_kind", exit, "exit_code_or_signal",
                exit.equals("CODE") && run.exitCode() != null ? known(Wire.u64(run.exitCode()))
                        : exit.equals("NOT_STARTED") ? notApplicable("consumer was not started")
                        : unknown("exit code or signal was not established"),
                "decoded_observations", values,
                "abi_observations", List.of(assertion("sysv_abi_probe", abi, "C++20 consumer and SysV AMD64 probe")));
    }

    private static RunState.Step<String> oracles(RunState state, Core.Module module, Observed observed, NativePlan plan,
                                               Core.Module originalEditBase) {
        long perInput = Wire.limit(state.execution.stage(ORACLE).get("max_steps")) / plan.inputs().size();
        List<Long> interpreted = new ArrayList<>();
        boolean limited = perInput == 0;
        if (!limited) {
            for (long input : plan.inputs()) {
                try {
                    state.remaining(ORACLE);
                    interpreted.add(Core.evaluate(module, input, perInput));
                } catch (AicException failure) {
                    if (!failure.code.equals("E_FUEL_EXHAUSTED")) throw failure;
                    limited = true;
                    break;
                }
            }
        }
        String interpretation = limited ? "INCONCLUSIVE" : verdict(interpreted.equals(observed.outputs()));
        var expectedRef = limited ? notCreated("reference evaluation exhausted its finite allowance")
                : state.json(ORACLE, "interpreter-expected.json", interpreted.stream().map(Wire::u64).toList());
        var verification = Wire.map(state.request, "verification");
        Object domain = Wire.value(verification, "input_domain");
        state.symbolOracle = oracle("symbol_semantics", state.symbolRef, plan.bankRef(), expectedRef, observed.ref(),
                INTERPRETER_METHOD, INTERPRETER_PROVENANCE,
                "FAIL".equals(interpretation) ? "FAIL" : "INCONCLUSIVE",
                List.of(assertion("ordered_u64_outputs", interpretation, "compare every declared input in order")));
        if (plan.symbol() != null) {
            var expectation = plan.symbol();
            boolean bound = independentExpectation(expectation.record(), domain);
            String comparison = bound ? verdict(expectation.expected().equals(observed.outputs())) : "INCONCLUSIVE";
            var assertions = new ArrayList<>(List.of(
                    assertion("ordered_u64_outputs", comparison, "compare declared independent outputs in bank order"),
                    assertion("interpreter_comparison", interpretation, "compare evaluated IR with native execution")));
            appendUnverifiedAssertions(assertions, expectation.record());
            state.symbolOracle = oracle("symbol_semantics", expectation.planRef(), plan.bankRef(), expectation.expectedRef(),
                    observed.ref(), "AIC interpreter and declared symbol observations",
                    bound ? "caller declared independent expectations; the reference evaluator shares the compiler IR"
                            : "the supplied plan does not establish independent expectations for this input domain",
                    assertionVerdict(assertions), assertions);
        }
        var domainValue = domain == null ? unknown("the request did not declare an input domain") : known(domain);
        state.symbolOracle.put("domain", domainValue);

        if (plan.request() != null) {
            var expectation = plan.request();
            boolean independent = independentExpectation(expectation.record(), domain);
            var assertions = requestAssertions(state, module, expectation, observed.outputs(), independent, originalEditBase);
            String requestVerdict = assertionVerdict(assertions);
            if ("PASS".equals(requestVerdict) && !Wire.list(verification, "unverified_conditions").isEmpty()) {
                requestVerdict = "INCONCLUSIVE";
            }
            state.requestOracle = oracle("request_semantics", expectation.planRef(), plan.bankRef(), expectation.expectedRef(),
                    observed.ref(), expectation.structure().isEmpty() ? "declared request expectations"
                            : "declared request expectations and typed IR structure checks",
                    independent
                            ? "caller declared expectations independent of generated IR and execution"
                            : "the supplied plan does not establish independent expectations for this input domain",
                    requestVerdict, assertions);
            var limits = new ArrayList<>(Wire.list(verification, "unverified_conditions"));
            if (limits.isEmpty()) limits.add(expectation.structure().isEmpty() ? "No claim outside this finite input bank."
                    : "Numeric observations cover only this finite input bank.");
            if (!expectation.structure().isEmpty()) {
                limits.add("Structural evidence covers the declared conditions on the validated IR shared with the compiler.");
            }
            state.requestOracle.put("limits", limits);
        } else {
            state.requestOracle.put("verdict", "INCONCLUSIVE");
            state.requestOracle.put("input_bank_ref", plan.bankRef());
            state.requestOracle.put("observed_ref", observed.ref());
            state.requestOracle.put("limits", List.of("No independent request expectation was provided."));
        }
        state.requestOracle.put("domain", domainValue);
        var symbolReport = state.json(ORACLE, "symbol-oracle.json", state.symbolOracle);
        var requestReport = state.json(ORACLE, "request-oracle.json", state.requestOracle);
        Object symbol = state.symbolOracle.get("verdict");
        Object request = state.requestOracle.get("verdict");
        if ("FAIL".equals(symbol) || "FAIL".equals(request)) {
            throw new RunState.Failure(ORACLE, "FAIL", "E_ORACLE_MISMATCH", "EXECUTION",
                    "native execution or the validated symbol contradicts a required oracle assertion")
                    .evidence(symbolReport).evidence(requestReport);
        }
        if ("PASS".equals(symbol) && "PASS".equals(request)) {
            return new RunState.Step<>("VERIFIED_WITHIN_SCOPE", List.of(symbolReport, requestReport));
        }
        throw new RunState.Failure(ORACLE, "INCONCLUSIVE", limited ? "E_RESOURCE_LIMIT" : "E_ORACLE_UNAVAILABLE",
                limited ? "LIMIT" : "INCONCLUSIVE", "required oracle coverage was not established")
                .evidence(symbolReport).evidence(requestReport);
    }

    private static List<Map<String, Object>> requestAssertions(RunState state, Core.Module module, OraclePlan expectation,
                                                               List<Long> observed, boolean independent,
                                                               Core.Module originalEditBase) {
        var plan = expectation.record();
        var structural = Wire.list(state.requestOracle, "assertions").stream().map(Json::object).toList();
        var requiredIds = new HashSet<String>();
        for (Object item : Wire.list(plan, "assertions")) {
            var declared = Json.object(item);
            if (Wire.yes(declared.get("required"))) requiredIds.add(Wire.str(declared, "assertion_id"));
        }
        var representedIds = new HashSet<String>();
        for (var relation : state.relations) {
            if ("REPRESENTED".equals(relation.get("relation_status"))) representedIds.add(Wire.str(relation, "clause_id"));
        }
        boolean rawBound = Wire.ref(plan.get("source_ref")).equals(Wire.ref(state.request.get("original_request")));
        boolean goalBound = rawBound && independent && requiredIds.contains("goal");
        var structure = rawBound && independent && !expectation.structure().isEmpty()
                ? new StructureChecks(module, originalEditBase) : null;
        String numeric = goalBound ? verdict(expectation.expected().equals(observed)) : "INCONCLUSIVE";
        var results = new LinkedHashMap<String, Map<String, Object>>();
        for (var declared : structural) results.put(Wire.str(declared, "assertion_id"), declared);
        results.put("ordered_u64_outputs", assertion("ordered_u64_outputs", numeric,
                "compare independently supplied outputs for the declared bank"));
        results.put("goal", assertion("goal", numeric, goalBound ? "ground the finite output comparison in the original request goal"
                : "the expectation does not establish evidence for the original request goal"));
        Set<String> operations = operations(module);
        Object editPreservation = results.containsKey("edit_preservation") ? results.get("edit_preservation").get("verdict") : null;
        String goalMeaning = Wire.str(Wire.map(state.request, "goal"), "meaning");
        for (Object item : Wire.list(state.request, "clauses")) {
            state.remaining(ORACLE);
            var clause = Json.object(item);
            String id = Wire.str(clause, "clause_id");
            boolean required = Wire.yes(clause.get("required"));
            String meaning = Wire.str(clause, "meaning");
            String kind = Wire.str(clause, "kind");
            String capability = Wire.capability(clause);
            var check = expectation.structure().get(id);
            String proven = "INCONCLUSIVE";
            String explanation = "no independent check establishes this clause";
            if ("RESOLVED".equals(clause.get("resolution"))) {
                if (check != null) {
                    explanation = "evaluate the bound caller-supplied structural condition on the validated IR";
                    if (structure != null && (!(check instanceof StructureExpectation.EditResult)
                            || originalEditBase != null)) {
                        proven = verdict(structure.matches(check));
                    } else {
                        explanation = "insufficient independent evidence or original edit base for the structural condition";
                    }
                } else if (capability != null) {
                    proven = verdict(operations.contains(capability));
                    explanation = "check the required operation in the validated symbol";
                } else if ("PRESERVE".equals(kind) && "edit_preservation".equals(meaning)) {
                    if (editPreservation instanceof String evidenceVerdict) proven = evidenceVerdict;
                    explanation = "compare the validated symbol with the immutable edit contract";
                } else if (("GOAL".equals(kind) || "CONSTRAINT".equals(kind)) && meaning.equals(goalMeaning)) {
                    proven = numeric;
                    explanation = "this clause has the same meaning as the bound finite goal";
                }
            }
            if (check == null && "PASS".equals(proven)
                    && (!representedIds.contains(id) || required && !requiredIds.contains(id))) {
                proven = "INCONCLUSIVE";
            }
            var existing = results.get(id);
            if (existing == null) {
                results.put(id, obj("assertion_id", id, "required", required, "verdict", proven, "explanation", explanation));
            } else if (required) {
                String other = Wire.str(existing, "verdict");
                String both = "FAIL".equals(other) || "FAIL".equals(proven) ? "FAIL"
                        : "PASS".equals(other) && "PASS".equals(proven) ? "PASS" : "INCONCLUSIVE";
                results.put(id, assertion(id, both, Wire.str(existing, "explanation") + ". Also " + explanation));
            }
        }
        var assertions = new ArrayList<>(results.values());
        appendUnverifiedAssertions(assertions, plan);
        return assertions;
    }

    private static boolean independentExpectation(Map<String, Object> plan, Object domain) {
        return domain instanceof String inputDomain && !inputDomain.isBlank()
                && domain.equals(Wire.value(plan, "domain"))
                && Wire.value(plan, "method") instanceof String method && !method.isBlank()
                && !declaresSharedProvenance(method)
                && Wire.value(plan, "independence") instanceof String independence && !independence.isBlank()
                && !declaresSharedProvenance(independence);
    }

    private static boolean declaresSharedProvenance(String provenance) {
        String declared = provenance.strip();
        return declared.equalsIgnoreCase("MODEL_ASSERTION") || declared.equalsIgnoreCase(INTERPRETER_METHOD)
                || declared.equalsIgnoreCase(INTERPRETER_PROVENANCE);
    }

    private static void appendUnverifiedAssertions(List<Map<String, Object>> results, Map<String, Object> plan) {
        var ids = new HashSet<Object>();
        for (var result : results) ids.add(result.get("assertion_id"));
        for (Object item : Wire.list(plan, "assertions")) {
            var declared = Json.object(item);
            String id = Wire.str(declared, "assertion_id");
            if (ids.add(id)) {
                results.add(obj("assertion_id", id, "required", declared.get("required"), "verdict", "INCONCLUSIVE",
                        "explanation", "the declared assertion has no supported evidence check"));
            }
        }
    }

    private static String assertionVerdict(List<Map<String, Object>> assertions) {
        if (assertions.stream().anyMatch(a -> Wire.yes(a.get("required")) && "FAIL".equals(a.get("verdict")))) return "FAIL";
        if (assertions.stream().anyMatch(a -> Wire.yes(a.get("required")) && !"PASS".equals(a.get("verdict")))) {
            return "INCONCLUSIVE";
        }
        return "PASS";
    }

    private static Set<String> operations(Core.Module module) {
        var used = new HashSet<String>();
        for (var block : module.blocks()) {
            var terminator = block.terminator().kind();
            if (terminator instanceof Core.Branch) used.add("br");
            else if (terminator instanceof Core.BranchIf) used.add("br.if");
            else if (terminator instanceof Core.Return) used.add("ret.u64");
            for (var instruction : block.instructions()) {
                var kind = instruction.kind();
                if (kind instanceof Core.Constant) used.add("const.u64");
                else if (kind instanceof Core.Binary binary) used.add(binary.operation().text);
                else if (kind instanceof Core.Phi) used.add("phi.u64");
            }
        }
        return used;
    }

    private static RunState.Failure nativeFailure(String stage, AicException error, Map<String, Object> source) {
        RunState.Failure failure = switch (error.code) {
            case "E_TIMEOUT", "E_DEADLINE" -> new RunState.Failure(stage, "TIMEOUT", "E_DEADLINE", "LIMIT", error.getMessage());
            case "E_LIMIT", "E_RESOURCE_LIMIT" -> new RunState.Failure(stage, "LIMIT",
                    stage.equals("BUILD") ? error.code : "E_RESOURCE_LIMIT", "LIMIT", error.getMessage());
            case "E_ARTIFACT_HASH" -> new RunState.Failure(stage, "FAIL", error.code, "OUTPUT", error.getMessage());
            case "E_ARTIFACT_CONFLICT" -> new RunState.Failure(stage, "FAIL", error.code, "CONFLICT", error.getMessage());
            case "E_CONSUMER_PROTOCOL", "E_CONSUMER_DECODE" ->
                    new RunState.Failure(stage, "FAIL", "E_CONSUMER_DECODE", "OUTPUT", error.getMessage());
            case "E_TARGET" -> new RunState.Failure(stage, "UNSUPPORTED", "E_TARGET", "UNSUPPORTED", error.getMessage());
            default -> {
                String code = stage.equals(LINK) ? "E_LINK" : stage.equals(EXECUTE) ? "E_CONSUMER_EXECUTION" : error.code;
                String kind = stage.equals("BUILD") && "E_OUTPUT".equals(code) ? "OUTPUT" : "EXECUTION";
                yield new RunState.Failure(stage, "FAIL", code, kind, error.getMessage());
            }
        };
        failure.diagnostic.put("native_code", known(error.code));
        failure.diagnostic.put("source_ref", source);
        if ("E_TARGET".equals(error.code)) failure.diagnostic.put("phase", known("TARGET"));
        return failure;
    }

    private static RunState.Failure nativeToolFailure(RunState state, String stage, String slot,
                                                      AicException error, Map<String, Object> source) {
        var failure = nativeFailure(stage, error, source);
        var invocation = error.nativeInvocation;
        if (invocation == null) return failure;
        var process = obj("argv", invocation.argv(), "started", invocation.started(), "exit_value",
                !invocation.started() ? notApplicable("child did not start")
                        : invocation.exitValue() == null ? unknown("child exit value was not observed")
                        : known(Integer.toString(invocation.exitValue())));
        failure.diagnostic.put("observed", known(process));
        if (!invocation.started()) return failure;
        try {
            var stdout = state.put(stage, slot + ".stdout", "application/octet-stream", invocation.stdout());
            failure.evidence(stdout);
            process.put("stdout", stdout);
            var stderr = state.put(stage, slot + ".stderr", "application/octet-stream", invocation.stderr());
            failure.evidence(stderr);
            process.put("stderr", stderr);
        } catch (AicException | RunState.Failure saveFailure) {
            process.put("capture_status", unknown("not all captured tool output could be retained"));
        }
        return failure;
    }

    private static String verdict(boolean pass) {
        return pass ? "PASS" : "FAIL";
    }

    static Map<String, Object> assertion(String id, String verdict, String explanation) {
        return obj("assertion_id", id, "required", true, "verdict", verdict, "explanation", explanation);
    }

    private static Map<String, Object> oracle(String name, Map<String, Object> source, Map<String, Object> bank,
                                              Map<String, Object> expected, Map<String, Object> observed, String method,
                                              String independence, String verdict, List<Map<String, Object>> assertions) {
        return obj("schema", "AIC.OracleReport/1", "oracle_id", name, "version", "1", "source_ref", source,
                "method", known(method), "independence", known(independence), "domain", known("declared finite input bank"),
                "input_bank_ref", bank, "expected_ref", expected, "observed_ref", observed,
                "assertions", assertions, "verdict", verdict, "limits", List.of("No claim outside this finite input bank."));
    }

}
