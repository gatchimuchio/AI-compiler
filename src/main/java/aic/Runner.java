package aic;

import static aic.Archive.known;
import static aic.Archive.notApplicable;
import static aic.Archive.notCreated;
import static aic.Archive.unknown;
import static aic.Json.obj;
import static aic.RunState.absent;
import static aic.RunState.step;

import java.net.URISyntaxException;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

final class Runner {
    private static final String LINK = "LINK";
    private static final String EXECUTE = "EXECUTE";
    private static final String ORACLE = "ORACLE";
    record Outcome(Map<String, Object> response, int exitCode) {}
    record OraclePlan(Map<String, Object> record, List<Long> expected, Map<String, Object> planRef,
                      Map<String, Object> expectedRef) {}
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
        return new Outcome(obj("schema", "AIC.CommandResponse/1", "command", command, "result", result,
                "overall_status", status, "diagnostics", diagnostics), exitCode);
    }

    static Outcome failure(String command, RunState.Failure failure) {
        return response(command, absent(), failure.overall(), List.of(failure.diagnostic));
    }

    static Outcome run(Path requestPath, Path resultDirectory) {
        long began = System.nanoTime();
        Path root = requestPath.toAbsolutePath().normalize().getParent();
        byte[] source = Archive.readFile(requestPath, Wire.RECORD_BYTES);
        var request = Wire.request(source);
        byte[] policy = RequestPlan.profile(root, request, "execution_profile");
        var execution = Wire.execution(policy);
        var archive = Archive.create(Path.of(Wire.str(execution.profile(), "allowed_output_root")),
                resultDirectory, execution.artifactBytes());
        var state = new RunState(request, execution, archive, began);
        String overall;
        RunState.Failure error = null;
        try {
            state.requestRef = state.put("REQUEST_CHECK", "request.json", "application/json", source);
            var plan = state.stage("REQUEST_CHECK", List.of(state.requestRef), () -> {
                var proposed = RequestPlan.read(state, root, policy);
                ModelPipeline.preflight(state, proposed);
                return new RunState.Step<>(proposed, List.of(proposed.originalRef, proposed.formatRef,
                        proposed.targetRef, proposed.modelRef, proposed.semanticRef));
            });
            overall = ModelPipeline.execute(state, plan);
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
        for (Object item : Wire.list(result, "artifacts")) {
            var finding = Archive.inspectRef(resolved.getParent(), Wire.ref(item), max);
            availability.add(finding.current());
            if (finding.hashFinding() != null) findings.add(finding.hashFinding());
        }
        var ref = Archive.present(Wire.str(result, "run_id") + ":result.json", "application/json", bytes, resolved.toString());
        String status = Wire.choice(result.get("overall_status"), Wire.OVERALL);
        var response = response("INSPECT", ref, status, List.of()).response();
        response.put("inspection", obj("original_status", status, "current_artifact_availability", availability,
                "hash_findings", findings));
        return new Outcome(response, 0);
    }

    static String buildAndObserve(RunState state, RequestPlan plan, Core.Module module, Map<String, Object> irRef) {
        String stage = "BUILD";
        Built built = state.stage(stage, List.of(irRef), () -> {
            var generated = Native.build(module, RequestPlan.TARGET, plan.assembler, state.archive.dir(),
                    state.nativeLimits(stage));
            var assembly = state.put(stage, "output.s", "text/x-asm", generated.assembly());
            var object = state.put(stage, "output.o", "application/x-elf", generated.object());
            state.put(stage, "assembler.stdout", "application/octet-stream", generated.stdout());
            state.put(stage, "assembler.stderr", "application/octet-stream", generated.stderr());
            var jar = compilerJar();
            var provenance = state.json(stage, "java-toolchain.json", obj(
                    "java_runtime", System.getProperty("java.runtime.version"), "java_vendor", System.getProperty("java.vendor"),
                    "java_class_release", "17", "compiler_jar_sha256", jar));
            Map<String, Object> environment = new LinkedHashMap<>();
            generated.environment().forEach((name, value) -> environment.put(name, known(value)));
            var tool = generated.assembler();
            var record = obj("schema", "AIC.BuildRecord/1",
                    "compiler_source_commit", unknown("source commit was not embedded"), "dirty_diff_ref", absent(),
                    "compiler_binary_sha256", jar, "build_toolchain", notApplicable("Java build provenance in java-toolchain.json"),
                    "semantic_input_ref", irRef, "validated_profile_refs",
                    obj("format_profile_ref", plan.formatRef, "semantic_profile_ref", plan.semanticRef,
                            "target_profile_ref", plan.targetRef), "host_profile_ref", plan.nativePlan.hostRef(),
                    "tool_executable_path", tool.path().toString(), "tool_version", known(tool.version()),
                    "tool_sha256", known(tool.sha256()), "argv", generated.argv(), "relevant_environment", known(environment),
                    "assembly_ref", assembly, "object_ref", object, "status", "PASS", "diagnostics", List.of());
            state.buildRef = state.json(stage, "build.json", record);
            return new RunState.Step<>(new Built(generated.object(), object), List.of(assembly, object, state.buildRef, provenance));
        });
        return observe(state, module, built.object(), built.ref(), plan.nativePlan);
    }

    static String observe(RunState state, Core.Module module, byte[] object, Map<String, Object> objectRef, NativePlan plan) {
        if (plan.inputs() == null || plan.linker() == null) return "COMPILED_UNVERIFIED";
        Linked linked = state.stage(LINK, List.of(objectRef, plan.linkerProfile()), () -> {
            var link = Native.link(object, Wire.str(objectRef, "sha256"), plan.linker(), state.archive.dir(), state.nativeLimits(LINK));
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
        Observed observed = state.stage(EXECUTE, List.of(linked.binary(), plan.bankRef()), () -> {
            var run = Native.execute(linked.result().binary(), Wire.str(linked.binary(), "sha256"), plan.inputs(),
                    state.archive.dir(), state.nativeLimits(EXECUTE));
            var stdout = state.put(EXECUTE, "consumer.stdout", "application/octet-stream", run.stdout());
            var stderr = state.put(EXECUTE, "consumer.stderr", "application/octet-stream", run.stderr());
            var observedRef = state.json(EXECUTE, "observed-outputs.json", run.decoded().stream().map(Wire::u64).toList());
            state.json(EXECUTE, "consumer-exit.json", obj("observed_exit", run.exitKind(),
                    "termination_confirmed", run.exitCode() != null));
            var decoder = state.json(EXECUTE, "decoder.json", obj("schema", "AIC.DecoderProfile/1",
                    "id", "u64-canonical-lines", "version", "1"));
            var diagnostic = run.diagnostic() == null ? null : RunState.from(EXECUTE, run.diagnostic());
            String exit = switch (run.exitKind()) {
                case "SUCCESS", "NON_ZERO" -> "CODE";
                case "TIMEOUT" -> "TIMEOUT";
                default -> "UNKNOWN";
            };
            String abi = switch (run.abiObservation()) {
                case "PASSED" -> "PASS";
                case "REGISTER_OR_STACK_FAILURE", "CONTROL_STATE_FAILURE" -> "FAIL";
                default -> "NOT_RUN";
            };
            List<Map<String, Object>> values = new ArrayList<>();
            for (int i = 0; i < run.decoded().size(); i++) {
                values.add(obj("input", Wire.u64(plan.inputs().get(i)), "output", Wire.u64(run.decoded().get(i))));
            }
            var record = obj("schema", "AIC.ConsumerRecord/1", "object_ref", objectRef, "linker_profile", linked.record(),
                    "link_inputs", linked.inputs(), "link_argv", linked.result().argv(), "consumer_binary_ref", linked.binary(),
                    "execution_host", plan.hostRef(), "execution_mode", "NATIVE", "input_bank_ref", plan.bankRef(),
                    "budget", state.execution.stage(EXECUTE), "exit_kind", exit, "exit_code_or_signal",
                    run.exitCode() == null ? unknown("exit code or signal not established") : known(Wire.u64(run.exitCode())),
                    "stdout", stdout, "stderr", stderr, "decoded_observations", values, "decoder_profile", decoder,
                    "abi_observations", List.of(assertion("sysv_abi_probe", abi, "C++20 consumer and SysV AMD64 probe")),
                    "status", diagnostic == null ? "PASS" : diagnostic.status);
            state.consumerRef = state.json(EXECUTE, "consumer.json", record);
            if (diagnostic != null) throw diagnostic;
            return new RunState.Step<>(new Observed(run.decoded(), observedRef), List.of(state.consumerRef, observedRef));
        });
        return state.stage(ORACLE, List.of(observed.ref()), () -> step(oracles(state, module, observed, plan)));
    }

    private static String oracles(RunState state, Core.Module module, Observed observed, NativePlan plan) {
        long perInput = Wire.limit(state.execution.stage(ORACLE).get("max_steps")) / plan.inputs().size();
        List<Long> interpreted = new ArrayList<>();
        boolean limited = perInput == 0;
        if (!limited) {
            for (long input : plan.inputs()) {
                try {
                    state.remaining(ORACLE);
                    interpreted.add(Core.evaluate(module, input, perInput));
                } catch (RunState.Failure failure) {
                    if (!failure.code.equals("E_DEADLINE")) throw failure;
                    limited = true;
                    break;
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
        state.symbolOracle = oracle("symbol_semantics", state.symbolRef, plan.bankRef(), expectedRef, observed.ref(),
                "AIC interpreter", "reference evaluator shares parser, IR and validator", interpretation,
                List.of(assertion("ordered_u64_outputs", interpretation, "compare every declared input in order")));
        if (plan.symbol() != null) {
            var expectation = plan.symbol();
            String comparison = verdict(expectation.expected().equals(observed.outputs()));
            String combined = "FAIL".equals(interpretation) || "FAIL".equals(comparison) ? "FAIL" : interpretation;
            state.symbolOracle = oracle("symbol_semantics", expectation.planRef(), plan.bankRef(), expectation.expectedRef(),
                    observed.ref(), "AIC interpreter and declared symbol observations",
                    "supplied expectations are recorded independently of the interpreter", combined,
                    List.of(assertion("ordered_u64_outputs", comparison, "compare declared expected outputs in order"),
                            assertion("interpreter_comparison", interpretation, "compare the evaluated IR with native execution")));
        }

        if (plan.request() != null) {
            var expectation = plan.request();
            boolean agrees = expectation.expected().equals(observed.outputs());
            var verification = Wire.map(state.request, "verification");
            var structural = Wire.list(state.requestOracle, "assertions").stream().map(Json::object).toList();
            boolean clauses = coversClauses(state, expectation.record(), structural);
            String requestVerdict = !agrees ? "FAIL" : clauses && Wire.value(verification, "input_domain") != null
                    && Wire.list(verification, "unverified_conditions").isEmpty() ? "PASS" : "INCONCLUSIVE";
            List<Map<String, Object>> assertions = new ArrayList<>();
            assertions.add(assertion("ordered_u64_outputs", verdict(agrees), "compare caller-supplied expectations"));
            assertions.addAll(structural);
            state.requestOracle = oracle("request_semantics", expectation.planRef(), plan.bankRef(), expectation.expectedRef(),
                    observed.ref(), "declared request expectations", "caller-supplied expectation separated from generated IR",
                    requestVerdict, assertions);
        } else {
            state.requestOracle.put("verdict", "INCONCLUSIVE");
            state.requestOracle.put("input_bank_ref", plan.bankRef());
            state.requestOracle.put("observed_ref", observed.ref());
            state.requestOracle.put("limits", List.of("No independent request expectation was provided."));
        }
        state.json(ORACLE, "symbol-oracle.json", state.symbolOracle);
        state.json(ORACLE, "request-oracle.json", state.requestOracle);
        Object symbol = state.symbolOracle.get("verdict");
        Object request = state.requestOracle.get("verdict");
        if ("FAIL".equals(symbol) || "FAIL".equals(request)) {
            throw new RunState.Failure(ORACLE, "FAIL", "E_ORACLE_MISMATCH", "EXECUTION",
                    "native outputs differ from a declared expectation");
        }
        if ("PASS".equals(symbol) && "PASS".equals(request) && plan.symbol() != null) return "VERIFIED_WITHIN_SCOPE";
        throw new RunState.Failure(ORACLE, "INCONCLUSIVE", limited ? "E_RESOURCE_LIMIT" : "E_ORACLE_UNAVAILABLE",
                limited ? "LIMIT" : "INCONCLUSIVE", "required oracle coverage was not established");
    }

    private static boolean coversClauses(RunState state, Map<String, Object> plan, List<Map<String, Object>> structural) {
        var assertions = Wire.list(plan, "assertions").stream().map(Json::object).toList();
        for (Object item : Wire.list(state.request, "clauses")) {
            var clause = Json.object(item);
            if (!Wire.yes(clause.get("required"))) continue;
            var id = clause.get("clause_id");
            if (state.relations.stream().noneMatch(relation -> id.equals(relation.get("clause_id"))
                    && "REPRESENTED".equals(relation.get("relation_status")))
                    || assertions.stream().noneMatch(a -> id.equals(a.get("assertion_id")) && Wire.yes(a.get("required")))) {
                return false;
            }
            switch (Wire.str(clause, "kind")) {
                case "GOAL", "CONSTRAINT" -> {}
                case "PRESERVE" -> {
                    if (structural.stream().noneMatch(a -> "edit_preservation".equals(a.get("assertion_id"))
                            && "PASS".equals(a.get("verdict")))) return false;
                }
                default -> { return false; }
            }
        }
        return true;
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

    private static Map<String, Object> compilerJar() {
        try {
            var location = Runner.class.getProtectionDomain().getCodeSource().getLocation().toURI();
            return known(Archive.sha256(Archive.readFile(Path.of(location), 128L * 1024 * 1024)));
        } catch (URISyntaxException | IllegalArgumentException | AicException e) {
            return unknown("running JAR bytes were unavailable");
        }
    }
}
