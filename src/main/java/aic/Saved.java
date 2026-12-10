package aic;

import static aic.Archive.known;
import static aic.Json.obj;
import static aic.Wire.PROFILE_BYTES;
import static aic.Wire.RECORD_BYTES;
import static aic.Wire.SOURCE_BYTES;

import java.io.IOException;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

final class Saved {
    private static final String CHECK = "REQUEST_CHECK";
    private static final String PARSE = "PARSE_VALIDATE";
    private static final String JSON = "application/json";
    private static final List<String> VERIFY_STAGES = List.of(CHECK, PARSE, "LINK", "EXECUTE", "ORACLE", "RESULT_COMMIT");
    private static final List<String> PHASES = List.of(
            "ENCODING", "LEX", "PARSE", "CAPACITY", "TYPE", "CFG", "SSA", "PHI", "TARGET");
    private static final List<String> COMPONENTS = List.of("schema", "parser", "canonicalizer");

    private Saved() {}

    static Runner.Outcome verify(Path result, Path executionProfile) {
        long started = System.nanoTime();
        RequestPlan.confirmNativeHost();
        byte[] priorBytes = Archive.readResult(result, RECORD_BYTES);
        var prior = Wire.fields(Json.parse(priorBytes), "schema task_id request_revision run_id request_ref attempts "
                + "selected_attempt_id stage_results selected_symbol_ref build_ref consumer_ref symbol_semantics "
                + "request_semantics unresolved_clauses artifacts limits_applied overall_status resume_condition", "extensions");
        Wire.schema(prior, "AIC.Result/1");
        Bundle bundle = new Bundle(real(result.toAbsolutePath().getParent()), prior);
        var producerOrigin = directRunOrigin(bundle);
        byte[] requestBytes = bundle.read(ref(prior, "request_ref"), RECORD_BYTES);
        var request = Wire.request(requestBytes);
        sameFields(request, prior, "task_id", "request_revision");
        byte[] originalExecution = bundle.copy("execution-profile.json", ref(request, "execution_profile"), PROFILE_BYTES);
        var original = Wire.execution(originalExecution);
        checkSourceRoot(bundle, producerOrigin, original);

        byte[] executionBytes = Archive.readFile(executionProfile, PROFILE_BYTES);
        var execution = Wire.execution(executionBytes);
        checkExecution(execution);
        Path output = path(Wire.str(execution.profile(), "allowed_output_root"));
        Archive archive = Archive.create(output, output.resolve("verify-" + UUID.randomUUID()), execution.artifactBytes());
        RunState run = new RunState(request, execution, archive, started);
        String overall;
        String phase = CHECK;
        RunState.Failure failure = null;
        try {
            run.requestRef = run.put(CHECK, "request.json", JSON, requestBytes);
            Inputs saved = run.stage(CHECK, List.of(run.requestRef), () -> {
                var priorRef = run.put(CHECK, "previous-result.json", JSON, priorBytes);
                var executionRef = run.put(CHECK, "verification-execution-profile.json", JSON, executionBytes);
                var relationRef = run.json(CHECK, "verification-source.json",
                        obj("source_run_id", prior.get("run_id"), "source_result_ref", priorRef,
                                "verification_execution_profile_ref", executionRef));
                var inputs = prepare(run, bundle, executionBytes, originalExecution, original);
                return new RunState.Step<>(inputs,
                        List.of(priorRef, executionRef, relationRef, inputs.objectRef(), run.symbolRef));
            });
            phase = PARSE;
            var module = revalidate(run, saved);
            phase = "LINK";
            var originalEdit = "GENERATE".equals(request.get("operation")) ? null : saved.edit();
            overall = Runner.observe(run, module, saved.object(), saved.objectRef(), saved.nativePlan(),
                    originalEdit == null ? null : originalEdit.base(),
                    originalEdit == null ? RunState.absent() : run.originalEditBase);
        } catch (RunState.Failure e) {
            failure = e;
            overall = failure.overall();
        } catch (AicException e) {
            failure = RunState.from(phase, e);
            overall = failure.overall();
        }
        return run.finish("VERIFY", overall, failure);
    }

    private record Bundle(Path root, Map<String, Object> result) {
        byte[] read(Map<String, Object> reference, long limit) {
            if (!Wire.present(reference)) throw missing("a required saved artifact has no retrievable bytes");
            if (!Wire.list(result, "artifacts").contains(reference)) {
                throw mismatch("saved record refers outside its committed artifact manifest");
            }
            try {
                return Archive.readRef(root, reference, limit);
            } catch (AicException e) {
                if ("E_ARTIFACT_HASH".equals(e.code)) throw hash(CHECK, e.getMessage());
                if ("E_ARTIFACT_MISSING".equals(e.code)) throw missing(e.getMessage());
                throw e;
            }
        }

        Map<String, Object> record(Map<String, Object> reference) {
            return Json.object(Json.parse(read(reference, RECORD_BYTES)));
        }

        byte[] copy(String slot, Map<String, Object> expected, long limit) {
            if (!Wire.present(expected)) throw missing("saved request did not bind a required input artifact");
            var matches = Wire.list(result, "artifacts").stream().map(Wire::ref)
                    .filter(r -> slot.equals(r.get("location"))).toList();
            if (matches.isEmpty()) throw missing("a required saved artifact slot is unavailable: " + slot);
            if (matches.size() != 1 || !Wire.same(matches.get(0), expected)) {
                throw mismatch("saved artifact slot differs from its recorded reference: " + slot);
            }
            return read(matches.get(0), limit);
        }
    }

    private record EditCheck(Core.Module base, Map<String, Object> contract, String operation) {}

    private record Producer(Map<String, Object> parse, Map<String, Object> attempt) {}

    private record Inputs(RequestPlan.Format format, byte[] source, Map<String, Object> sourceRef,
                          byte[] normalized, byte[] ir, byte[] object, Map<String, Object> objectRef,
                          Map<String, Object> formatRef, Map<String, Object> semanticRef,
                          Map<String, Object> targetRef, EditCheck edit, Runner.NativePlan nativePlan) {}

    private static Inputs prepare(RunState run, Bundle bundle, byte[] executionBytes,
            byte[] originalExecution, Wire.Execution original) {
        var request = run.request;
        for (var value : Wire.list(request, "clauses")) {
            var clause = Json.object(value);
            if (Wire.yes(clause.get("required")) && !"RESOLVED".equals(clause.get("resolution"))) {
                throw new RunState.Failure(CHECK, "BLOCKED", "E_REQUIRED_UNRESOLVED", "INCONCLUSIVE",
                        "a required saved clause is unresolved");
            }
        }
        var previous = bundle.result();
        var previousBuild = ref(previous, "build_ref");
        var previousSymbol = ref(previous, "selected_symbol_ref");
        byte[] buildBytes = bundle.read(previousBuild, RECORD_BYTES);
        var build = Json.object(Json.parse(buildBytes));
        var symbol = symbol(bundle, previousSymbol);
        var producer = producerChain(bundle, build, symbol);
        var formal = Wire.map(build, "validated_profile_refs");

        var sourcePrior = ref(symbol, "raw_source");
        var objectPrior = ref(build, "object_ref");
        byte[] source = bundle.read(sourcePrior, SOURCE_BYTES);
        byte[] object = bundle.read(objectPrior, 8L * 1024 * 1024);
        byte[] ir = bundle.read(ref(build, "semantic_input_ref"), RECORD_BYTES);
        byte[] formatBytes = bundle.read(ref(formal, "format_profile_ref"), PROFILE_BYTES);
        byte[] targetBytes = bundle.read(ref(formal, "target_profile_ref"), PROFILE_BYTES);
        byte[] semanticBytes = bundle.read(ref(formal, "semantic_profile_ref"), PROFILE_BYTES);
        var formatProfile = Json.object(Json.parse(formatBytes));
        RequestPlan.Format format = RequestPlan.format(formatProfile);
        var target = Json.object(Json.parse(targetBytes));
        checkProfiles(request, formal, formatProfile, target, Json.object(Json.parse(semanticBytes)));
        require(format.id().equals(symbol.get("format_id")) && format.version().equals(symbol.get("format_version")),
                "saved symbol differs from its specified wire format");

        for (String component : COMPONENTS) {
            String slot = "format-" + component;
            var bytes = bundle.copy(slot, ref(formatProfile, component + "_ref"), PROFILE_BYTES);
            var registered = component.equals("schema") ? format.schema() : format.codec();
            require(Arrays.equals(bytes, registered), "saved format component differs from the registered build: " + component);
            run.put(CHECK, slot, "application/octet-stream", bytes);
        }
        require(Wire.strings(original.profile(), "allowed_tools").contains(Wire.str(build, "tool_executable_path")),
                "saved assembler identity was outside the producer tool allowlist");
        if (sameIdentity(run.execution.profile(), original.profile()) && !Arrays.equals(executionBytes, originalExecution)) {
            throw mismatch("verification execution profile reuses the original ID and version with different bytes");
        }

        var originalRef = ref(request, "original_request");
        byte[] originalText = bundle.copy("original-request.txt", originalRef, RECORD_BYTES);
        Wire.utf8(originalText);
        Wire.spanMatches(Wire.map(request, "subject"), originalRef, originalText);
        Wire.spanMatches(Wire.map(request, "goal"), originalRef, originalText);
        for (Object clause : Wire.list(request, "clauses")) Wire.spanMatches(Json.object(clause), originalRef, originalText);

        byte[] linkerBytes = bundle.copy("linker-profile.json", ref(target, "linker_profile"), PROFILE_BYTES);
        Path linker = RequestPlan.tool(linkerBytes, "AIC.LinkerProfile/1", run.execution);
        byte[] consumerBytes = bundle.copy("consumer-profile.json", ref(target, "consumer_profile"), PROFILE_BYTES);
        var consumerProfile = Json.object(Json.parse(consumerBytes));
        sameFields(consumerProfile, obj("schema", "AIC.ConsumerProfile/1", "id", "AIC_CPP20_ABI_PROBE",
                "version", "1"), "schema", "id", "version");
        var verification = Wire.map(request, "verification");
        var bankPrior = ref(verification, "input_bank");
        byte[] bankBytes = bundle.copy("input-bank.json", bankPrior, PROFILE_BYTES);
        List<Long> bank = decodeBank(bankBytes);
        if (bank.isEmpty()) throw Wire.invalid("saved input bank is empty");
        long executeCapacity = Math.min(run.outputBytes("EXECUTE"), run.execution.artifactBytes());
        if (21L * bank.size() > executeCapacity) {
            throw new RunState.Failure(CHECK, "LIMIT", "E_RESOURCE_LIMIT", "LIMIT",
                    "saved input bank exceeds the verification consumer budget");
        }

        archiveModel(run, bundle, format, formatProfile);
        run.put(CHECK, "original-request.txt", "text/plain; charset=utf-8", originalText);
        var formatRef = run.put(CHECK, "format-profile.json", JSON, formatBytes);
        var targetRef = run.put(CHECK, "target-profile.json", JSON, targetBytes);
        var semanticRef = run.put(CHECK, "semantic-profile.json", JSON, semanticBytes);
        run.put(CHECK, "execution-profile.json", JSON, originalExecution);
        var linkerProfile = run.put(CHECK, "linker-profile.json", JSON, linkerBytes);
        var consumerRef = run.put(CHECK, "consumer-profile.json", JSON, consumerBytes);
        var hostRef = run.json(CHECK, "host-profile.json", obj(
                "schema", "AIC.HostProfile/1", "id", "linux-x86_64-native", "version", "1",
                "os", "linux", "arch", "x86_64", "process_api", "Java ProcessBuilder",
                "filesystem_semantics", "PROCESS_ATOMIC", "tool_locations", obj("linker", known(linker.toString())),
                "available_enforcement", List.of(), "execution_capabilities", List.of("NATIVE")));
        var bankRef = run.put(CHECK, "input-bank.json", JSON, bankBytes);
        var symbolOracle = expectation(run, bundle, verification, bankPrior, bank.size(), "symbol");
        var requestOracle = expectation(run, bundle, verification, bankPrior, bank.size(), "request");
        var edit = editBase(run, bundle, symbol, format, producer, original);
        var sourceRef = run.put(CHECK, format.fileName(), format.media(), source);
        var objectRef = run.put(CHECK, "output.o", "application/x-elf", object);
        var buildRef = run.put(CHECK, "previous-build.json", JSON, buildBytes);
        byte[] relationBytes = bundle.read(ref(symbol, "intent_relation_ref"), RECORD_BYTES);
        var oldRelations = Json.array(Json.parse(relationBytes)).stream().map(Json::object).toList();
        run.relations = rebindRelations(oldRelations, sourcePrior, sourceRef, source);
        var relationRef = !run.relations.equals(oldRelations)
                ? run.json(CHECK, "intent-relations.json", run.relations)
                : run.put(CHECK, "intent-relations.json", JSON, relationBytes);

        var rebound = new LinkedHashMap<>(symbol);
        rebound.put("raw_source", sourceRef);
        rebound.put("semantic_profile", semanticRef);
        rebound.put("intent_relation_ref", relationRef);
        if (edit != null) rebound.put("edit_base", run.originalEditBase);
        byte[] normalized = normalization(run, bundle, symbol, rebound, format);
        run.symbolRef = run.json(CHECK, "symbol.json", rebound);
        var verifiedInputs = obj(
                "source_run_id", previous.get("run_id"), "source_symbol_ref", previousSymbol,
                "source_object_ref", objectPrior, "preserved_build_record_ref", buildRef,
                "symbol_ref", run.symbolRef, "object_ref", objectRef);
        if (formal.containsKey("reference_snapshots_ref")) {
            byte[] snapshots = bundle.read(ref(formal, "reference_snapshots_ref"), PROFILE_BYTES);
            require(!RequestPlan.referenceSnapshots(Json.parse(snapshots)).isEmpty(),
                    "saved reference snapshot list is empty");
            verifiedInputs.put("reference_snapshots_ref",
                    run.put(CHECK, RequestPlan.REFERENCE_SNAPSHOTS_FILE, JSON, snapshots));
        }
        run.json(CHECK, "verified-inputs.json", verifiedInputs);
        var nativePlan = new Runner.NativePlan(linker, bank, bankRef, linkerProfile, consumerRef, hostRef,
                symbolOracle, requestOracle);
        return new Inputs(format, source, sourceRef, normalized, ir, object, objectRef, formatRef, semanticRef,
                targetRef, edit, nativePlan);
    }

    private static Producer producerChain(Bundle bundle, Map<String, Object> build, Map<String, Object> symbol) {
        var prior = bundle.result();
        var parse = producerStage(prior, PARSE);
        var assembly = producerStage(prior, "BUILD");
        Object selected = Wire.value(prior, "selected_attempt_id");
        if (selected == null) throw missing("saved run has no selected producer attempt");
        var selectedAttempts = Wire.list(prior, "attempts").stream().map(Json::object)
                .filter(attempt -> selected.equals(attempt.get("attempt_id"))).toList();
        require(selectedAttempts.size() == 1 && selected.equals(Wire.value(parse, "attempt_id"))
                        && selected.equals(Wire.value(assembly, "attempt_id")),
                "parse and build do not belong to one selected producer attempt");
        var attempt = selectedAttempts.get(0);
        var attemptStages = Wire.list(attempt, "stage_results");
        require(attemptStages.contains(parse) && attemptStages.contains(assembly),
                "selected attempt does not bind the saved parse and build stages");
        var parseInputs = Wire.list(parse, "input_refs");
        var parseOutputs = Wire.list(parse, "output_refs");
        var validationSlots = parseOutputs.stream().map(Wire::ref).filter(r -> {
            if (!Wire.present(r)) return false;
            String name = Wire.str(r, "location");
            return name.equals("validation.json") || name.endsWith("-validation.json");
        }).toList();
        if (validationSlots.isEmpty()) throw missing("selected parse stage has no validation report");
        require(validationSlots.size() == 1, "selected parse stage has ambiguous validation reports");
        var validation = bundle.record(validationSlots.get(0));
        var unnormalizedRef = ref(validation, "symbol_ref");
        var unnormalized = symbol(bundle, unnormalizedRef);
        var selectedSymbol = ref(prior, "selected_symbol_ref");
        sameFields(symbol, unnormalized, "raw_source", "format_id", "format_version", "semantic_profile",
                "edit_base", "intent_relation_ref");
        var formal = Wire.map(build, "validated_profile_refs");
        var ir = ref(validation, "validated_ir_ref");
        var phases = Wire.list(validation, "phase_results");
        var assemblyInputs = Wire.list(assembly, "input_refs");
        var assemblyOutputs = Wire.list(assembly, "output_refs");
        require("AIC.BuildRecord/1".equals(build.get("schema")) && "PASS".equals(build.get("status"))
                        && "AIC.ValidationReport/1".equals(validation.get("schema"))
                         && Wire.list(validation, "diagnostics").isEmpty() && phases.size() == PHASES.size()
                         && phases.stream().map(Json::object).map(p -> p.get("phase")).toList().containsAll(PHASES)
                        && phases.stream().map(Json::object).allMatch(p -> "PASS".equals(p.get("status")))
                        && (unnormalizedRef.equals(selectedSymbol) || parseOutputs.contains(selectedSymbol))
                        && parseInputs.contains(unnormalizedRef) && parseOutputs.contains(ir)
                        && assemblyInputs.contains(ir)
                        && assemblyOutputs.contains(ref(prior, "build_ref"))
                         && assemblyOutputs.contains(ref(build, "assembly_ref"))
                        && assemblyOutputs.contains(ref(build, "object_ref"))
                        && ir.equals(ref(build, "semantic_input_ref"))
                        && ref(symbol, "semantic_profile").equals(ref(formal, "semantic_profile_ref")),
                "saved symbol, validation, build and object do not form one producer chain");
        sameFields(validation, formal, "format_profile_ref", "semantic_profile_ref", "target_profile_ref");
        if (formal.containsKey("reference_snapshots_ref")) {
            require(assemblyInputs.contains(ref(formal, "reference_snapshots_ref")),
                    "saved reference snapshots are not bound to the producer build stage");
        }
        bundle.read(ref(build, "assembly_ref"), RECORD_BYTES);
        return new Producer(parse, attempt);
    }

    private static Map<String, Object> producerStage(Map<String, Object> result, String name) {
        var matches = Wire.list(result, "stage_results").stream().map(Json::object)
                .filter(stage -> name.equals(stage.get("stage"))).toList();
        if (matches.isEmpty()) throw missing("required producer stage is absent: " + name);
        var stage = matches.get(0);
        require(matches.size() == 1 && Wire.str(result, "run_id").equals(stage.get("run_id")),
                "saved producer stage identity is ambiguous: " + name);
        if (!"PASS".equals(stage.get("status"))) throw missing("saved producer stage did not pass: " + name);
        return stage;
    }

    private static Map<String, Object> symbol(Bundle bundle, Map<String, Object> reference) {
        var artifact = Wire.fields(bundle.record(reference), "schema format_id format_version raw_source "
                + "semantic_profile intent_relation_ref", "normalized_source edit_base normalization_profile");
        Wire.schema(artifact, "AIC.SymbolArtifact/1");
        return artifact;
    }

    private static void checkProfiles(Map<String, Object> request, Map<String, Object> formal,
                                      Map<String, Object> format, Map<String, Object> target,
                                      Map<String, Object> semantic) {
        Wire.fields(target, "schema id version semantic_profile isa floor endianness word_width abi os_interface "
                + "object_format symbol_contract assembler_profile linker_profile consumer_profile reference_snapshots "
                + "required_features status", "extensions");
        var semanticRef = ref(formal, "semantic_profile_ref");
        require(Wire.same(ref(request, "format_profile"), ref(formal, "format_profile_ref"))
                        && Wire.same(ref(request, "target_profile"), ref(formal, "target_profile_ref"))
                        && Wire.same(ref(format, "semantic_profile"), semanticRef)
                        && Wire.same(ref(target, "semantic_profile"), semanticRef),
                "saved formal profiles differ from those specified by the request");
        var baseline = obj("schema", "AIC.TargetProfile/1", "id", "x86_64-linux-gnu", "version", "1",
                "isa", "x86-64", "floor", "baseline", "word_width", "64", "endianness", "little",
                "object_format", "ELF64 ET_REL", "abi", "System V AMD64 LP64", "os_interface", "Linux userspace",
                "symbol_contract", "aic_main(u64)->u64", "status", "BASELINE", "required_features", List.of());
        sameFields(target, baseline, baseline.keySet().toArray(String[]::new));
        sameFields(semantic, obj("schema", "AIC.SemanticProfile/1", "id", "AIC", "version", "0.2"),
                "schema", "id", "version");
    }

    private static void archiveModel(RunState run, Bundle bundle, RequestPlan.Format format,
                                     Map<String, Object> formatProfile) {
        byte[] modelBytes = bundle.copy("model-profile.json", ref(run.request, "model_profile"), PROFILE_BYTES);
        var model = Wire.fields(Json.parse(modelBytes), "schema profile_id version adapter_id mode connection model_id "
                + "revision weights_hash template_ref template_parameters sampling tokenizer context_limit capabilities credential_ref",
                "extensions");
        Wire.schema(model, "AIC.ModelProfile/1");
        var template = ref(model, "template_ref");
        byte[] card = bundle.copy("prompt-card.txt", template, PROFILE_BYTES);
        var connection = Wire.map(model, "connection");
        boolean producerProfile = switch (Wire.str(model, "mode")) {
            case "REAL_REMOTE" -> "openai-responses".equals(model.get("adapter_id"))
                    && "REMOTE".equals(connection.get("kind")) && "openai".equals(connection.get("provider_id"))
                    && "OPENAI_API_KEY".equals(Wire.value(model, "credential_ref"));
            case "FIXTURE" -> "FIXTURE".equals(connection.get("kind"));
            default -> false;
        };
        require(producerProfile, "saved model profile does not match the producing adapter kind");
        require(Arrays.equals(format.card(), card) && Wire.same(template, ref(formatProfile, "prompt_card_ref")),
                "saved prompt card differs from the registered format profile");
        run.put(CHECK, "model-profile.json", JSON, modelBytes);
        run.put(CHECK, "prompt-card.txt", "text/plain; charset=utf-8", card);
    }

    private static Runner.OraclePlan expectation(RunState run, Bundle bundle, Map<String, Object> verification,
                                                  Map<String, Object> bank, int size, String role) {
        var declared = ref(verification, role + "_oracle");
        if ("NOT_CREATED".equals(declared.get("availability"))) return null;
        String planSlot = role + "-oracle-plan.json";
        String expectedSlot = role + "-expected.json";
        byte[] planBytes = bundle.copy(planSlot, declared, PROFILE_BYTES);
        var plan = Wire.oraclePlan(planBytes);
        require("NOT_RUN".equals(plan.get("verdict")) && Wire.notCreated(ref(plan, "observed_ref"))
                        && Wire.same(bank, ref(plan, "input_bank_ref"))
                        && Wire.list(plan, "assertions").stream().map(Json::object)
                            .allMatch(a -> "NOT_RUN".equals(a.get("verdict"))),
                "saved expectation is not an unexecuted oracle for the specified input bank");
        var structure = StructureExpectation.read(plan, run.request, role);
        byte[] expectedBytes = bundle.copy(expectedSlot, ref(plan, "expected_ref"), PROFILE_BYTES);
        List<Long> expected = decodeBank(expectedBytes);
        require(expected.size() == size, "saved expectation count differs from the input bank");
        var expectedRef = run.put(CHECK, expectedSlot, JSON, expectedBytes);
        var planRef = run.put(CHECK, planSlot, JSON, planBytes);
        return new Runner.OraclePlan(plan, expected, planRef, expectedRef, structure);
    }

    private static EditCheck editBase(RunState run, Bundle bundle, Map<String, Object> symbol,
            RequestPlan.Format format, Producer producer, Wire.Execution original) {
        String operation = Wire.str(run.request, "operation");
        Object contract = Wire.value(run.request, "edit_contract");
        if ("GENERATE".equals(operation)) {
            require(contract == null, "a generated attempt has an unexpected explicit edit contract");
            if ("INITIAL".equals(producer.attempt().get("kind"))) {
                require(!symbol.containsKey("edit_base"), "an initial generation has an unexpected repair base");
                return null;
            }
            contract = generatedRepairScope(run, bundle, producer, original);
            operation = "REPAIR";
        }
        if (contract == null || !symbol.containsKey("edit_base")) throw missing("saved symbol has no original edit base");
        var edit = Json.object(contract);
        var base = ref(symbol, "edit_base");
        require(format.version().equals(edit.get("base_version")) && Wire.same(base, ref(edit, "base_symbol")),
                "saved edit base differs from the original edit contract");
        if (!"GENERATE".equals(run.request.get("operation"))
                && "REPAIR_AFTER_FAILURE".equals(producer.attempt().get("kind"))) {
            var policy = original.repair();
            require(Wire.same(ref(edit, "base_symbol"), ref(policy, "base_symbol_ref"))
                            && edit.get("allowed_changes").equals(policy.get("allowed_edit_scope")),
                    "saved edit repair differs from the original authorized policy");
        }
        byte[] bytes = bundle.read(base, SOURCE_BYTES);
        run.originalEditBase = run.put(CHECK, "edit-base.raw", format.media(), bytes);
        try {
            var module = format.parse(bytes);
            Core.checkEdit(module, null, edit, operation);
            return new EditCheck(module, edit, operation);
        } catch (AicException error) {
            throw ModelPipeline.withValidationSource(RunState.from(CHECK, error), error, bytes, run.originalEditBase);
        }
    }

    private static Map<String, Object> generatedRepairScope(RunState run, Bundle bundle,
            Producer producer, Wire.Execution original) {
        var attempt = producer.attempt();
        require("REPAIR_AFTER_FAILURE".equals(attempt.get("kind")),
                "the selected generated attempt is not an authorized repair");
        long index = Wire.limit(attempt.get("index"));
        var attempts = Wire.list(bundle.result(), "attempts");
        require(index > 0 && index < attempts.size() && attempt.equals(attempts.get((int) index)),
                "the selected repair attempt has an inconsistent index");
        for (int i = 1; i <= (int) index; i++) {
            var prior = Json.object(attempts.get(i - 1));
            var repair = Json.object(attempts.get(i));
            require("GENERATE".equals(repair.get("requested_operation"))
                            && "REPAIR_AFTER_FAILURE".equals(repair.get("kind"))
                            && prior.get("attempt_id").equals(Wire.value(repair, "parent_attempt_id")),
                    "generated repair attempts do not link to the original attempt");
        }
        String slot = "attempt-" + Long.toHexString(index) + "-repair-scope.json";
        var scopes = Wire.list(producer.parse(), "input_refs").stream().map(Wire::ref)
                .filter(ref -> slot.equals(ref.get("location"))).toList();
        if (scopes.isEmpty()) throw missing("the selected generated repair lacks its original scope record");
        require(scopes.size() == 1, "the selected generated repair has ambiguous scope evidence");
        var scope = Wire.fields(bundle.record(scopes.get(0)), "schema base_symbol base_version allowed_changes "
                + "preserved_conditions rename", "");
        Wire.schema(scope, "AIC.RepairScope/1");

        var initial = Json.object(attempts.get(0));
        var firstRepair = Json.object(attempts.get(1));
        var base = ref(scope, "base_symbol");
        var policy = original.repair();
        require("INITIAL".equals(initial.get("kind"))
                        && "GENERATE".equals(initial.get("requested_operation"))
                        && base.equals(ref(firstRepair, "repair_candidate_ref"))
                        && Wire.list(initial, "stage_results").stream().map(Json::object).anyMatch(stage ->
                            "EXTRACT".equals(stage.get("stage")) && "PASS".equals(stage.get("status"))
                                    && Wire.list(stage, "output_refs").contains(base))
                        && "NOT_CREATED".equals(ref(policy, "base_symbol_ref").get("availability"))
                        && index <= Wire.limit(policy.get("max_repair_attempts"))
                        && scope.get("allowed_changes").equals(policy.get("allowed_edit_scope"))
                        && !Json.array(scope.get("allowed_changes")).isEmpty()
                        && List.of().equals(scope.get("preserved_conditions")) && Map.of().equals(scope.get("rename"))
                        && Wire.same(ref(policy, "model_profile"), ref(run.request, "model_profile")),
                "saved repair scope does not match the original generated base and authorized policy");
        return scope;
    }

    private static byte[] normalization(RunState run, Bundle bundle, Map<String, Object> symbol,
                                        Map<String, Object> rebound, RequestPlan.Format format) {
        boolean source = symbol.containsKey("normalized_source");
        boolean profile = symbol.containsKey("normalization_profile");
        require(source == profile, "saved normalized symbol and its profile must occur together");
        if (!source) return null;
        byte[] bytes = bundle.read(ref(symbol, "normalized_source"), RECORD_BYTES);
        byte[] profileBytes = bundle.read(ref(symbol, "normalization_profile"), PROFILE_BYTES);
        var id = format.candidate() ? "AIC-J-0.2-candidate.1-canonical" : "AIC-0.2-canonical";
        sameFields(Json.object(Json.parse(profileBytes)), obj("schema", "AIC.NormalizationProfile/1", "id", id,
                "version", "1"), "schema", "id", "version");
        rebound.put("normalized_source", run.put(CHECK, "symbol-canonical", format.media(), bytes));
        rebound.put("normalization_profile", run.put(CHECK, "normalization-profile.json", JSON, profileBytes));
        return bytes;
    }

    private static Core.Module revalidate(RunState run, Inputs saved) {
        return run.stage(PARSE, List.of(run.symbolRef, saved.sourceRef()), () -> {
            Core.Module module;
            try {
                module = saved.format().parse(saved.source());
                Core.validate(module);
            } catch (AicException error) {
                throw ModelPipeline.validationFailure(error, saved.source(), saved.sourceRef());
            }
            var snapshot = Core.snapshot(module);
            if (!snapshot.equals(Json.parse(saved.ir()))) {
                throw hash(PARSE, "saved symbol does not produce the IR bound to the stored object");
            }
            if (saved.normalized() != null) {
                byte[] canonical;
                try {
                    canonical = saved.format().canonical(module);
                } catch (AicException error) {
                    throw ModelPipeline.validationFailure(error, saved.source(), saved.sourceRef());
                }
                if (!Arrays.equals(saved.normalized(), canonical)) {
                    throw hash(PARSE, "saved normalized symbol differs from the raw source and normalization profile");
                }
            }
            checkRelations(run, module, saved);
            if (saved.edit() != null) {
                var edit = saved.edit();
                try {
                    Core.checkEdit(edit.base(), module, edit.contract(), edit.operation());
                    editAssertion(run, "PASS");
                } catch (AicException e) {
                    editAssertion(run, "FAIL");
                    var failure = new RunState.Failure(PARSE, "FAIL", "E_PRESERVATION_MISMATCH",
                            "CONFLICT", e.getMessage());
                    throw ModelPipeline.withValidationSource(failure, e, saved.source(), saved.sourceRef());
                }
            }
            var irRef = run.put(PARSE, "validated-ir.json", JSON, saved.ir());
            var report = run.json(PARSE, "validation.json", obj("schema", "AIC.ValidationReport/1",
                    "symbol_ref", run.symbolRef, "format_profile_ref", saved.formatRef(),
                    "semantic_profile_ref", saved.semanticRef(), "target_profile_ref", saved.targetRef(),
                    "phase_results", PHASES.stream().map(phase -> obj("phase", phase, "status", "PASS")).toList(),
                    "diagnostics", List.of(), "validated_ir_ref", irRef));
            return new RunState.Step<>(module, List.of(irRef, report));
        });
    }

    private static void editAssertion(RunState run, String verdict) {
        var report = new LinkedHashMap<>(run.requestOracle);
        var assertions = new ArrayList<>(Wire.list(report, "assertions"));
        assertions.add(obj("assertion_id", "edit_preservation", "verdict", verdict, "required", true,
                "explanation", "recheck the original structural edit contract"));
        report.put("assertions", assertions);
        if ("FAIL".equals(verdict)) report.put("verdict", verdict);
        run.requestOracle = report;
    }

    private static List<Map<String, Object>> rebindRelations(List<Map<String, Object>> relations,
            Map<String, Object> previousSource, Map<String, Object> sourceRef, byte[] source) {
        List<Map<String, Object>> rebound = new ArrayList<>();
        for (var relation : relations) {
            var copy = new LinkedHashMap<>(relation);
            var locations = Wire.list(relation, "symbol_ids_or_spans").stream().map(Json::object).map(location -> {
                if (!"SPAN".equals(location.get("kind"))) return location;
                var span = new LinkedHashMap<>(Wire.map(location, "span"));
                Wire.spanMatches(obj("source_span", known(span)), previousSource, source);
                span.put("source_ref", sourceRef);
                return obj("kind", "SPAN", "span", span);
            }).toList();
            copy.put("symbol_ids_or_spans", locations);
            rebound.add(copy);
        }
        return List.copyOf(rebound);
    }

    private static void checkRelations(RunState run, Core.Module module, Inputs saved) {
        var declared = new HashSet<>();
        for (var clause : Wire.list(run.request, "clauses")) declared.add(Json.object(clause).get("clause_id"));
        for (var relation : run.relations) {
            if (!declared.contains(relation.get("clause_id"))) {
                throw hash(PARSE, "saved intent relation names a clause outside the original request");
            }
            for (var value : Wire.list(relation, "symbol_ids_or_spans")) {
                var location = Json.object(value);
                switch (Wire.str(location, "kind")) {
                    case "ID" -> {
                        if (!Core.resolves(module, Wire.str(location, "id"))) {
                            throw hash(PARSE, "saved intent relationship refers to an undefined identity");
                        }
                    }
                    case "SPAN" -> {
                        var span = Wire.map(location, "span");
                        var source = ref(span, "source_ref");
                        if (!Wire.same(source, saved.sourceRef())) {
                            throw hash(PARSE, "saved intent relationship refers outside the raw symbol");
                        }
                        Wire.spanMatches(obj("source_span", known(span)), source, saved.source());
                    }
                    default -> throw hash(PARSE, "saved intent relationship uses an unknown source location");
                }
            }
        }
    }

    private static List<Long> decodeBank(byte[] bytes) {
        var values = Json.array(Json.parse(bytes));
        List<Long> numbers = new ArrayList<>(values.size());
        for (var value : values) numbers.add(Wire.decimal(value));
        return List.copyOf(numbers);
    }

    private static void checkExecution(Wire.Execution execution) {
        var profile = execution.profile();
        if (!"1".equals(profile.get("version")) || !"TRUSTED_LOCAL_TOOLS".equals(profile.get("trust_scope"))) {
            throw new RunState.Failure(CHECK, "UNSUPPORTED", "E_PROFILE_UNKNOWN", "UNSUPPORTED",
                    "unsupported verification execution profile or trust scope");
        }
        RunState.authorizeStorage(execution);
        if (!execution.allowed().containsAll(VERIFY_STAGES)) {
            throw new RunState.Failure(CHECK, "REJECTED", "E_ACTION_NOT_ALLOWED", "UNSUPPORTED",
                    "a verification stage lacks permission or a finite limit");
        }
        if (!execution.stage("ORACLE").containsKey("max_steps")) throw Wire.invalid("verification oracle has no step budget");
    }

    private static Map<String, Object> directRunOrigin(Bundle bundle) {
        var origins = Wire.list(bundle.result(), "artifacts").stream().map(Wire::ref)
                .filter(ref -> Archive.ORIGIN.equals(ref.get("location"))).toList();
        if (origins.isEmpty()) throw missing("the archive has no recorded original producer location");
        var commit = Wire.list(bundle.result(), "stage_results").stream().map(Json::object)
                .filter(stage -> "RESULT_COMMIT".equals(stage.get("stage"))).toList();
        String runId = Wire.str(bundle.result(), "run_id");
        if (origins.size() != 1 || commit.size() != 1 || !runId.equals(commit.get(0).get("run_id"))
                || !Wire.list(commit.get(0), "output_refs").contains(origins.get(0))) {
            throw denied("the archive has ambiguous or unbound producer origin");
        }
        var origin = bundle.record(origins.get(0));
        if (!"AIC.RunOrigin/1".equals(origin.get("schema")) || !runId.equals(origin.get("run_id"))
                || !"run".equals(origin.get("command"))) {
            throw denied("only confirmed direct run results are eligible for verify");
        }
        return origin;
    }

    private static void checkSourceRoot(Bundle bundle, Map<String, Object> origin, Wire.Execution original) {
        var profile = original.profile();
        require("1".equals(profile.get("version"))
                        && "TRUSTED_LOCAL_TOOLS".equals(profile.get("trust_scope"))
                        && "PROCESS_ATOMIC".equals(profile.get("durability")),
                "saved result has an unsupported producer profile");
        var directory = bundle.root();
        var allowed = path(Wire.str(profile, "allowed_output_root"));
        if (!origin.equals(Archive.originOf(directory, allowed, Wire.str(bundle.result(), "run_id"), "run"))) {
            throw denied("the archive is not in the verified original location of its run");
        }
    }

    private static Path real(Path path) {
        try {
            return path.toRealPath();
        } catch (IOException e) {
            throw missing("an authorized saved-result directory is unavailable");
        }
    }

    private static Path path(String value) {
        try {
            return Path.of(value);
        } catch (InvalidPathException e) {
            throw Wire.invalid("invalid local profile path");
        }
    }

    private static boolean sameIdentity(Map<String, Object> first, Map<String, Object> second) {
        return first.get("profile_id").equals(second.get("profile_id")) && first.get("version").equals(second.get("version"));
    }

    private static Map<String, Object> ref(Map<String, Object> record, String name) {
        return Wire.ref(record.get(name));
    }

    private static void sameFields(Map<String, Object> first, Map<String, Object> second, String... names) {
        for (String name : names) {
            require(java.util.Objects.equals(first.get(name), second.get(name)), "saved profile or producer differs at " + name);
        }
    }

    private static void require(boolean condition, String message) {
        if (!condition) throw mismatch(message);
    }

    private static RunState.Failure mismatch(String message) {
        return new RunState.Failure(CHECK, "REJECTED", "E_PROFILE_MISMATCH", "CONFLICT", message);
    }

    private static RunState.Failure missing(String message) {
        return new RunState.Failure(CHECK, "BLOCKED", "E_ARTIFACT_MISSING", "ENVIRONMENT", message);
    }

    private static RunState.Failure denied(String message) {
        return new RunState.Failure(CHECK, "REJECTED", "E_ACTION_NOT_ALLOWED", "UNSUPPORTED", message);
    }

    private static RunState.Failure hash(String stage, String message) {
        return new RunState.Failure(stage, "FAIL", "E_ARTIFACT_HASH", "OUTPUT", message);
    }
}
