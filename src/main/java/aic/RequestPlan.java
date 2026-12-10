package aic;

import static aic.Json.obj;
import static aic.RunState.absent;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Set;

final class RequestPlan {
    static final String TARGET = "x86_64-linux-gnu";
    static final String REFERENCE_SNAPSHOTS_FILE = "target-reference-snapshots.json";
    private static final String STAGE = "REQUEST_CHECK";
    private static final List<String> VERIFICATION_STAGES = List.of("LINK", "EXECUTE", "ORACLE");
    final Map<String, Object> model;
    final Map<String, Object> targetProfile;
    final Format format;
    final List<OpenAi.Message> messages;
    final Map<String, Object> originalRef;
    final Map<String, Object> modelRef;
    final Map<String, Object> formatRef;
    final Map<String, Object> targetRef;
    final Map<String, Object> referenceSnapshotsRef;
    final Map<String, Object> semanticRef;
    final Map<String, Object> templateRef;
    final Path assembler;
    final Runner.NativePlan nativePlan;
    final Core.Module editBase;
    final Map<String, Object> editContract;
    final AicException editBaseDiagnostic;

    private RequestPlan(Map<String, Object> model, Map<String, Object> targetProfile,
                        Format format, List<OpenAi.Message> messages,
                        Map<String, Object> originalRef, Map<String, Object> modelRef, Map<String, Object> formatRef,
                        Map<String, Object> targetRef, Map<String, Object> referenceSnapshotsRef,
                        Map<String, Object> semanticRef, Map<String, Object> templateRef,
                        Path assembler, Runner.NativePlan nativePlan, Core.Module editBase,
                        Map<String, Object> editContract, AicException editBaseDiagnostic) {
        this.model = model;
        this.targetProfile = Collections.unmodifiableMap(targetProfile);
        this.format = format;
        this.messages = messages;
        this.originalRef = originalRef;
        this.modelRef = modelRef;
        this.formatRef = formatRef;
        this.targetRef = targetRef;
        this.referenceSnapshotsRef = referenceSnapshotsRef;
        this.semanticRef = semanticRef;
        this.templateRef = templateRef;
        this.assembler = assembler;
        this.nativePlan = nativePlan;
        this.editBase = editBase;
        this.editContract = editContract;
        this.editBaseDiagnostic = editBaseDiagnostic;
    }

    record Format(String id, String version, boolean candidate, String extraction, String media,
                  String fileName, byte[] card, byte[] schema, byte[] codec) {
        Core.Module parse(byte[] bytes) {
            return candidate ? Core.parseCandidate(bytes) : Core.parse(bytes);
        }

        byte[] canonical(Core.Module module) {
            return Core.canonical(module, candidate);
        }
    }

    static Format format(Map<String, Object> profile) {
        Wire.record(profile, "AIC.FormatProfile/1", "schema format_id version semantic_profile schema_ref parser_ref canonicalizer_ref "
                + "capabilities extraction_rule prompt_card_ref compatibility status", "extensions");
        Wire.refs(profile, "semantic_profile schema_ref parser_ref canonicalizer_ref prompt_card_ref");
        Wire.strings(profile, "capabilities");
        Wire.nonempty(profile.get("compatibility"));
        String id = Wire.id(profile.get("format_id"));
        String version = Wire.nonempty(profile.get("version"));
        String extraction = Wire.str(profile, "extraction_rule");
        if (!Set.of("WHOLE_CONTENT", "SOURCE_AND_RELATIONS").contains(extraction)) {
            throw unsupported("unregistered extraction rule");
        }
        if (id.equals("AIC") && version.equals("0.2") && "BASELINE".equals(profile.get("status"))) {
            return new Format(id, version, false, extraction, "text/plain; charset=utf-8", "symbol.aic",
                    resource("aic-0.2-card.txt"), resource("baseline-schema.jsonl"), resource("CoreParse.java"));
        }
        if (id.equals("AIC-J") && version.equals("0.2-candidate.1") && "CANDIDATE".equals(profile.get("status"))) {
            return new Format(id, version, true, extraction, "application/json", "symbol-candidate.json",
                    resource("aic-j-0.2-candidate.1-card.txt"), resource("aic-j-0.2-candidate.1.schema.json"),
                    resource("CoreCandidate.java"));
        }
        throw unsupported("format profile is not registered");
    }

    static byte[] resource(String name) {
        try (var stream = RequestPlan.class.getResourceAsStream("/aic/" + name)) {
            if (stream == null) throw new AicException("E_ENFORCEMENT_UNAVAILABLE", "missing packaged component " + name);
            byte[] bytes = stream.readNBytes((int) Wire.RECORD_BYTES + 1);
            if (bytes.length > Wire.RECORD_BYTES) throw new AicException("E_RESOURCE_LIMIT", "packaged component exceeds its byte limit");
            return bytes;
        } catch (IOException e) {
            throw new AicException("E_ENFORCEMENT_UNAVAILABLE", "cannot read packaged component " + name);
        }
    }

    static void confirmNativeHost() {
        if (!"Linux".equals(System.getProperty("os.name"))
                || !Set.of("amd64", "x86_64").contains(System.getProperty("os.arch"))) {
            throw new AicException("E_ENFORCEMENT_UNAVAILABLE", "native execution requires a Linux x86-64 host");
        }
    }

    static void confirmHost(Wire.Execution execution) {
        var profile = execution.profile();
        if (!"1".equals(profile.get("version"))) throw unsupported("unsupported execution profile version");
        confirmNativeHost();
        if (!"NATIVE".equals(profile.get("consumer_mode")) || !"PROCESS_ATOMIC".equals(profile.get("durability"))
                || !Wire.list(profile, "enforcement").isEmpty()) {
            throw new AicException("E_ENFORCEMENT_UNAVAILABLE",
                    "native execution requires Linux x86-64 and private process-atomic storage");
        }
        if (!"TRUSTED_LOCAL_TOOLS".equals(profile.get("trust_scope"))) {
            throw new AicException("E_ACTION_NOT_ALLOWED", "unsupported execution trust scope");
        }
    }

    static Path tool(byte[] bytes, String schema, Wire.Execution execution) {
        var profile = Wire.record(Json.parse(bytes), schema, "schema id version executable_path", "");
        Wire.id(profile.get("id"));
        if (!"1".equals(profile.get("version"))) throw unsupported("unsupported tool profile version");
        final Path specified;
        try {
            specified = Path.of(Wire.nonempty(profile.get("executable_path")));
        } catch (InvalidPathException e) {
            throw Wire.invalid("invalid tool path");
        }
        if (!specified.isAbsolute()) throw new AicException("E_ACTION_NOT_ALLOWED", "tool must be an absolute path");
        var allowed = Wire.strings(execution.profile(), "allowed_tools");
        final Path resolved;
        try {
            resolved = specified.toRealPath();
        } catch (NoSuchFileException e) {
            if (!allowed.contains(specified.toString())) {
                throw new AicException("E_ACTION_NOT_ALLOWED", "unresolved tool path is not authorized");
            }
            throw new AicException("E_TOOL_MISSING", "declared local tool is unavailable");
        } catch (IOException e) {
            throw new AicException("E_TOOL", "cannot resolve declared local tool: " + e.getMessage());
        }
        if (!allowed.contains(resolved.toString())) {
            throw new AicException("E_ACTION_NOT_ALLOWED", "resolved executable is not authorized");
        }
        try {
            var attributes = Files.readAttributes(resolved, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
            if (!attributes.isRegularFile() || !Files.isExecutable(resolved)) {
                throw new AicException("E_TOOL", "declared local tool must be a regular executable");
            }
        } catch (NoSuchFileException e) {
            throw new AicException("E_TOOL_MISSING", "declared local tool is unavailable");
        } catch (IOException e) {
            throw new AicException("E_TOOL", "cannot read declared local tool: " + e.getMessage());
        }
        return resolved;
    }

    static RequestPlan read(RunState state, Path root, byte[] executionBytes) {
        var request = state.request;
        var execution = state.execution;
        confirmHost(execution);
        var clauses = Wire.list(request, "clauses").stream().map(Json::object).toList();
        state.put(STAGE, "execution-profile.json", "application/json", executionBytes);

        var original = Wire.ref(request.get("original_request"));
        byte[] requestText = Archive.readRef(root, original, Wire.RECORD_BYTES);
        String wording;
        try {
            wording = Wire.utf8(requestText);
        } catch (AicException invalidText) {
            state.keepOriginalRequest(requestText, "application/octet-stream");
            throw invalidText;
        }
        var originalRef = state.keepOriginalRequest(requestText, "text/plain; charset=utf-8");
        Wire.spanMatches(Wire.map(request, "subject"), original, requestText);
        Wire.spanMatches(Wire.map(request, "goal"), original, requestText);
        clauses.forEach(c -> Wire.spanMatches(c, original, requestText));
        if (clauses.stream().anyMatch(c -> Wire.yes(c.get("required")) && "CONFLICTING".equals(c.get("resolution")))) {
            throw new AicException("E_REQUEST_CONFLICT", "required clauses contain explicitly contradictory conditions");
        }
        if (clauses.stream().anyMatch(c -> Wire.yes(c.get("required")) && "UNRESOLVED".equals(c.get("resolution")))) {
            throw new AicException("E_REQUIRED_UNRESOLVED", "a required clause has unresolved meaning");
        }
        var verification = Wire.map(request, "verification");
        var bank = Wire.ref(verification.get("input_bank"));
        for (var clause : clauses) {
            String capability = Wire.capability(clause);
            if (capability != null && !Wire.PRODUCT_CAPABILITIES.contains(capability)) {
                var failure = new RunState.Failure(STAGE, "UNSUPPORTED", "E_CAPABILITY_UNSUPPORTED", "UNSUPPORTED",
                        "required product capability is unavailable: " + capability);
                failure.diagnostic.put("source_ref", originalRef);
                throw failure;
            }
        }
        boolean consumes = needsNative(execution, verification);
        for (String stage : Wire.STAGES) {
            if (consumes || !VERIFICATION_STAGES.contains(stage)) execution.stage(stage);
        }

        byte[] formatBytes = profile(root, request, "format_profile");
        byte[] targetBytes = profile(root, request, "target_profile");
        byte[] modelBytes = profile(root, request, "model_profile");
        var formatDocument = Json.object(Json.parse(formatBytes));
        var format = format(formatDocument);
        var target = target(targetBytes);
        var model = model(modelBytes);
        var formatRef = state.put(STAGE, "format-profile.json", "application/json", formatBytes);
        var targetRef = state.put(STAGE, "target-profile.json", "application/json", targetBytes);
        byte[] registeredSnapshots = resource(REFERENCE_SNAPSHOTS_FILE);
        if (referenceSnapshots(Json.parse(registeredSnapshots)).isEmpty()) {
            throw new AicException("E_ENFORCEMENT_UNAVAILABLE", "missing registered target reference snapshots");
        }
        var referenceSnapshotsRef = state.put(STAGE, REFERENCE_SNAPSHOTS_FILE, "application/json", registeredSnapshots);
        var modelRef = state.put(STAGE, "model-profile.json", "application/json", modelBytes);
        var semanticReference = Wire.ref(formatDocument.get("semantic_profile"));
        if (!Wire.same(semanticReference, Wire.ref(target.get("semantic_profile")))) {
            throw mismatch("format and target bind different semantics");
        }
        byte[] semanticBytes = Archive.readRef(root, semanticReference, Wire.PROFILE_BYTES);
        var semantic = Json.object(Json.parse(semanticBytes));
        Wire.schema(semantic, "AIC.SemanticProfile/1");
        if (!"AIC".equals(semantic.get("id")) || !"0.2".equals(semantic.get("version"))) {
            throw unsupported("semantic profile must identify AIC/0.2");
        }
        var semanticRef = state.put(STAGE, "semantic-profile.json", "application/json", semanticBytes);
        component(state, root, formatDocument, "schema_ref", "format-schema", format.schema());
        component(state, root, formatDocument, "parser_ref", "format-parser", format.codec());
        component(state, root, formatDocument, "canonicalizer_ref", "format-canonicalizer", format.codec());
        byte[] card = profile(root, formatDocument, "prompt_card_ref");
        byte[] template = profile(root, model, "template_ref");
        if (!Arrays.equals(card, format.card()) || !Arrays.equals(template, format.card())) {
            throw mismatch("format card and template must match registered bytes");
        }
        var templateRef = state.put(STAGE, "prompt-card.txt", "text/plain; charset=utf-8", template);
        byte[] assemblerBytes = profile(root, target, "assembler_profile");
        Path assembler = tool(assemblerBytes, "AIC.AssemblerProfile/1", execution);
        state.put(STAGE, "assembler-profile.json", "application/json", assemblerBytes);

        Path linker = null;
        List<Long> inputs = null;
        var bankRef = absent();
        var linkerProfile = absent();
        var consumerProfile = absent();
        if (consumes) {
            byte[] linkerBytes = profile(root, target, "linker_profile");
            linker = tool(linkerBytes, "AIC.LinkerProfile/1", execution);
            linkerProfile = state.put(STAGE, "linker-profile.json", "application/json", linkerBytes);
            byte[] consumerBytes = profile(root, target, "consumer_profile");
            var consumer = Json.object(Json.parse(consumerBytes));
            Wire.schema(consumer, "AIC.ConsumerProfile/1");
            if (!"AIC_CPP20_ABI_PROBE".equals(consumer.get("id"))
                    || !"1".equals(consumer.get("version"))) throw unsupported("unsupported consumer profile");
            consumerProfile = state.put(STAGE, "consumer-profile.json", "application/json", consumerBytes);
            byte[] bankBytes = Archive.readRef(root, bank, Wire.PROFILE_BYTES);
            inputs = bank(bankBytes);
            if (inputs.isEmpty()) throw Wire.invalid("declared input bank is empty");
            if ((long) inputs.size() * 21 > state.outputBytes("EXECUTE")) {
                throw new AicException("E_RESOURCE_LIMIT", "input bank cannot fit the consumer output allowance");
            }
            bankRef = state.put(STAGE, "input-bank.json", "application/json", bankBytes);
        }
        var symbolOracle = consumes ? expectation(state, root, verification, bank, inputs, "symbol") : null;
        var requestOracle = consumes ? expectation(state, root, verification, bank, inputs, "request") : null;
        var host = state.json(STAGE, "host-profile.json", obj("schema", "AIC.HostProfile/1",
                "id", "linux-x86_64-native", "version", "1", "os", "linux", "arch", "x86_64",
                "process_api", "Java ProcessBuilder", "filesystem_semantics", "PROCESS_ATOMIC",
                "tool_locations", linker == null ? obj("assembler", Archive.known(assembler.toString()))
                        : obj("assembler", Archive.known(assembler.toString()), "linker", Archive.known(linker.toString())),
                "available_enforcement", List.of(), "execution_capabilities", List.of("NATIVE")));
        var nativePlan = new Runner.NativePlan(linker, inputs, bankRef, linkerProfile, consumerProfile,
                host, symbolOracle, requestOracle);

        Core.Module base = null;
        Map<String, Object> edit = null;
        AicException baseDiagnostic = null;
        var baseSource = Archive.notApplicable("generation does not edit a base");
        var constraints = Archive.notApplicable("no edit constraints");
        Object editValue = Wire.value(request, "edit_contract");
        if (editValue != null) {
            edit = Json.object(editValue);
            if (!format.version().equals(edit.get("base_version"))) throw mismatch("edit base has a different version");
            byte[] bytes = Archive.readRef(root, Wire.ref(edit.get("base_symbol")), Wire.SOURCE_BYTES);
            base = format.parse(bytes);
            Core.checkEdit(base, null, edit, Wire.str(request, "operation"));
            if ("REPAIR".equals(request.get("operation"))) {
                try {
                    Core.validate(base);
                } catch (AicException e) {
                    baseDiagnostic = e;
                }
            }
            state.originalEditBase = state.put(STAGE, "edit-base.raw", format.media(), bytes);
            baseSource = Archive.known(Wire.utf8(bytes));
            constraints = Archive.known(obj("allowed_changes", edit.get("allowed_changes"),
                    "preserved_conditions", edit.get("preserved_conditions"), "rename", edit.get("rename")));
        }
        var messages = List.of(new OpenAi.Message("developer", Wire.utf8(card)),
                new OpenAi.Message("user", Json.stringify(obj("operation", request.get("operation"),
                        "original_request", wording, "base_source", baseSource,
                        "extraction_rule", format.extraction(), "subject", Wire.map(request, "subject").get("meaning"),
                        "goal", Wire.map(request, "goal").get("meaning"),
                        "clauses", clauses.stream().map(clause -> obj("clause_id", clause.get("clause_id"),
                                "required", clause.get("required"), "kind", clause.get("kind"),
                                "meaning", clause.get("meaning"))).toList(), "edit_constraints", constraints))));
        return new RequestPlan(model, target, format, messages, originalRef, modelRef, formatRef, targetRef,
                referenceSnapshotsRef, semanticRef, templateRef, assembler, nativePlan, base, edit, baseDiagnostic);
    }

    private static boolean needsNative(Wire.Execution execution, Map<String, Object> verification) {
        var bank = Wire.ref(verification.get("input_bank"));
        var symbol = Wire.ref(verification.get("symbol_oracle"));
        var request = Wire.ref(verification.get("request_oracle"));
        boolean noneDeclared = Wire.notCreated(bank) && Wire.notCreated(symbol) && Wire.notCreated(request);
        if (noneDeclared && VERIFICATION_STAGES.stream().noneMatch(execution.allowed()::contains)) return false;
        if (!execution.allowed().containsAll(VERIFICATION_STAGES)) {
            throw new AicException("E_ACTION_NOT_ALLOWED", "native verification and stage permissions conflict");
        }
        if (!Wire.present(bank)) {
            throw new AicException("E_ARTIFACT_MISSING", "native verification requires a retrievable input bank");
        }
        if (Wire.notCreated(symbol) || Wire.notCreated(request)) {
            throw new RunState.Failure(STAGE, "BLOCKED", "E_ORACLE_UNAVAILABLE", "INCONCLUSIVE",
                    "native verification requires both oracle plans");
        }
        return true;
    }

    private static Map<String, Object> target(byte[] bytes) {
        var target = Wire.record(Json.parse(bytes), "AIC.TargetProfile/1", "schema id version semantic_profile isa floor endianness "
                + "word_width abi os_interface object_format symbol_contract assembler_profile linker_profile "
                + "consumer_profile reference_snapshots required_features status", "extensions");
        Wire.refs(target, "semantic_profile assembler_profile linker_profile consumer_profile");
        referenceSnapshots(target.get("reference_snapshots"));
        var expected = obj("id", TARGET, "version", "1", "isa", "x86-64", "floor", "baseline", "word_width", "64",
                "endianness", "little", "object_format", "ELF64 ET_REL", "abi", "System V AMD64 LP64",
                "os_interface", "Linux userspace", "symbol_contract", "aic_main(u64)->u64", "status", "BASELINE",
                "required_features", List.of());
        if (!TARGET.equals(target.get("id")) || !"1".equals(target.get("version"))) {
            throw unsupported("unregistered target profile");
        }
        if (!target.entrySet().containsAll(expected.entrySet())) {
            throw mismatch("known target profile differs from the registered Linux x86-64 baseline");
        }
        return target;
    }

    static List<Object> referenceSnapshots(Object value) {
        var entries = Json.array(value);
        for (Object item : entries) {
            var snapshot = Wire.fields(item, "url version retrieved_at sha256", "");
            for (String name : List.of("url", "version", "retrieved_at")) Wire.typedValue(snapshot, name, "text");
            Wire.typedValue(snapshot, "sha256", "sha");
        }
        return entries;
    }

    private static Map<String, Object> model(byte[] bytes) {
        var model = Wire.record(Json.parse(bytes), "AIC.ModelProfile/1", "schema profile_id version adapter_id mode connection model_id "
                + "revision weights_hash template_ref template_parameters sampling tokenizer context_limit capabilities "
                + "credential_ref", "extensions");
        Wire.id(model.get("profile_id"));
        Wire.nonempty(model.get("version"));
        Wire.id(model.get("adapter_id"));
        Wire.id(model.get("model_id"));
        Wire.refs(model, "template_ref");
        Wire.map(model, "template_parameters");
        for (String field : List.of("revision", "tokenizer", "credential_ref")) Wire.typedValue(model, field, "text");
        Wire.typedValue(model, "weights_hash", "sha");
        Wire.typedValue(model, "context_limit", "decimal");
        Wire.strings(model, "capabilities");
        for (Object item : Wire.list(model, "sampling")) {
            var sampling = Wire.fields(item, "name value applicable", "");
            Wire.nonempty(sampling.get("name"));
            Wire.yes(sampling.get("applicable"));
        }
        var connection = Wire.map(model, "connection");
        switch (Wire.choice(model.get("mode"), Set.of("REAL_LOCAL", "REAL_REMOTE", "FIXTURE"))) {
            case "REAL_LOCAL" -> Wire.fields(connection, "kind executable argv model_path", "");
            case "REAL_REMOTE" -> Wire.fields(connection, "kind provider_id endpoint", "");
            case "FIXTURE" -> Wire.fields(connection, "kind response_set_ref", "");
        }
        return model;
    }

    private static Runner.OraclePlan expectation(RunState state, Path root, Map<String, Object> verification,
                                                Map<String, Object> bank, List<Long> inputs, String role) {
        var declared = Wire.ref(verification.get(role + "_oracle"));
        byte[] planBytes = Archive.readRef(root, declared, Wire.PROFILE_BYTES);
        var plan = Wire.oraclePlan(planBytes);
        if (!"NOT_RUN".equals(plan.get("verdict")) || !Wire.notCreated(Wire.ref(plan.get("observed_ref")))
                || !Wire.same(bank, Wire.ref(plan.get("input_bank_ref")))) {
            throw mismatch("oracle must bind an unexecuted expectation to this input bank");
        }
        for (Object item : Wire.list(plan, "assertions")) {
            var assertion = Json.object(item);
            if (!"NOT_RUN".equals(assertion.get("verdict"))) throw mismatch("oracle assertion already has a verdict");
        }
        var structure = StructureExpectation.read(plan, state.request, role);
        if (Wire.notCreated(Wire.ref(plan.get("expected_ref")))) {
            throw new RunState.Failure(STAGE, "BLOCKED", "E_ORACLE_UNAVAILABLE", "INCONCLUSIVE",
                    "oracle does not bind expected output bytes");
        }
        byte[] bytes = profile(root, plan, "expected_ref");
        List<Long> expected = bank(bytes);
        if (expected.size() != inputs.size()) throw Wire.invalid("expected outputs do not match input count");
        return new Runner.OraclePlan(plan, expected,
                state.put(STAGE, role + "-oracle-plan.json", "application/json", planBytes),
                state.put(STAGE, role + "-expected.json", "application/json", bytes), structure);
    }

    static List<Long> bank(byte[] bytes) {
        return Json.array(Json.parse(bytes)).stream().map(Wire::decimal).toList();
    }

    static byte[] profile(Path root, Map<String, Object> record, String field) {
        return Archive.readRef(root, Wire.ref(record.get(field)), Wire.PROFILE_BYTES);
    }

    private static void component(RunState state, Path root, Map<String, Object> record, String field,
                                  String slot, byte[] registered) {
        byte[] bytes = profile(root, record, field);
        if (!Arrays.equals(bytes, registered)) throw mismatch(field + " differs from the packaged Java implementation");
        state.put(STAGE, slot, "application/octet-stream", bytes);
    }

    static AicException unsupported(String message) {
        return new AicException("E_PROFILE_UNKNOWN", message);
    }

    static AicException mismatch(String message) {
        return new AicException("E_PROFILE_MISMATCH", message);
    }
}
