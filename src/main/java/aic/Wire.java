package aic;

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.time.OffsetDateTime;
import java.time.format.DateTimeParseException;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

final class Wire {
    static final long RECORD_BYTES = 4L * 1024 * 1024;
    static final long PROFILE_BYTES = 512L * 1024;
    static final long SOURCE_BYTES = 1024L * 1024;
    static final List<String> STAGES = List.of("REQUEST_CHECK", "MODEL", "EXTRACT", "INTENT_RELATION",
            "PARSE_VALIDATE", "BUILD", "LINK", "EXECUTE", "ORACLE", "RESULT_COMMIT");
    static final Set<String> OVERALL = Set.of("VERIFIED_WITHIN_SCOPE", "COMPILED_UNVERIFIED",
            "REJECTED", "FAILED", "INCONCLUSIVE", "INTERRUPTED_UNKNOWN", "BLOCKED");
    private static final Set<String> CLASSES = Set.of("INVALID", "UNSUPPORTED", "LIMIT", "ENVIRONMENT",
            "EXECUTION", "OUTPUT", "CONFLICT", "INCONCLUSIVE");
    private static final String STAGE_CAPS = "max_input_tokens max_output_tokens max_attempts max_steps max_total_artifact_bytes";
    private static final Pattern CAPABILITY = Pattern.compile("capability:([a-z][a-z0-9]*(?:\\.[a-z][a-z0-9]*)*)");
    private static final Pattern SCHEMA_MAJOR = Pattern.compile("0|[1-9][0-9]*");
    static final Set<String> PRODUCT_CAPABILITIES = Set.of("const.u64", "add.wrap.u64", "sub.wrap.u64",
            "eq.u64", "phi.u64", "br", "br.if", "ret.u64");

    private Wire() {}

    static AicException invalid(String message) {
        return new AicException("E_REQUEST_SCHEMA", message);
    }

    static Map<String, Object> fields(Object object, String required, String optional) {
        Map<String, Object> map = Json.object(object);
        List<String> requiredKeys = keys(required);
        List<String> optionalKeys = keys(optional);
        for (String name : requiredKeys) {
            if (!map.containsKey(name) || map.get(name) == null) {
                throw invalid("missing or null field " + name);
            }
        }
        for (Map.Entry<String, Object> entry : map.entrySet()) {
            if (entry.getValue() == null || !requiredKeys.contains(entry.getKey()) && !optionalKeys.contains(entry.getKey())) {
                throw invalid("unknown or null field " + entry.getKey());
            }
        }
        return map;
    }

    private static List<String> keys(String names) {
        return names.isEmpty() ? List.of() : List.of(names.split(" "));
    }

    static Map<String, Object> map(Map<String, Object> object, String field) {
        return Json.object(object.get(field));
    }

    static List<Object> list(Map<String, Object> object, String field) {
        return Json.array(object.get(field));
    }

    static String str(Map<String, Object> object, String field) {
        return Json.text(object.get(field));
    }

    static String nonempty(Object value) {
        String text = Json.text(value);
        if (text.isBlank()) throw invalid("expected nonempty string");
        return text;
    }

    static String id(Object value) {
        String text = Json.text(value);
        if (text.isEmpty() || text.length() > 128 || !text.chars().allMatch(ch -> ch <= 0x7f)) {
            throw invalid("identifier must be at most 128 ASCII bytes");
        }
        return text;
    }

    static String choice(Object value, Set<String> options) {
        String selected = Json.text(value);
        if (!options.contains(selected)) throw invalid("unsupported value " + selected);
        return selected;
    }

    static boolean yes(Object value) {
        if (value instanceof Boolean flag) return flag;
        throw invalid("expected a boolean");
    }

    static long decimal(Object value) {
        String digits = Json.text(value);
        if (!digits.matches("0|[1-9][0-9]{0,19}")) throw invalid("noncanonical unsigned decimal");
        try {
            return Long.parseUnsignedLong(digits);
        } catch (NumberFormatException e) {
            throw invalid("unsigned decimal exceeds u64");
        }
    }

    static long limit(Object value) {
        long unsigned = decimal(value);
        if (unsigned < 0) throw new AicException("E_RESOURCE_LIMIT", "limit is outside the host range");
        return unsigned;
    }

    static String u64(long value) {
        return Long.toUnsignedString(value);
    }

    static String utf8(byte[] input) {
        try {
            return StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(input)).toString();
        } catch (CharacterCodingException e) {
            throw invalid("invalid UTF-8");
        }
    }

    static String sha(Object value) {
        String digest = Json.text(value);
        if (!digest.matches("[0-9a-f]{64}")) throw invalid("invalid SHA-256 value");
        return digest;
    }

    static Object value(Object wrapper) {
        Map<String, Object> map = Json.object(wrapper);
        return switch (str(map, "state")) {
            case "KNOWN" -> fields(map, "state value", "").get("value");
            case "UNKNOWN", "NOT_APPLICABLE" -> {
                nonempty(fields(map, "state reason", "").get("reason"));
                yield null;
            }
            default -> throw invalid("unknown Value state");
        };
    }

    static Object value(Map<String, Object> record, String field) {
        return value(record.get(field));
    }

    static Map<String, Object> ref(Object reference) {
        Map<String, Object> map = Json.object(reference);
        switch (str(map, "availability")) {
            case "PRESENT" -> {
                fields(map, "availability artifact_id media_type size_bytes sha256 location", "");
                nonempty(map.get("media_type"));
                nonempty(map.get("location"));
                decimal(map.get("size_bytes"));
                sha(map.get("sha256"));
            }
            case "HASH_ONLY" -> {
                fields(map, "availability artifact_id reason sha256 size_bytes media_type", "");
                nonempty(map.get("reason"));
                sha(map.get("sha256"));
                typedValue(map, "size_bytes", "decimal");
                typedValue(map, "media_type", "text");
            }
            case "MISSING" -> {
                fields(map, "availability artifact_id reason sha256 size_bytes media_type last_location", "");
                nonempty(map.get("reason"));
                typedValue(map, "sha256", "sha");
                typedValue(map, "size_bytes", "decimal");
                typedValue(map, "media_type", "text");
                typedValue(map, "last_location", "text");
            }
            case "NOT_CREATED" -> {
                nonempty(fields(map, "availability reason", "").get("reason"));
                return map;
            }
            default -> throw invalid("unknown ContentRef state");
        }
        id(map.get("artifact_id"));
        return map;
    }

    static boolean present(Map<String, Object> ref) {
        return "PRESENT".equals(ref.get("availability"));
    }

    static boolean notCreated(Map<String, Object> ref) {
        return "NOT_CREATED".equals(ref.get("availability"));
    }

    static boolean same(Map<String, Object> first, Map<String, Object> second) {
        return present(first) && present(second) && first.get("sha256").equals(second.get("sha256"))
                && first.get("size_bytes").equals(second.get("size_bytes"));
    }

    static void schema(Map<String, Object> record, String expected) {
        Object received = record.get("schema");
        if (!expected.equals(received)) {
            int start = expected.lastIndexOf('/') + 1;
            if (start > 0 && received instanceof String name
                    && name.startsWith(expected.substring(0, start))
                    && SCHEMA_MAJOR.matcher(name).region(start, name.length()).matches()) {
                throw new RunState.Failure("REQUEST_CHECK", "UNSUPPORTED", "E_REQUEST_SCHEMA", "UNSUPPORTED",
                        "unsupported schema major for " + expected.substring(0, start - 1));
            }
            throw invalid("expected schema " + expected);
        }
        if (record.containsKey("extensions")) {
            for (String key : map(record, "extensions").keySet()) {
                if (!key.matches("[A-Za-z0-9_-]+\\.[A-Za-z0-9_.-]+")) {
                    throw invalid("extension must have a namespace");
                }
            }
        }
    }

    static Map<String, Object> record(Object object, String expected, String required, String optional) {
        var record = Json.object(object);
        schema(record, expected);
        return fields(record, required, optional);
    }

    static Map<String, Object> request(byte[] bytes) {
        var request = record(Json.parse(bytes), "AIC.Request/1", "schema task_id request_revision original_request origin subject goal "
                + "clauses operation edit_contract target_profile format_profile model_profile execution_profile verification", "extensions");
        id(request.get("task_id"));
        if (decimal(request.get("request_revision")) == 0) throw invalid("request_revision must be positive");
        refs(request, "original_request target_profile format_profile model_profile execution_profile");
        var origin = fields(request.get("origin"), "requester_id source_channel captured_at kind", "");
        typedValue(origin, "requester_id", "text");
        nonempty(origin.get("source_channel"));
        choice(origin.get("kind"), Set.of("OWNER", "USER", "SYNTHETIC", "IMPORTED"));
        try {
            OffsetDateTime.parse(str(origin, "captured_at"));
        } catch (DateTimeParseException e) {
            throw invalid("captured_at must be RFC 3339 with time zone");
        }
        interpretation(request.get("subject"), false);
        interpretation(request.get("goal"), false);
        Set<String> clauseIds = new HashSet<>();
        for (Object item : list(request, "clauses")) {
            var clause = interpretation(item, true);
            if (!clauseIds.add(id(clause.get("clause_id")))) throw invalid("duplicate clause ID");
            yes(clause.get("required"));
            choice(clause.get("kind"), Set.of("GOAL", "CONSTRAINT", "ASSUMPTION", "EXCLUSION", "PRESERVE"));
            choice(clause.get("resolution"), Set.of("RESOLVED", "UNRESOLVED", "CONFLICTING"));
        }
        String operation = choice(request.get("operation"), Set.of("GENERATE", "EDIT", "REPAIR"));
        Object contract = value(request, "edit_contract");
        if (operation.equals("GENERATE")) {
            if (contract != null || !str(map(request, "edit_contract"), "state").equals("NOT_APPLICABLE")) {
                throw invalid("GENERATE edit contract must be NOT_APPLICABLE");
            }
        } else {
            editContract(contract);
        }
        var verification = fields(request.get("verification"), "case_id input_domain input_bank symbol_oracle "
                + "request_oracle unverified_conditions", "");
        typedValue(verification, "case_id", "text");
        typedValue(verification, "input_domain", "text");
        refs(verification, "input_bank symbol_oracle request_oracle");
        strings(verification, "unverified_conditions");
        return request;
    }

    static String capability(Map<String, Object> clause) {
        if (!yes(clause.get("required")) || !"CONSTRAINT".equals(clause.get("kind"))
                || !"EXPLICIT".equals(clause.get("provenance"))) return null;
        var match = CAPABILITY.matcher(str(clause, "meaning"));
        return match.matches() ? match.group(1) : null;
    }

    static Map<String, Object> oraclePlan(byte[] bytes) {
        var plan = record(Json.parse(bytes), "AIC.OracleReport/1", "schema oracle_id version source_ref method independence domain "
                + "input_bank_ref expected_ref observed_ref assertions verdict limits", "structure");
        id(plan.get("oracle_id"));
        nonempty(plan.get("version"));
        refs(plan, "source_ref input_bank_ref expected_ref observed_ref");
        for (String field : List.of("method", "independence", "domain")) typedValue(plan, field, "text");
        strings(plan, "limits");
        var verdicts = Set.of("PASS", "FAIL", "INCONCLUSIVE", "NOT_RUN", "NOT_APPLICABLE");
        choice(plan.get("verdict"), verdicts);
        Set<String> ids = new HashSet<>();
        for (Object item : list(plan, "assertions")) {
            var assertion = fields(item, "assertion_id required verdict explanation", "");
            if (!ids.add(id(assertion.get("assertion_id")))) throw invalid("duplicate oracle assertion ID");
            yes(assertion.get("required"));
            choice(assertion.get("verdict"), verdicts);
            nonempty(assertion.get("explanation"));
        }
        return plan;
    }

    private static Map<String, Object> interpretation(Object value, boolean clause) {
        var item = fields(value, "provenance source_span meaning evidence"
                + (clause ? " clause_id kind required resolution" : ""), "");
        nonempty(item.get("meaning"));
        typedValue(item, "evidence", "text");
        Object span = value(item, "source_span");
        switch (choice(item.get("provenance"), Set.of("EXPLICIT", "INFERRED"))) {
            case "EXPLICIT" -> spanShape(span);
            case "INFERRED" -> {
                if (!"NOT_APPLICABLE".equals(map(item, "source_span").get("state")) || value(item, "evidence") == null) {
                    throw invalid("inferred interpretation needs evidence and no raw span");
                }
                nonempty(value(item, "evidence"));
            }
        }
        return item;
    }

    private static Map<String, Object> spanShape(Object shape) {
        var span = fields(shape, "source_ref start_byte end_byte line column column_unit", "");
        ref(span.get("source_ref"));
        if (!"UTF8_BYTE".equals(span.get("column_unit"))
                || Long.compareUnsigned(decimal(span.get("start_byte")), decimal(span.get("end_byte"))) > 0
                || decimal(span.get("line")) == 0 || decimal(span.get("column")) == 0) {
            throw invalid("invalid source span");
        }
        return span;
    }

    static void spanMatches(Map<String, Object> item, Map<String, Object> source, byte[] bytes) {
        Object wrapper = value(item, "source_span");
        if (wrapper == null) return;
        var span = spanShape(wrapper);
        var spanSource = ref(span.get("source_ref"));
        long start = limit(span.get("start_byte"));
        long end = limit(span.get("end_byte"));
        if (!same(spanSource, source) || !spanSource.get("artifact_id").equals(source.get("artifact_id"))
                || end > bytes.length || !boundary(bytes, (int) start) || !boundary(bytes, (int) end)) {
            throw invalid("request span differs from the raw UTF-8 source");
        }
        int line = 1;
        int offset = 0;
        for (int i = 0; i < start; i++) {
            if (bytes[i] == '\n') {
                line++;
                offset = i + 1;
            }
        }
        if (line != decimal(span.get("line")) || start - offset + 1 != decimal(span.get("column"))) {
            throw invalid("request span location differs from the raw UTF-8 source");
        }
    }

    private static boolean boundary(byte[] bytes, int index) {
        return index == bytes.length || (bytes[index] & 0xc0) != 0x80;
    }

    private static void editContract(Object object) {
        var edit = fields(object, "base_symbol base_version allowed_changes preserved_conditions rename", "");
        ref(edit.get("base_symbol"));
        nonempty(edit.get("base_version"));
        edits(list(edit, "allowed_changes"), true);
        edits(list(edit, "preserved_conditions"), false);
        for (var entry : map(edit, "rename").entrySet()) {
            id(entry.getKey());
            id(entry.getValue());
        }
    }

    private static void edits(List<Object> edits, boolean insertAllowed) {
        for (Object item : edits) {
            var field = fields(item, "subject_id field", "insertion");
            id(field.get("subject_id"));
            boolean inserts = id(field.get("field")).equals("insert");
            if (inserts != field.containsKey("insertion") || inserts && !insertAllowed) {
                throw invalid("insertion requires an allowed insert field and explicit placement");
            }
            if (inserts) {
                var insertion = fields(field.get("insertion"), "block_id location", "");
                id(insertion.get("block_id"));
                var location = map(insertion, "location");
                switch (choice(location.get("kind"), Set.of("BEFORE_INSTRUCTION", "BEFORE_TERMINATOR"))) {
                    case "BEFORE_INSTRUCTION" -> id(fields(location, "kind instruction_id", "").get("instruction_id"));
                    case "BEFORE_TERMINATOR" -> fields(location, "kind", "");
                }
            }
        }
    }

    record Execution(Map<String, Object> profile, Map<String, Object> limits, Map<String, Object> stages,
                     List<String> allowed, long wallMs, long calls, long artifactBytes, Map<String, Object> repair) {
        Map<String, Object> stage(String name) {
            if (!allowed.contains(name)) throw new AicException("E_ACTION_NOT_ALLOWED", "stage is not authorized: " + name);
            return map(stages, name);
        }
    }

    static Execution execution(byte[] bytes) {
        var profile = record(Json.parse(bytes), "AIC.ExecutionProfile/1", "schema profile_id version allowed_stages allowed_model allowed_tools "
                + "allowed_output_root trust_scope limits enforcement consumer_mode durability repair_policy", "extensions");
        id(profile.get("profile_id"));
        for (String key : List.of("version", "allowed_output_root", "trust_scope")) nonempty(profile.get(key));
        typedValue(profile, "allowed_model", "text");
        choice(profile.get("consumer_mode"), Set.of("NATIVE", "VM", "EMULATED", "REFERENCE"));
        choice(profile.get("durability"), Set.of("PROCESS_ATOMIC", "CRASH_DURABLE"));
        List<String> allowed = strings(profile, "allowed_stages");
        if (new HashSet<>(allowed).size() != allowed.size() || !STAGES.containsAll(allowed)) {
            throw invalid("duplicate or unknown allowed stage");
        }
        strings(profile, "allowed_tools");
        var limits = fields(profile.get("limits"), "stages total_wall_ms total_model_calls total_artifact_bytes", "");
        long wallMs = positive(limits.get("total_wall_ms"));
        long calls = limit(limits.get("total_model_calls"));
        long artifactBytes = positive(limits.get("total_artifact_bytes"));
        var stages = map(limits, "stages");
        if (!stages.keySet().containsAll(allowed) || !STAGES.containsAll(stages.keySet())) {
            throw invalid("stage permission does not bind finite limits");
        }
        for (Object item : stages.values()) {
            var limitsForStage = fields(item, "wall_ms max_output_bytes", STAGE_CAPS);
            limitsForStage.values().forEach(Wire::positive);
        }
        if (allowed.contains("MODEL")
                && !map(stages, "MODEL").keySet().containsAll(List.of("max_input_tokens", "max_output_tokens", "max_attempts"))) {
            throw invalid("MODEL requires logical attempt and token limits");
        }
        if (allowed.contains("ORACLE") && !map(stages, "ORACLE").containsKey("max_steps")) {
            throw invalid("ORACLE requires a finite reference step budget");
        }
        for (String stage : allowed) {
            if (!map(stages, stage).containsKey("max_total_artifact_bytes")) {
                throw invalid("enabled stage requires a finite artifact limit: " + stage);
            }
        }
        for (Object item : list(profile, "enforcement")) {
            var enforcement = fields(item, "resource scope limit mechanism capability", "");
            choice(enforcement.get("scope"), Set.of("DIRECT_CHILD", "OWNED_PROCESS_GROUP", "RUN"));
            nonempty(enforcement.get("resource"));
            nonempty(enforcement.get("mechanism"));
            positive(enforcement.get("limit"));
            typedValue(enforcement, "capability", "text");
        }
        var repair = fields(profile.get("repair_policy"), "max_repair_attempts allowed_failure_classes base_symbol_ref "
                + "preserved_clauses allowed_edit_scope model_profile", "");
        limit(repair.get("max_repair_attempts"));
        strings(repair, "allowed_failure_classes").forEach(item -> choice(item, CLASSES));
        strings(repair, "preserved_clauses");
        refs(repair, "base_symbol_ref model_profile");
        edits(list(repair, "allowed_edit_scope"), true);
        return new Execution(profile, limits, stages, allowed, wallMs, calls, artifactBytes, repair);
    }

    private static long positive(Object item) {
        long size = limit(item);
        if (size == 0) throw invalid("positive resource limit required");
        return size;
    }

    static List<String> strings(Map<String, Object> object, String key) {
        return list(object, key).stream().map(Json::text).toList();
    }

    static void refs(Map<String, Object> object, String names) {
        for (String name : keys(names)) ref(object.get(name));
    }

    static void typedValue(Map<String, Object> object, String field, String type) {
        Object item = value(object, field);
        if (item == null) return;
        switch (type) {
            case "decimal" -> decimal(item);
            case "sha" -> sha(item);
            case "text" -> Json.text(item);
            default -> throw new IllegalArgumentException(type);
        }
    }
}
