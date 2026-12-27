package aic;

import java.math.BigDecimal;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/** Structural validation against immutable, adopted JSON Schema resources. */
final class R8Schema {
    private static final Set<String> KEYWORDS = Set.of(
            "$schema", "$id", "$defs", "$ref", "$comment", "title", "description",
            "type", "properties", "required", "additionalProperties", "dependentRequired",
            "oneOf", "allOf", "anyOf", "if", "then", "else", "enum", "const",
            "items", "prefixItems", "minItems", "maxItems", "uniqueItems", "pattern",
            "format", "minLength", "maxLength", "minimum", "maximum");
    private static final int MAX_EVALUATION_DEPTH = 512;
    private static final Pattern RFC3339 = Pattern.compile(
            "([0-9]{4})-([0-9]{2})-([0-9]{2})[Tt]([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\\.[0-9]+)?(?:[Zz]|([+-])([0-9]{2}):([0-9]{2}))");
    private final String entryAsset;
    private final Map<String,Map<String,Object>> documents = new HashMap<>();
    private final Map<String,Pattern> patterns = new HashMap<>();

    private R8Schema(String entryAsset) {
        this.entryAsset = entryAsset;
        document(entryAsset);
    }

    static R8Schema ofAsset(String name) { return new R8Schema(name); }

    synchronized void validateRoot(Object value) { validateWith(value, document(entryAsset), entryAsset); }

    synchronized void validate(String definition, Object value) {
        Object child = Json.object(document(entryAsset).get("$defs")).get(definition);
        if (child == null) throw new AicException("E_SCHEMA", "Unknown frozen schema definition: " + definition);
        validateWith(value, child, entryAsset);
    }

    private void validateWith(Object value, Object schema, String asset) {
        try {
            check(value, schema, asset, "$", 0);
        } catch (Mismatch mismatch) {
            throw new AicException("E_SCHEMA", mismatch.getMessage());
        }
    }

    private Map<String,Object> document(String name) {
        if (!name.matches("[A-Za-z0-9_.-]+\\.schema\\.json")) {
            throw new AicException("E_SCHEMA", "Nonlocal schema reference: " + name);
        }
        return documents.computeIfAbsent(name, key -> R8Product.current().objectAsset(key));
    }

    private void check(Object value, Object schema, String asset, String path, int depth) {
        if (depth > MAX_EVALUATION_DEPTH) throw new AicException("E_LIMIT", "Schema evaluation depth exceeds bound");
        if (schema instanceof Boolean flag) {
            if (!flag) fail(path, "value forbidden by schema");
            return;
        }
        Map<String,Object> s = Json.object(schema);
        for (String keyword : s.keySet()) {
            if (!KEYWORDS.contains(keyword)) throw new AicException("E_SCHEMA", "Unknown schema keyword: " + keyword);
        }
        if (s.containsKey("$ref")) {
            String reference = Json.text(s.get("$ref"));
            int hash = reference.indexOf('#');
            String next = hash == 0 ? asset : hash < 0 ? reference : reference.substring(0, hash);
            Object referenced = document(next);
            if (hash >= 0) {
                String fragment = reference.substring(hash + 1);
                if (!fragment.isEmpty()) {
                    if (!fragment.startsWith("/")) throw new AicException("E_SCHEMA", "Invalid schema pointer");
                    for (String part : fragment.substring(1).split("/", -1)) {
                        referenced = Json.object(referenced).get(part.replace("~1", "/").replace("~0", "~"));
                        if (referenced == null) throw new AicException("E_SCHEMA", "Unresolved schema reference: " + reference);
                    }
                }
            }
            check(value, referenced, next, path, depth + 1);
        }
        if (s.containsKey("type") && !type(value, Json.text(s.get("type")))) fail(path, "incorrect JSON type");
        if (s.containsKey("const") && !equal(value, s.get("const"))) fail(path, "constant differs");
        if (s.containsKey("enum") && Json.array(s.get("enum")).stream().noneMatch(x -> equal(value, x))) {
            fail(path, "value is outside the permitted enum");
        }
        if (s.containsKey("allOf")) for (Object branch : Json.array(s.get("allOf"))) check(value, branch, asset, path, depth + 1);
        if (s.containsKey("oneOf")) {
            int matches = 0;
            for (Object branch : Json.array(s.get("oneOf"))) if (matches(value, branch, asset, path, depth + 1)) matches++;
            if (matches != 1) fail(path, "expected exactly one valid schema branch, got " + matches);
        }
        if (s.containsKey("anyOf")) {
            boolean match = false;
            for (Object branch : Json.array(s.get("anyOf"))) if (matches(value, branch, asset, path, depth + 1)) { match = true; break; }
            if (!match) fail(path, "no permitted schema branch");
        }
        if (s.containsKey("if")) {
            String chosen = matches(value, s.get("if"), asset, path, depth + 1) ? "then" : "else";
            if (s.containsKey(chosen)) check(value, s.get(chosen), asset, path, depth + 1);
        }
        if (value instanceof Map<?,?> map) checkObject(Json.object(map), s, asset, path, depth);
        if (value instanceof List<?> list) checkArray(list, s, asset, path, depth);
        if (value instanceof String text) checkString(text, s, path);
        if (value instanceof Number number) checkNumber(number, s, path);
    }

    private boolean matches(Object value, Object schema, String asset, String path, int depth) {
        try {
            check(value, schema, asset, path, depth);
            return true;
        } catch (Mismatch mismatch) {
            return false;
        }
    }

    private void checkObject(Map<String,Object> value, Map<String,Object> schema, String asset, String path, int depth) {
        if (schema.containsKey("required")) {
            for (Object key : Json.array(schema.get("required"))) {
                if (!value.containsKey(Json.text(key))) fail(path, "missing required member " + key);
            }
        }
        Map<String,Object> properties = schema.containsKey("properties")
                ? Json.object(schema.get("properties")) : Map.of();
        for (Map.Entry<String,Object> entry : value.entrySet()) {
            String key = entry.getKey();
            if (properties.containsKey(key)) check(entry.getValue(), properties.get(key), asset, path + "." + key, depth + 1);
            else if (schema.containsKey("additionalProperties")) {
                check(entry.getValue(), schema.get("additionalProperties"), asset, path + "." + key, depth + 1);
            }
        }
        if (schema.containsKey("dependentRequired")) {
            for (Map.Entry<String,Object> dependency : Json.object(schema.get("dependentRequired")).entrySet()) {
                if (value.containsKey(dependency.getKey())) {
                    for (Object member : Json.array(dependency.getValue())) {
                        if (!value.containsKey(Json.text(member))) fail(path, "missing dependent member " + member);
                    }
                }
            }
        }
    }

    private void checkArray(List<?> value, Map<String,Object> schema, String asset, String path, int depth) {
        checkLength(value.size(), schema, "minItems", "maxItems", path);
        List<Object> prefix = schema.containsKey("prefixItems") ? Json.array(schema.get("prefixItems")) : List.of();
        for (int i = 0; i < value.size(); i++) {
            if (i < prefix.size()) check(value.get(i), prefix.get(i), asset, path + "[" + i + "]", depth + 1);
            else if (schema.containsKey("items")) check(value.get(i), schema.get("items"), asset, path + "[" + i + "]", depth + 1);
        }
        if (Boolean.TRUE.equals(schema.get("uniqueItems"))) {
            Set<Object> seen = new HashSet<>();
            for (Object item : value) if (!seen.add(normalize(item))) fail(path, "duplicate array value");
        }
    }

    private void checkString(String value, Map<String,Object> schema, String path) {
        checkLength(value.codePointCount(0, value.length()), schema, "minLength", "maxLength", path);
        if (schema.containsKey("pattern")) {
            String pattern = Json.text(schema.get("pattern"));
            try {
                var matcher = patterns.computeIfAbsent(pattern, Pattern::compile).matcher(value);
                boolean matches = pattern.startsWith("^") && pattern.endsWith("$") ? matcher.matches() : matcher.find();
                if (!matches) fail(path, "string pattern mismatch");
            } catch (PatternSyntaxException e) {
                throw new AicException("E_SCHEMA", "Unsupported frozen schema pattern");
            }
        }
        if (schema.containsKey("format")) {
            if (!"date-time".equals(schema.get("format"))) throw new AicException("E_SCHEMA", "Unknown asserted string format");
            var match = RFC3339.matcher(value);
            if (!match.matches()) fail(path, "invalid date-time syntax");
            try {
                LocalDate.of(Integer.parseInt(match.group(1)), Integer.parseInt(match.group(2)), Integer.parseInt(match.group(3)));
                if (Integer.parseInt(match.group(4)) > 23 || Integer.parseInt(match.group(5)) > 59
                        || Integer.parseInt(match.group(6)) > 60
                        || (match.group(7) != null && (Integer.parseInt(match.group(8)) > 23 || Integer.parseInt(match.group(9)) > 59))) {
                    fail(path, "invalid date-time range");
                }
            } catch (java.time.DateTimeException e) {
                fail(path, "invalid date-time date");
            }
        }
    }

    private static void checkLength(int size, Map<String,Object> schema, String min, String max, String path) {
        if (schema.containsKey(min) && size < decimal(schema.get(min)).intValueExact()) fail(path, min + " not met");
        if (schema.containsKey(max) && size > decimal(schema.get(max)).intValueExact()) fail(path, max + " exceeded");
    }

    private static void checkNumber(Number value, Map<String,Object> schema, String path) {
        BigDecimal number = decimal(value);
        if (schema.containsKey("minimum") && number.compareTo(decimal(schema.get("minimum"))) < 0) fail(path, "numeric minimum not met");
        if (schema.containsKey("maximum") && number.compareTo(decimal(schema.get("maximum"))) > 0) fail(path, "numeric maximum exceeded");
    }

    private static boolean type(Object value, String type) {
        return switch (type) {
            case "object" -> value instanceof Map<?,?>;
            case "array" -> value instanceof List<?>;
            case "string" -> value instanceof String;
            case "boolean" -> value instanceof Boolean;
            case "integer" -> value instanceof Number number && decimal(number).stripTrailingZeros().scale() <= 0;
            default -> throw new AicException("E_SCHEMA", "Unknown frozen schema type: " + type);
        };
    }

    private static BigDecimal decimal(Object number) {
        if (!(number instanceof Number n)) throw new AicException("E_SCHEMA", "Invalid numeric schema value");
        return n instanceof BigDecimal d ? d : new BigDecimal(n.toString());
    }

    private static Object normalize(Object value) {
        if (value instanceof Number n) return decimal(n).stripTrailingZeros();
        if (value instanceof Map<?,?> map) {
            Map<String,Object> sorted = new TreeMap<>();
            for (Map.Entry<?,?> entry : map.entrySet()) sorted.put((String) entry.getKey(), normalize(entry.getValue()));
            return sorted;
        }
        if (value instanceof List<?> list) {
            List<Object> normalized = new ArrayList<>(list.size());
            for (Object element : list) normalized.add(normalize(element));
            return normalized;
        }
        return value;
    }

    private static boolean equal(Object a, Object b) { return java.util.Objects.equals(normalize(a), normalize(b)); }
    private static void fail(String path, String message) { throw new Mismatch(path + ": " + message); }
    private static final class Mismatch extends RuntimeException {
        Mismatch(String message) { super(message, null, false, false); }
    }
}
