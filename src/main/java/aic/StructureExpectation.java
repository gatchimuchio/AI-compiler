package aic;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** A typed expectation supplied with the original request oracle plan. */
final class StructureExpectation {
    private static final Set<String> RESERVED_ASSERTIONS = Set.of(
            "goal", "edit_preservation", "ordered_u64_outputs", "interpreter_comparison", "sysv_abi_probe");
    private static final Set<String> CLAUSE_KINDS = Set.of("CONSTRAINT", "PRESERVE", "GOAL");
    private static final String CHECK_FIELDS = "clause_id meaning kind";

    sealed interface Check permits DirectReturn, CounterLoop, EditResult {
        String clauseId();
    }

    record DirectReturn(String clauseId, long argumentEquals, long equalResult, long otherAddend) implements Check {}
    record CounterLoop(String clauseId, long initialCount, long increment) implements Check {}
    record EditResult(String clauseId, List<Change> changes) implements Check {}

    sealed interface Change permits ReverseBlocks, ReverseIncoming, SetPhiValue, AddPhiIncoming, SetReturnValue {}

    record ReverseBlocks() implements Change {}
    record ReverseIncoming(String phi) implements Change {}
    record SetPhiValue(String phi, String predecessor, String value) implements Change {}
    record AddPhiIncoming(String phi, String predecessor, String value) implements Change {}
    record SetReturnValue(String block, String value) implements Change {}

    private StructureExpectation() {}

    static Map<String, Check> read(Map<String, Object> plan, Map<String, Object> request, String role) {
        if (!plan.containsKey("structure")) return Map.of();
        if (!"request".equals(role)) throw Wire.invalid("structure expectations belong to the request oracle plan");

        var structure = Wire.record(plan.get("structure"), "AIC.StructureExpectation/1",
                "schema task_id request_revision checks", "");
        String task = Wire.id(structure.get("task_id"));
        String revision = Wire.str(structure, "request_revision");
        var original = Wire.ref(request.get("original_request"));
        if (Wire.decimal(revision) == 0 || !task.equals(request.get("task_id"))
                || !revision.equals(request.get("request_revision"))
                || !Wire.present(original) || !original.equals(Wire.ref(plan.get("source_ref")))) {
            throw Wire.invalid("structure expectations must bind to the original request and its exact revision");
        }

        var clauses = new HashMap<String, Map<String, Object>>();
        for (Object item : Wire.list(request, "clauses")) {
            var clause = Json.object(item);
            clauses.put(Wire.str(clause, "clause_id"), clause);
        }
        var required = new HashSet<String>();
        for (Object item : Wire.list(plan, "assertions")) {
            var assertion = Json.object(item);
            if (Wire.yes(assertion.get("required")) && "NOT_RUN".equals(assertion.get("verdict"))) {
                required.add(Wire.str(assertion, "assertion_id"));
            }
        }

        var items = Wire.list(structure, "checks");
        if (items.isEmpty()) throw Wire.invalid("structure expectations must declare at least one check");
        var checks = new LinkedHashMap<String, Check>();
        boolean hasEdit = false;
        for (Object item : items) {
            var wire = Json.object(item);
            String id = Wire.id(wire.get("clause_id"));
            String meaning = Wire.nonempty(wire.get("meaning"));
            if (RESERVED_ASSERTIONS.contains(id) || !required.contains(id) || !binds(clauses.get(id), meaning)) {
                throw Wire.invalid("structure check must bind to a required explicit request clause and oracle assertion: " + id);
            }
            Check check = readCheck(wire, id);
            if (check instanceof EditResult) {
                if (hasEdit || !Set.of("EDIT", "REPAIR").contains(Wire.str(request, "operation"))) {
                    throw Wire.invalid("only one EDIT_RESULT check is allowed for an EDIT or REPAIR request");
                }
                hasEdit = true;
            }
            if (checks.putIfAbsent(id, check) != null) {
                throw Wire.invalid("duplicate structure check for clause: " + id);
            }
        }
        return Collections.unmodifiableMap(checks);
    }

    private static boolean binds(Map<String, Object> clause, String meaning) {
        return clause != null && Wire.yes(clause.get("required"))
                && "RESOLVED".equals(clause.get("resolution")) && "EXPLICIT".equals(clause.get("provenance"))
                && CLAUSE_KINDS.contains(Wire.str(clause, "kind")) && meaning.equals(clause.get("meaning"))
                && Wire.capability(clause) == null;
    }

    private static Check readCheck(Map<String, Object> wire, String id) {
        return switch (Wire.str(wire, "kind")) {
            case "DIRECT_CONDITIONAL_RETURN" -> {
                Wire.fields(wire, CHECK_FIELDS + " argument_equals equal_result other_addend", "");
                yield new DirectReturn(id, Wire.decimal(wire.get("argument_equals")),
                        Wire.decimal(wire.get("equal_result")), Wire.decimal(wire.get("other_addend")));
            }
            case "COUNTER_ACCUMULATOR_LOOP" -> {
                Wire.fields(wire, CHECK_FIELDS + " initial_count increment", "");
                yield new CounterLoop(id, Wire.decimal(wire.get("initial_count")), Wire.decimal(wire.get("increment")));
            }
            case "EDIT_RESULT" -> {
                Wire.fields(wire, CHECK_FIELDS + " changes", "");
                yield new EditResult(id, changes(Wire.list(wire, "changes")));
            }
            default -> throw Wire.invalid("unknown structure check kind");
        };
    }

    private static List<Change> changes(List<Object> items) {
        if (items.isEmpty()) throw Wire.invalid("EDIT_RESULT must declare at least one change");
        var targets = new HashSet<String>();
        var changes = new ArrayList<Change>();
        for (Object item : items) {
            var wire = Json.object(item);
            Change change = readChange(wire);
            if (!targets.add(target(change))) {
                throw Wire.invalid("duplicate or conflicting EDIT_RESULT change");
            }
            changes.add(change);
        }
        return List.copyOf(changes);
    }

    private static Change readChange(Map<String, Object> wire) {
        return switch (Wire.str(wire, "kind")) {
            case "REVERSE_NON_ENTRY_BLOCKS" -> {
                Wire.fields(wire, "kind", "");
                yield new ReverseBlocks();
            }
            case "REVERSE_PHI_INCOMING" -> {
                Wire.fields(wire, "kind phi", "");
                yield new ReverseIncoming(id(wire, "phi"));
            }
            case "SET_PHI_VALUE" -> {
                Wire.fields(wire, "kind phi predecessor value", "");
                yield new SetPhiValue(id(wire, "phi"), id(wire, "predecessor"), id(wire, "value"));
            }
            case "ADD_PHI_INCOMING" -> {
                Wire.fields(wire, "kind phi predecessor value", "");
                yield new AddPhiIncoming(id(wire, "phi"), id(wire, "predecessor"), id(wire, "value"));
            }
            case "SET_RETURN_VALUE" -> {
                Wire.fields(wire, "kind block value", "");
                yield new SetReturnValue(id(wire, "block"), id(wire, "value"));
            }
            default -> throw Wire.invalid("unknown EDIT_RESULT change kind");
        };
    }

    private static String target(Change change) {
        if (change instanceof ReverseBlocks) return "block-order";
        if (change instanceof ReverseIncoming reverse) return "incoming-order/" + reverse.phi();
        if (change instanceof SetPhiValue set) return "incoming/" + set.phi() + "/" + set.predecessor();
        if (change instanceof AddPhiIncoming add) return "incoming/" + add.phi() + "/" + add.predecessor();
        if (change instanceof SetReturnValue set) return "return/" + set.block();
        throw new IllegalStateException("unknown structure change");
    }

    private static String id(Map<String, Object> wire, String field) {
        String value = Wire.str(wire, field);
        if (!Core.identifier(value)) throw Wire.invalid(field + " must be an unqualified AIC identifier");
        return value;
    }
}
