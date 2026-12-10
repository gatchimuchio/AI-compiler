package aic;

import static aic.Core.*;

import aic.Core.Module;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;

/** Structural preservation comparison against immutable base identities. */
final class CoreEdit {
    private record Field(String subject, String name) {}
    private record Placement(String block, String beforeInstruction) {}

    private static final class Definitions {
        final String parameter;
        final Map<String, Block> blocks = new TreeMap<>();
        final Map<String, Instruction> instructions = new TreeMap<>();

        Definitions(Module base) {
            parameter = base.parameter();
            for (Block block : base.blocks()) {
                if (blocks.put(block.id(), block) != null) {
                    throw unsupported(block.id(), "id", "duplicate base block identity");
                }
                for (Instruction instruction : block.instructions()) {
                    if (instruction.id().equals(parameter) || instructions.put(instruction.id(), instruction) != null) {
                        throw unsupported(instruction.id(), "id", "duplicate base value identity");
                    }
                    if (instruction.kind() instanceof Phi phi) {
                        Set<String> predecessors = new HashSet<>();
                        for (Incoming incoming : phi.incomings()) {
                            if (!predecessors.add(incoming.block())) {
                                throw unsupported(instruction.id(), "incoming",
                                        "duplicate Phi predecessor has no stable field identity");
                            }
                        }
                    }
                }
            }
        }

        boolean hasValue(String id) { return parameter.equals(id) || instructions.containsKey(id); }
    }

    private static final class Scope {
        final Set<Field> allowed = new HashSet<>();
        final Set<Field> preserved = new HashSet<>();
        final Map<String, String> values = new TreeMap<>();
        final Map<String, String> blocks = new TreeMap<>();
        final Map<String, Placement> insertions = new TreeMap<>();

        boolean allows(String subject, String name) { return allowed.contains(new Field(subject, name)); }
        void changed(String subject, String name, String message) {
            if (!allows(subject, name)) throw mismatch(subject, name, message);
        }

        String value(String id) { return values.getOrDefault(id, id); }
        String block(String id) { return blocks.getOrDefault(id, id); }

        Module rename(Module module) {
            List<Block> renamed = new ArrayList<>();
            for (Block block : module.blocks()) {
                List<Instruction> instructions = new ArrayList<>();
                for (Instruction instruction : block.instructions()) {
                    Kind kind = instruction.kind();
                    if (kind instanceof Binary binary) {
                        kind = new Binary(binary.operation(), value(binary.lhs()), value(binary.rhs()));
                    } else if (kind instanceof Phi phi) {
                        kind = new Phi(phi.incomings().stream()
                                .map(edge -> new Incoming(block(edge.block()), value(edge.value()), edge.span())).toList());
                    }
                    instructions.add(new Instruction(value(instruction.id()), kind, instruction.span()));
                }
                Terminator original = block.terminator();
                Term term = original.kind();
                if (term instanceof Branch branch) {
                    term = new Branch(block(branch.target()));
                } else if (term instanceof BranchIf branch) {
                    term = new BranchIf(value(branch.condition()), block(branch.ifTrue()), block(branch.ifFalse()));
                } else if (term instanceof Return ret) {
                    term = new Return(value(ret.value()));
                }
                renamed.add(new Block(block(block.id()), block.span(), instructions, new Terminator(term, original.span())));
            }
            return new Module(value(module.parameter()), module.parameterSpan(), renamed);
        }
    }

    private CoreEdit() {}

    static void check(Module base, Module candidate, Map<String, Object> contract, String operation) {
        if (!operation.equals("EDIT") && !operation.equals("REPAIR")) {
            throw unsupported("aic_main", "operation", "operation does not have an edit base");
        }
        CoreParse.checkRepresentability(base);
        Definitions definitions = new Definitions(base);
        try {
            validate(base);
        } catch (AicException e) {
            // A REPAIR still compares to the original invalid program when
            // its stable identities allow a Phi or dominance correction.
            if (!operation.equals("REPAIR") || (!e.code.equals("E_DOMINANCE") && !e.code.equals("E_PHI"))) {
                throw e;
            }
        }
        Scope scope = scope(definitions, contract);
        if (candidate == null) return;
        CoreParse.checkRepresentability(candidate);
        validate(candidate);
        Module expected = scope.rename(base);
        if (!expected.parameter().equals(candidate.parameter())) {
            throw mismatch("%" + base.parameter(), "id", "parameter identity changed outside the requested rename");
        }
        if (expected.blocks().size() != candidate.blocks().size()) {
            throw mismatch("aic_main", "cfg", "block set changed");
        }
        Map<String, String> originalNames = new TreeMap<>();
        Map<String, Block> actualBlocks = new TreeMap<>();
        for (Block block : candidate.blocks()) actualBlocks.put(block.id(), block);
        for (int i = 0; i < base.blocks().size(); i++) {
            originalNames.put(expected.blocks().get(i).id(), base.blocks().get(i).id());
        }
        for (int i = 0; i < base.blocks().size(); i++) {
            Block original = base.blocks().get(i);
            Block wanted = expected.blocks().get(i);
            Block observed = actualBlocks.get(wanted.id());
            if (observed == null) {
                throw mismatch("^" + original.id(), "id", "block identity changed outside the requested rename");
            }
            compareBlock(original, wanted, observed, originalNames, scope);
        }
        if (!expected.blocks().stream().map(Block::id).toList().equals(candidate.blocks().stream().map(Block::id).toList())) {
            scope.changed("aic_main", "block_order", "block declaration order changed");
        }
    }

    private static Scope scope(Definitions base, Map<String, Object> contract) {
        Scope scope = new Scope();
        for (Object item : Json.array(contract.get("allowed_changes"))) {
            Map<String, Object> map = Json.object(item);
            Field field = field(map);
            if (field.name().equals("insert")) {
                String id = dropPrefix(field.subject(), '%');
                Placement placement = insertion(base, id, map.get("insertion"));
                if (scope.insertions.put(id, placement) != null) {
                    throw conflict(field.subject(), "insert", "duplicate insertion permission for one value id");
                }
            } else {
                field = scopeField(base, field, map.containsKey("insertion"), true);
                if (!scope.allowed.add(field)) throw conflict(field.subject(), field.name(), "duplicate edit permission");
            }
        }
        for (Object item : Json.array(contract.get("preserved_conditions"))) {
            Map<String, Object> map = Json.object(item);
            Field field = scopeField(base, field(map), map.containsKey("insertion"), false);
            if (overlaps(scope, field) || (!scope.insertions.isEmpty() && field.subject().equals("aic_main")
                    && Set.of("op", "literal", "operands", "id").contains(field.name()))) {
                throw conflict(field.subject(), field.name(), "permitted change conflicts with a preserved field");
            }
            if (!scope.preserved.add(field)) {
                throw conflict(field.subject(), field.name(), "duplicate preservation condition");
            }
        }
        Set<String> destinations = new HashSet<>();
        for (var entry : new TreeMap<>(Json.object(contract.get("rename"))).entrySet()) {
            String source = entry.getKey();
            String destination = Json.text(entry.getValue());
            String from = namespaced(source);
            String to = namespaced(destination);
            char namespace = source.charAt(0);
            if (namespace != destination.charAt(0) || from.equals(to)
                    || (namespace == '^' && (from.equals("entry") || to.equals("entry")))) {
                throw conflict(source, "id", "rename crosses a namespace, repeats a name, or changes fixed entry");
            }
            boolean exists = namespace == '%' ? base.hasValue(from) : base.blocks.containsKey(from);
            boolean occupied = namespace == '%' ? base.hasValue(to) : base.blocks.containsKey(to);
            if (!exists || occupied || !destinations.add(destination)
                    || (namespace == '%' && scope.insertions.containsKey(to))) {
                throw conflict(source, "id", "rename source is missing or destination collides");
            }
            if (scope.preserved.contains(new Field(source, "id"))
                    || scope.preserved.contains(new Field("aic_main", "id")) || scope.allows(source, "delete")) {
                throw conflict(source, "id", "rename conflicts with an explicit preservation or deletion");
            }
            (namespace == '%' ? scope.values : scope.blocks).put(from, to);
        }
        return scope;
    }

    private static Field field(Map<String, Object> map) {
        if (!map.keySet().equals(Set.of("subject_id", "field"))
                && !map.keySet().equals(Set.of("subject_id", "field", "insertion"))) {
            throw unsupported("aic_main", "edit_contract", "invalid edit field shape");
        }
        return new Field(Json.text(map.get("subject_id")), Json.text(map.get("field")));
    }

    private static Placement insertion(Definitions base, String id, Object declaration) {
        String subject = "%" + id;
        if (declaration == null) throw unsupported(subject, "insert", "insertion requires a block and an explicit location");
        Map<String, Object> fields = Json.object(declaration);
        if (!fields.keySet().equals(Set.of("block_id", "location"))) {
            throw unsupported(subject, "insert", "invalid insertion coordinates");
        }
        if (!identifier(id) || base.hasValue(id)) throw conflict(subject, "insert", "insertion requires a new AIC value id");
        String blockId = dropPrefix(Json.text(fields.get("block_id")), '^');
        Block block = base.blocks.get(blockId);
        if (block == null) throw unsupported(subject, "insert", "insertion block is absent from the base");
        Map<String, Object> location = Json.object(fields.get("location"));
        String kind = Json.text(location.get("kind"));
        if (kind.equals("BEFORE_TERMINATOR") && location.keySet().equals(Set.of("kind"))) {
            return new Placement(blockId, null);
        }
        if (!kind.equals("BEFORE_INSTRUCTION") || !location.keySet().equals(Set.of("kind", "instruction_id"))) {
            throw unsupported(subject, "insert", "invalid insertion location");
        }
        String anchor = dropPrefix(Json.text(location.get("instruction_id")), '%');
        if (block.instructions().stream().noneMatch(instruction -> instruction.id().equals(anchor))) {
            throw unsupported(subject, "insert", "insertion anchor is absent from the specified base block");
        }
        return new Placement(blockId, anchor);
    }

    private static Field scopeField(Definitions base, Field field, boolean insertion, boolean allow) {
        String subject = field.subject();
        String name = field.name();
        if (insertion || name.equals("insert")) {
            throw unsupported(subject, name, "insertion coordinates are only permitted on an allowed insert field");
        }
        if (subject.equals("aic_main") && (name.equals("block_order") || (!allow
                && Set.of("op", "literal", "operands", "id", "cfg", "target").contains(name)))) {
            return field;
        }
        if (!allow && name.equals("id")) {
            String id = namespaced(subject);
            if (subject.charAt(0) == '%' ? base.hasValue(id) : base.blocks.containsKey(id)) return field;
        }
        if (name.equals("return_value")) {
            String id = dropPrefix(subject, '^');
            Block block = base.blocks.get(id);
            if (block != null && block.terminator().kind() instanceof Return) return new Field("^" + id, name);
        } else {
            String id = dropPrefix(subject, '%');
            Instruction instruction = base.instructions.get(id);
            if (instruction != null && supportedOperand(base, instruction.kind(), name, allow)) {
                return new Field("%" + id, name);
            }
            if (allow && name.equals("delete")
                    && (base.parameter.equals(id) || base.blocks.containsKey(dropPrefix(subject, '^')))) {
                throw editError("E_ACTION_NOT_ALLOWED", subject, name,
                        "instruction deletion cannot remove a parameter or terminator");
            }
        }
        throw unsupported(subject, name, "edit field or structural location is not supported for this base");
    }

    private static boolean supportedOperand(Definitions base, Kind kind, String name, boolean allow) {
        return switch (name) {
            case "op" -> !allow || kind instanceof Binary;
            case "delete" -> true;
            case "literal" -> kind instanceof Constant;
            case "lhs", "rhs" -> kind instanceof Binary;
            case "incoming_order" -> kind instanceof Phi;
            default -> {
                int dot = name.lastIndexOf('.');
                if (!(kind instanceof Phi phi) || dot < 0) yield false;
                String predecessor = name.substring(0, dot);
                yield switch (name.substring(dot + 1)) {
                    case "value" -> phi.incomings().stream().anyMatch(edge -> edge.block().equals(predecessor));
                    case "incoming" -> base.blocks.containsKey(predecessor);
                    default -> false;
                };
            }
        };
    }

    private static boolean overlaps(Scope scope, Field preserved) {
        String name = preserved.name();
        String subject = preserved.subject();
        if (scope.allowed.contains(preserved) || scope.allows(subject, "delete")) return true;
        if (name.endsWith(".value")) return scope.allows(subject, name.substring(0, name.length() - 6) + ".incoming");
        if (name.equals("incoming_order") && subject.startsWith("%")) {
            return scope.allowed.stream().anyMatch(f -> f.subject().equals(subject) && f.name().endsWith(".incoming"));
        }
        if (!subject.equals("aic_main")) return false;
        return scope.allowed.stream().anyMatch(change -> switch (name) {
            case "op" -> Set.of("op", "delete").contains(change.name());
            case "literal" -> Set.of("literal", "delete").contains(change.name());
            case "operands" -> Set.of("lhs", "rhs", "return_value", "delete").contains(change.name())
                    || change.name().endsWith(".value") || change.name().endsWith(".incoming");
            case "id" -> change.name().equals("delete");
            default -> false;
        });
    }

    private static void compareBlock(Block original, Block expected, Block actual,
            Map<String, String> originalNames, Scope scope) {
        Map<String, Instruction> after = new TreeMap<>();
        Set<String> before = new HashSet<>();
        for (Instruction instruction : actual.instructions()) after.put(instruction.id(), instruction);
        for (Instruction instruction : expected.instructions()) before.add(instruction.id());
        String nextRetained = null;
        for (int i = actual.instructions().size() - 1; i >= 0; i--) {
            String id = actual.instructions().get(i).id();
            if (before.contains(id)) {
                nextRetained = id;
                continue;
            }
            Placement placement = scope.insertions.get(id);
            if (placement == null) throw mismatch("%" + id, "insert", "instruction insertion is not authorized");
            String anchor = placement.beforeInstruction() == null ? null : scope.value(placement.beforeInstruction());
            if (!placement.block().equals(original.id()) || !Objects.equals(anchor, nextRetained)) {
                throw mismatch("%" + id, "insert", "instruction was inserted outside its declared base position");
            }
        }
        for (int i = 0; i < original.instructions().size(); i++) {
            String id = "%" + original.instructions().get(i).id();
            Instruction wanted = expected.instructions().get(i);
            Instruction found = after.get(wanted.id());
            if (found != null) {
                compareInstruction(id, wanted.kind(), found.kind(), originalNames, scope);
            } else {
                scope.changed(id, "delete", "instruction was removed from its block");
            }
        }
        List<String> retained = expected.instructions().stream().map(Instruction::id).filter(after::containsKey).toList();
        List<String> observed = actual.instructions().stream().map(Instruction::id).filter(before::contains).toList();
        if (!retained.equals(observed)) throw mismatch("^" + original.id(), "instruction_order", "retained instructions moved");
        Term wanted = expected.terminator().kind();
        Term found = actual.terminator().kind();
        if (!wanted.equals(found)) {
            String id = "^" + original.id();
            if (wanted instanceof Return && found instanceof Return) {
                scope.changed(id, "return_value", "return operand changed");
            } else {
                throw mismatch(id, "terminator", "CFG or terminator changed");
            }
        }
    }

    private static void compareInstruction(String id, Kind before, Kind after, Map<String, String> blockNames, Scope scope) {
        if (!CoreParse.opcode(before).equals(CoreParse.opcode(after))) {
            scope.changed(id, "op", "instruction opcode changed");
        }
        if (before instanceof Constant first && after instanceof Constant second) {
            if (first.value() != second.value()) scope.changed(id, "literal", "constant literal changed");
        } else if (before instanceof Phi first && after instanceof Phi second) {
            comparePhi(id, first.incomings(), second.incomings(), blockNames, scope);
        } else if (before instanceof Binary first && after instanceof Binary second) {
            if (!first.lhs().equals(second.lhs())) scope.changed(id, "lhs", "left operand changed");
            if (!first.rhs().equals(second.rhs())) scope.changed(id, "rhs", "right operand changed");
        } else {
            throw mismatch(id, "op", "opcode change altered the operand structure");
        }
    }

    private static void comparePhi(String id, List<Incoming> old, List<Incoming> candidate,
            Map<String, String> blockNames, Scope scope) {
        Map<String, String> before = byPredecessor(old);
        Map<String, String> after = byPredecessor(candidate);
        List<String> commonOld = old.stream().map(Incoming::block).filter(after::containsKey).toList();
        List<String> commonNew = candidate.stream().map(Incoming::block).filter(before::containsKey).toList();
        if (!commonOld.equals(commonNew)) scope.changed(id, "incoming_order", "retained Phi incoming order changed");
        for (var edge : before.entrySet()) {
            String predecessor = edge.getKey();
            String original = blockNames.getOrDefault(predecessor, predecessor);
            String now = after.get(predecessor);
            if (now == null) {
                scope.changed(id, original + ".incoming", "Phi predecessor/value pair was removed");
            } else if (!edge.getValue().equals(now)) {
                scope.changed(id, original + ".value", "Phi value changed for predecessor");
            }
        }
        for (String predecessor : after.keySet()) {
            if (!before.containsKey(predecessor)) {
                String original = blockNames.getOrDefault(predecessor, predecessor);
                scope.changed(id, original + ".incoming", "Phi predecessor/value pair was added");
            }
        }
    }

    private static Map<String, String> byPredecessor(List<Incoming> incomings) {
        Map<String, String> result = new TreeMap<>();
        for (Incoming edge : incomings) result.put(edge.block(), edge.value());
        return result;
    }

    private static String namespaced(String subject) {
        if (!subject.isEmpty() && (subject.charAt(0) == '%' || subject.charAt(0) == '^')
                && identifier(subject.substring(1))) return subject.substring(1);
        throw unsupported(subject, "id", "rename requires an explicit %value or ^block identity");
    }

    private static String dropPrefix(String id, char prefix) {
        return !id.isEmpty() && id.charAt(0) == prefix ? id.substring(1) : id;
    }

    private static AicException unsupported(String id, String field, String text) {
        return editError("E_CAPABILITY_UNSUPPORTED", id, field, text);
    }
    private static AicException conflict(String id, String field, String text) {
        return editError("E_REQUEST_CONFLICT", id, field, text);
    }
    private static AicException mismatch(String id, String field, String text) {
        return editError("E_PRESERVATION_MISMATCH", id, field, text);
    }
    private static AicException editError(String code, String id, String field, String text) {
        return new AicException(code, text + " (" + id + "." + field + ")");
    }
}
