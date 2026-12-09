package aic;

import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.BitSet;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/** AIC/0.2's typed IR, validation, interpreter and AMD64 lowering. */
final class Core {
    static final int MAX_SOURCE_BYTES = 1_048_576;
    static final int MAX_IDENTIFIER_BYTES = 63;
    private static final int MAX_BLOCKS = 256;
    private static final int MAX_INSTRUCTIONS = 16_384;
    private static final int MAX_PHI_INCOMINGS = 65_536;

    record Position(int line, int column) {
        AicException error(String code, String message) {
            return new AicException(code, message, line, column);
        }
    }
    record Module(String parameter, Position parameterSpan, List<Block> blocks) {
        Module { blocks = List.copyOf(blocks); }
    }
    record Block(String id, Position span, List<Instruction> instructions, Terminator terminator) {
        Block { instructions = List.copyOf(instructions); }
    }
    record Instruction(String id, Kind kind, Position span) {}
    sealed interface Kind permits Constant, Binary, Phi {}
    record Constant(long value) implements Kind {}
    enum BinaryOp {
        ADD("add.wrap.u64"), SUB("sub.wrap.u64"), EQ("eq.u64");
        final String text;
        BinaryOp(String text) { this.text = text; }
    }
    record Binary(BinaryOp operation, String lhs, String rhs) implements Kind {}
    record Phi(List<Incoming> incomings) implements Kind {
        Phi { incomings = List.copyOf(incomings); }
    }
    record Incoming(String block, String value, Position span) {}
    record Terminator(Term kind, Position span) {}
    sealed interface Term permits Branch, BranchIf, Return {}
    record Branch(String target) implements Term {}
    record BranchIf(String condition, String ifTrue, String ifFalse) implements Term {}
    record Return(String value) implements Term {}

    private enum Type { U64, Bool }
    private record Definition(int block, int ordinal, Type type) {}
    private record Edge(int source, int target, int label) {}

    private Core() {}

    static Module parse(byte[] source) { return CoreParse.parse(source); }
    static Module parseCandidate(byte[] source) { return CoreCandidate.parse(source); }
    static void validate(Module module) { checked(module); }
    static void checkEdit(Module base, Module candidate, Map<String, Object> contract, String operation) {
        CoreEdit.check(base, candidate, contract, operation);
    }

    static boolean resolves(Module module, String id) {
        if (id.equals("aic_main")) return true;
        if (id.startsWith("^")) {
            return module.blocks().stream().anyMatch(block -> id.substring(1).equals(block.id()));
        }
        if (!id.startsWith("%")) return false;
        String value = id.substring(1);
        return value.equals(module.parameter()) || module.blocks().stream()
                .flatMap(block -> block.instructions().stream()).anyMatch(op -> value.equals(op.id()));
    }

    static void capacity(int count, int maximum, String resource, Position span) {
        if (count <= maximum) return;
        String detail = "implementation limit exceeded: " + resource + " (maximum " + maximum + ")";
        throw span == null ? new AicException("E_LIMIT", detail) : span.error("E_LIMIT", detail);
    }

    private static void idBudget(String name, Position span) {
        capacity(name.getBytes(StandardCharsets.UTF_8).length, MAX_IDENTIFIER_BYTES, "identifier bytes", span);
    }

    static void checkBudget(Module module) {
        capacity(module.blocks().size(), MAX_BLOCKS, "blocks", null);
        int instructions = 0;
        int incomings = 0;
        for (Block block : module.blocks()) {
            instructions += block.instructions().size();
            capacity(instructions, MAX_INSTRUCTIONS, "instructions", block.span());
        }
        for (Block block : module.blocks()) {
            for (Instruction instruction : block.instructions()) {
                if (instruction.kind() instanceof Phi phi) {
                    incomings += phi.incomings().size();
                    capacity(incomings, MAX_PHI_INCOMINGS, "Phi incoming records", instruction.span());
                }
            }
        }
        idBudget(module.parameter(), module.parameterSpan());
        for (Block block : module.blocks()) {
            idBudget(block.id(), block.span());
            for (Instruction instruction : block.instructions()) {
                idBudget(instruction.id(), instruction.span());
                if (instruction.kind() instanceof Binary binary) {
                    idBudget(binary.lhs(), instruction.span());
                    idBudget(binary.rhs(), instruction.span());
                } else if (instruction.kind() instanceof Phi phi) {
                    for (Incoming incoming : phi.incomings()) {
                        idBudget(incoming.block(), incoming.span());
                        idBudget(incoming.value(), incoming.span());
                    }
                }
            }
            Terminator term = block.terminator();
            if (term.kind() instanceof BranchIf branch) idBudget(branch.condition(), term.span());
            if (term.kind() instanceof Return ret) idBudget(ret.value(), term.span());
            for (String target : targets(term.kind())) idBudget(target, term.span());
        }
    }

    static boolean identifier(String value) {
        return !value.isEmpty() && value.length() <= MAX_IDENTIFIER_BYTES
                && CoreParse.lower(value.charAt(0))
                && value.chars().skip(1).allMatch(CoreParse::idCharacter);
    }

    private static List<String> targets(Term term) {
        if (term instanceof Branch branch) return List.of(branch.target());
        if (term instanceof BranchIf branch) return List.of(branch.ifTrue(), branch.ifFalse());
        return List.of();
    }

    private static Map<String, Integer> checked(Module module) {
        checkBudget(module);
        List<Block> blocks = module.blocks();
        if (blocks.isEmpty()) throw new AicException("E_CFG", "function must contain an entry block");
        Map<String, Integer> blockIndex = new HashMap<>();
        for (int index = 0; index < blocks.size(); index++) {
            Block block = blocks.get(index);
            if (blockIndex.put(block.id(), index) != null) {
                throw block.span().error("E_DUPLICATE_ID", "duplicate block ^" + block.id());
            }
        }
        if (!blocks.get(0).id().equals("entry")) {
            throw blocks.get(0).span().error("E_CFG", "the first block must be ^entry");
        }
        Map<String, Definition> definitions = new HashMap<>();
        definitions.put(module.parameter(), new Definition(0, 0, Type.U64));
        for (int b = 0; b < blocks.size(); b++) {
            boolean sawNonPhi = false;
            List<Instruction> instructions = blocks.get(b).instructions();
            for (int i = 0; i < instructions.size(); i++) {
                Instruction instruction = instructions.get(i);
                if (instruction.kind() instanceof Phi) {
                    if (sawNonPhi) throw instruction.span().error("E_PHI", "phi instructions must form a prefix of the block");
                } else {
                    sawNonPhi = true;
                }
                Type type = instruction.kind() instanceof Binary binary && binary.operation() == BinaryOp.EQ
                        ? Type.Bool : Type.U64;
                if (definitions.put(instruction.id(), new Definition(b, i + 1, type)) != null) {
                    throw instruction.span().error("E_DUPLICATE_ID", "duplicate value %" + instruction.id());
                }
            }
        }
        checkTypes(blocks, definitions);
        List<List<Integer>> successors = new ArrayList<>();
        List<BitSet> predecessors = new ArrayList<>();
        for (int b = 0; b < blocks.size(); b++) {
            predecessors.add(new BitSet());
            successors.add(new ArrayList<>());
        }
        for (int b = 0; b < blocks.size(); b++) {
            Terminator term = blocks.get(b).terminator();
            if (term.kind() instanceof BranchIf branch && branch.ifTrue().equals(branch.ifFalse())) {
                throw term.span().error("E_CFG", "conditional branch destinations must be distinct");
            }
            for (String target : targets(term.kind())) {
                Integer next = blockIndex.get(target);
                if (next == null) throw term.span().error("E_UNDEFINED_BLOCK", "unknown branch target ^" + target);
                predecessors.get(next).set(b);
                successors.get(b).add(next);
            }
        }
        if (!predecessors.get(0).isEmpty()) {
            throw blocks.get(0).span().error("E_CFG", "^entry must not have incoming edges");
        }
        checkPhiEdges(blocks, blockIndex, predecessors);
        checkReachability(blocks, successors);
        checkDominance(blocks, definitions, blockIndex, dominators(predecessors));
        return blockIndex;
    }

    private static void checkTypes(List<Block> blocks, Map<String, Definition> definitions) {
        for (Block block : blocks) {
            for (Instruction instruction : block.instructions()) {
                if (instruction.kind() instanceof Binary binary) {
                    requireType(definitions, binary.lhs(), Type.U64, instruction.span());
                    requireType(definitions, binary.rhs(), Type.U64, instruction.span());
                } else if (instruction.kind() instanceof Phi phi) {
                    for (Incoming incoming : phi.incomings()) {
                        requireType(definitions, incoming.value(), Type.U64, incoming.span());
                    }
                }
            }
            Terminator term = block.terminator();
            if (term.kind() instanceof BranchIf branch) {
                requireType(definitions, branch.condition(), Type.Bool, term.span());
            } else if (term.kind() instanceof Return ret) {
                requireType(definitions, ret.value(), Type.U64, term.span());
            }
        }
    }

    private static void requireType(Map<String, Definition> definitions, String id, Type expected, Position span) {
        Definition def = definitions.get(id);
        if (def == null) throw span.error("E_UNDEFINED_VALUE", "value %" + id + " is not defined");
        if (def.type() != expected) {
            throw span.error("E_TYPE", "value %" + id + " has type " + def.type() + ", expected " + expected);
        }
    }

    private static void checkPhiEdges(
            List<Block> blocks, Map<String, Integer> index, List<BitSet> predecessors) {
        for (int b = 0; b < blocks.size(); b++) {
            Block block = blocks.get(b);
            BitSet expected = predecessors.get(b);
            for (Instruction instruction : block.instructions()) {
                if (!(instruction.kind() instanceof Phi phi)) continue;
                if (b == 0 || phi.incomings().isEmpty()) {
                    throw instruction.span().error("E_PHI", "phi requires a non-entry block and incoming operands");
                }
                BitSet actual = new BitSet();
                for (Incoming incoming : phi.incomings()) {
                    Integer predecessor = index.get(incoming.block());
                    if (predecessor == null) {
                        throw incoming.span().error("E_UNDEFINED_BLOCK", "unknown phi predecessor ^" + incoming.block());
                    }
                    if (actual.get(predecessor)) {
                        throw incoming.span().error("E_PHI", "duplicate phi predecessor ^" + incoming.block());
                    }
                    if (!expected.get(predecessor)) {
                        throw incoming.span().error("E_PHI", "^" + incoming.block() + " is not a predecessor of ^" + block.id());
                    }
                    actual.set(predecessor);
                }
                if (!actual.equals(expected)) {
                    throw instruction.span().error("E_PHI", "phi in ^" + block.id() + " must name every predecessor exactly once");
                }
            }
        }
    }

    private static void checkReachability(List<Block> blocks, List<List<Integer>> successors) {
        BitSet reached = new BitSet();
        ArrayDeque<Integer> pending = new ArrayDeque<>();
        reached.set(0);
        pending.add(0);
        while (!pending.isEmpty()) {
            int current = pending.remove();
            for (int next : successors.get(current)) {
                if (!reached.get(next)) {
                    reached.set(next);
                    pending.add(next);
                }
            }
        }
        int missing = reached.nextClearBit(0);
        if (missing < blocks.size()) {
            Block block = blocks.get(missing);
            throw block.span().error("E_UNREACHABLE", "block ^" + block.id() + " is unreachable from ^entry");
        }
    }

    private static List<BitSet> dominators(List<BitSet> predecessors) {
        int count = predecessors.size();
        BitSet all = new BitSet();
        all.set(0, count);
        List<BitSet> result = new ArrayList<>();
        BitSet entry = new BitSet();
        entry.set(0);
        result.add(entry);
        for (int b = 1; b < count; b++) result.add((BitSet) all.clone());
        boolean changed;
        do {
            changed = false;
            for (int b = 1; b < count; b++) {
                BitSet next = (BitSet) all.clone();
                BitSet incoming = predecessors.get(b);
                for (int i = incoming.nextSetBit(0); i >= 0; i = incoming.nextSetBit(i + 1)) {
                    next.and(result.get(i));
                }
                next.set(b);
                if (!next.equals(result.get(b))) {
                    result.set(b, next);
                    changed = true;
                }
            }
        } while (changed);
        return result;
    }

    private static void checkDominance(List<Block> blocks, Map<String, Definition> definitions,
            Map<String, Integer> index, List<BitSet> dominators) {
        for (int b = 0; b < blocks.size(); b++) {
            Block block = blocks.get(b);
            for (int i = 0; i < block.instructions().size(); i++) {
                Instruction instruction = block.instructions().get(i);
                if (instruction.kind() instanceof Binary binary) {
                    dominates(binary.lhs(), b, i + 1, instruction.span(), definitions, dominators);
                    dominates(binary.rhs(), b, i + 1, instruction.span(), definitions, dominators);
                } else if (instruction.kind() instanceof Phi phi) {
                    for (Incoming incoming : phi.incomings()) {
                        int edge = index.get(incoming.block());
                        // Phi operands are uses at the end of the predecessor.
                        dominates(incoming.value(), edge, blocks.get(edge).instructions().size() + 1,
                                incoming.span(), definitions, dominators);
                    }
                }
            }
            Terminator term = block.terminator();
            String use = term.kind() instanceof BranchIf branch ? branch.condition()
                    : term.kind() instanceof Return ret ? ret.value() : null;
            if (use != null) {
                dominates(use, b, block.instructions().size() + 1, term.span(), definitions, dominators);
            }
        }
    }

    private static void dominates(String id, int block, int ordinal, Position span,
            Map<String, Definition> definitions, List<BitSet> dominators) {
        Definition definition = definitions.get(id);
        boolean valid = definition.block() == block ? definition.ordinal() < ordinal
                : dominators.get(block).get(definition.block());
        if (!valid) throw span.error("E_DOMINANCE", "definition of %" + id + " does not dominate this use");
    }

    static String lower(Module module) {
        Map<String, Integer> index = checked(module);
        Map<String, Integer> slots = new HashMap<>();
        slots.put(module.parameter(), -8);
        int nextSlot = 2;
        int scratch = 0;
        for (Block block : module.blocks()) {
            for (Instruction instruction : block.instructions()) slots.put(instruction.id(), -8 * nextSlot++);
            scratch = Math.max(scratch, phiCount(block));
        }
        int frame = ((nextSlot - 1 + scratch) * 8 + 15) & ~15;
        List<Edge> edges = new ArrayList<>();
        int[][] label = new int[module.blocks().size()][module.blocks().size()];
        for (int i = 0; i < module.blocks().size(); i++) {
            for (String target : targets(module.blocks().get(i).terminator().kind())) {
                int to = index.get(target);
                label[i][to] = edges.size();
                edges.add(new Edge(i, to, edges.size()));
            }
        }
        StringBuilder out = new StringBuilder(".text\n.globl aic_main\n.type aic_main, @function\naic_main:\n")
                .append("  pushq %rbp\n  movq %rsp, %rbp\n");
        out.append("  subq $").append(frame).append(", %rsp\n");
        emitStore(out, "%rdi", slots.get(module.parameter()));
        out.append("  jmp .Laic_block_0\n");
        for (int i = 0; i < module.blocks().size(); i++) {
            Block block = module.blocks().get(i);
            out.append(".Laic_block_").append(i).append(":\n");
            for (Instruction instruction : block.instructions()) {
                if (instruction.kind() instanceof Phi) continue;
                if (instruction.kind() instanceof Constant constant) {
                    out.append("  movabsq $").append(constant.value()).append(", %rax\n");
                } else if (instruction.kind() instanceof Binary binary) {
                    emitLoad(out, slots.get(binary.lhs()));
                    String opcode = switch (binary.operation()) {
                        case ADD -> "addq";
                        case SUB -> "subq";
                        case EQ -> "cmpq";
                    };
                    out.append("  ").append(opcode).append(" ").append(slots.get(binary.rhs()))
                            .append("(%rbp), %rax\n");
                    if (binary.operation() == BinaryOp.EQ) out.append("  sete %al\n  movzbq %al, %rax\n");
                }
                emitStore(out, "%rax", slots.get(instruction.id()));
            }
            Term term = block.terminator().kind();
            if (term instanceof Branch branch) {
                out.append("  jmp .Laic_edge_").append(label[i][index.get(branch.target())]).append("\n");
            } else if (term instanceof BranchIf branch) {
                out.append("  cmpq $0, ").append(slots.get(branch.condition())).append("(%rbp)\n")
                        .append("  jne .Laic_edge_").append(label[i][index.get(branch.ifTrue())]).append("\n")
                        .append("  jmp .Laic_edge_").append(label[i][index.get(branch.ifFalse())]).append("\n");
            } else if (term instanceof Return ret) {
                emitLoad(out, slots.get(ret.value()));
                out.append("  leave\n  ret\n");
            }
        }
        for (Edge edge : edges) {
            out.append(".Laic_edge_").append(edge.label()).append(":\n");
            Block target = module.blocks().get(edge.target());
            String predecessor = module.blocks().get(edge.source()).id();
            int count = phiCount(target);
            for (int i = 0; i < count; i++) {
                Instruction op = target.instructions().get(i);
                Incoming incoming = incoming(op, predecessor);
                emitLoad(out, slots.get(incoming.value()));
                emitStore(out, "%rax", -8 * (slots.size() + i + 1));
            }
            for (int i = 0; i < count; i++) {
                emitLoad(out, -8 * (slots.size() + i + 1));
                emitStore(out, "%rax", slots.get(target.instructions().get(i).id()));
            }
            out.append("  jmp .Laic_block_").append(edge.target()).append("\n");
        }
        return out.append(".size aic_main, .-aic_main\n.section .note.GNU-stack,\"\",@progbits\n").toString();
    }

    private static void emitLoad(StringBuilder out, int offset) {
        out.append("  movq ").append(offset).append("(%rbp), %rax\n");
    }
    private static void emitStore(StringBuilder out, String register, int offset) {
        out.append("  movq ").append(register).append(", ").append(offset).append("(%rbp)\n");
    }
    private static int phiCount(Block block) {
        int count = 0;
        for (Instruction instruction : block.instructions()) {
            if (!(instruction.kind() instanceof Phi)) break;
            count++;
        }
        return count;
    }
    private static Incoming incoming(Instruction instruction, String predecessor) {
        for (Incoming incoming : ((Phi) instruction.kind()).incomings()) {
            if (incoming.block().equals(predecessor)) return incoming;
        }
        throw instruction.span().error("E_PHI", "missing phi operand for incoming edge");
    }

    static long evaluate(Module module, long input, long steps) {
        Map<String, Integer> index = checked(module);
        Map<String, Long> values = new HashMap<>();
        values.put(module.parameter(), input);
        int current = 0;
        int previous = -1;
        while (true) {
            Block block = module.blocks().get(current);
            int phiCount = phiCount(block);
            if (phiCount != 0) {
                long[] staged = new long[phiCount];
                for (int i = 0; i < phiCount; i++) {
                    steps = useFuel(steps);
                    Instruction instruction = block.instructions().get(i);
                    Incoming incoming = incoming(instruction, module.blocks().get(previous).id());
                    staged[i] = value(values, incoming.value(), incoming.span());
                }
                for (int i = 0; i < phiCount; i++) values.put(block.instructions().get(i).id(), staged[i]);
            }
            for (int i = phiCount; i < block.instructions().size(); i++) {
                steps = useFuel(steps);
                Instruction instruction = block.instructions().get(i);
                long result;
                if (instruction.kind() instanceof Constant constant) {
                    result = constant.value();
                } else {
                    Binary binary = (Binary) instruction.kind();
                    long lhs = value(values, binary.lhs(), instruction.span());
                    long rhs = value(values, binary.rhs(), instruction.span());
                    result = switch (binary.operation()) {
                        case ADD -> lhs + rhs;
                        case SUB -> lhs - rhs;
                        case EQ -> lhs == rhs ? 1 : 0;
                    };
                }
                values.put(instruction.id(), result);
            }
            steps = useFuel(steps);
            Terminator term = block.terminator();
            previous = current;
            if (term.kind() instanceof Return ret) return value(values, ret.value(), term.span());
            if (term.kind() instanceof Branch branch) {
                current = index.get(branch.target());
            } else {
                BranchIf branch = (BranchIf) term.kind();
                current = index.get(value(values, branch.condition(), term.span()) != 0
                        ? branch.ifTrue() : branch.ifFalse());
            }
        }
    }

    private static long value(Map<String, Long> values, String id, Position span) {
        Long value = values.get(id);
        if (value == null) throw span.error("E_UNDEFINED_VALUE", "value %" + id + " is not available during evaluation");
        return value;
    }
    private static long useFuel(long steps) {
        if (steps == 0) throw new AicException("E_FUEL_EXHAUSTED", "evaluation fuel exhausted");
        return steps - 1;
    }

    static byte[] canonical(Module module, boolean candidate) {
        return candidate ? CoreCandidate.encode(module) : CoreParse.canonical(module);
    }

    static Map<String, Object> snapshot(Module module) {
        List<Object> blocks = new ArrayList<>();
        for (Block block : module.blocks()) {
            List<Object> instructions = new ArrayList<>();
            for (Instruction instruction : block.instructions()) {
                Map<String, Object> operation;
                if (instruction.kind() instanceof Constant constant) {
                    operation = Json.obj("kind", "CONST", "value", Long.toUnsignedString(constant.value()));
                } else if (instruction.kind() instanceof Binary binary) {
                    operation = Json.obj("kind", binary.operation().name(), "lhs", binary.lhs(), "rhs", binary.rhs());
                } else {
                    Phi phi = (Phi) instruction.kind();
                    operation = Json.obj("kind", "PHI", "incomings", phi.incomings().stream()
                            .map(i -> Json.obj("block", i.block(), "value", i.value())).toList());
                }
                instructions.add(Json.obj("id", instruction.id(), "operation", operation));
            }
            Term term = block.terminator().kind();
            Map<String, Object> terminator;
            if (term instanceof Return ret) {
                terminator = Json.obj("kind", "RETURN", "value", ret.value());
            } else if (term instanceof Branch branch) {
                terminator = Json.obj("kind", "BR", "target", branch.target());
            } else {
                BranchIf branch = (BranchIf) term;
                terminator = Json.obj("kind", "BR_IF", "condition", branch.condition(),
                        "if_true", branch.ifTrue(), "if_false", branch.ifFalse());
            }
            blocks.add(Json.obj("id", block.id(), "instructions", instructions, "terminator", terminator));
        }
        return Json.obj("schema", "AIC.ValidatedIr/1", "function", "aic_main",
                "parameter", module.parameter(), "blocks", blocks);
    }
}
