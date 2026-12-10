package aic;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static aic.StructureExpectation.*;

final class StructureChecks {
    private final Program program;
    private final Core.Module originalEditBase;

    StructureChecks(Core.Module module, Core.Module originalEditBase) {
        program = new Program(module);
        this.originalEditBase = originalEditBase;
    }

    boolean matches(Check check) {
        if (check instanceof DirectReturn expected) {
            return directReturn(expected, program);
        }
        if (check instanceof CounterLoop expected) {
            return counterLoop(expected, program);
        }
        if (check instanceof EditResult expected) {
            return new Edits(expected.changes()).matches(originalEditBase, program.module);
        }
        throw new IllegalArgumentException("Unsupported structural check: " + check);
    }

    private static boolean directReturn(DirectReturn expected, Program program) {
        if (!(program.entry().terminator().kind() instanceof Core.BranchIf branch)
                || branch.ifTrue().equals(branch.ifFalse())
                || !program.binaryWithConstant(
                        branch.condition(), Core.BinaryOp.EQ, program.module.parameter(), expected.argumentEquals())) {
            return false;
        }

        var yes = program.block(branch.ifTrue());
        var no = program.block(branch.ifFalse());
        return yes.terminator().kind() instanceof Core.Return equal
                && no.terminator().kind() instanceof Core.Return different
                && program.constant(equal.value(), expected.equalResult())
                && program.binaryWithConstant(
                        different.value(), Core.BinaryOp.ADD, program.module.parameter(), expected.otherAddend());
    }

    private static boolean counterLoop(CounterLoop expected, Program program) {
        var entry = program.entry();
        if (!(entry.terminator().kind() instanceof Core.Branch start)) {
            return false;
        }
        var header = program.block(start.target());
        if (!(header.terminator().kind() instanceof Core.BranchIf branch)
                || branch.ifTrue().equals(branch.ifFalse())
                || !(program.kind(branch.condition()) instanceof Core.Binary comparison)
                || comparison.operation() != Core.BinaryOp.EQ) {
            return false;
        }
        var body = program.block(branch.ifFalse());
        var exit = program.block(branch.ifTrue());
        if (!(body.terminator().kind() instanceof Core.Branch repeat) || !repeat.target().equals(header.id())
                || !(exit.terminator().kind() instanceof Core.Return done)) {
            return false;
        }

        var counterId = program.constant(comparison.rhs(), 0) ? comparison.lhs() : comparison.rhs();
        if (!program.binaryWithConstant(branch.condition(), Core.BinaryOp.EQ, counterId, 0)
                || counterId.equals(done.value())) {
            return false;
        }
        var counter = program.phi(header, counterId);
        var accumulator = program.phi(header, done.value());
        if (counter == null || accumulator == null
                || counter.incomings().size() != 2 || accumulator.incomings().size() != 2) {
            return false;
        }
        var counterStart = incoming(counter, entry.id());
        var accStart = incoming(accumulator, entry.id());
        var counterNext = incoming(counter, body.id());
        var accNext = incoming(accumulator, body.id());
        if (counterStart == null || !program.constant(counterStart.value(), expected.initialCount())
                || accStart == null || !accStart.value().equals(program.module.parameter())
                || counterNext == null || accNext == null
                || !program.definedIn(counterNext.value(), body) || !program.definedIn(accNext.value(), body)
                || !(program.kind(counterNext.value()) instanceof Core.Binary decrement)) {
            return false;
        }
        return decrement.operation() == Core.BinaryOp.SUB
                && decrement.lhs().equals(counterId)
                && program.constant(decrement.rhs(), 1)
                && program.binaryWithConstant(accNext.value(), Core.BinaryOp.ADD, done.value(), expected.increment());
    }

    private static Core.Incoming incoming(Core.Phi phi, String predecessor) {
        for (var edge : phi.incomings()) {
            if (edge.block().equals(predecessor)) return edge;
        }
        return null;
    }

    private static final class Program {
        private final Core.Module module;
        private final Map<String, Core.Block> blocks = new HashMap<>();
        private final Map<String, Core.Block> definingBlocks = new HashMap<>();
        private final Map<String, Core.Kind> definitions = new HashMap<>();

        Program(Core.Module module) {
            this.module = module;
            for (var block : module.blocks()) {
                blocks.put(block.id(), block);
                for (var instruction : block.instructions()) {
                    definitions.put(instruction.id(), instruction.kind());
                    definingBlocks.put(instruction.id(), block);
                }
            }
        }

        Core.Block entry() { return module.blocks().get(0); }
        Core.Block block(String id) { return blocks.get(id); }
        Core.Kind kind(String id) { return definitions.get(id); }

        boolean definedIn(String id, Core.Block block) {
            return definingBlocks.get(id) == block;
        }

        Core.Phi phi(Core.Block block, String id) {
            return definedIn(id, block) && kind(id) instanceof Core.Phi phi ? phi : null;
        }

        boolean constant(String id, long value) {
            return kind(id) instanceof Core.Constant constant && constant.value() == value;
        }

        boolean binaryWithConstant(String id, Core.BinaryOp operation, String operand, long literal) {
            return kind(id) instanceof Core.Binary binary && operation == binary.operation()
                    && ((operand.equals(binary.lhs()) && constant(binary.rhs(), literal))
                        || (operand.equals(binary.rhs()) && constant(binary.lhs(), literal)));
        }
    }

    // Generated patterns bind roles. Edits keep the original identities and
    // compare every typed field, disregarding source positions.
    private static final class Edits {
        private boolean reverseBlocks;
        private final Map<String, String> returns = new HashMap<>();
        private final Map<String, PhiEdits> phis = new HashMap<>();

        Edits(List<Change> changes) {
            for (var change : changes) {
                if (change instanceof ReverseBlocks) {
                    reverseBlocks = true;
                } else if (change instanceof SetReturnValue required) {
                    returns.put(required.block(), required.value());
                } else if (change instanceof ReverseIncoming required) {
                    phi(required.phi()).reverse = true;
                } else if (change instanceof SetPhiValue required) {
                    phi(required.phi()).replaced.put(required.predecessor(), required.value());
                } else if (change instanceof AddPhiIncoming required) {
                    phi(required.phi()).added.put(required.predecessor(), required.value());
                } else {
                    throw new IllegalArgumentException("Unsupported edit result change: " + change);
                }
            }
        }

        private PhiEdits phi(String id) {
            return phis.computeIfAbsent(id, ignored -> new PhiEdits());
        }

        boolean matches(Core.Module base, Core.Module candidate) {
            if (base == null || !base.parameter().equals(candidate.parameter())
                    || base.blocks().size() != candidate.blocks().size()) {
                return false;
            }
            var expectedOrder = new ArrayList<>(base.blocks());
            if (reverseBlocks) {
                Collections.reverse(expectedOrder.subList(1, expectedOrder.size()));
            }
            int foundReturns = 0;
            int foundPhis = 0;
            for (int blockIndex = 0; blockIndex < expectedOrder.size(); blockIndex++) {
                var original = expectedOrder.get(blockIndex);
                var observed = candidate.blocks().get(blockIndex);
                if (!original.id().equals(observed.id())
                        || original.instructions().size() != observed.instructions().size()) {
                    return false;
                }
                var terminator = original.terminator().kind();
                if (returns.containsKey(original.id())) {
                    var value = returns.get(original.id());
                    if (!(terminator instanceof Core.Return)) return false;
                    terminator = new Core.Return(value);
                    foundReturns++;
                }
                if (!terminator.equals(observed.terminator().kind())) return false;
                for (int i = 0; i < original.instructions().size(); i++) {
                    var before = original.instructions().get(i);
                    var after = observed.instructions().get(i);
                    if (!before.id().equals(after.id())) return false;
                    var phiEdits = phis.get(before.id());
                    if (before.kind() instanceof Core.Phi originalPhi && after.kind() instanceof Core.Phi observedPhi) {
                        if (phiEdits != null) foundPhis++;
                        if (!matchesPhi(originalPhi, observedPhi, phiEdits)) return false;
                    } else if (phiEdits != null || !before.kind().equals(after.kind())) {
                        return false;
                    }
                }
            }
            return foundReturns == returns.size() && foundPhis == phis.size();
        }
    }

    private static final class PhiEdits {
        private boolean reverse;
        private final Map<String, String> replaced = new HashMap<>();
        private final Map<String, String> added = new HashMap<>();
    }

    private static boolean matchesPhi(Core.Phi base, Core.Phi candidate, PhiEdits edits) {
        var retained = base.incomings();
        var added = edits == null ? Map.<String, String>of() : edits.added;
        var replaced = edits == null ? Map.<String, String>of() : edits.replaced;
        if (candidate.incomings().size() != retained.size() + added.size()) return false;
        if (edits != null && edits.reverse) {
            retained = new ArrayList<>(retained);
            Collections.reverse(retained);
        }

        // New predecessors may be interleaved with retained ones. The latter
        // still have to match the declared order and values exactly.
        int nextRetained = 0;
        int foundReplacements = 0;
        for (var observed : candidate.incomings()) {
            if (added.containsKey(observed.block())) {
                if (!added.get(observed.block()).equals(observed.value())) return false;
                continue;
            }
            if (nextRetained == retained.size()) return false;
            var original = retained.get(nextRetained++);
            if (!original.block().equals(observed.block())) return false;
            var value = replaced.getOrDefault(original.block(), original.value());
            if (!value.equals(observed.value())) return false;
            if (replaced.containsKey(original.block())) foundReplacements++;
        }
        return nextRetained == retained.size() && foundReplacements == replaced.size();
    }
}
