package aic;

import static aic.Core.*;

import aic.Core.Module;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

/** The separately selected AIC-J/0.2-candidate.1 format. */
final class CoreCandidate {
    static final String MARKER = "AIC-J/0.2-candidate.1";

    private record Member(Position key, Node value) {}
    private record Node(Object value, Position at, Map<String, Member> fields, List<Node> items) {
        void exact(String... expected) {
            if (fields == null) throw at.error("E_SYNTAX", "expected a candidate JSON object");
            Set<String> allowed = Set.of(expected);
            for (var member : fields.entrySet()) {
                if (!allowed.contains(member.getKey())) {
                    throw member.getValue().key().error("E_SYNTAX", "unknown candidate field");
                }
            }
            for (String name : expected) field(name);
        }
        Node field(String name) {
            if (fields == null) throw at.error("E_SYNTAX", "expected a candidate JSON object");
            Member member = fields.get(name);
            if (member == null) throw at.error("E_SYNTAX", "missing candidate field " + name);
            return member.value();
        }
        List<Node> array() {
            if (items == null) throw at.error("E_SYNTAX", "expected a candidate JSON array");
            return items;
        }
        String text() {
            if (value instanceof String text) return text;
            throw at.error("E_SYNTAX", "expected candidate JSON string");
        }
        String id() {
            String name = text();
            if (!identifier(name)) throw at.error("E_SYNTAX", "identifier is not representable in AIC-J");
            return name;
        }
        void fixed(String name) {
            if (!text().equals(name)) throw at.error("E_SYNTAX", "expected fixed string " + name);
        }
    }

    private CoreCandidate() {}

    static Module parse(byte[] raw) {
        capacity(raw.length, MAX_SOURCE_BYTES, "source bytes", null);
        Cursor cursor = new Cursor(raw);
        ByteBuffer bytes = ByteBuffer.wrap(raw);
        if (StandardCharsets.UTF_8.newDecoder().decode(bytes, CharBuffer.allocate(raw.length), true).isError()) {
            throw cursor.position(bytes.position()).error("E_ENCODING", "candidate input is not valid UTF-8");
        }
        Object parsed;
        try {
            // The shared parser checks universal syntax and rejects duplicate
            // keys before this format's field and type checks.
            parsed = Json.parse(raw);
        } catch (AicException e) {
            throw new AicException("E_SYNTAX", "invalid candidate JSON or duplicate object key", e.line, e.column);
        }
        Node root = cursor.walk(parsed);
        root.exact("format", "function");
        Node format = root.field("format");
        if (!format.text().equals(MARKER)) {
            throw format.at().error("E_UNSUPPORTED_VERSION", "only " + MARKER + " is supported");
        }
        Node function = root.field("function");
        function.exact("name", "params", "result", "blocks");
        function.field("name").fixed("aic_main");
        function.field("result").fixed("u64");
        Node params = function.field("params");
        List<Node> parameters = params.array();
        if (parameters.size() != 1) throw params.at().error("E_SYNTAX", "expected exactly one parameter");
        Node parameter = parameters.get(0);
        parameter.exact("id", "type");
        parameter.field("type").fixed("u64");
        Node parameterId = parameter.field("id");
        Node declarations = function.field("blocks");
        List<Block> blocks = declarations.array().stream().map(CoreCandidate::block).toList();
        if (blocks.isEmpty()) throw declarations.at().error("E_CFG", "expected at least one block");
        if (!blocks.get(0).id().equals("entry")) {
            throw blocks.get(0).span().error("E_CFG", "first block must be entry");
        }
        Module module = new Module(parameterId.id(), parameterId.at(), blocks);
        checkBudget(module);
        return module;
    }

    private static Block block(Node node) {
        node.exact("id", "ops", "term");
        Node id = node.field("id");
        return new Block(id.id(), id.at(), node.field("ops").array().stream()
                .map(CoreCandidate::operation).toList(), terminator(node.field("term")));
    }

    private static Instruction operation(Node node) {
        Node op = node.field("op");
        String name = op.text();
        Kind kind;
        switch (name) {
            case "const.u64" -> {
                node.exact("id", "op", "value");
                Node value = node.field("value");
                kind = new Constant(CoreParse.parseDecimal(value.text(), value.at()));
            }
            case "add.wrap.u64", "sub.wrap.u64", "eq.u64" -> {
                node.exact("id", "op", "args");
                Node arguments = node.field("args");
                List<Node> operands = arguments.array();
                if (operands.size() != 2) throw arguments.at().error("E_SYNTAX", "expected exactly two operands");
                kind = new Binary(CoreParse.binaryOpcode(name), operands.get(0).id(), operands.get(1).id());
            }
            case "phi.u64" -> {
                node.exact("id", "op", "incoming");
                Node incoming = node.field("incoming");
                List<Incoming> values = incoming.array().stream().map(CoreCandidate::incoming).toList();
                if (values.isEmpty()) throw incoming.at().error("E_SYNTAX", "Phi requires at least one incoming edge");
                kind = new Phi(values);
            }
            default -> throw op.at().error("E_UNSUPPORTED_OP", "unsupported candidate instruction");
        }
        return new Instruction(node.field("id").id(), kind, op.at());
    }

    private static Incoming incoming(Node node) {
        node.exact("block", "value");
        Node block = node.field("block");
        return new Incoming(block.id(), node.field("value").id(), block.at());
    }

    private static Terminator terminator(Node node) {
        Node op = node.field("op");
        Term term = switch (op.text()) {
            case "br" -> {
                node.exact("op", "target");
                yield new Branch(node.field("target").id());
            }
            case "br.if" -> {
                node.exact("op", "condition", "true", "false");
                yield new BranchIf(node.field("condition").id(), node.field("true").id(), node.field("false").id());
            }
            case "ret.u64" -> {
                node.exact("op", "value");
                yield new Return(node.field("value").id());
            }
            default -> throw op.at().error("E_UNSUPPORTED_OP", "unsupported candidate terminator");
        };
        return new Terminator(term, op.at());
    }

    static byte[] encode(Module module) {
        validate(module);
        CoreParse.checkRepresentability(module);
        List<Map<String, Object>> blocks = new ArrayList<>();
        for (Block block : module.blocks()) {
            blocks.add(sorted("id", block.id(), "ops", block.instructions().stream()
                    .map(CoreCandidate::encodeInstruction).toList(), "term", encodeTerminator(block.terminator().kind())));
        }
        Map<String, Object> function = sorted("name", "aic_main",
                "params", List.of(sorted("id", module.parameter(), "type", "u64")),
                "result", "u64", "blocks", blocks);
        byte[] result = Json.bytes(sorted("format", MARKER, "function", function));
        capacity(result.length, MAX_SOURCE_BYTES, "candidate canonical bytes", null);
        return result;
    }

    private static Map<String, Object> encodeInstruction(Instruction instruction) {
        String id = instruction.id();
        Kind kind = instruction.kind();
        String opcode = CoreParse.opcode(kind);
        if (kind instanceof Constant constant) {
            return sorted("id", id, "op", opcode, "value", Long.toUnsignedString(constant.value()));
        }
        if (kind instanceof Binary binary) {
            return sorted("id", id, "op", opcode, "args", List.of(binary.lhs(), binary.rhs()));
        }
        Phi phi = (Phi) kind;
        return sorted("id", id, "op", opcode, "incoming", phi.incomings().stream()
                .map(edge -> sorted("block", edge.block(), "value", edge.value())).toList());
    }

    private static Map<String, Object> encodeTerminator(Term term) {
        if (term instanceof Branch branch) return sorted("op", "br", "target", branch.target());
        if (term instanceof BranchIf branch) {
            return sorted("op", "br.if", "condition", branch.condition(), "true", branch.ifTrue(), "false", branch.ifFalse());
        }
        return sorted("op", "ret.u64", "value", ((Return) term).value());
    }

    private static Map<String, Object> sorted(Object... pairs) {
        return new TreeMap<>(Json.obj(pairs));
    }

    /**
     * Aligns decoded nodes with the raw JSON token starts. The shared
     * parser preserves member order, so escaped keys and UTF-8 columns do
     * not need to be recovered from a reserialized copy.
     */
    private static final class Cursor {
        private final byte[] raw;
        private final int[] lines;
        private int offset;

        Cursor(byte[] raw) {
            this.raw = raw;
            int count = 1;
            for (byte b : raw) if (b == '\n') count++;
            lines = new int[count];
            int line = 1;
            for (int i = 0; i < raw.length; i++) if (raw[i] == '\n') lines[line++] = i + 1;
        }

        Position position(int byteOffset) {
            int index = Arrays.binarySearch(lines, byteOffset);
            int line = index >= 0 ? index : -index - 2;
            return new Position(line + 1, byteOffset - lines[line] + 1);
        }

        Node walk(Object value) {
            skipSpace();
            Position at = position(offset);
            if (value instanceof Map<?, ?>) {
                Map<String, Member> fields = new LinkedHashMap<>();
                consume('{');
                boolean first = true;
                for (var item : Json.object(value).entrySet()) {
                    if (!first) consume(',');
                    first = false;
                    skipSpace();
                    Position key = position(offset);
                    scanString();
                    consume(':');
                    fields.put(item.getKey(), new Member(key, walk(item.getValue())));
                }
                consume('}');
                return new Node(value, at, fields, null);
            }
            if (value instanceof List<?>) {
                List<Node> items = new ArrayList<>();
                consume('[');
                for (Object item : Json.array(value)) {
                    if (!items.isEmpty()) consume(',');
                    items.add(walk(item));
                }
                consume(']');
                return new Node(value, at, null, items);
            }
            if (value instanceof String) {
                scanString();
            } else {
                // Grammar was checked above. A primitive ends at JSON
                // whitespace or the containing comma, brace or bracket.
                while (offset < raw.length && !space(raw[offset])
                        && raw[offset] != ',' && raw[offset] != '}' && raw[offset] != ']') offset++;
            }
            return new Node(value, at, null, null);
        }

        private void scanString() {
            consume('"');
            while (offset < raw.length) {
                byte current = raw[offset++];
                if (current == '"') return;
                if (current == '\\') offset++;
            }
            throw position(raw.length).error("E_SYNTAX", "unterminated candidate JSON string");
        }

        private void consume(char expected) {
            skipSpace();
            if (offset >= raw.length || raw[offset] != expected) {
                throw position(offset).error("E_SYNTAX", "unexpected candidate JSON delimiter");
            }
            offset++;
        }

        private void skipSpace() {
            while (offset < raw.length && space(raw[offset])) offset++;
        }

        private static boolean space(byte value) {
            return value == ' ' || value == '\t' || value == '\r' || value == '\n';
        }
    }
}
