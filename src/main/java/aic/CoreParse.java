package aic;

import static aic.Core.*;

import aic.Core.Module;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/** The adopted ASCII AIC/0.2 text format. */
final class CoreParse {
    private enum TokenKind { WORD, VALUE, BLOCK, PUNCT, ARROW }
    private record Token(TokenKind kind, String text, Position span, int endColumn) {
        boolean word(String expected) { return kind == TokenKind.WORD && text.equals(expected); }
        boolean punctuation(String expected) { return kind == TokenKind.PUNCT && text.equals(expected); }
        boolean wordlike() { return kind == TokenKind.WORD || kind == TokenKind.VALUE || kind == TokenKind.BLOCK; }
    }
    private static final class Pending {
        final String id;
        final Position span;
        final List<Instruction> instructions = new ArrayList<>();
        Terminator terminator;
        Pending(Token token) { id = token.text(); span = token.span(); }
        Block finish(Position at) {
            if (terminator == null) throw at.error("E_CFG", "block ended without a terminator");
            return new Block(id, span, instructions, terminator);
        }
    }

    private CoreParse() {}

    static Module parse(byte[] input) {
        capacity(input.length, MAX_SOURCE_BYTES, "source bytes", null);
        checkEncoding(input);
        String text = new String(input, StandardCharsets.US_ASCII);
        String[] lines = text.split("\n", -1);
        List<List<Token>> records = new ArrayList<>();
        for (int i = 0; i < lines.length; i++) {
            String line = lines[i];
            if (line.endsWith("\r")) line = line.substring(0, line.length() - 1);
            int comment = line.indexOf(';');
            if (comment >= 0) line = line.substring(0, comment);
            List<Token> tokens = tokenize(line, i + 1);
            if (!tokens.isEmpty()) records.add(tokens);
        }
        if (records.isEmpty()) throw new Position(1, 1).error("E_SYNTAX", "missing AIC header");
        List<Token> header = records.get(0);
        if (header.size() != 2 || !header.get(0).word("AIC")) {
            throw header.get(0).span().error("E_SYNTAX", "expected AIC version header");
        }
        Token version = header.get(1);
        if (version.kind() != TokenKind.WORD || !version.text().matches("[0-9]+\\.[0-9]+")) {
            throw version.span().error("E_SYNTAX", "malformed version token");
        }
        if (!version.text().equals("0.2")) throw version.span().error("E_VERSION", "only AIC 0.2 is supported");
        if (records.size() < 2) throw new Position(header.get(0).span().line() + 1, 1).error("E_SYNTAX", "missing function");
        List<Token> function = records.get(1);
        if (function.size() != 10 || !function.get(0).word("fn") || !function.get(1).word("aic_main")
                || !function.get(2).punctuation("(") || !function.get(4).punctuation(":")
                || !function.get(5).word("u64") || !function.get(6).punctuation(")")
                || function.get(7).kind() != TokenKind.ARROW || !function.get(8).word("u64")
                || !function.get(9).punctuation("{")) {
            throw function.get(0).span().error("E_SYNTAX", "expected fn aic_main(%arg: u64) -> u64 {");
        }
        Token parameter = function.get(3);
        name(parameter, TokenKind.VALUE, "E_SYNTAX", "expected one u64 parameter");

        Pending pending = null;
        List<Block> blocks = new ArrayList<>();
        boolean closed = false;
        for (int i = 2; i < records.size(); i++) {
            List<Token> tokens = records.get(i);
            Token first = tokens.get(0);
            if (closed) throw first.span().error("E_SYNTAX", "content after function end");
            if (tokens.size() == 1 && first.punctuation("}")) {
                if (pending != null) blocks.add(pending.finish(first.span()));
                closed = true;
                continue;
            }
            if (tokens.size() == 2 && first.kind() == TokenKind.BLOCK && tokens.get(1).punctuation(":")) {
                if (pending != null) blocks.add(pending.finish(first.span()));
                pending = new Pending(first);
                continue;
            }
            if (pending == null) throw first.span().error("E_SYNTAX", "expected a block label or function end");
            if (pending.terminator != null) throw first.span().error("E_SYNTAX", "content after block terminator");
            if (first.kind() == TokenKind.WORD) {
                pending.terminator = terminator(tokens);
            } else {
                pending.instructions.add(instruction(tokens));
            }
        }
        if (!closed) {
            int eof = lines.length + (text.endsWith("\n") ? 0 : 1);
            throw new Position(eof, 1).error("E_SYNTAX", "missing function closing brace");
        }
        return new Module(parameter.text(), parameter.span(), blocks);
    }

    private static void checkEncoding(byte[] input) {
        int line = 1;
        int column = 1;
        for (int i = 0; i < input.length; i++) {
            int value = input[i] & 255;
            if (value >= 127 || (value < 32 && value != '\t' && value != '\n' && value != '\r')) {
                throw new Position(line, column).error("E_ENCODING",
                        "input must contain printable ASCII, horizontal whitespace, and line endings only");
            }
            if (value == '\r' && (i + 1 == input.length || input[i + 1] != '\n')) {
                throw new Position(line, column).error("E_ENCODING", "bare CR is not permitted");
            }
            if (value == '\n') {
                line++;
                column = 1;
            } else {
                column++;
            }
        }
    }

    static boolean lower(int value) { return value >= 'a' && value <= 'z'; }
    private static boolean digit(int value) { return value >= '0' && value <= '9'; }
    static boolean idCharacter(int value) { return lower(value) || digit(value) || value == '_'; }
    private static boolean wordCharacter(int value) { return idCharacter(value) || (value >= 'A' && value <= 'Z'); }

    private static List<Token> tokenize(String line, int lineNumber) {
        List<Token> result = new ArrayList<>();
        int i = 0;
        while (i < line.length()) {
            char first = line.charAt(i);
            if (first == ' ' || first == '\t') {
                i++;
                continue;
            }
            int start = i;
            Position span = new Position(lineNumber, start + 1);
            TokenKind kind;
            String token;
            if (first == '%' || first == '^') {
                i++;
                if (i == line.length() || !lower(line.charAt(i))) {
                    throw span.error("E_SYNTAX", "value and block references require a lowercase identifier");
                }
                int idStart = i++;
                while (i < line.length() && idCharacter(line.charAt(i))) i++;
                if (i - idStart > MAX_IDENTIFIER_BYTES) {
                    throw span.error("E_SYNTAX", "identifier exceeds the 63-byte limit");
                }
                kind = first == '%' ? TokenKind.VALUE : TokenKind.BLOCK;
                token = line.substring(idStart, i);
            } else if ("=:()[],}{".indexOf(first) >= 0) {
                i++;
                kind = TokenKind.PUNCT;
                token = Character.toString(first);
            } else if (first == '-' && i + 1 < line.length() && line.charAt(i + 1) == '>') {
                i += 2;
                kind = TokenKind.ARROW;
                token = "->";
            } else if (wordCharacter(first)) {
                i++;
                while (i < line.length() && (wordCharacter(line.charAt(i)) || line.charAt(i) == '.')) i++;
                kind = TokenKind.WORD;
                token = line.substring(start, i);
            } else {
                throw span.error("E_SYNTAX", "invalid character or token");
            }
            Token current = new Token(kind, token, span, i + 1);
            if (!result.isEmpty()) {
                Token previous = result.get(result.size() - 1);
                if (previous.wordlike() && current.wordlike() && previous.endColumn() == span.column()) {
                    throw span.error("E_SYNTAX", "adjacent word tokens require horizontal whitespace");
                }
            }
            result.add(current);
        }
        return result;
    }

    private static String name(Token token, TokenKind kind, String code, String message) {
        if (token.kind() != kind) throw token.span().error(code, message);
        return token.text();
    }

    private static boolean operationName(String text) {
        int start = 0;
        for (;;) {
            int dot = text.indexOf('.', start);
            int end = dot < 0 ? text.length() : dot;
            if (end - start > MAX_IDENTIFIER_BYTES || !identifier(text.substring(start, end))) return false;
            if (dot < 0) return true;
            start = dot + 1;
        }
    }

    private static Instruction instruction(List<Token> tokens) {
        Token first = tokens.get(0);
        String id = name(first, TokenKind.VALUE, "E_SYNTAX", "instruction must define a value");
        if (tokens.size() < 3 || !tokens.get(1).punctuation("=")) {
            throw first.span().error("E_SYNTAX", "expected value definition and operation");
        }
        Token operation = tokens.get(2);
        String opcode = name(operation, TokenKind.WORD, "E_SYNTAX", "expected operation name");
        if (!operationName(opcode)) throw operation.span().error("E_SYNTAX", "malformed operation token");
        Kind kind;
        switch (opcode) {
            case "const.u64" -> {
                if (tokens.size() != 4) throw first.span().error("E_SYNTAX", "const.u64 expects one integer");
                kind = new Constant(integer(tokens.get(3)));
            }
            case "add.wrap.u64", "sub.wrap.u64", "eq.u64" -> {
                if (tokens.size() != 6 || !tokens.get(4).punctuation(",")) {
                    throw first.span().error("E_SYNTAX", "binary operation expects two values separated by a comma");
                }
                String lhs = name(tokens.get(3), TokenKind.VALUE, "E_SYNTAX", "expected value operand");
                String rhs = name(tokens.get(5), TokenKind.VALUE, "E_SYNTAX", "expected value operand");
                kind = new Binary(binaryOpcode(opcode), lhs, rhs);
            }
            case "phi.u64" -> {
                List<Incoming> incoming = new ArrayList<>();
                for (int i = 3; i < tokens.size(); i += 5) {
                    if (i + 4 >= tokens.size() || !tokens.get(i).punctuation("[")
                            || !tokens.get(i + 2).punctuation(",") || !tokens.get(i + 4).punctuation("]")) {
                        throw tokens.get(i).span().error("E_PHI", "expected [^predecessor, %value] incoming");
                    }
                    String block = name(tokens.get(i + 1), TokenKind.BLOCK, "E_PHI", "expected predecessor block");
                    String value = name(tokens.get(i + 3), TokenKind.VALUE, "E_PHI", "expected incoming value");
                    incoming.add(new Incoming(block, value, tokens.get(i).span()));
                }
                if (incoming.isEmpty()) throw first.span().error("E_PHI", "phi.u64 requires at least one incoming");
                kind = new Phi(incoming);
            }
            default -> throw operation.span().error("E_UNSUPPORTED_OP", "unsupported operation " + opcode);
        }
        return new Instruction(id, kind, first.span());
    }

    static BinaryOp binaryOpcode(String opcode) {
        return switch (opcode) {
            case "add.wrap.u64" -> BinaryOp.ADD;
            case "sub.wrap.u64" -> BinaryOp.SUB;
            case "eq.u64" -> BinaryOp.EQ;
            default -> throw new AicException("E_UNSUPPORTED_OP", "unsupported binary operation");
        };
    }

    private static Terminator terminator(List<Token> tokens) {
        Token operation = tokens.get(0);
        String opcode = operation.text();
        Position span = operation.span();
        if (!operationName(opcode)) throw span.error("E_SYNTAX", "malformed terminator token");
        Term term;
        if (opcode.equals("br") && tokens.size() == 2) {
            term = new Branch(name(tokens.get(1), TokenKind.BLOCK, "E_SYNTAX", "expected branch target"));
        } else if (opcode.equals("br.if") && tokens.size() == 6
                && tokens.get(2).punctuation(",") && tokens.get(4).punctuation(",")) {
            term = new BranchIf(
                    name(tokens.get(1), TokenKind.VALUE, "E_SYNTAX", "expected bool condition"),
                    name(tokens.get(3), TokenKind.BLOCK, "E_SYNTAX", "expected true branch target"),
                    name(tokens.get(5), TokenKind.BLOCK, "E_SYNTAX", "expected false branch target"));
        } else if (opcode.equals("ret.u64") && tokens.size() == 2) {
            term = new Return(name(tokens.get(1), TokenKind.VALUE, "E_SYNTAX", "expected return value"));
        } else {
            String code = switch (opcode) {
                case "br", "br.if", "ret.u64" -> "E_SYNTAX";
                default -> "E_UNSUPPORTED_OP";
            };
            throw span.error(code, "invalid or unsupported terminator " + opcode + " on line " + span.line());
        }
        return new Terminator(term, span);
    }

    private static long integer(Token token) {
        String text = name(token, TokenKind.WORD, "E_SYNTAX", "expected unsigned integer");
        if (text.startsWith("0x")) {
            String hex = text.substring(2);
            if (hex.isEmpty() || hex.length() > 16 || !hex.chars().allMatch(c -> Character.digit(c, 16) >= 0)) {
                throw token.span().error("E_SYNTAX", "invalid hexadecimal u64 literal");
            }
            return Long.parseUnsignedLong(hex, 16);
        }
        return parseDecimal(text, token.span());
    }

    static long parseDecimal(String text, Position span) {
        if (text.isEmpty() || text.length() > 20 || (text.length() > 1 && text.startsWith("0"))
                || !text.chars().allMatch(CoreParse::digit)) {
            throw span.error("E_SYNTAX", "invalid decimal u64 literal");
        }
        try {
            return Long.parseUnsignedLong(text);
        } catch (NumberFormatException e) {
            throw span.error("E_SYNTAX", "u64 literal is out of range");
        }
    }

    static String opcode(Kind kind) {
        if (kind instanceof Constant) return "const.u64";
        if (kind instanceof Binary binary) return binary.operation().text;
        return "phi.u64";
    }

    static void checkRepresentability(Module module) {
        checkBudget(module);
        requireIdentifier(module.parameter());
        for (Block block : module.blocks()) {
            requireIdentifier(block.id());
            for (Instruction instruction : block.instructions()) {
                requireIdentifier(instruction.id());
                if (instruction.kind() instanceof Binary binary) {
                    requireIdentifier(binary.lhs());
                    requireIdentifier(binary.rhs());
                } else if (instruction.kind() instanceof Phi phi) {
                    for (Incoming incoming : phi.incomings()) {
                        requireIdentifier(incoming.block());
                        requireIdentifier(incoming.value());
                    }
                }
            }
            Term term = block.terminator().kind();
            if (term instanceof Branch branch) {
                requireIdentifier(branch.target());
            } else if (term instanceof BranchIf branch) {
                requireIdentifier(branch.condition());
                requireIdentifier(branch.ifTrue());
                requireIdentifier(branch.ifFalse());
            } else if (term instanceof Return ret) {
                requireIdentifier(ret.value());
            }
        }
    }

    private static void requireIdentifier(String value) {
        if (!identifier(value)) {
            throw new AicException("E_SERIALIZATION_UNREPRESENTABLE", "AIC/0.2 identifier must match [a-z][a-z0-9_]{0,62}");
        }
    }

    static byte[] canonical(Module module) {
        checkRepresentability(module);
        validate(module);
        StringBuilder text = new StringBuilder("AIC 0.2\nfn aic_main(%")
                .append(module.parameter()).append(": u64) -> u64 {\n");
        for (Block block : module.blocks()) {
            text.append("^").append(block.id()).append(":\n");
            for (Instruction instruction : block.instructions()) {
                Kind kind = instruction.kind();
                text.append("  %").append(instruction.id()).append(" = ").append(opcode(kind));
                if (kind instanceof Constant constant) {
                    text.append(" ").append(Long.toUnsignedString(constant.value()));
                } else if (kind instanceof Binary binary) {
                    text.append(" %").append(binary.lhs()).append(", %").append(binary.rhs());
                } else if (kind instanceof Phi phi) {
                    for (Incoming incoming : phi.incomings()) {
                        text.append(" [^").append(incoming.block()).append(", %").append(incoming.value()).append("]");
                    }
                }
                text.append('\n');
                canonicalSize(text.length());
            }
            Term term = block.terminator().kind();
            if (term instanceof Branch branch) {
                text.append("  br ^").append(branch.target()).append('\n');
            } else if (term instanceof BranchIf branch) {
                text.append("  br.if %").append(branch.condition()).append(", ^").append(branch.ifTrue())
                        .append(", ^").append(branch.ifFalse()).append('\n');
            } else if (term instanceof Return ret) {
                text.append("  ret.u64 %").append(ret.value()).append('\n');
            }
        }
        text.append("}\n");
        canonicalSize(text.length());
        return text.toString().getBytes(StandardCharsets.US_ASCII);
    }

    private static void canonicalSize(int size) {
        if (size > MAX_SOURCE_BYTES) {
            throw new AicException("E_SERIALIZATION_UNREPRESENTABLE", "canonical AIC/0.2 source exceeds the parser byte capacity");
        }
    }
}
