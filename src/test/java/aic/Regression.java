package aic;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.function.LongUnaryOperator;
import java.util.function.Supplier;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/** Java 17 port of the existing AIC/0.2 CLI, native and core regression fixtures. */
public final class Regression {
    private static final String TARGET = "x86_64-linux-gnu";
    private static final Path REPO = Path.of("").toAbsolutePath();
    private static final Path JAVA = Path.of(System.getProperty("java.home"), "bin", "java");
    private static final String CLASS_PATH = Arrays.stream(System.getProperty("java.class.path")
                    .split(Pattern.quote(java.io.File.pathSeparator)))
            .map(path -> Path.of(path).toAbsolutePath().toString())
            .collect(Collectors.joining(java.io.File.pathSeparator));
    private static final String HEAD = "AIC 0.2\nfn aic_main(%x: u64) -> u64 {\n";
    private static final String ENTRY = HEAD + "^entry:\n";
    private static final String IDENTITY = ENTRY + " ret.u64 %x\n}\n";
    private static final String SIMPLE = ENTRY
            + "  %one = const.u64 1\n  %y = add.wrap.u64 %x, %one\n  ret.u64 %y\n}\n";
    private static final String FOREVER = ENTRY + " br ^loop\n^loop:\n br ^loop\n}\n";
    private static final long LCG_MULTIPLIER = 6_364_136_223_846_793_005L;
    private static final long LCG_INCREMENT = 1_442_695_040_888_963_407L;

    public static void main(String[] args) throws Exception {
        check(args.length == 0, "Regression uses existing fixtures from the repository root");
        check(Files.isRegularFile(REPO.resolve("tests/harness.cpp")), "run Regression from the repository root");
        cliOptions();
        cliSameInput();
        cliDoubleDash();
        cliByteBudget();
        cliBoundedStream();
        branchPhi();
        loopSwap();
        deterministicObject();
        longStackFrame();
        multiwayPhi();
        twoBackedges();
        twoEntryCycle();
        alternatingLatches();
        selfEdgePermutations();
        nativeAbiProbe();
        parserRegressions();
        validationRegressions();
        exhaustiveDominance();
        interpreterAndLowering();
        System.out.println("AIC/0.2 Java regression fixtures passed");
    }

    private static void cliOptions() throws Exception {
        try (var dir = new TestDir()) {
            String input = dir.file("input.aic").toString();
            String output = dir.file("output.o").toString();
            var args = List.of("compile", "--target", TARGET, input, "-o", output);
            var duplicateTarget = new ArrayList<>(args);
            duplicateTarget.addAll(List.of("--target", TARGET));
            var duplicateOutput = new ArrayList<>(args);
            duplicateOutput.addAll(List.of("-o", output));
            for (var invalid : List.of(List.of("compile", "--mystery"), duplicateTarget, duplicateOutput)) {
                requireCode(cli(dir, invalid, false), 2, "E_USAGE");
            }
        }
    }

    private static void cliSameInput() throws Exception {
        try (var dir = new TestDir()) {
            var input = dir.file("same.aic");
            Files.write(input, bytes(IDENTITY));
            requireCode(cli(dir, List.of("compile", "--target", TARGET, input.toString(), "-o",
                    input.toString()), false), 2, "E_OUTPUT");
            check(Arrays.equals(Files.readAllBytes(input), bytes(IDENTITY)), "CLI preserved same input path");
        }
    }

    private static void cliDoubleDash() throws Exception {
        try (var dir = new TestDir()) {
            Files.write(dir.file("-input.aic"), bytes(IDENTITY));
            var output = dir.file("output.o");
            requireSuccess(cli(dir, List.of("compile", "--target", TARGET, "-o", output.toString(),
                    "--", "-input.aic"), false), "compile a positional path after --");
            check(Files.isRegularFile(output), "expected object from -- input");
        }
    }

    private static void cliByteBudget() throws Exception {
        try (var dir = new TestDir()) {
            var input = dir.file("input.aic");
            var output = dir.file("output.o");
            byte[] prefix = bytes(IDENTITY + ";");
            byte[] bounded = Arrays.copyOf(prefix, Core.MAX_SOURCE_BYTES);
            Arrays.fill(bounded, prefix.length, bounded.length, (byte) 'x');
            Files.write(input, bounded);
            var args = compileArgs(input, output);
            requireSuccess(cli(dir, args, false), "compile exact source byte limit");
            byte[] excess = Arrays.copyOf(bounded, bounded.length + 1);
            excess[bounded.length] = 'x';
            Files.write(input, excess);
            Files.write(output, bytes("previous artifact"));
            requireCode(cli(dir, args, true), 2, "E_LIMIT");
            check(Arrays.equals(Files.readAllBytes(output), bytes("previous artifact")), "excess input preserved output");
            check(Arrays.equals(Files.readAllBytes(input), excess), "excess input preserved source");
            check(dir.entries() == 2, "over-limit compile did not stage other files");
            requireCode(cli(dir, compileArgs(input, input), false), 2, "E_OUTPUT");
            check(Arrays.equals(Files.readAllBytes(input), excess), "same input preserved over-limit source");
        }
    }

    private static void cliBoundedStream() throws Exception {
        try (var dir = new TestDir()) {
            var output = dir.file("output.o");
            Files.write(output, bytes("previous artifact"));
            var command = new ArrayList<>(List.of("timeout", "--kill-after=1s", "5s"));
            command.addAll(javaCommand(compileArgs(Path.of("/dev/stdin"), output)));
            var process = new ProcessBuilder(command).directory(dir.path.toFile()).start();
            var piped = new byte[Core.MAX_SOURCE_BYTES + 1];
            var response = await(process, piped, true);
            requireCode(response, 2, "E_LIMIT");
            check(Arrays.equals(Files.readAllBytes(output), bytes("previous artifact")), "bounded stream preserved output");
            check(dir.entries() == 1, "bounded stream did not create staging files");
        }
    }

    private static void branchPhi() throws Exception {
        var source = fixture("branch_phi.aic");
        var input = sequence(65_536);
        input.addAll(List.of(0L, 1L, 2L, -2L, -1L, Long.MIN_VALUE, Long.MAX_VALUE));
        try (var dir = new TestDir()) {
            var object = compile(dir, source);
            amd64Subset(object);
            compare(source, dir, object, input, 100, x -> x == 0 ? x - 1 : x + 1, "branch and phi");
        }
    }

    private static void loopSwap() throws Exception {
        var source = fixture("loop_swap.aic");
        try (var dir = new TestDir()) {
            var object = compile(dir, source);
            compare(source, dir, object, sequence(256), 10_000, x -> x & 1, "loop phi cycle");
            var report = run(List.of("readelf", "--lint", "--wide", "--all", object.toString()), dir, null);
            requireSuccess(report, "readelf inspection");
            var allowed = Set.of(
                    "readelf: Warning: Section '.data': has a size of zero - is this intended ?",
                    "readelf: Warning: Section '.note.GNU-stack': has a size of zero - is this intended ?");
            report.stderr().lines().forEach(warning -> check(allowed.contains(warning), "readelf: " + warning));
            for (var token : List.of("ELF64", "REL (Relocatable file)", "Advanced Micro Devices X86-64",
                    ".text", ".symtab", ".strtab", "GLOBAL", "aic_main", "There are no relocations")) {
                check(report.text().contains(token), "readelf missing " + token);
            }
            amd64Subset(object);
        }
    }

    private static void deterministicObject() throws Exception {
        try (var dir = new TestDir()) {
            var input = dir.file("stable.aic");
            var first = dir.file("first.o");
            var second = dir.file("second.o");
            Files.write(input, bytes(fixture("branch_phi.aic")));
            for (var output : List.of(first, second)) {
                requireSuccess(cli(dir, compileArgs(input, output), false), "deterministic compile");
            }
            check(Arrays.equals(Files.readAllBytes(first), Files.readAllBytes(second)),
                    "repeated compilation produced different object bytes");
        }
    }

    private static void longStackFrame() throws Exception {
        var source = new StringBuilder(ENTRY);
        String accumulator = "x";
        long state = 0x7c31_8ad4_52e6_b90fL;
        long[] constants = new long[48];
        for (int index = 0; index < constants.length; index++) {
            state = lcg(state);
            constants[index] = state;
            source.append(" %k").append(index).append(" = const.u64 ").append(unsigned(state)).append('\n');
            source.append(" %v").append(index).append(" = ")
                    .append(index % 2 == 0 ? "add.wrap.u64" : "sub.wrap.u64")
                    .append(" %").append(accumulator).append(", %k").append(index).append('\n');
            source.append(" %equal").append(index).append(" = eq.u64 %v").append(index).append(", %x\n");
            accumulator = "v" + index;
        }
        source.append(" ret.u64 %").append(accumulator).append("\n}\n");
        var inputs = boundaries();
        extendLcg(inputs, state, 512);
        try (var dir = new TestDir()) {
            var object = compile(dir, source.toString());
            compare(source.toString(), dir, object, inputs, 1_000, x -> {
                long value = x;
                for (int index = 0; index < constants.length; index++) {
                    value = index % 2 == 0 ? value + constants[index] : value - constants[index];
                }
                return value;
            }, "long stack frame");
            var dump = run(List.of("objdump", "-dr", object.toString()), dir, null);
            requireSuccess(dump, "objdump large displacement");
            check(dump.text().contains("-0x100(%rbp)"), "expected stack accesses beyond disp8");
        }
    }

    private record Stage(long thresholdA, long thresholdB, long add, long subtract, long otherwise) {}

    private static void multiwayPhi() throws Exception {
        int stageCount = 24;
        var source = new StringBuilder("AIC 0.2\nfn aic_main(%x: u64) -> u64 {\n^entry:\n");
        var stages = new ArrayList<Stage>();
        var inputs = boundaries();
        long random = 0x91d4_2ac7_6e3b_580fL;
        for (int i = 0; i < stageCount; i++) {
            long thresholdA = i * 4L + 1;
            long thresholdB = thresholdA + 1;
            inputs.add(thresholdA);
            inputs.add(thresholdB);
            random = lcg(random);
            long add = i % 3 == 0 ? -1L : random;
            long subtract = i % 3 == 1 ? -1L : Long.rotateLeft(random, 17);
            long otherwise = i % 2 == 0 ? 1L : -1L;
            stages.add(new Stage(thresholdA, thresholdB, add, subtract, otherwise));
            source.append(String.format(Locale.ROOT,
                    " %%ta%1$d = const.u64 %2$d\n %%tb%1$d = const.u64 %3$d\n", i, thresholdA, thresholdB));
            source.append(String.format(Locale.ROOT,
                    " %%da%1$d = const.u64 %2$s\n %%db%1$d = const.u64 %3$s\n %%dc%1$d = const.u64 %4$s\n",
                    i, unsigned(add), unsigned(subtract), unsigned(otherwise)));
        }
        source.append(" br ^test0\n");
        for (int i = 0; i < stageCount; i++) {
            var current = i == 0 ? "x" : "v" + (i - 1);
            source.append(String.format(Locale.ROOT, """
                    ^test%1$d:
                     %%ca%1$d = eq.u64 %%x, %%ta%1$d
                     br.if %%ca%1$d, ^arma%1$d, ^split%1$d
                    ^split%1$d:
                     %%cb%1$d = eq.u64 %%x, %%tb%1$d
                     br.if %%cb%1$d, ^armb%1$d, ^armc%1$d
                    ^arma%1$d:
                     %%va%1$d = add.wrap.u64 %%%2$s, %%da%1$d
                     br ^join%1$d
                    ^armb%1$d:
                     %%vb%1$d = sub.wrap.u64 %%%2$s, %%db%1$d
                     br ^join%1$d
                    ^armc%1$d:
                     %%vc%1$d = add.wrap.u64 %%%2$s, %%dc%1$d
                     br ^join%1$d
                    ^join%1$d:
                     %%v%1$d = phi.u64 [^arma%1$d, %%va%1$d] [^armb%1$d, %%vb%1$d] [^armc%1$d, %%vc%1$d]
                    """, i, current));
            if (i == stageCount - 1) {
                source.append(" ret.u64 %v").append(i).append('\n');
            } else {
                source.append(" br ^test").append(i + 1).append('\n');
            }
        }
        source.append("}\n");
        extendLcg(inputs, random, 512);
        try (var dir = new TestDir()) {
            var program = source.toString();
            compare(program, dir, compile(dir, program), inputs, 10_000, input -> {
                long value = input;
                for (var stage : stages) {
                    if (input == stage.thresholdA()) {
                        value += stage.add();
                    } else if (input == stage.thresholdB()) {
                        value -= stage.subtract();
                    } else {
                        value += stage.otherwise();
                    }
                }
                return value;
            }, "multiway phi");
        }
    }

    private static void twoBackedges() throws Exception {
        var source = """
                AIC 0.2
                fn aic_main(%n: u64) -> u64 {
                ^entry:
                 %zero = const.u64 0
                 %one = const.u64 1
                 %two = const.u64 2
                 %a0 = const.u64 17
                 %b0 = const.u64 29
                 br ^head
                ^head:
                 %i = phi.u64 [^entry, %zero] [^step_one, %next_one] [^step_two, %next_two]
                 %a = phi.u64 [^entry, %a0] [^step_one, %b] [^step_two, %a]
                 %b = phi.u64 [^entry, %b0] [^step_one, %a] [^step_two, %b]
                 %done = eq.u64 %i, %n
                 br.if %done, ^exit, ^select
                ^select:
                 %use_one = eq.u64 %n, %one
                 br.if %use_one, ^step_one, ^step_two
                ^step_one:
                 %next_one = add.wrap.u64 %i, %one
                 br ^head
                ^step_two:
                 %next_two = add.wrap.u64 %i, %two
                 br ^head
                ^exit:
                 ret.u64 %a
                }
                """;
        var inputs = new ArrayList<>(List.of(0L, 1L));
        for (long i = 1; i <= 256; i++) inputs.add(i * 2);
        try (var dir = new TestDir()) {
            compare(source, dir, compile(dir, source), inputs, 5_000,
                    input -> input == 1 ? 29 : 17, "two backedges");
        }
    }

    private static ArrayList<Long> cyclicInputs() {
        var inputs = boundaries();
        extendLcg(inputs, 0x48dc_1e72_a905_3fb6L, 256);
        return inputs;
    }

    private static void twoEntryCycle() throws Exception {
        var source = """
                AIC 0.2
                fn aic_main(%x: u64) -> u64 {
                ^entry:
                 %zero = const.u64 0
                 %one = const.u64 1
                 %limit = const.u64 5
                 %delta_l = const.u64 17
                 %delta_r = const.u64 29
                 %choose = eq.u64 %x, %zero
                 br.if %choose, ^left, ^right
                ^left:
                 %li = phi.u64 [^entry, %zero] [^right, %rn]
                 %lv = phi.u64 [^entry, %x] [^right, %ru]
                 %lu = add.wrap.u64 %lv, %delta_l
                 %ln = add.wrap.u64 %li, %one
                 %ld = eq.u64 %ln, %limit
                 br.if %ld, ^exit, ^right
                ^right:
                 %ri = phi.u64 [^entry, %zero] [^left, %ln]
                 %rv = phi.u64 [^entry, %x] [^left, %lu]
                 %ru = sub.wrap.u64 %rv, %delta_r
                 %rn = add.wrap.u64 %ri, %one
                 %rd = eq.u64 %rn, %limit
                 br.if %rd, ^exit, ^left
                ^exit:
                 %result = phi.u64 [^left, %lu] [^right, %ru]
                 ret.u64 %result
                }
                """;
        // L/R/L/R/L adds 3*17-2*29 and R/L/R/L/R adds 2*17-3*29.
        try (var dir = new TestDir()) {
            compare(source, dir, compile(dir, source), cyclicInputs(), 200,
                    input -> input - (input == 0 ? 7 : 53), "two entry cycle");
        }
    }

    private static void alternatingLatches() throws Exception {
        var source = """
                AIC 0.2
                fn aic_main(%x: u64) -> u64 {
                ^entry:
                 %zero = const.u64 0
                 %one = const.u64 1
                 %limit = const.u64 5
                 %plus = add.wrap.u64 %x, %one
                 %minus = sub.wrap.u64 %x, %one
                 br ^head
                ^head:
                 %i = phi.u64 [^entry, %zero] [^rotate, %rnext] [^adjust, %anext]
                 %phase = phi.u64 [^entry, %zero] [^rotate, %one] [^adjust, %zero]
                 %a = phi.u64 [^entry, %x] [^rotate, %b] [^adjust, %adjusted]
                 %b = phi.u64 [^entry, %plus] [^rotate, %c] [^adjust, %b]
                 %c = phi.u64 [^entry, %minus] [^rotate, %a] [^adjust, %c]
                 %done = eq.u64 %i, %limit
                 br.if %done, ^exit, ^select
                ^select:
                 %use_rotate = eq.u64 %phase, %zero
                 br.if %use_rotate, ^rotate, ^adjust
                ^rotate:
                 %rnext = add.wrap.u64 %i, %one
                 br ^head
                ^adjust:
                 %adjusted = sub.wrap.u64 %a, %one
                 %anext = add.wrap.u64 %i, %one
                 br ^head
                ^exit:
                 %twob = add.wrap.u64 %b, %b
                 %twoc = add.wrap.u64 %c, %c
                 %fourc = add.wrap.u64 %twoc, %twoc
                 %ab = add.wrap.u64 %a, %twob
                 %result = add.wrap.u64 %ab, %fourc
                 ret.u64 %result
                }
                """;
        var reverse = source.replace("%phase = phi.u64 [^entry, %zero]", "%phase = phi.u64 [^entry, %one]");
        var decrement = source.replace("[^adjust, %adjusted]", "[^adjust, %a]")
                .replace("[^rotate, %a] [^adjust, %c]", "[^rotate, %a] [^adjust, %adjusted]")
                .replace("%adjusted = sub.wrap.u64 %a, %one", "%adjusted = sub.wrap.u64 %c, %one");
        check(!reverse.equals(source) && !decrement.equals(source), "changed latch controls have to change");
        var sources = List.of(source, reverse, decrement);
        var names = List.of("rotate first", "phase reversed", "decrement c");
        var deltas = List.of(8L, 4L, 5L);
        var inputs = cyclicInputs();
        for (int i = 0; i < sources.size(); i++) {
            var program = sources.get(i);
            var delta = deltas.get(i);
            try (var dir = new TestDir()) {
                compare(program, dir, compile(dir, program), inputs, 200,
                        input -> input * 7 - delta, names.get(i));
            }
        }
    }

    private static void selfEdgePermutations() throws Exception {
        var base = """
                AIC 0.2
                fn aic_main(%x: u64) -> u64 {
                ^entry:
                 %zero = const.u64 0
                 %one = const.u64 1
                 %limit = const.u64 5
                 %plus = add.wrap.u64 %x, %one
                 %minus = sub.wrap.u64 %x, %one
                 br ^head
                ^head:
                 %i = phi.u64 [^entry, %zero] [^head, %next]
                 %a = phi.u64 [^entry, %x] [^head, %b]
                 %b = phi.u64 [^entry, %plus] [^head, %c]
                 %c = phi.u64 [^entry, %minus] [^head, %a]
                 %held = phi.u64 [^entry, %x] [^head, %held]
                 %fan = phi.u64 [^entry, %x] [^head, %a]
                 %next = add.wrap.u64 %i, %one
                 %done = eq.u64 %i, %limit
                 br.if %done, ^exit, ^head
                ^exit:
                 %ab = add.wrap.u64 %a, %b
                 %abc = sub.wrap.u64 %ab, %c
                 %with_hold = add.wrap.u64 %abc, %held
                 %result = sub.wrap.u64 %with_hold, %fan
                 ret.u64 %result
                }
                """;
        var inputs = boundaries();
        extendLcg(inputs, 0x5b3e_107a_d924_6fc1L, 256);
        for (int trips : List.of(0, 1, 5)) {
            var source = base.replace("const.u64 5", "const.u64 " + trips);
            long change = switch (trips) {
                case 0 -> 2;
                case 1 -> 0;
                case 5 -> -3;
                default -> throw new AssertionError();
            };
            for (int variant = 0; variant < 16; variant++) {
                var program = rearrange(source, variant);
                try (var dir = new TestDir()) {
                    compare(program, dir, compile(dir, program), inputs, 200,
                            input -> input + change, "self edge trips=" + trips + " variant=" + variant);
                }
            }
        }
        var changed = base.replace("%a = phi.u64 [^entry, %x] [^head, %b]",
                "%a = phi.u64 [^entry, %x] [^head, %a]");
        check(!changed.equals(base), "changed self edge control has to change");
        try (var dir = new TestDir()) {
            compare(changed, dir, compile(dir, changed), inputs, 200, input -> input, "changed self edge");
        }
        expectError("E_FUEL_EXHAUSTED", () -> Core.evaluate(Core.parse(bytes(FOREVER)), 0, 20));
        try (var dir = new TestDir()) {
            var harness = link(dir, compile(dir, FOREVER));
            var result = run(List.of("timeout", "--kill-after=1s", "0.1s", harness.toString()),
                    dir, bytes("0\n"));
            equal(124, result.exit(), "native infinite loop deadline");
            check(result.stdout().length == 0, "uncompleted native function emitted output");
        }
    }

    private static String rearrange(String source, int variant) {
        int start = source.indexOf("^entry:\n");
        var blocks = new ArrayList<List<String>>();
        List<String> block = null;
        for (var line : source.substring(start).lines().toList()) {
            if (line.equals("}")) break;
            if (line.startsWith("^")) {
                block = new ArrayList<>();
                blocks.add(block);
            }
            block.add(line);
        }
        if ((variant & 1) != 0) Collections.reverse(blocks.subList(1, blocks.size()));
        var result = new StringBuilder(source.substring(0, start));
        for (var lines : blocks) {
            int phiEnd = 1;
            while (phiEnd < lines.size() && lines.get(phiEnd).contains("= phi.u64 ")) phiEnd++;
            if ((variant & 2) != 0) Collections.reverse(lines.subList(1, phiEnd));
            if ((variant & 4) != 0) {
                for (int i = 1; i < phiEnd; i++) {
                    var line = lines.get(i);
                    int incomingStart = line.indexOf("phi.u64 ") + "phi.u64 ".length();
                    var incomings = Arrays.asList(line.substring(incomingStart).split("(?<=\\])\\s*"));
                    Collections.reverse(incomings);
                    lines.set(i, line.substring(0, incomingStart) + String.join(" ", incomings));
                }
            }
            for (var line : lines) result.append(line).append('\n');
        }
        result.append("}\n");
        if ((variant & 8) == 0) return result.toString();
        return Pattern.compile("([%^])([a-zA-Z0-9_]+)").matcher(result).replaceAll(match ->
                Matcher.quoteReplacement(match.group().equals("^entry") ? "^entry"
                        : match.group(1) + "renamed_" + match.group(2)));
    }

    private record AbiCase(String name, String body, int status) {}

    private static void nativeAbiProbe() throws Exception {
        var cases = List.of(
                new AbiCase("entry_and_rounding_modes", """
                        leaq 8(%rsp), %rax
                         testq $15, %rax
                         jne .Lbad
                         pushfq
                         popq %rax
                         testq $0x400, %rax
                         jne .Lbad
                         fnstcw -8(%rsp)
                         movzwl -8(%rsp), %eax
                         andl $0x0c00, %eax
                         cmpl $0x0400, %eax
                         jne .Lbad
                         stmxcsr -4(%rsp)
                         movl -4(%rsp), %eax
                         andl $0x6000, %eax
                         cmpl $0x4000, %eax
                         jne .Lbad
                         movq %rdi, %rax
                         ret
                        .Lbad:
                         movq %rdi, %rax
                         notq %rax
                         ret
                        """, 0),
                new AbiCase("rbp", """
                        movq $0, %rbp
                         movq %rdi, %rax
                         ret
                        """, 2),
                new AbiCase("direction_flag", """
                        std
                         movq %rdi, %rax
                         ret
                        """, 2),
                new AbiCase("x87_control", """
                        fnstcw -8(%rsp)
                         xorw $0x0400, -8(%rsp)
                         fldcw -8(%rsp)
                         movq %rdi, %rax
                         ret
                        """, 2),
                new AbiCase("mxcsr_control", """
                        stmxcsr -4(%rsp)
                         xorl $0x2000, -4(%rsp)
                         ldmxcsr -4(%rsp)
                         movq %rdi, %rax
                         ret
                        """, 2),
                new AbiCase("mxcsr_status", """
                        stmxcsr -4(%rsp)
                         xorl $0x20, -4(%rsp)
                         ldmxcsr -4(%rsp)
                         movq %rdi, %rax
                         ret
                        """, 0));
        for (var test : cases) {
            try (var dir = new TestDir()) {
                var assembly = dir.file("abi-case.s");
                var object = dir.file("abi-case.o");
                Files.writeString(assembly, ".text\n.globl aic_main\n.type aic_main, @function\naic_main:\n "
                        + test.body() + ".size aic_main, .-aic_main\n.section .note.GNU-stack,\"\",@progbits\n");
                var assembled = run(List.of("as", "--64", "-march=generic64", "-o",
                        object.toString(), assembly.toString()), dir, null);
                requireSuccess(assembled, test.name() + " assembler");
                var harness = link(dir, object);
                var result = run(List.of(harness.toString()), dir, bytes("37\n"));
                equal(test.status(), result.exit(), test.name() + " status");
                check(result.text().equals(test.status() == 0 ? "37\n" : ""), test.name() + " stdout");
            }
        }
    }

    private static void parserRegressions() throws Exception {
        var crlf = "; header\r\nAIC\t0.2\r\nfn aic_main(%x:u64)->u64 {\r\n^entry:\r\n"
                + "\t%one=const.u64 1 ; one\r\n%y=add.wrap.u64 %x,%one\r\nret.u64 %y\r\n}\r\n";
        Core.parse(bytes(crlf));
        Core.parse(bytes(SIMPLE.substring(0, SIMPLE.length() - 1)));
        expectError("E_ENCODING", () -> Core.parse(bytes("\ufeffAIC 0.2\n")));
        expectError("E_VERSION", () -> Core.parse(bytes("AIC 0.3\n")));
        var singlePhi = Core.parse(bytes(ENTRY
                + "  br ^join\n^join:\n  %result = phi.u64 [^entry, %x]\n  ret.u64 %result\n}\n"));
        check(singlePhi.blocks().get(1).instructions().get(0).kind() instanceof Core.Phi phi
                && phi.incomings().size() == 1, "one-incoming Phi shape");
        var error = expectError("E_UNSUPPORTED_OP", () -> Core.parse(bytes(ENTRY
                + "  %y = mul.u64 %x, %x\n  ret.u64 %y\n}\n")));
        equal(4, error.line(), "unsupported operation line");
        equal(8, error.column(), "unsupported operation column");
        for (var literal : List.of("0", "18446744073709551615", "0xffffffffffffffff")) {
            Core.parse(bytes(constantProgram(literal)));
        }
        for (var literal : List.of("18446744073709551616", "00", "0x", "0Xff", "-1")) {
            expectParseRejection(bytes(constantProgram(literal)), "u64 literal " + literal);
        }

        expectError("E_ENCODING", () -> Core.parse(bytes("AIC 0.2\rfn aic_main(%x: u64) -> u64 {\n}\n")));
        expectError("E_ENCODING", () -> Core.parse(bytes(IDENTITY + ";注")));
        expectError("E_SYNTAX", () -> Core.parse(bytes(ENTRY
                + " %v = add.wrap.u64\n %x, %x\n ret.u64 %v\n}\n")));
        for (int control : new int[]{0x01, 0x0b, 0x0c, 0x1f, 0x7f}) {
            var source = SIMPLE.substring(0, SIMPLE.length() - 1) + (char) control + "\n";
            expectError("E_ENCODING", () -> Core.parse(bytes(source)));
        }
        Core.parse(bytes(IDENTITY.replace("%x", "%" + "a".repeat(63))));
        expectError("E_SYNTAX", () -> Core.parse(bytes(IDENTITY.replace("%x", "%" + "a".repeat(64)))));
        expectError("E_SYNTAX", () -> Core.parse(bytes(ENTRY + " %y = add..wrap.u64 %x, %x\n ret.u64 %x\n}\n")));
        expectError("E_UNSUPPORTED_OP", () -> Core.parse(bytes(ENTRY + " %y = mul.u64 %x, %x\n ret.u64 %x\n}\n")));
        for (var malformed : List.of("", "AIC 0.2\n", HEAD + " %v = const.u64 1\n}",
                ENTRY + " br ^next\n^next:\n ret.u64 %x\n",
                ENTRY + " ret.u64 %x\n ret.u64 %x\n}\n", IDENTITY + "ret.u64 %x\n")) {
            expectError("E_SYNTAX", () -> Core.parse(bytes(malformed)));
        }
        expectError("E_CFG", () -> Core.parse(bytes(ENTRY + "}\n")));
        parserMutationRegressions();
    }

    private static String constantProgram(String literal) {
        return ENTRY + " %v = const.u64 " + literal + "\n ret.u64 %v\n}\n";
    }

    private static void expectParseRejection(byte[] input, String description) {
        try {
            Core.parse(input);
        } catch (AicException expected) {
            return;
        }
        throw new AssertionError("parser accepted " + description);
    }

    private static void parserMutationRegressions() throws IOException {
        long state = 0x8f31_2d79_c4a5_611bL;
        for (int sample = 0; sample < 5_000; sample++) {
            state ^= state << 13;
            state ^= state >>> 7;
            state ^= state << 17;
            var arbitrary = new byte[(int) Long.remainderUnsigned(state, 96)];
            for (int i = 0; i < arbitrary.length; i++) {
                state = state * LCG_MULTIPLIER + 1;
                arbitrary[i] = (byte) (state >>> 32);
            }
            try {
                Core.parse(arbitrary);
            } catch (AicException expected) {
                // Format rejection is the parser's established input contract.
            }
        }
        byte[] replacements = {0, '\t', '\n', '\r', ' ', '%', '^', '_', '0', '9', 'a', 'Z',
                ';', '=', ':', ',', '[', ']', '{', '}', '-', '>', '.', 0x7f};
        for (var name : List.of("branch_phi.aic", "loop_swap.aic")) {
            var original = Files.readAllBytes(REPO.resolve("examples").resolve(name));
            for (int i = 0; i < original.length; i++) {
                for (byte replacement : replacements) {
                    var changed = original.clone();
                    changed[i] = replacement;
                    parseAndValidateOrReject(changed);
                }
                var deleted = Arrays.copyOf(original, original.length - 1);
                System.arraycopy(original, i + 1, deleted, i, original.length - i - 1);
                parseAndValidateOrReject(deleted);
            }
            for (int end = 0; end <= original.length; end++) {
                parseAndValidateOrReject(Arrays.copyOf(original, end));
            }
        }
    }

    private static void parseAndValidateOrReject(byte[] source) {
        try {
            Core.validate(Core.parse(source));
        } catch (AicException expected) {
            // Structurally invalid input is allowed to fail through a diagnostic.
        }
    }

    private record Reject(String code, String source) {}

    private static void validationRegressions() {
        Core.validate(Core.parse(bytes("""
                AIC 0.2
                fn aic_main(%n: u64) -> u64 {
                ^entry:
                 %z = const.u64 0
                 %one = const.u64 1
                 br ^head
                ^head:
                 %i = phi.u64 [^entry, %z] [^step, %next]
                 %a = phi.u64 [^entry, %z] [^step, %b]
                 %b = phi.u64 [^entry, %one] [^step, %a]
                 %done = eq.u64 %i, %n
                 br.if %done, ^exit, ^step
                ^step:
                 %next = add.wrap.u64 %i, %one
                 br ^head
                ^exit:
                 ret.u64 %a
                }
                """)));
        var cases = List.of(
                new Reject("E_CFG", ENTRY + """
                         %b = eq.u64 %x, %x
                         br.if %b, ^join, ^join
                        ^join:
                         %v = phi.u64 [^entry, %x]
                         ret.u64 %v
                        }
                        """),
                new Reject("E_UNREACHABLE", ENTRY + """
                         ret.u64 %x
                        ^ghost:
                         ret.u64 %x
                        }
                        """),
                new Reject("E_PHI", ENTRY + """
                         br ^join
                        ^join:
                         %v = phi.u64 [^join, %x]
                         ret.u64 %v
                        }
                        """),
                new Reject("E_TYPE", ENTRY + """
                         %b = eq.u64 %x, %x
                         ret.u64 %b
                        }
                        """),
                new Reject("E_DOMINANCE", ENTRY + """
                         %b = eq.u64 %x, %x
                         br.if %b, ^left, ^right
                        ^left:
                         %v = const.u64 1
                         br ^join
                        ^right:
                         br ^join
                        ^join:
                         ret.u64 %v
                        }
                        """),
                new Reject("E_DUPLICATE_ID", ENTRY + """
                         %v = const.u64 1
                         %v = const.u64 2
                         ret.u64 %v
                        }
                        """),
                new Reject("E_DUPLICATE_ID", ENTRY + """
                         br ^next
                        ^next:
                         br ^entry
                        ^next:
                         ret.u64 %x
                        }
                        """),
                new Reject("E_UNDEFINED_VALUE", ENTRY + """
                         ret.u64 %missing
                        }
                        """),
                new Reject("E_UNDEFINED_BLOCK", ENTRY + """
                         br ^missing
                        }
                        """),
                new Reject("E_PHI", ENTRY + """
                         %one = const.u64 1
                         br ^join
                        ^join:
                         %two = add.wrap.u64 %x, %one
                         %v = phi.u64 [^entry, %x]
                         ret.u64 %two
                        }
                        """),
                new Reject("E_PHI", ENTRY + """
                         br ^join
                        ^join:
                         %v = phi.u64 [^entry, %x] [^entry, %x]
                         ret.u64 %v
                        }
                        """),
                new Reject("E_DOMINANCE", ENTRY + """
                         %b = eq.u64 %x, %x
                         br.if %b, ^left, ^right
                        ^left:
                         %v = const.u64 1
                         br ^join
                        ^right:
                         br ^join
                        ^join:
                         %r = phi.u64 [^left, %v] [^right, %v]
                         ret.u64 %r
                        }
                        """));
        for (var test : cases) {
            expectError(test.code(), () -> Core.validate(Core.parse(bytes(test.source()))));
        }
        var module = Core.parse(bytes(IDENTITY));
        var entry = module.blocks().get(0);
        var badPhi = new Core.Instruction("p", new Core.Phi(List.of()), module.parameterSpan());
        var ret = new Core.Terminator(new Core.Return("p"), entry.terminator().span());
        var invalid = new Core.Module(module.parameter(), module.parameterSpan(),
                List.of(new Core.Block(entry.id(), entry.span(), List.of(badPhi), ret)));
        expectError("E_PHI", () -> Core.validate(invalid));
        expectError("E_PHI", () -> Core.lower(invalid));
    }

    private static void exhaustiveDominance() {
        int[][] choices = {{}, {1}, {2}, {3}, {1, 2}, {1, 3}, {2, 3}};
        int[] counts = new int[5];
        for (int encoding = 0; encoding < 7 * 7 * 7 * 7; encoding++) {
            int[][] graph = new int[4][];
            int remaining = encoding;
            for (int node = 0; node < graph.length; node++) {
                graph[node] = choices[remaining % choices.length];
                remaining /= choices.length;
            }
            if (pathAvoiding(graph, 0, -1, 0) != 0b1111) continue;
            counts[0]++;
            for (int definition = 0; definition < graph.length; definition++) {
                int avoiding = pathAvoiding(graph, 0, definition, 0);
                for (int block = 0; block < graph.length; block++) {
                    boolean dominated = (avoiding & (1 << block)) == 0;
                    requireDominance(dominanceModule(graph, definition, block, -1, -1, false, false),
                            dominated, "ordinary dominance graph " + encoding + ", definition "
                                    + definition + ", use " + block);
                    counts[1]++;
                    if (dominated) counts[2]++;
                }
                for (int predecessor = 0; predecessor < graph.length; predecessor++) {
                    for (int target : graph[predecessor]) {
                        boolean dominated = (avoiding & (1 << predecessor)) == 0;
                        requireDominance(dominanceModule(graph, definition, -1, predecessor, target, false, false),
                                dominated, "Phi dominance graph " + encoding + ", definition " + definition
                                        + ", edge " + predecessor + " -> " + target);
                        counts[3]++;
                        if (dominated) counts[4]++;
                    }
                }
            }
        }
        check(Arrays.equals(counts, new int[]{1092, 17472, 9198, 25776, 13197}),
                "dominance enumeration counts " + Arrays.toString(counts));
        int[][] order = {{1}, {2}, {3}, {}};
        requireDominance(dominanceModule(order, 0, 0, -1, -1, true, false), false, "use before definition");
        requireDominance(dominanceModule(order, 0, 0, -1, -1, false, true), false, "self reference");
    }

    private static int pathAvoiding(int[][] graph, int node, int removed, int visited) {
        int bit = 1 << node;
        if (node == removed || (visited & bit) != 0) return visited;
        visited |= bit;
        for (int successor : graph[node]) visited = pathAvoiding(graph, successor, removed, visited);
        return visited;
    }

    private static void requireDominance(Core.Module module, boolean dominated, String name) {
        try {
            Core.validate(module);
        } catch (AicException error) {
            check(!dominated && error.code().equals("E_DOMINANCE"), name + ": " + error.diagnostic());
            return;
        }
        check(dominated, name + ": accepted use reachable without its definition");
    }

    private static Core.Module dominanceModule(int[][] graph, int definition, int use,
            int predecessor, int target, boolean beforeDefinition, boolean selfReference) {
        var span = new Core.Position(1, 1);
        var blocks = new ArrayList<Core.Block>();
        var observed = new Core.Instruction("observed",
                new Core.Binary(Core.BinaryOp.ADD, selfReference ? "observed" : "defined", "x"), span);
        for (int node = 0; node < graph.length; node++) {
            var instructions = new ArrayList<Core.Instruction>();
            if (node == target) {
                var incomings = new ArrayList<Core.Incoming>();
                for (int from = 0; from < graph.length; from++) {
                    for (int to : graph[from]) {
                        if (to == target) {
                            incomings.add(new Core.Incoming(blockName(from), from == predecessor ? "defined" : "x", span));
                        }
                    }
                }
                instructions.add(new Core.Instruction("observed", new Core.Phi(incomings), span));
            }
            if (node == 0) {
                instructions.add(new Core.Instruction("condition", new Core.Binary(Core.BinaryOp.EQ, "x", "x"), span));
            }
            if (node == use && beforeDefinition) instructions.add(observed);
            if (node == definition) instructions.add(new Core.Instruction("defined", new Core.Constant(0), span));
            if (node == use && !beforeDefinition) instructions.add(observed);
            var outgoing = graph[node];
            Core.Term terminator = switch (outgoing.length) {
                case 0 -> new Core.Return("x");
                case 1 -> new Core.Branch(blockName(outgoing[0]));
                case 2 -> new Core.BranchIf("condition", blockName(outgoing[0]), blockName(outgoing[1]));
                default -> throw new AssertionError("dominance fixture successor count");
            };
            blocks.add(new Core.Block(blockName(node), span, instructions, new Core.Terminator(terminator, span)));
        }
        return new Core.Module("x", span, blocks);
    }

    private static String blockName(int node) { return node == 0 ? "entry" : "b" + node; }

    private static void interpreterAndLowering() {
        var arithmetic = Core.parse(bytes("""
                AIC 0.2
                fn aic_main(%x: u64) -> u64 {
                ^entry:
                 %zero = const.u64 0
                 %one = const.u64 1
                 %decrement = sub.wrap.u64 %zero, %one
                 %increment = add.wrap.u64 %x, %one
                 %is_zero = eq.u64 %x, %zero
                 br.if %is_zero, ^zero, ^other
                ^zero:
                 br ^join
                ^other:
                 br ^join
                ^join:
                 %result = phi.u64 [^zero, %decrement] [^other, %increment]
                 ret.u64 %result
                }
                """));
        equal(-1, Core.evaluate(arithmetic, 0, 10_000), "zero minus one");
        equal(2, Core.evaluate(arithmetic, 1, 10_000), "one plus one");
        equal(0, Core.evaluate(arithmetic, -1, 10_000), "maximum plus one");
        var parallel = Core.parse(bytes("""
                AIC 0.2
                fn aic_main(%n: u64) -> u64 {
                ^entry:
                 %zero = const.u64 0
                 %one = const.u64 1
                 br ^head
                ^head:
                 %i = phi.u64 [^entry, %zero] [^step, %next]
                 %a = phi.u64 [^entry, %zero] [^step, %b]
                 %b = phi.u64 [^entry, %one] [^step, %a]
                 %done = eq.u64 %i, %n
                 br.if %done, ^exit, ^step
                ^step:
                 %next = add.wrap.u64 %i, %one
                 br ^head
                ^exit:
                 ret.u64 %a
                }
                """));
        for (long input : new long[]{0, 1, 2, 7}) {
            equal(input & 1, Core.evaluate(parallel, input, 10_000), "parallel Phi input " + input);
        }
        var forever = Core.parse(bytes(FOREVER));
        Core.validate(forever);
        expectError("E_FUEL_EXHAUSTED", () -> Core.evaluate(forever, 0, 10));
        var assembly = Core.lower(Core.parse(bytes("""
                AIC 0.2
                fn aic_main(%n: u64) -> u64 {
                ^entry:
                 %z = const.u64 0
                 %one = const.u64 1
                 %max = const.u64 18446744073709551615
                 br ^head
                ^head:
                 %i = phi.u64 [^entry, %z] [^step, %next]
                 %a = phi.u64 [^entry, %z] [^step, %b]
                 %b = phi.u64 [^entry, %one] [^step, %a]
                 %done = eq.u64 %i, %n
                 br.if %done, ^exit, ^step
                ^step:
                 %next = add.wrap.u64 %i, %one
                 br ^head
                ^exit:
                 ret.u64 %a
                }
                """)));
        int edge = assembly.indexOf(".Laic_edge_3:\n");
        check(edge >= 0, "assembly has a backedge stub");
        int stage = assembly.indexOf("movq -48(%rbp), %rax", edge);
        int commit = assembly.indexOf("movq -80(%rbp), %rax", edge);
        check(stage > edge && commit > stage, "final Phi load must precede first Phi commit");
        check(assembly.contains("movabsq $-1, %rax"), "lowering preserves the unsigned maximum bits");

        var branch = Core.parse(bytes(ENTRY + """
                 %one = const.u64 1
                 %two = const.u64 2
                 %choose = eq.u64 %x, %one
                 br.if %choose, ^yes, ^no
                ^yes:
                 ret.u64 %one
                ^no:
                 ret.u64 %two
                }
                """));
        Core.lower(branch);
        var reordered = new ArrayList<>(branch.blocks());
        Collections.swap(reordered, 1, 2);
        Core.lower(new Core.Module(branch.parameter(), branch.parameterSpan(), reordered));
    }

    private static AicException expectError(String diagnostic, Runnable work) {
        try {
            work.run();
        } catch (AicException error) {
            check(error.code().equals(diagnostic), "expected " + diagnostic + ", received " + error.diagnostic());
            return error;
        }
        throw new AssertionError("expected " + diagnostic + " without a diagnostic");
    }

    private static List<String> compileArgs(Path input, Path output) {
        return List.of("compile", "--target", TARGET, input.toString(), "-o", output.toString());
    }

    private static Path compile(TestDir dir, String program) throws Exception {
        var input = dir.file("input.aic");
        var object = dir.file("input.o");
        Files.write(input, bytes(program));
        requireSuccess(cli(dir, compileArgs(input, object), false), "native compile");
        return object;
    }

    private static Path link(TestDir dir, Path object) throws Exception {
        var harness = dir.file("harness");
        requireSuccess(run(List.of("g++", "-std=c++20", "-O2", "-mno-red-zone", "-Wall", "-Wextra", "-Werror",
                REPO.resolve("tests/harness.cpp").toString(), REPO.resolve("tests/abi_probe.S").toString(),
                object.toString(), "-o", harness.toString()), dir, null), "native consumer link");
        return harness;
    }

    private static void compare(String source, TestDir dir, Path object, List<Long> inputs,
            long fuel, LongUnaryOperator independent, String name) throws Exception {
        var program = Core.parse(bytes(source));
        var harness = link(dir, object);
        var stdin = new StringBuilder();
        for (long input : inputs) stdin.append(unsigned(input)).append('\n');
        var output = run(List.of("timeout", "--kill-after=1s", "30s", harness.toString()), dir,
                bytes(stdin.toString()));
        requireSuccess(output, name + " native observation");
        var actual = output.text().lines().map(Long::parseUnsignedLong).toList();
        check(actual.size() == inputs.size(), name + ": output length differs");
        for (int i = 0; i < inputs.size(); i++) {
            long input = inputs.get(i);
            long expected = independent.applyAsLong(input);
            equal(expected, actual.get(i), name + " native input " + unsigned(input));
            equal(expected, Core.evaluate(program, input, fuel), name + " interpreter input " + unsigned(input));
        }
    }

    private static void amd64Subset(Path object) throws Exception {
        var dump = run(List.of("objdump", "-d", object.toString()), null, null);
        requireSuccess(dump, "objdump baseline instructions");
        check(dump.text().contains("<aic_main>"), "disassembly has no aic_main");
        var baseline = Set.of("add", "cmp", "cmpq", "jmp", "jne", "leave", "mov", "movabs",
                "movzbq", "push", "ret", "sete", "sub");
        int instructions = 0;
        for (String line : dump.text().lines().toList()) {
            var columns = line.split("\\t", 3);
            if (columns.length < 3 || columns[2].isBlank()) continue;
            String mnemonic = columns[2].strip().split("\\s+", 2)[0];
            check(baseline.contains(mnemonic), "instruction outside reviewed subset: " + line);
            instructions++;
        }
        check(instructions > 0, "objdump found no instructions");
    }

    private static Result cli(TestDir dir, List<String> args, boolean withoutTools) throws Exception {
        var builder = new ProcessBuilder(javaCommand(args)).directory(dir.path.toFile());
        if (withoutTools) builder.environment().put("PATH", dir.path.toString());
        return await(builder.start(), null, false);
    }

    private static List<String> javaCommand(List<String> args) {
        var command = new ArrayList<>(List.of(JAVA.toString(), "-cp", CLASS_PATH, "aic.Main"));
        command.addAll(args);
        return command;
    }

    private static Result run(List<String> command, TestDir dir, byte[] input) throws Exception {
        var process = new ProcessBuilder(command);
        if (dir != null) process.directory(dir.path.toFile());
        process.environment().put("LC_ALL", "C");
        return await(process.start(), input, false);
    }

    private static Result await(Process child, byte[] input, boolean keepOpen) throws Exception {
        var out = CompletableFuture.supplyAsync(() -> read(() -> child.getInputStream()));
        var err = CompletableFuture.supplyAsync(() -> read(() -> child.getErrorStream()));
        try (var stdin = child.getOutputStream()) {
            if (input != null) {
                stdin.write(input);
                stdin.flush();
            }
            if (!keepOpen) stdin.close();
            check(child.waitFor(45, TimeUnit.SECONDS), "regression subprocess exceeded its deadline");
            return new Result(child.exitValue(), out.get(5, TimeUnit.SECONDS), err.get(5, TimeUnit.SECONDS));
        } finally {
            if (child.isAlive()) child.destroyForcibly();
        }
    }

    private static byte[] read(Supplier<java.io.InputStream> stream) {
        try (var input = stream.get()) {
            return input.readAllBytes();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    private record Result(int exit, byte[] stdout, byte[] errors) {
        String text() { return new String(stdout, StandardCharsets.UTF_8); }
        String stderr() { return new String(errors, StandardCharsets.UTF_8); }
    }

    private static final class TestDir implements AutoCloseable {
        final Path path = Files.createTempDirectory("aic-java-regression-");
        TestDir() throws IOException {}
        Path file(String name) { return path.resolve(name); }
        long entries() throws IOException {
            try (var contents = Files.list(path)) { return contents.count(); }
        }
        public void close() throws IOException {
            try (var contents = Files.walk(path)) {
                for (var entry : contents.sorted(Comparator.reverseOrder()).toList()) Files.delete(entry);
            }
        }
    }

    private static void requireSuccess(Result result, String action) {
        check(result.exit() == 0, action + ": " + result.stderr());
    }

    private static void requireCode(Result result, int status, String code) {
        check(result.exit() == status && result.stderr().contains("error[" + code + "]"),
                "expected exit " + status + " with " + code + ", received " + result.exit() + ": " + result.stderr());
    }

    private static void check(boolean condition, String explanation) {
        if (!condition) throw new AssertionError(explanation);
    }

    private static void equal(long expected, long actual, String explanation) {
        check(expected == actual, explanation + ": expected " + unsigned(expected) + ", received " + unsigned(actual));
    }

    private static String fixture(String name) throws IOException {
        return Files.readString(REPO.resolve("examples").resolve(name));
    }

    private static byte[] bytes(String source) { return source.getBytes(StandardCharsets.UTF_8); }
    private static String unsigned(long value) { return Long.toUnsignedString(value); }
    private static long lcg(long value) { return value * LCG_MULTIPLIER + LCG_INCREMENT; }
    private static ArrayList<Long> boundaries() {
        return new ArrayList<>(List.of(0L, 1L, 2L, -1L, -2L, Long.MIN_VALUE, Long.MAX_VALUE));
    }
    private static ArrayList<Long> sequence(int size) {
        var result = new ArrayList<Long>(size);
        for (long value = 0; value < size; value++) result.add(value);
        return result;
    }
    private static void extendLcg(List<Long> inputs, long state, int count) {
        for (int i = 0; i < count; i++) {
            state = lcg(state);
            inputs.add(state);
        }
    }
}
