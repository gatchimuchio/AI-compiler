package aic;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.TimeUnit;

/** Native tool boundary for the adopted Linux x86-64 target. */
final class Native {
    static final String TARGET = "x86_64-linux-gnu";
    static final int MAX_OBJECT_BYTES = 8 * 1024 * 1024;
    static final int MAX_SOURCE_BYTES = 1024 * 1024;
    private static final int AS_STREAM_LIMIT = 64 * 1024;
    private static final long MAX_TOOL_BYTES = 128L * 1024 * 1024;
    private static final long AS_DEADLINE_MS = 30_000;
    private static final Set<PosixFilePermission> PRIVATE = PosixFilePermissions.fromString("rwx------");
    private static final LinkOption NOFOLLOW = LinkOption.NOFOLLOW_LINKS;

    record Limits(long wallMillis, long maxOutputBytes) {}
    record ToolIdentity(Path path, String version, String sha256) {}
    record Build(byte[] assembly, byte[] object, ToolIdentity assembler, List<String> argv,
                 Map<String,String> environment, byte[] stdout, byte[] stderr) {}
    record Link(byte[] binary, String sha256, ToolIdentity linker, List<String> argv,
                Map<String,String> environment, byte[] stdout, byte[] stderr,
                byte[] harness, byte[] abiProbe) {}
    record Execution(byte[] stdout, byte[] stderr, List<Long> decoded, Integer exitCode,
                     String exitKind, boolean terminationObserved, String abiObservation, AicException diagnostic) {}
    private record ProcessObservation(byte[] stdout, byte[] stderr, Integer code,
                                      boolean started, AicException failure) {}
    private record OutputVersion(String kind, String hash) {}
    private record Decode(List<Long> values, AicException diagnostic) {}

    private Native() {}

    static void compile(byte[] input, String target, Path output) {
        var module = Core.parse(input);
        Core.validate(module);
        checkTarget(target);

        Path destination = output.toAbsolutePath().normalize();
        Path parent = destination.getParent();
        if (parent == null || !Files.isDirectory(parent))
            throw new AicException("E_OUTPUT", "output directory does not exist");
        OutputVersion expected = observeOutput(destination);

        Path assembler = resolveTool("as");
        Map<String,String> environment = Map.of("LC_ALL", "C",
                "PATH", System.getenv().getOrDefault("PATH", "/usr/bin:/bin"));
        ProcessObservation query = runProcess(
                List.of(assembler.toString(), "--version"), parent, environment, null,
                TimeUnit.MILLISECONDS.toNanos(AS_DEADLINE_MS), AS_STREAM_LIMIT, 2L * AS_STREAM_LIMIT);
        completedLegacy(query, "GNU assembler version query");
        if (!banner(query.stdout()).startsWith("GNU assembler"))
            throw new AicException("E_TOOL", "selected assembler does not identify itself as GNU assembler");

        byte[] assembly = Core.lower(module).getBytes(StandardCharsets.UTF_8);
        try (Staging staging = Staging.create(parent)) {
            Path source = staging.dir.resolve("input.s");
            Path object = staging.dir.resolve("output.o");
            writeNew(source, assembly);
            List<String> argv = asArguments(assembler, source, object);
            ProcessObservation compiled = runProcess(
                    argv, parent, environment, null, TimeUnit.MILLISECONDS.toNanos(AS_DEADLINE_MS),
                    AS_STREAM_LIMIT, 2L * AS_STREAM_LIMIT);
            completedLegacy(compiled, "GNU assembler");
            verifyObject(readRegular(object, MAX_OBJECT_BYTES, "assembler output"));

            OutputVersion actual;
            try {
                actual = observeOutput(destination);
            } catch (AicException failure) {
                throw new AicException("E_ARTIFACT_CONFLICT",
                        "cannot confirm the expected output before replacement: " + failure.getMessage());
            }
            if (!actual.equals(expected))
                throw new AicException("E_ARTIFACT_CONFLICT", "output changed during compilation; refusing replacement");
            try {
                Files.move(object, destination, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            } catch (IOException failure) {
                throw new AicException("E_OUTPUT", "could not atomically install output object: " + failure.getMessage());
            }
        }
    }

    static Build build(Core.Module module, String target, Path assembler, Path workDir, Limits limits) {
        checkTarget(target);
        Stage stage = new Stage(limits);
        Core.validate(module);
        byte[] assembly = Core.lower(module).getBytes(StandardCharsets.UTF_8);
        stage.charge(assembly.length);
        Map<String,String> environment = Map.of("LC_ALL", "C");
        long assemblerDeadline = TimeUnit.MILLISECONDS.toNanos(AS_DEADLINE_MS);
        ToolIdentity tool = stage.identify(assembler, "GNU assembler", environment, assemblerDeadline);
        if (!tool.version().startsWith("GNU assembler"))
            throw new AicException("E_TOOL", "selected assembler does not identify itself as GNU assembler");

        try (Staging staging = Staging.create(realDirectory(workDir))) {
            Path input = staging.dir.resolve("input.s");
            Path object = staging.dir.resolve("output.o");
            writeNew(input, assembly);
            List<String> argv = asArguments(tool.path(), input, object);
            ProcessObservation observed = stage.run(argv, staging.dir, environment, null,
                    AS_STREAM_LIMIT, assemblerDeadline);
            try {
                completed(observed, "GNU assembler");
                stage.checkTool(tool);
                expectFile(input, assembly.length, sha256(assembly), "assembler input");
                byte[] bytes = readRegular(object, Math.min(stage.bytesLeft(), MAX_OBJECT_BYTES), "assembler output");
                verifyObject(bytes);
                stage.charge(bytes.length);
                stage.timeLeft();
                return new Build(assembly, bytes, tool, argv, environment, observed.stdout(), observed.stderr());
            } catch (AicException failure) {
                throw withInvocation(failure, argv, observed);
            }
        }
    }

    static Link link(byte[] object, String expectedSha256, Path linker, Path workDir, Limits limits) {
        checkHost();
        Stage stage = new Stage(limits);
        expectBytes(object, expectedSha256, "compiler object");
        verifyObject(object);

        byte[] harness = resource("/aic/harness.cpp");
        byte[] abiProbe = resource("/aic/abi_probe.S");
        stage.charge(harness.length); stage.charge(abiProbe.length); stage.charge(object.length);

        try (Staging staging = Staging.create(realDirectory(workDir))) {
            Path source = staging.dir.resolve("consumer.cpp");
            Path probe = staging.dir.resolve("abi-probe.S");
            Path input = staging.dir.resolve("program.o");
            Path executable = staging.dir.resolve("consumer");
            writeNew(source, harness);
            writeNew(probe, abiProbe);
            writeNew(input, object);
            String sourceHash = sha256(harness);
            String probeHash = sha256(abiProbe);
            Map<String,String> environment = Map.of("LC_ALL", "C", "PATH", "/usr/bin:/bin",
                    "TMPDIR", staging.dir.toString());
            ToolIdentity tool = stage.identify(linker, "C++20 linker driver", environment, Long.MAX_VALUE);
            expectFile(source, harness.length, sourceHash, "consumer source");
            expectFile(probe, abiProbe.length, probeHash, "ABI probe source");
            expectFile(input, object.length, expectedSha256, "link input object");
            List<String> argv = List.of(tool.path().toString(), "-std=c++20", "-O2", "-mno-red-zone",
                    "-Wall", "-Wextra", "-Werror", source.toString(), probe.toString(), input.toString(),
                    "-o", executable.toString());
            ProcessObservation observed = stage.run(argv, staging.dir, environment, null,
                    Long.MAX_VALUE, Long.MAX_VALUE);
            try {
                completed(observed, "C++20 linker driver");
                stage.checkTool(tool);
                expectFile(source, harness.length, sourceHash, "consumer source");
                expectFile(probe, abiProbe.length, probeHash, "ABI probe source");
                expectFile(input, object.length, expectedSha256, "link input object");

                byte[] binary = readRegular(executable, stage.bytesLeft(), "linked consumer");
                if (binary.length == 0) throw new AicException("E_OUTPUT", "linked consumer is empty");
                stage.charge(binary.length);
                stage.timeLeft();
                return new Link(binary, sha256(binary), tool, argv, environment, observed.stdout(),
                        observed.stderr(), harness, abiProbe);
            } catch (AicException failure) {
                throw withInvocation(failure, argv, observed);
            }
        }
    }

    /**
     * Executes only an image bound by the caller to the trusted output of the
     * C++20 link stage. Identity is rechecked after staging and before execution.
     */
    static Execution execute(byte[] binary, String expectedSha256, List<Long> inputs,
                             Path workDir, Limits limits) {
        checkHost();
        Stage stage = new Stage(limits);
        expectBytes(binary, expectedSha256, "linked consumer");
        if (inputs.isEmpty()) throw new AicException("E_CONSUMER_INPUT", "native execution requires a nonempty input bank");
        var stdin = new ByteArrayOutputStream();
        for (Long value : inputs) {
            if (value == null) throw new AicException("E_CONSUMER_INPUT", "null input is not a u64");
            byte[] line = (Long.toUnsignedString(value) + "\n").getBytes(StandardCharsets.US_ASCII);
            stage.charge(line.length);
            stdin.writeBytes(line);
        }

        try (Staging staging = Staging.create(realDirectory(workDir))) {
            Path executable = staging.dir.resolve("consumer");
            Path input = staging.dir.resolve("stdin.txt");
            writeNew(executable, binary);
            writeNew(input, stdin.toByteArray());
            try {
                Files.setPosixFilePermissions(executable, PRIVATE);
            } catch (IOException | UnsupportedOperationException failure) {
                throw new AicException("E_OUTPUT", "cannot set owner-only consumer executable permissions");
            }
            expectFile(executable, binary.length, expectedSha256, "staged consumer");

            ProcessObservation observed = stage.run(List.of(executable.toString()), staging.dir,
                    Map.of("LC_ALL", "C"), input, Long.MAX_VALUE, Long.MAX_VALUE);
            Decode decoded = decodePrefix(observed.stdout(), inputs.size());
            Integer code = observed.code();
            AicException diagnostic = observed.failure();
            String exit;
            if (!observed.started()) {
                exit = "NOT_STARTED";
            } else if (diagnostic != null) {
                exit = switch (diagnostic.code) {
                    case "E_TIMEOUT" -> "TIMEOUT";
                    case "E_LIMIT" -> "OUTPUT_LIMIT";
                    default -> "PROCESS_ERROR";
                };
            } else if (code == null || code >= 128) {
                // Java Process normalizes Unix signal termination to a number
                // indistinguishable from a matching exit status. Keep it unknown.
                exit = "UNKNOWN";
                diagnostic = new AicException("E_CONSUMER_EXIT", "native consumer termination kind is unknown");
            } else if (code != 0) {
                exit = "NON_ZERO";
                diagnostic = new AicException("E_CONSUMER_EXIT", "native consumer exited with code " + code);
            } else {
                exit = "SUCCESS";
                diagnostic = decoded.diagnostic();
            }
            String abi = "NOT_ESTABLISHED";
            if (exit.equals("SUCCESS") && decoded.diagnostic() == null) abi = "PASSED";
            if (exit.equals("NON_ZERO") && code == 2) abi = "REGISTER_OR_STACK_FAILURE";
            if (exit.equals("NON_ZERO") && code == 3) abi = "CONTROL_STATE_FAILURE";
            return new Execution(observed.stdout(), observed.stderr(), decoded.values(),
                    exit.equals("SUCCESS") || exit.equals("NON_ZERO") ? code : null, exit,
                    observed.started() && code != null, abi, diagnostic);
        }
    }

    private static Decode decodePrefix(byte[] raw, int count) {
        var values = new ArrayList<Long>();
        int start = 0;
        while (start < raw.length) {
            if (values.size() == count) return new Decode(List.copyOf(values), protocol("consumer returned extra output"));
            int end = start;
            while (end < raw.length && raw[end] >= '0' && raw[end] <= '9' && end - start < 21) end++;
            int digits = end - start;
            if (digits == 0 || digits > 20 || end >= raw.length || raw[end] != '\n'
                    || (digits > 1 && raw[start] == '0'))
                return new Decode(List.copyOf(values), protocol("consumer output is not canonical u64 followed by LF"));
            try {
                values.add(Long.parseUnsignedLong(new String(raw, start, digits, StandardCharsets.US_ASCII)));
            } catch (NumberFormatException failure) {
                return new Decode(List.copyOf(values), protocol("consumer output is outside the u64 range"));
            }
            start = end + 1;
        }
        return new Decode(List.copyOf(values), values.size() == count ? null
                : protocol("expected " + count + " values; received " + values.size()));
    }

    private static AicException protocol(String detail) {
        return new AicException("E_CONSUMER_PROTOCOL", detail);
    }

    static void verifyObject(byte[] object) {
        NativeElf.verify(object);
    }

    static Path resolveTool(String name) {
        String path = System.getenv("PATH");
        if (path == null) path = "/usr/bin:/bin";
        for (String directory : path.split(":", -1)) {
            Path file = Path.of(directory).resolve(name);
            if (Files.isRegularFile(file) && Files.isExecutable(file)) return toolPath(file.toAbsolutePath());
        }
        throw new AicException("E_TOOL", "could not find executable " + name + " on PATH");
    }

    static String sha256(byte[] bytes) {
        return HexFormat.of().formatHex(digest().digest(bytes));
    }

    private static MessageDigest digest() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException impossible) {
            throw new IllegalStateException(impossible);
        }
    }

    private static void checkTarget(String target) {
        if (!TARGET.equals(target))
            throw new AicException("E_TARGET", "supported target is " + TARGET);
    }

    private static void checkHost() {
        String os = System.getProperty("os.name"), arch = System.getProperty("os.arch");
        if (!"Linux".equals(os) || (!"amd64".equals(arch) && !"x86_64".equals(arch)))
            throw new AicException("E_HOST", "native consumer requires Linux x86-64");
    }

    private static List<String> asArguments(Path assembler, Path source, Path object) {
        return List.of(assembler.toString(), "--64", "-march=generic64", "-o",
                object.toString(), source.toString());
    }

    private static byte[] resource(String name) {
        try (InputStream stream = Native.class.getResourceAsStream(name)) {
            if (stream == null) throw new AicException("E_OUTPUT", "required consumer resource is missing: " + name);
            byte[] bytes = stream.readNBytes(MAX_SOURCE_BYTES + 1);
            if (bytes.length == 0 || bytes.length > MAX_SOURCE_BYTES)
                throw new AicException("E_LIMIT", "consumer resource has an unsupported size: " + name);
            return bytes;
        } catch (IOException failure) {
            throw new AicException("E_OUTPUT", "could not read consumer resource: " + name);
        }
    }

    private static Path realDirectory(Path path) {
        try {
            Path actual = path.toRealPath();
            if (!Files.isDirectory(actual)) throw new AicException("E_OUTPUT", "expected an existing directory");
            return actual;
        } catch (IOException failure) {
            throw new AicException("E_OUTPUT", "cannot resolve native work directory: " + failure.getMessage());
        }
    }

    private static Path toolPath(Path path) {
        if (!path.isAbsolute()) throw new AicException("E_TOOL_PATH", "expected an allowed absolute tool path");
        try {
            Path real = path.toRealPath();
            if (!Files.isRegularFile(real, NOFOLLOW) || !Files.isExecutable(real))
                throw new AicException("E_TOOL_PATH", "tool must be a regular executable");
            return real;
        } catch (IOException failure) {
            throw new AicException("E_TOOL_PATH", "cannot resolve tool executable: " + failure.getMessage());
        }
    }

    private static void expectBytes(byte[] bytes, String expected, String name) {
        if (!sha256(bytes).equals(expected))
            throw new AicException("E_ARTIFACT_HASH", name + " does not match its bound digest");
    }

    private static void expectFile(Path file, int size, String hash, String name) {
        byte[] bytes = readRegular(file, size, name);
        if (bytes.length != size) throw new AicException("E_ARTIFACT_HASH", name + " size changed");
        expectBytes(bytes, hash, name);
    }

    private static boolean sameFileObservation(BasicFileAttributes first, BasicFileAttributes second) {
        return java.util.Objects.equals(first.fileKey(), second.fileKey())
                && first.size() == second.size()
                && first.isRegularFile() == second.isRegularFile()
                && first.isSymbolicLink() == second.isSymbolicLink()
                && first.lastModifiedTime().equals(second.lastModifiedTime())
                && first.creationTime().equals(second.creationTime());
    }

    private static OutputVersion observeOutput(Path path) {
        try {
            var before = Files.readAttributes(path, BasicFileAttributes.class, NOFOLLOW);
            OutputVersion version;
            if (before.isRegularFile()) {
                if (before.size() > MAX_OBJECT_BYTES)
                    throw new AicException("E_OUTPUT", "existing output exceeds the object byte limit");
                version = new OutputVersion("regular", sha256(readRegular(path, MAX_OBJECT_BYTES, "existing output")));
            } else if (before.isSymbolicLink()) {
                version = new OutputVersion("symlink",
                        sha256(Files.readSymbolicLink(path).toString().getBytes(StandardCharsets.UTF_8)));
            } else {
                throw new AicException("E_OUTPUT", "existing output is not a regular file or symlink");
            }
            var after = Files.readAttributes(path, BasicFileAttributes.class, NOFOLLOW);
            if (!sameFileObservation(before, after))
                throw new AicException("E_ARTIFACT_CONFLICT", "output changed while reading its expected version");
            return version;
        } catch (NoSuchFileException noFile) {
            return new OutputVersion("absent", "");
        } catch (IOException failure) {
            throw new AicException("E_OUTPUT", "could not observe existing output: " + failure.getMessage());
        }
    }

    private static byte[] readRegular(Path file, long limit, String name) {
        int max = (int) Math.min(limit, Integer.MAX_VALUE - 8L);
        try {
            BasicFileAttributes before = Files.readAttributes(file, BasicFileAttributes.class, NOFOLLOW);
            if (!before.isRegularFile()) throw new AicException("E_OUTPUT", name + " is not a regular file");
            if (before.size() > max) throw new AicException("E_LIMIT", name + " exceeds its byte limit");
            byte[] bytes;
            try (InputStream input = Files.newInputStream(file, NOFOLLOW)) {
                bytes = input.readNBytes(max + 1);
            }
            if (bytes.length > max) throw new AicException("E_LIMIT", name + " exceeds its byte limit");
            var after = Files.readAttributes(file, BasicFileAttributes.class, NOFOLLOW);
            if (before.size() != bytes.length || !sameFileObservation(before, after))
                throw new AicException("E_ARTIFACT_HASH", name + " changed while reading its bytes");
            return bytes;
        } catch (IOException failure) {
            throw new AicException("E_OUTPUT", "could not read " + name + ": " + failure.getMessage());
        }
    }

    private static void writeNew(Path path, byte[] bytes) {
        try {
            Files.write(path, bytes, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
        } catch (IOException failure) {
            throw new AicException("E_OUTPUT", "could not write native staging file: " + failure.getMessage());
        }
    }

    private static final class Staging implements AutoCloseable {
        final Path dir;

        private Staging(Path dir) { this.dir = dir; }

        static Staging create(Path parent) {
            Path dir = null;
            try {
                dir = Files.createTempDirectory(parent, ".aic-", PosixFilePermissions.asFileAttribute(PRIVATE));
                if (!Files.getPosixFilePermissions(dir, NOFOLLOW).equals(PRIVATE))
                    throw new IOException("filesystem did not create a private 0700 staging directory");
                return new Staging(dir);
            } catch (IOException | UnsupportedOperationException failure) {
                if (dir != null) {
                    try {
                        Files.deleteIfExists(dir);
                    } catch (IOException cleanup) {
                        throw new AicException("E_OUTPUT", "cannot clean native staging: " + cleanup.getMessage());
                    }
                }
                throw new AicException("E_OUTPUT", "cannot create private native staging: " + failure.getMessage());
            }
        }

        @Override public void close() {
            try {
                // Operate only within the newly reserved directory; the default
                // walk does not follow symlinks produced by child tools.
                Files.walkFileTree(dir, new SimpleFileVisitor<Path>() {
                    @Override public FileVisitResult visitFile(Path file, BasicFileAttributes attrs)
                            throws IOException {
                        Files.delete(file);
                        return FileVisitResult.CONTINUE;
                    }

                    @Override public FileVisitResult postVisitDirectory(Path directory, IOException failure)
                            throws IOException {
                        if (failure != null) throw failure;
                        Files.delete(directory);
                        return FileVisitResult.CONTINUE;
                    }
                });
            } catch (IOException failure) {
                throw new AicException("E_OUTPUT", "cannot clean native staging " + dir + ": " + failure.getMessage());
            }
        }
    }

    private static String banner(byte[] output) {
        return new String(output, StandardCharsets.UTF_8).lines().findFirst().orElse("");
    }

    private static void completedLegacy(ProcessObservation result, String operation) {
        if (result.failure() != null && result.failure().code.equals("E_TIMEOUT")) {
            throw new AicException("E_TOOL", result.failure().getMessage());
        }
        completed(result, operation);
    }

    private static AicException withInvocation(AicException failure, List<String> argv, ProcessObservation result) {
        return failure.withNativeInvocation(argv, result.started(), result.code(), result.stdout(), result.stderr());
    }

    private static void completed(ProcessObservation result, String operation) {
        if (result.failure() != null) throw result.failure();
        if (result.code() == null) throw new AicException("E_TOOL", operation + " child status unavailable");
        if (result.code() != 0) {
            String stderr = new String(result.stderr(), StandardCharsets.UTF_8).trim();
            String detail = stderr.isEmpty() ? "" : ": " + stderr;
            throw new AicException("E_TOOL", operation + " exited with " + result.code() + detail);
        }
    }

    private static final class Stage {
        final long wall;
        final long maxBytes;
        final long started = System.nanoTime();
        long consumed;

        Stage(Limits limits) {
            if (limits.wallMillis() <= 0 || limits.maxOutputBytes() <= 0)
                throw new AicException("E_LIMIT", "native stage limits must be positive");
            wall = TimeUnit.MILLISECONDS.toNanos(limits.wallMillis());
            maxBytes = limits.maxOutputBytes();
        }

        long bytesLeft() { return maxBytes - consumed; }

        void charge(long bytes) {
            if (bytes > bytesLeft())
                throw new AicException("E_LIMIT", "native stage output byte limit exceeded");
            consumed += bytes;
        }

        long timeLeft() {
            long left = wall - (System.nanoTime() - started);
            if (left <= 0) throw new AicException("E_TIMEOUT", "native stage deadline reached");
            return left;
        }

        ProcessObservation run(List<String> argv, Path cwd, Map<String,String> env, Path stdin,
                               long streamLimit, long childDeadline) {
            long remaining = timeLeft();
            ProcessObservation observed = runProcess(argv, cwd, env, stdin,
                    Math.min(remaining, childDeadline), streamLimit, bytesLeft());
            charge(observed.stdout().length);
            charge(observed.stderr().length);
            if (childDeadline < remaining && observed.failure() != null && observed.failure().code.equals("E_TIMEOUT")) {
                return new ProcessObservation(observed.stdout(), observed.stderr(), observed.code(), observed.started(),
                        new AicException("E_TOOL", "GNU assembler exceeded its direct child deadline"));
            }
            return observed;
        }

        ToolIdentity identify(Path declared, String description, Map<String,String> env, long childDeadline) {
            List<String> argv = List.of(declared.toString(), "--version");
            final String before;
            try {
                Path actual = toolPath(declared);
                if (!actual.equals(declared)) {
                    throw new AicException("E_TOOL_CHANGED", description + " path changed after it was authorized");
                }
                before = toolHash(actual);
            } catch (AicException error) {
                var failure = error.code.equals("E_TOOL_PATH") ? new AicException("E_TOOL", error.getMessage()) : error;
                throw failure.withNativeInvocation(argv, false, null, new byte[0], new byte[0]);
            }
            ProcessObservation version = run(argv, declared.getParent(), env, null, AS_STREAM_LIMIT, childDeadline);
            try {
                completed(version, description + " version query");
                String versionLine = banner(version.stdout());
                if (versionLine.isBlank())
                    throw new AicException("E_TOOL", description + " has no identifiable version banner");
                ToolIdentity identity = new ToolIdentity(declared, versionLine, before);
                checkTool(identity);
                return identity;
            } catch (AicException failure) {
                throw withInvocation(failure, argv, version);
            }
        }

        void checkTool(ToolIdentity identity) {
            if (!identity.sha256().equals(toolHash(identity.path())))
                throw new AicException("E_TOOL_CHANGED", "tool identity changed during the stage");
        }

        private String toolHash(Path path) {
            try {
                BasicFileAttributes before = Files.readAttributes(path, BasicFileAttributes.class, NOFOLLOW);
                if (!before.isRegularFile()) throw new AicException("E_TOOL_PATH", "tool is not a regular file");
                if (before.size() <= 0 || before.size() > MAX_TOOL_BYTES)
                    throw new AicException("E_LIMIT", "tool identity exceeds the supported range");
                MessageDigest hash = digest();
                long count = 0;
                byte[] block = new byte[16 * 1024];
                try (InputStream input = Files.newInputStream(path, NOFOLLOW)) {
                    while (true) {
                        timeLeft();
                        int got = input.read(block);
                        if (got < 0) break;
                        count += got;
                        if (count > MAX_TOOL_BYTES)
                            throw new AicException("E_LIMIT", "tool identity exceeds the supported range");
                        hash.update(block, 0, got);
                    }
                }
                var after = Files.readAttributes(path, BasicFileAttributes.class, NOFOLLOW);
                if (before.size() != count || !sameFileObservation(before, after))
                    throw new AicException("E_TOOL_CHANGED", "tool changed while reading its identity");
                return HexFormat.of().formatHex(hash.digest());
            } catch (IOException failure) {
                throw new AicException("E_TOOL_PATH", "could not read tool identity: " + failure.getMessage());
            }
        }
    }

    private static final class Capture {
        private final long perStream;
        private final long combined;
        private final ByteArrayOutputStream stdout = new ByteArrayOutputStream();
        private final ByteArrayOutputStream stderr = new ByteArrayOutputStream();
        private final java.util.concurrent.CountDownLatch drained = new java.util.concurrent.CountDownLatch(2);
        private AicException failure;

        Capture(long perStream, long combined) {
            // Captures are Java byte arrays; they cannot represent more bytes.
            this.perStream = Math.min(perStream, Integer.MAX_VALUE - 8L);
            this.combined = combined;
        }

        synchronized boolean append(ByteArrayOutputStream target, byte[] block, int count) {
            if (failure != null) return false;
            long available = Math.min(perStream - target.size(), combined - stdout.size() - stderr.size());
            int retained = (int) Math.min(available, count);
            target.write(block, 0, retained);
            if (retained != count) {
                failure = new AicException("E_LIMIT", "native process capture exceeds the declared byte limit");
                return false;
            }
            return true;
        }

        synchronized void fail(AicException error) {
            if (failure == null) failure = error;
        }

        synchronized AicException failure() { return failure; }

        void capture(InputStream input, boolean error) {
            ByteArrayOutputStream target = error ? stderr : stdout;
            var worker = new Thread(() -> {
                try (input) {
                    byte[] block = new byte[4096];
                    while (true) {
                        int got = input.read(block);
                        if (got < 0 || !append(target, block, got)) break;
                    }
                } catch (IOException problem) {
                    fail(new AicException("E_TOOL", "cannot read native child output stream"));
                } finally {
                    drained.countDown();
                }
            }, error ? "aic-native-stderr" : "aic-native-stdout");
            worker.setDaemon(true);
            worker.start();
        }

        boolean finished() { return drained.getCount() == 0; }

        void waitFor(long nanos) throws InterruptedException {
            drained.await(nanos, TimeUnit.NANOSECONDS);
        }

        synchronized ProcessObservation snapshot(Integer code) {
            return new ProcessObservation(stdout.toByteArray(), stderr.toByteArray(), code, true, failure);
        }
    }

    private static ProcessObservation runProcess(List<String> argv, Path cwd, Map<String,String> environment,
                                                 Path stdin, long deadlineNanos,
                                                 long streamLimit, long combinedLimit) {
        long start = System.nanoTime();
        var command = new ProcessBuilder(argv).directory(cwd.toFile());
        command.environment().clear();
        command.environment().putAll(environment);
        command.redirectInput((stdin == null ? Path.of("/dev/null") : stdin).toFile());
        Process child;
        try {
            child = command.start();
        } catch (IOException failure) {
            return new ProcessObservation(new byte[0], new byte[0], null, false,
                    new AicException("E_TOOL", "could not start native tool: " + failure.getMessage()));
        }
        var capture = new Capture(streamLimit, combinedLimit);
        capture.capture(child.getInputStream(), false);
        capture.capture(child.getErrorStream(), true);
        try {
            while ((child.isAlive() || !capture.finished()) && capture.failure() == null) {
                long left = deadlineNanos - (System.nanoTime() - start);
                if (left <= 0) {
                    capture.fail(new AicException("E_TIMEOUT", "native child deadline reached"));
                    break;
                }
                long slice = Math.min(left, TimeUnit.MILLISECONDS.toNanos(10));
                if (child.isAlive()) child.waitFor(slice, TimeUnit.NANOSECONDS);
                else capture.waitFor(slice);
            }
            if (child.isAlive()) {
                // The profile only controls the direct child. Never claim the
                // grandchildren of a compiler driver were stopped or reaped.
                child.destroyForcibly();
                child.waitFor(200, TimeUnit.MILLISECONDS);
            }
        } catch (InterruptedException failure) {
            capture.fail(new AicException("E_TOOL", "native tool observation was interrupted"));
            if (child.isAlive()) child.destroyForcibly();
            Thread.currentThread().interrupt();
        }
        return capture.snapshot(child.isAlive() ? null : child.exitValue());
    }
}
