package aic;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.SeekableByteChannel;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclEntryFlag;
import java.nio.file.attribute.AclEntryPermission;
import java.nio.file.attribute.AclEntryType;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.function.BooleanSupplier;

/** Private, immutable run artifacts and the process-atomic result marker. */
final class Archive {
    static final String RESULT = "result.json";
    static final String MANIFEST = "manifest.json";
    static final String ORIGIN = "run-origin.json";
    private static final String STAGING = ".manifest.install";
    private static final String OBSERVATION = "commit-observation.json";
    private static final String STAGED_OBSERVATION = ".commit-observation.install";
    private static final String OBSERVATION_SCHEMA = "AIC.CommitObservation/1";
    private static final int OBSERVATION_BYTES = 4_096;
    private static final String MANIFEST_SCHEMA = "AIC.ResultManifest/1";
    private static final String JSON = "application/json";
    private static final Set<PosixFilePermission> OWNER_DIR = PosixFilePermissions.fromString("rwx------");
    private static final Set<PosixFilePermission> OWNER_FILE = PosixFilePermissions.fromString("rw-------");
    private static final Set<String> RESULT_FIELDS = Set.of(
            "schema", "task_id", "request_revision", "run_id", "request_ref", "attempts",
            "selected_attempt_id", "stage_results", "selected_symbol_ref", "build_ref", "consumer_ref",
            "symbol_semantics", "request_semantics", "unresolved_clauses", "artifacts",
            "limits_applied", "overall_status", "resume_condition");
    private static final Set<String> OVERALL = Set.of(
            "VERIFIED_WITHIN_SCOPE", "COMPILED_UNVERIFIED", "REJECTED", "FAILED",
            "INCONCLUSIVE", "INTERRUPTED_UNKNOWN", "BLOCKED");
    private static final long MAX_ARRAY_BYTES = Integer.MAX_VALUE - 8L;
    private static final LinkOption NOFOLLOW = LinkOption.NOFOLLOW_LINKS;

    record Finding(Map<String, Object> current, Map<String, Object> hashFinding) {}

    private final Path allowedRoot;
    private final Path directory;
    private final Object directoryKey;
    private final boolean posix;
    private final String runId = "run-" + UUID.randomUUID();
    private final long maxBytes;
    private long stored;
    private long lastEvent = -1;
    private final List<Map<String, Object>> entries = new ArrayList<>();

    private Archive(Path allowedRoot, Path directory, Object directoryKey, boolean posix, long maxBytes) {
        this.allowedRoot = allowedRoot;
        this.directory = directory;
        this.directoryKey = directoryKey;
        this.posix = posix;
        this.maxBytes = maxBytes;
    }

    static Archive create(Path allowedRoot, Path resultDir, long maxTotalBytes) {
        if (maxTotalBytes <= 0) {
            throw error("E_RESOURCE_LIMIT", "positive total artifact budget is required");
        }
        var root = absolute(allowedRoot);
        var directory = absolute(resultDir);
        if (directory.equals(root) || !directory.startsWith(root)) {
            throw error("E_ACTION_NOT_ALLOWED", "run directory must be below its authorized output root");
        }
        relative(root.relativize(directory).toString().replace(java.io.File.separatorChar, '/'));
        var parent = directory.getParent();
        directoryAttributes(parent);
        boolean posix = Files.getFileAttributeView(parent, PosixFileAttributeView.class, NOFOLLOW) != null;
        boolean created = false;
        try {
            var attributes = posix ? PosixFilePermissions.asFileAttribute(OWNER_DIR) : ownerOnlyAcl(parent);
            Files.createDirectory(directory, attributes);
            created = true;
            var metadata = directoryAttributes(directory);
            if (metadata.fileKey() == null || !privateDirectory(directory, posix)) {
                throw error("E_ENFORCEMENT_UNAVAILABLE", "filesystem did not establish a private run directory");
            }
            return new Archive(root, directory, metadata.fileKey(), posix, maxTotalBytes);
        } catch (FileAlreadyExistsException e) {
            throw error("E_ARTIFACT_CONFLICT", "run directory already exists");
        } catch (IOException | UnsupportedOperationException e) {
            if (created) cleanup(directory);
            throw error("E_RESULT_COMMIT", "could not create a private run directory");
        } catch (AicException e) {
            if (created) cleanup(directory);
            throw e;
        }
    }

    Path dir() { return directory; }
    String runId() { return runId; }
    List<Map<String, Object>> artifacts() { return List.copyOf(entries); }

    Map<String, Object> origin(String command) {
        ensureOpen();
        return originOf(directory, allowedRoot, runId, command.toLowerCase(Locale.ROOT));
    }

    static Map<String, Object> originOf(Path directory, Path allowedRoot, String runId, String command) {
        var root = absolute(allowedRoot);
        var dir = absolute(directory);
        if (dir.equals(root) || !dir.startsWith(root)) {
            throw error("E_ACTION_NOT_ALLOWED", "run is outside its original authorized root");
        }
        directoryAttributes(dir);
        try {
            var attrs = Files.readAttributes(dir, "unix:dev,ino,uid,mode", NOFOLLOW);
            var uid = Files.getAttribute(Path.of("/proc/self"), "unix:uid");
            if (!uid.equals(attrs.get("uid")) || (((Number) attrs.get("mode")).intValue() & 0077) != 0) {
                throw error("E_ACTION_NOT_ALLOWED", "run directory is not private to the current execution owner");
            }
            return Json.obj("schema", "AIC.RunOrigin/1", "run_id", runId, "command", command,
                    "directory", dir.toString(), "allowed_root", root.toString(),
                    "owner_uid", unixDecimal(attrs, "uid"), "device", unixDecimal(attrs, "dev"),
                    "inode", unixDecimal(attrs, "ino"));
        } catch (IOException | UnsupportedOperationException | IllegalArgumentException e) {
            throw error("E_ENFORCEMENT_UNAVAILABLE", "could not establish the run directory's ownership and identity");
        }
    }

    private static String unixDecimal(Map<String, Object> attributes, String name) {
        Object value = attributes.get(name);
        if (!(value instanceof Number number)) {
            throw error("E_ENFORCEMENT_UNAVAILABLE", "filesystem did not supply the run directory's identity");
        }
        return Long.toUnsignedString(number.longValue());
    }

    Map<String, Object> put(String name, String mediaType, byte[] bytes) {
        if (name == null || !name.matches("[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
                || Set.of(RESULT, MANIFEST, OBSERVATION).contains(name.toLowerCase(Locale.ROOT))
                || name.toLowerCase(Locale.ROOT).startsWith("event-")
                || mediaType == null || mediaType.isBlank()) {
            throw error("E_ACTION_NOT_ALLOWED", "invalid artifact slot or media type");
        }
        return putSlot(name, mediaType, bytes);
    }

    Map<String, Object> appendEvent(long sequence, byte[] bytes) {
        if (sequence < 0 || sequence <= lastEvent) {
            throw error("E_ARTIFACT_CONFLICT", "event sequence must be strictly increasing");
        }
        var ref = putSlot(String.format(Locale.ROOT, "event-%020d.json", sequence), JSON, bytes);
        lastEvent = sequence;
        return ref;
    }

    Map<String, Object> commit(byte[] bytes, long stageBytes, Runnable beforePublish, BooleanSupplier deadlineReached) {
        ensureOpen();
        withinBudget(stored, bytes.length, maxBytes);
        withinBudget(0, bytes.length, Wire.RECORD_BYTES);
        var resultRecord = validateResult(bytes, runId, entries, false);
        validateResultReferences(resultRecord, entries);
        for (var entry : entries) readRef(directory, entry, maxBytes);
        validateGenerationParents(directory, resultRecord, entries, maxBytes, false);
        var result = slotRef(RESULT, JSON, bytes);
        byte[] manifest = Json.bytes(Json.obj(
                "schema", MANIFEST_SCHEMA, "run_id", runId, "result", result, "artifacts", entries));
        long publishedBytes = (long) bytes.length + manifest.length;
        withinBudget(stored, publishedBytes, maxBytes);
        withinBudget(0, publishedBytes, stageBytes);
        withinBudget(0, manifest.length, Wire.RECORD_BYTES);

        writeVerified(RESULT, bytes, result);
        writeVerified(STAGING, manifest, slotRef(STAGING, JSON, manifest));
        ensureOpen();
        var staging = directory.resolve(STAGING);
        var published = directory.resolve(MANIFEST);
        try {
            // Link installs the marker in a single operation without replacing
            // an existing result. A separate copy would lose that guarantee.
            beforePublish.run();
            Files.createLink(published, staging);
        } catch (FileAlreadyExistsException e) {
            throw error("E_ARTIFACT_CONFLICT", "committed manifest already exists");
        } catch (IOException | UnsupportedOperationException e) {
            throw error("E_RESULT_COMMIT", "could not atomically install the committed manifest");
        }
        var observedAt = Instant.now();
        boolean exceeded = deadlineReached.getAsBoolean();
        readRef(directory, result, maxBytes);
        var observedManifest = readRef(directory, slotRef(MANIFEST, JSON, manifest), maxBytes);
        cleanup(staging);
        recordObservation(observedManifest, observedAt, exceeded, publishedBytes, stageBytes);
        var absolute = new LinkedHashMap<>(result);
        absolute.put("location", directory.resolve(RESULT).toString());
        return Collections.unmodifiableMap(absolute);
    }

    private void recordObservation(byte[] manifest, Instant observedAt, boolean exceeded,
            long publishedBytes, long stageBytes) {
        try {
            byte[] observation = Json.bytes(Json.obj("schema", OBSERVATION_SCHEMA, "run_id", runId,
                    "manifest_sha256", sha256(manifest), "commit_observed_at", observedAt.toString(),
                    "deadline_exceeded", exceeded));
            withinBudget(stored + publishedBytes, observation.length, maxBytes);
            withinBudget(publishedBytes, observation.length, stageBytes);
            ensureOwnedDirectory();
            writeVerified(STAGED_OBSERVATION, observation, slotRef(STAGED_OBSERVATION, JSON, observation));
            try {
                ensureOwnedDirectory();
                Files.createLink(directory.resolve(OBSERVATION), directory.resolve(STAGED_OBSERVATION));
            } finally {
                cleanup(directory.resolve(STAGED_OBSERVATION));
            }
        } catch (AicException | IOException | UnsupportedOperationException e) {
            System.err.println("warning: result committed, but its separate observation could not be recorded");
        }
    }

    static Map<String, Object> commitObservation(Path result) {
        var unavailable = unknown("no matching commit observation");
        try {
            var dir = absolute(result).getParent();
            byte[] manifest = readFile(dir.resolve(MANIFEST), Wire.RECORD_BYTES);
            var marker = Json.object(Json.parse(manifest));
            var observation = Json.object(Json.parse(readFile(dir.resolve(OBSERVATION), OBSERVATION_BYTES)));
            if (MANIFEST_SCHEMA.equals(marker.get("schema"))
                    && OBSERVATION_SCHEMA.equals(observation.get("schema"))
                    && marker.get("run_id") instanceof String id && id.equals(observation.get("run_id"))
                    && sha256(manifest).equals(observation.get("manifest_sha256"))
                    && observation.get("commit_observed_at") instanceof String at
                    && observation.get("deadline_exceeded") instanceof Boolean exceeded) {
                OffsetDateTime.parse(at);
                return Json.obj("commit_observed_at", known(at), "deadline_exceeded", known(exceeded));
            }
        } catch (AicException | DateTimeParseException e) {
            // The publication remains valid when its separate observation is unavailable.
        }
        return Json.obj("commit_observed_at", unavailable, "deadline_exceeded", unavailable);
    }

    private Map<String, Object> putSlot(String name, String mediaType, byte[] bytes) {
        ensureOpen();
        withinBudget(stored, bytes.length, maxBytes);
        var ref = slotRef(name, mediaType, bytes);
        writeVerified(name, bytes, ref);
        entries.add(ref);
        stored += bytes.length;
        return ref;
    }

    private Map<String, Object> slotRef(String name, String mediaType, byte[] bytes) {
        return present(runId + ":" + name, mediaType, bytes, name);
    }

    private void ensureOpen() {
        ensureOwnedDirectory();
        try {
            Files.readAttributes(directory.resolve(MANIFEST), BasicFileAttributes.class, NOFOLLOW);
            throw error("E_ARTIFACT_CONFLICT", "run already has a committed manifest");
        } catch (NoSuchFileException absent) {
            // Only a missing marker permits publication.
        } catch (IOException e) {
            throw error("E_RESULT_COMMIT", "could not check the manifest slot");
        }
    }

    private void ensureOwnedDirectory() {
        var metadata = directoryAttributes(directory);
        if (!directoryKey.equals(metadata.fileKey()) || !privateDirectory(directory, posix)) {
            throw error("E_ARTIFACT_CONFLICT", "owned run directory changed");
        }
    }

    private void writeVerified(String name, byte[] bytes, Map<String, Object> reference) {
        var path = directory.resolve(name);
        boolean created = false;
        try {
            var attributes = posix
                    ? new FileAttribute<?>[]{PosixFilePermissions.asFileAttribute(OWNER_FILE)}
                    : new FileAttribute<?>[0];
            try (SeekableByteChannel output = Files.newByteChannel(path,
                    Set.of(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE, NOFOLLOW), attributes)) {
                created = true;
                var input = ByteBuffer.wrap(bytes);
                while (input.hasRemaining()) {
                    if (output.write(input) <= 0) {
                        throw new IOException("artifact write made no progress");
                    }
                }
            }
            readRef(directory, reference, maxBytes);
        } catch (FileAlreadyExistsException e) {
            throw error("E_ARTIFACT_CONFLICT", "artifact slot already exists");
        } catch (IOException | UnsupportedOperationException e) {
            if (created) cleanup(path);
            throw error("E_RESULT_COMMIT", "could not write and verify a new artifact");
        } catch (AicException e) {
            if (created) cleanup(path);
            throw e;
        }
    }

    static byte[] readFile(Path path, long maxBytes) {
        var resolved = absolute(path);
        if (resolved.getFileName() == null || protectedName(resolved.getFileName().toString())) {
            throw error("E_ACTION_NOT_ALLOWED", "input is not a permitted artifact file");
        }
        directoryAttributes(resolved.getParent());
        return readBytes(resolved, maxBytes, -1);
    }

    static byte[] readRef(Path root, Map<String, Object> ref, long maxBytes) {
        if (!"PRESENT".equals(ref.get("availability"))) {
            throw error("E_ARTIFACT_MISSING", "reference has no retrievable bytes");
        }
        checkPresent(ref);
        long expected = decimal(ref.get("size_bytes"));
        var resolved = artifactPath(root, Json.text(ref.get("location")));
        var bytes = readBytes(resolved, maxBytes, expected);
        if (!sha256(bytes).equals(ref.get("sha256"))) {
            throw error("E_ARTIFACT_HASH", "artifact SHA-256 does not match its reference");
        }
        return bytes;
    }

    static byte[] readResult(Path path, long maxBytes) {
        var resolved = absolute(path);
        if (resolved.getFileName() == null || !RESULT.equals(resolved.getFileName().toString())) {
            throw error("E_ACTION_NOT_ALLOWED", "expected a committed result.json");
        }
        var root = resolved.getParent();
        directoryAttributes(root);
        fileAttributes(resolved);
        byte[] manifestBytes;
        try {
            manifestBytes = readFile(root.resolve(MANIFEST), maxBytes);
        } catch (AicException e) {
            if ("E_ARTIFACT_MISSING".equals(e.code)) {
                throw error("E_RESULT_COMMIT", "result has no committed manifest");
            }
            throw e;
        }
        var manifest = Json.object(Json.parse(manifestBytes));
        if (!manifest.keySet().equals(Set.of("schema", "run_id", "result", "artifacts"))
                || !MANIFEST_SCHEMA.equals(manifest.get("schema"))) {
            throw error("E_ARTIFACT_HASH", "unexpected committed manifest schema");
        }
        var ref = Json.object(manifest.get("result"));
        if (!RESULT.equals(ref.get("location"))) {
            throw error("E_ARTIFACT_HASH", "manifest does not bind the result slot");
        }
        byte[] result = readRef(root, ref, maxBytes);
        String id = Json.text(manifest.get("run_id"));
        var artifacts = Json.array(manifest.get("artifacts")).stream().map(Json::object).toList();
        Map<String, Object> resultRecord;
        try {
            resultRecord = validateResult(result, id, artifacts, true);
        } catch (AicException e) {
            throw error("E_ARTIFACT_HASH", "result does not agree with its committed manifest");
        }
        try {
            validateResultReferences(resultRecord, artifacts);
        } catch (AicException e) {
            // An internally inconsistent parent reference is a provenance conflict, not a byte mismatch.
            if ("E_ARTIFACT_CONFLICT".equals(e.code)) throw e;
            throw error("E_ARTIFACT_HASH", "result contains invalid artifact references");
        }
        validateGenerationParents(root, resultRecord, artifacts, maxBytes, true);
        return result;
    }

    static Finding inspectRef(Path root, Map<String, Object> ref, long maxBytes) {
        var state = ref.get("availability");
        if (!"PRESENT".equals(state)) {
            if ("NOT_CREATED".equals(state)) return new Finding(ref, null);
            if (!"HASH_ONLY".equals(state) && !"MISSING".equals(state)) {
                throw error("E_REQUEST_SCHEMA", "unrecognized ContentRef availability");
            }
            var expected = "HASH_ONLY".equals(state) ? known(ref.get("sha256")) : ref.get("sha256");
            return new Finding(ref, hashFinding(ref, "MISSING".equals(state) ? "MISSING" : "NOT_CHECKED",
                    expected, notApplicable("reference has no retrievable bytes"), known(ref.get("reason"))));
        }

        checkPresent(ref);
        Map<String, Object> actualHash;
        String reason;
        String status;
        try {
            var bytes = readBytes(artifactPath(root, Json.text(ref.get("location"))), maxBytes, -1);
            var digest = sha256(bytes);
            actualHash = known(digest);
            if (digest.equals(ref.get("sha256")) && decimal(ref.get("size_bytes")) == bytes.length) {
                return new Finding(ref, hashFinding(ref, "MATCH", known(ref.get("sha256")),
                        actualHash, notApplicable("recorded and current bytes match")));
            }
            status = "MISMATCH";
            reason = "current bytes differ from the recorded size or SHA-256";
        } catch (AicException e) {
            status = "E_ARTIFACT_MISSING".equals(e.code) ? "MISSING" : "NOT_CHECKED";
            reason = e.getMessage();
            actualHash = unknown("could not read the recorded artifact");
        }
        var current = Json.obj("availability", "MISSING", "artifact_id", ref.get("artifact_id"),
                "reason", reason, "sha256", known(ref.get("sha256")),
                "size_bytes", known(ref.get("size_bytes")), "media_type", known(ref.get("media_type")),
                "last_location", known(ref.get("location")));
        return new Finding(current, hashFinding(ref, status, known(ref.get("sha256")), actualHash, known(reason)));
    }

    private static Map<String, Object> hashFinding(Map<String, Object> reference, String status,
            Object expected, Object observed, Object reason) {
        return Json.obj("artifact_id", reference.get("artifact_id"), "status", status,
                "expected_sha256", expected, "observed_sha256", observed, "reason", reason);
    }

    static Map<String, Object> present(String id, String media, byte[] bytes, String location) {
        return Collections.unmodifiableMap(Json.obj(
                "availability", "PRESENT", "artifact_id", id, "media_type", media,
                "size_bytes", Integer.toString(bytes.length), "sha256", sha256(bytes),
                "location", location));
    }

    static Map<String, Object> notCreated(String reason) {
        return Json.obj("availability", "NOT_CREATED", "reason", reason);
    }

    static Map<String, Object> known(Object value) {
        return Json.obj("state", "KNOWN", "value", value);
    }

    static Map<String, Object> unknown(String reason) {
        return Json.obj("state", "UNKNOWN", "reason", reason);
    }

    static Map<String, Object> notApplicable(String reason) {
        return Json.obj("state", "NOT_APPLICABLE", "reason", reason);
    }

    static String sha256(byte[] content) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(content));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable in the host JDK", e);
        }
    }

    private static void checkPresent(Map<String, Object> ref) {
        if (!ref.keySet().equals(Set.of("availability", "artifact_id", "media_type", "size_bytes", "sha256", "location"))
                || !(ref.get("artifact_id") instanceof String id) || id.isEmpty() || id.length() > 128
                || !id.chars().allMatch(c -> c < 128)
                || !(ref.get("media_type") instanceof String media) || media.isBlank()
                || !(ref.get("sha256") instanceof String hash) || !hash.matches("[0-9a-f]{64}")
                || !(ref.get("location") instanceof String location) || location.isEmpty()
                || !isWireDecimal(ref.get("size_bytes"))) {
            throw error("E_REQUEST_SCHEMA", "invalid present ContentRef");
        }
    }

    private static long decimal(Object value) {
        if (!isWireDecimal(value)) {
            throw error("E_REQUEST_SCHEMA", "artifact size must be canonical decimal");
        }
        try {
            return Long.parseLong((String) value);
        } catch (NumberFormatException e) {
            throw error("E_RESOURCE_LIMIT", "artifact size exceeds the host capacity");
        }
    }

    private static boolean isWireDecimal(Object value) {
        if (!(value instanceof String text) || text.length() > 20 || !text.matches("0|[1-9][0-9]*")) return false;
        try {
            Long.parseUnsignedLong(text);
            return true;
        } catch (NumberFormatException e) {
            return false;
        }
    }

    private static Path absolute(Path path) {
        if (path.toString().isEmpty()) throw error("E_ACTION_NOT_ALLOWED", "empty artifact path");
        for (Path component : path) {
            if ("..".equals(component.toString())) {
                throw error("E_ACTION_NOT_ALLOWED", "artifact path traverses a parent");
            }
        }
        return path.toAbsolutePath().normalize();
    }

    private static Path relative(String name) {
        if (name.isEmpty() || name.indexOf(':') >= 0 || name.indexOf('\\') >= 0 || name.startsWith("/")) {
            throw error("E_ACTION_NOT_ALLOWED", "location must be a bundle-relative filesystem path");
        }
        try {
            var path = Path.of(name);
            if (path.isAbsolute()) throw error("E_ACTION_NOT_ALLOWED", "artifact location must be relative");
            for (Path component : path) {
                var part = component.toString();
                if (".".equals(part) || "..".equals(part) || protectedName(part)) {
                    throw error("E_ACTION_NOT_ALLOWED", "invalid bundle-relative artifact path");
                }
            }
            return path;
        } catch (InvalidPathException e) {
            throw error("E_ACTION_NOT_ALLOWED", "invalid artifact location");
        }
    }

    private static boolean protectedName(String name) {
        String lower = name.toLowerCase(Locale.ROOT);
        return lower.equals(".env") || lower.startsWith(".env.")
                || Set.of(".git", ".ssh", ".aws", ".gnupg").contains(lower);
    }

    private static Path artifactPath(Path root, String name) {
        var path = absolute(root).resolve(relative(name));
        directoryAttributes(path.getParent());
        return path;
    }

    private static BasicFileAttributes directoryAttributes(Path path) {
        var prefix = path.getRoot();
        var attributes = requireDirectory(prefix);
        for (Path component : path) {
            prefix = prefix.resolve(component);
            attributes = requireDirectory(prefix);
        }
        return attributes;
    }

    private static BasicFileAttributes requireDirectory(Path path) {
        try {
            var attributes = Files.readAttributes(path, BasicFileAttributes.class, NOFOLLOW);
            if (!attributes.isDirectory() || !path.toRealPath().equals(path)) {
                throw error("E_ACTION_NOT_ALLOWED", "directory contains a symlink or redirecting path component");
            }
            return attributes;
        } catch (NoSuchFileException e) {
            throw error("E_ARTIFACT_MISSING", "artifact directory is missing");
        } catch (IOException e) {
            throw error("E_RESULT_COMMIT", "could not inspect artifact directory");
        }
    }

    private static BasicFileAttributes fileAttributes(Path path) {
        try {
            var attributes = Files.readAttributes(path, BasicFileAttributes.class, NOFOLLOW);
            if (!attributes.isRegularFile() || !path.toRealPath().equals(path)) {
                throw error("E_ACTION_NOT_ALLOWED", "artifact is not a non-symlink regular file");
            }
            return attributes;
        } catch (NoSuchFileException e) {
            throw error("E_ARTIFACT_MISSING", "artifact file is missing");
        } catch (IOException e) {
            throw error("E_RESULT_COMMIT", "could not inspect artifact file");
        }
    }

    private static byte[] readBytes(Path path, long maxBytes, long expectedBytes) {
        if (maxBytes < 0 || expectedBytes > maxBytes || expectedBytes > MAX_ARRAY_BYTES) {
            throw error("E_RESOURCE_LIMIT", "declared artifact exceeds byte budget");
        }
        var initial = fileAttributes(path);
        long hostLimit = Math.min(MAX_ARRAY_BYTES, maxBytes);
        checkSize(initial.size(), hostLimit, expectedBytes);
        long allowed = expectedBytes < 0 ? hostLimit : expectedBytes;
        var output = new ByteArrayOutputStream((int) Math.min(initial.size(), 8192));
        var buffer = ByteBuffer.allocate(8192);
        try (SeekableByteChannel file = Files.newByteChannel(path, Set.of(StandardOpenOption.READ, NOFOLLOW))) {
            var opened = fileAttributes(path);
            if (initial.fileKey() == null || !initial.fileKey().equals(opened.fileKey())) {
                throw error("E_ARTIFACT_CONFLICT", "artifact changed during open");
            }
            checkSize(file.size(), hostLimit, expectedBytes);
            while (true) {
                buffer.clear();
                buffer.limit((int) Math.min(buffer.capacity(), allowed - output.size() + 1));
                int count = file.read(buffer);
                if (count < 0) break;
                if (count == 0) throw error("E_RESULT_COMMIT", "artifact read made no progress");
                checkSize((long) output.size() + count, hostLimit, -1);
                if ((long) output.size() + count > allowed) {
                    throw error("E_ARTIFACT_HASH", "artifact byte size differs from its reference");
                }
                output.write(buffer.array(), 0, count);
            }
            checkSize(output.size(), hostLimit, expectedBytes);
            return output.toByteArray();
        } catch (NoSuchFileException e) {
            throw error("E_ARTIFACT_MISSING", "artifact file disappeared before reading");
        } catch (IOException | UnsupportedOperationException e) {
            throw error("E_RESULT_COMMIT", "could not read artifact bytes");
        }
    }

    private static void checkSize(long size, long limit, long expected) {
        if (expected >= 0 && expected != size) {
            throw error("E_ARTIFACT_HASH", "artifact byte size differs from its reference");
        }
        if (size < 0 || size > limit) throw error("E_RESOURCE_LIMIT", "artifact exceeds byte budget");
    }

    private static void withinBudget(long used, long additional, long limit) {
        if (used < 0 || additional < 0 || used > limit || additional > limit - used) {
            throw error("E_RESOURCE_LIMIT", "run total artifact byte budget exceeded");
        }
    }

    private static AicException error(String code, String message) {
        return new AicException(code, message);
    }

    private static FileAttribute<List<AclEntry>> ownerOnlyAcl(Path parent) throws IOException {
        if (Files.getFileAttributeView(parent, AclFileAttributeView.class, NOFOLLOW) == null) {
            throw error("E_ENFORCEMENT_UNAVAILABLE", "filesystem provides neither POSIX permissions nor an ACL");
        }
        UserPrincipal user = parent.getFileSystem().getUserPrincipalLookupService()
                .lookupPrincipalByName(System.getProperty("user.name"));
        var entries = List.of(AclEntry.newBuilder()
                .setType(AclEntryType.ALLOW)
                .setPrincipal(user)
                .setPermissions(EnumSet.allOf(AclEntryPermission.class))
                .setFlags(AclEntryFlag.DIRECTORY_INHERIT, AclEntryFlag.FILE_INHERIT)
                .build());
        return new FileAttribute<>() {
            public String name() { return "acl:acl"; }
            public List<AclEntry> value() { return entries; }
        };
    }

    private static boolean privateDirectory(Path directory, boolean posix) {
        try {
            if (posix) return OWNER_DIR.equals(Files.getPosixFilePermissions(directory, NOFOLLOW));
            var view = Files.getFileAttributeView(directory, AclFileAttributeView.class, NOFOLLOW);
            if (view == null) return false;
            var owner = view.getOwner();
            var acl = view.getAcl();
            return acl.stream().anyMatch(entry -> entry.type() == AclEntryType.ALLOW
                    && entry.principal().equals(owner))
                    && acl.stream().noneMatch(entry -> entry.type() == AclEntryType.ALLOW
                    && !entry.principal().equals(owner));
        } catch (IOException | UnsupportedOperationException e) {
            return false;
        }
    }

    private static Map<String, Object> validateResult(byte[] bytes, String id, List<Map<String, Object>> entries,
            boolean allowUnavailableArtifacts) {
        var result = Json.object(Json.parse(bytes));
        if (!"AIC.Result/1".equals(result.get("schema")) || id.isEmpty() || !id.equals(result.get("run_id"))
                || !entries.equals(result.get("artifacts"))
                || !result.keySet().containsAll(RESULT_FIELDS)
                || result.keySet().stream().anyMatch(key -> !"extensions".equals(key) && !RESULT_FIELDS.contains(key))
                || !(result.get("overall_status") instanceof String status) || !OVERALL.contains(status)
                || !isWireDecimal(result.get("request_revision")) || "0".equals(result.get("request_revision"))) {
            throw error("E_ARTIFACT_CONFLICT", "result identity or artifact list differs from the owned run");
        }
        if (result.containsKey("extensions")) {
            for (String key : Json.object(result.get("extensions")).keySet()) {
                if (!key.matches("[A-Za-z0-9_-]+\\.[A-Za-z0-9._-]+")) {
                    throw error("E_REQUEST_SCHEMA", "result extension is not namespaced");
                }
            }
        }
        var byId = new HashMap<String, Map<String, Object>>();
        for (var entry : entries) {
            var reference = Wire.ref(entry);
            if (Wire.present(reference)) {
                checkPresent(reference);
            } else if (!allowUnavailableArtifacts || Wire.notCreated(reference)) {
                throw error("E_ARTIFACT_CONFLICT", "manifest has an artifact without an admissible recorded identity");
            }
            if (byId.put(Json.text(reference.get("artifact_id")), reference) != null) {
                throw error("E_ARTIFACT_CONFLICT", "manifest has an absent or duplicate artifact ID");
            }
        }
        return result;
    }

    private static void validateResultReferences(Map<String, Object> result, List<Map<String, Object>> entries) {
        var byId = new HashMap<String, Map<String, Object>>();
        for (var entry : entries) byId.put(Json.text(entry.get("artifact_id")), entry);
        for (String key : List.of("request_ref", "selected_symbol_ref", "build_ref", "consumer_ref")) {
            checkSlot(result.get(key), byId);
        }
        checkStages(result.get("stage_results"), byId);
        for (var row : Json.array(result.get("attempts"))) {
            var attempt = Json.object(row);
            for (String key : List.of("generation_ref", "original_edit_base", "repair_candidate_ref")) {
                checkSlot(attempt.get(key), byId);
            }
            checkStages(attempt.get("stage_results"), byId);
        }
        for (String label : List.of("symbol_semantics", "request_semantics")) {
            var oracle = Json.object(result.get(label));
            for (String key : List.of("source_ref", "input_bank_ref", "expected_ref", "observed_ref")) {
                checkSlot(oracle.get(key), byId);
            }
        }
        var resume = Json.object(result.get("resume_condition"));
        if ("KNOWN".equals(resume.get("state"))) {
            var condition = Json.object(resume.get("value"));
            for (var required : Json.array(condition.get("required_inputs"))) checkSlot(required, byId);
        }
    }

    /** A generation record belongs to one attempt and may refer only to that attempt's model outputs. */
    private static void validateGenerationParents(Path root, Map<String, Object> result,
            List<Map<String, Object>> entries, long maxBytes, boolean allowUnavailable) {
        var byId = new HashMap<String, Map<String, Object>>();
        for (var entry : entries) byId.put(Json.text(entry.get("artifact_id")), entry);
        var ownedOutputs = new HashSet<String>();
        String runId = Json.text(result.get("run_id"));
        for (var row : Json.array(result.get("attempts"))) {
            var attempt = Json.object(row);
            var generationRef = Wire.ref(attempt.get("generation_ref"));
            if (!Wire.present(generationRef)) continue;
            byte[] bytes;
            try {
                bytes = readRef(root, generationRef, Math.min(maxBytes, Wire.RECORD_BYTES));
            } catch (AicException e) {
                // Inspect reports unavailable or changed artifacts separately. Do not interpret their bytes.
                if (allowUnavailable) continue;
                throw e;
            }
            String attemptId = Json.text(attempt.get("attempt_id"));
            var generation = Json.object(Json.parse(bytes));
            if (!"AIC.GenerationRecord/1".equals(generation.get("schema"))
                    || !runId.equals(generation.get("run_id"))
                    || !attemptId.equals(generation.get("attempt_id"))) {
                throw error("E_ARTIFACT_CONFLICT", "generation record belongs to a different run or attempt");
            }
            var modelStages = Json.array(attempt.get("stage_results")).stream().map(Json::object)
                    .filter(stage -> "MODEL".equals(stage.get("stage"))).toList();
            if (modelStages.size() != 1 || !runId.equals(modelStages.get(0).get("run_id"))
                    || !known(attemptId).equals(modelStages.get(0).get("attempt_id"))) {
                throw error("E_ARTIFACT_CONFLICT", "generation record has no matching model stage");
            }
            var outputs = Json.array(modelStages.get(0).get("output_refs"));
            checkSlot(Wire.ref(generation.get("template_ref")), byId);
            var generationOutputs = new ArrayList<Map<String, Object>>();
            generationOutputs.add(generationRef);
            for (String key : List.of("prompt_messages_ref", "formatted_input_ref", "raw_response_ref", "candidate_content_ref")) {
                generationOutputs.add(Wire.ref(generation.get(key)));
            }
            for (var reference : generationOutputs) {
                checkSlot(reference, byId);
                if (Wire.present(reference) && (!outputs.contains(reference)
                        || !ownedOutputs.add(Json.text(reference.get("artifact_id"))))) {
                    throw error("E_ARTIFACT_CONFLICT", "generation record refers outside its own model output slots");
                }
            }
        }
    }

    private static void checkStages(Object records, Map<String, Map<String, Object>> byId) {
        for (Object row : Json.array(records)) {
            var stage = Json.object(row);
            for (String direction : List.of("input_refs", "output_refs")) {
                for (var ref : Json.array(stage.get(direction))) checkSlot(ref, byId);
            }
            for (Object rowDiagnostic : Json.array(stage.get("diagnostics"))) {
                var diagnostic = Json.object(rowDiagnostic);
                checkSlot(diagnostic.get("source_ref"), byId);
                var span = Json.object(diagnostic.get("span"));
                if ("KNOWN".equals(span.get("state"))) {
                    checkSlot(Json.object(span.get("value")).get("source_ref"), byId);
                }
            }
        }
    }

    private static void checkSlot(Object candidate, Map<String, Map<String, Object>> byId) {
        var ref = Wire.ref(candidate);
        if (Wire.present(ref)) {
            checkPresent(ref);
            if (!ref.equals(byId.get(ref.get("artifact_id")))) {
                throw error("E_ARTIFACT_CONFLICT", "result refers to an artifact outside the manifest");
            }
        } else if (!Wire.notCreated(ref)) {
            var recorded = byId.get(ref.get("artifact_id"));
            if (recorded != null && !ref.equals(recorded)) {
                throw error("E_ARTIFACT_CONFLICT", "result slot differs from the recorded artifact availability");
            }
        }
    }

    private static void cleanup(Path path) {
        try {
            Files.deleteIfExists(path);
        } catch (IOException | UnsupportedOperationException e) {
            System.err.println("warning: a run staging entry remains at " + path);
        }
    }
}
