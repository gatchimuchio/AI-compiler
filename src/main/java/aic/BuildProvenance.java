package aic;

import static aic.Archive.known;
import static aic.Archive.notCreated;
import static aic.Archive.unknown;
import static aic.Json.obj;

import java.io.IOException;
import java.net.URISyntaxException;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

final class BuildProvenance {
    private static final long MAX_JAR_BYTES = 128L * 1024 * 1024;
    private static final int MAX_METADATA_BYTES = 16 * 1024;

    record Record(Map<String, Object> sourceCommit, Map<String, Object> dirtyDiff,
                  Map<String, Object> binaryHash, Map<String, Object> toolchain) {}

    private record Embedded(byte[] bytes, Map<String, Object> fields) {}

    private BuildProvenance() {}

    static Record capture(RunState state, String stage) {
        Embedded embedded = embedded();
        var unavailable = unknown("compiler build metadata could not be read or validated");
        var fields = embedded == null ? Map.<String, Object>of() : embedded.fields();
        Object dirty = fields.containsKey("source_dirty") ? Wire.value(fields, "source_dirty") : null;
        var sourceCommit = Boolean.FALSE.equals(dirty)
                ? field(fields, "source_commit", unavailable)
                : unknown(Boolean.TRUE.equals(dirty) ? "build used modified source inputs" : "build source cleanliness is unobserved");
        var diffRef = notCreated(Boolean.FALSE.equals(dirty) ? "build source was clean" : "build source diff was not collected");
        var metadataRef = embedded == null ? notCreated("packaged compiler build metadata was unavailable")
                : state.put(stage, "java-build.json", "application/json", embedded.bytes());
        var toolchain = obj(
                "java_release", fields.containsKey("java_release") ? known(fields.get("java_release")) : unavailable,
                "source_base_commit", field(fields, "source_base_commit", unavailable),
                "source_dirty", field(fields, "source_dirty", unavailable),
                "javac_version", field(fields, "javac_version", unavailable),
                "javac_path", field(fields, "javac_path", unavailable),
                "jar_version", field(fields, "jar_version", unavailable),
                "jar_path", field(fields, "jar_path", unavailable),
                "r6_schema_sha256", field(fields, "r6_schema_sha256", unavailable),
                "r7_manifest_sha256", field(fields, "r7_manifest_sha256", unavailable),
                "runtime_version", runtimeVersion(),
                "runtime_path", ProcessHandle.current().info().command().map(Archive::known)
                        .orElseGet(() -> unknown("running JVM executable path is unavailable")),
                "metadata_ref", metadataRef);
        return new Record(sourceCommit, diffRef, runningJarHash(), known(toolchain));
    }

    private static Map<String, Object> field(Map<String, Object> fields, String name, Map<String, Object> unavailable) {
        return fields.containsKey(name) ? Wire.map(fields, name) : unavailable;
    }

    private static Map<String, Object> runtimeVersion() {
        String runtime = System.getProperty("java.runtime.version");
        return runtime == null || runtime.isBlank() ? unknown("running JVM version is unavailable") : known(runtime);
    }

    private static Embedded embedded() {
        try (var input = BuildProvenance.class.getResourceAsStream("/aic/java-build.json")) {
            if (input == null) return null;
            byte[] bytes = input.readNBytes(MAX_METADATA_BYTES + 1);
            if (bytes.length > MAX_METADATA_BYTES) return null;
            var fields = Wire.fields(Json.parse(bytes), "source_commit source_base_commit source_dirty javac_version "
                    + "jar_version r6_schema_sha256 r7_manifest_sha256 java_release", "schema javac_path jar_path javac_fingerprint jar_fingerprint");
            if (!"17".equals(fields.get("java_release"))) return null;
            Object dirty = Wire.value(fields, "source_dirty");
            if (dirty != null) Wire.yes(dirty);
            for (String name : List.of("source_commit", "source_base_commit", "javac_version", "jar_version",
                    "javac_path", "jar_path")) {
                if (fields.containsKey(name)) Wire.typedValue(fields, name, "text");
            }
            for (String name : List.of("r6_schema_sha256", "r7_manifest_sha256")) {
                Wire.typedValue(fields, name, "sha");
            }
            return new Embedded(bytes, fields);
        } catch (IOException | AicException e) {
            return null;
        }
    }

    private static Map<String, Object> runningJarHash() {
        try {
            var source = BuildProvenance.class.getProtectionDomain().getCodeSource();
            if (source != null && source.getLocation() != null) {
                var location = source.getLocation().toURI();
                if ("file".equals(location.getScheme())) {
                    return known(Archive.sha256(Archive.readFile(Path.of(location), MAX_JAR_BYTES)));
                }
            }
        } catch (URISyntaxException | AicException | IllegalArgumentException | SecurityException e) {
            return unknown("the executing compiler JAR could not be read");
        }
        return unknown("the executing compiler JAR is unavailable");
    }
}
