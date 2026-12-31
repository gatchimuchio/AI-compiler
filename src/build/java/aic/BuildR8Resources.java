package aic;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.LinkedHashMap;
import java.util.Map;

/** Stages the exact frozen R8 assets required by the compiler's resource loader. */
public final class BuildR8Resources {
    private static final int MAX_RESOURCE_BYTES = 134_217_728;

    private BuildR8Resources() {}

    public static void main(String[] args) throws IOException {
        if (args.length != 2) throw new IllegalArgumentException("Expected design directory and resource destination");
        Path source = Path.of(args[0]).toRealPath();
        Path destination = Path.of(args[1]).toAbsolutePath().normalize();
        Files.createDirectories(destination);

        // The same version and supplement registry determines what is embedded and what
        // R8Product will accept once it reads the resources from the finished JAR.
        Map<String, byte[]> bootstrap = new LinkedHashMap<>();
        Map<String, String> expected = R8Product.loadAssetHashes(name -> {
            try {
                byte[] content = read(source, name);
                if (bootstrap.putIfAbsent(name, content) != null)
                    throw new IOException("Repeated R8 registry resource: " + name);
                return content;
            } catch (IOException failure) {
                throw new UncheckedIOException(failure);
            }
        });
        long total = 0;
        int count = 0;
        for (var entry : expected.entrySet()) {
            String name = entry.getKey();
            byte[] bytes = bootstrap.remove(name);
            if (bytes == null) bytes = read(source, name);
            if (!Archive.sha256(bytes).equals(entry.getValue()))
                throw new IOException("R8 design asset digest mismatch: " + name);
            Files.write(destination.resolve(name), bytes, StandardOpenOption.CREATE_NEW);
            total = Math.addExact(total, bytes.length);
            count++;
        }
        // The handoff and manifest themselves have already been checked by loadAssetHashes.
        if (!bootstrap.keySet().equals(java.util.Set.of("DesignHandoff.json", "DesignAssetManifest.jsonl")))
            throw new IOException("Unexpected R8 bootstrap resource population: " + bootstrap.keySet());
        for (var entry : bootstrap.entrySet()) {
            Files.write(destination.resolve(entry.getKey()), entry.getValue(), StandardOpenOption.CREATE_NEW);
            total = Math.addExact(total, entry.getValue().length);
            count++;
        }
        System.out.println("R8 design resources: " + count + " assets, " + total + " bytes");
    }

    private static byte[] read(Path source, String name) throws IOException {
        if (!name.matches("[A-Za-z0-9_.-]+") || name.equals(".") || name.equals(".."))
            throw new IOException("Invalid R8 design resource name: " + name);
        Path file = source.resolve(name);
        if (!Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS) || !file.toRealPath().getParent().equals(source))
            throw new IOException("Missing or redirected R8 design asset: " + name);
        try (var input = Files.newInputStream(file, LinkOption.NOFOLLOW_LINKS)) {
            byte[] bytes = input.readNBytes(MAX_RESOURCE_BYTES + 1);
            if (bytes.length > MAX_RESOURCE_BYTES) throw new IOException("R8 design asset exceeds bound: " + name);
            return bytes;
        }
    }
}
