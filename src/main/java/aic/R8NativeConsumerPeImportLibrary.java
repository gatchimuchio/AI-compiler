package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8Product.Target;
import aic.R8StaticLinker.DependencyLock;
import aic.R8SymbolJson.Checkpoint;

import java.nio.file.Path;
import java.util.*;

/** Builds an exact PE import archive from an observed same-run DLL export table. */
final class R8NativeConsumerPeImportLibrary {
    record Derived(R8NativeLinkBindings.LockedArtifact artifact, DependencyLock dependency) {
        Derived { Objects.requireNonNull(artifact); Objects.requireNonNull(dependency); }
    }

    private R8NativeConsumerPeImportLibrary() { }

    static Derived create(R8EvidenceStore store, R8Policy.Grant grant, R8NativeLinkBindings.LockedArtifact loader,
            DependencyLock loaderDependency, Map<String,Object> abi, String absolutePath, long maximumBytes,
            String prefix, Checkpoint check) {
        Target target = grant.target();
        require(target == Target.T_WX || target == Target.T_WA, "PE import archive generation requires a Windows target");
        require(loader.role().equals("LOADER_IMAGE") && loaderDependency.id().equals(loader.id()),
                "PE import archive source is not the exact locked loader image");
        Path path = Path.of(absolutePath);
        String dll = path.getFileName() == null ? "" : path.getFileName().toString();
        require(!dll.isBlank() && dll.toLowerCase(Locale.ROOT).endsWith(".dll") && !dll.contains("/") && !dll.contains("\\")
                        && dll.codePoints().noneMatch(Character::isISOControl),
                "Observed PE loader source does not have a safe DLL basename");

        List<Map<String,Object>> exports = new ArrayList<>();
        Set<String> names = new HashSet<>();
        for (Object raw : Json.array(loader.nativeObservation().get("exports"))) {
            check.check(); Map<String,Object> row = Json.object(raw);
            String kind = row.get("kind") instanceof String value ? value : "";
            if (!("CODE".equals(kind) || "DATA".equals(kind)) || !(row.get("name") instanceof String name)) continue;
            require(!name.isBlank() && row.get("address") != null && row.get("provider") == null && row.get("resolver") == null,
                    "Observed PE code or data export is not a direct named export");
            require(names.add(name), "Observed PE DLL has duplicate named code or data exports");
            exports.add(row);
        }
        require(!exports.isEmpty(), "Observed PE DLL has no direct named code or data exports for an independent consumer");

        List<R8NativeArchive.Member> members = new ArrayList<>();
        for (int index = 0; index < exports.size(); index++) {
            check.check(); Map<String,Object> row = exports.get(index); String name = Json.text(row.get("name"));
            byte[] object = "CODE".equals(row.get("kind"))
                    ? R8CoffShortImport.namedFunction(target, name, dll, name)
                    : R8CoffShortImport.namedData(target, name, dll, name);
            members.add(new R8NativeArchive.Member("pe-import-" + index, "pe-import-" + index + ".obj", object,
                    R8NativeArchive.eligibleSymbols(target, object, check)));
        }
        R8NativeArchive.Written written = R8NativeArchive.write(target, members, maximumBytes, check);
        String id = prefix + "-pe-import-library";
        ContentRef archive = store.putBytes(id, "application/octet-stream", written.bytes());
        byte[] bytes = store.readVerified(archive);
        Map<String,Object> observation = R8NativeArchive.read(target, bytes, maximumBytes, check);
        require(Json.array(observation.get("members")).size() == exports.size()
                        && Json.array(observation.get("members")).stream().map(Json::object).allMatch(row -> "SHORT_IMPORT".equals(row.get("member_kind"))),
                "Generated PE import library does not contain the exact short-import member population");

        List<Map<String,Object>> bindings = Json.array(observation.get("members")).stream().map(Json::object)
                .map(row -> Json.obj("member_header_offset", row.get("header_offset"), "import_binding", row.get("import_binding"),
                        "eligible_symbols", row.get("eligible_symbols"))).toList();
        ContentRef derivation = retain(store, grant, prefix + "-pe-import-library-derivation", Json.obj("kind", "PRODUCT_DERIVED_NATIVE_IMPORT_LIBRARY", "state", "OBSERVED",
                        "identity", store.identity().wire(), "target_id", target.id, "source_loader_dependency_id", loader.id(),
                        "source_artifact_ref", loader.artifact().wire(), "source_dependency_lock_ref", loader.dependencyLock().wire(),
                        "source_resolution_ref", loader.resolution().wire(), "source_sha256", loader.artifact().sha256(),
                        "dll_name", dll, "export_names", exports.stream().map(row -> row.get("name")).toList(),
                        "member_bindings", bindings, "derived_artifact_ref", archive.wire(), "derived_sha256", archive.sha256(),
                        "derived_size_bytes", Long.toString(archive.sizeBytes()), "archive_observation_sha256",
                        Archive.sha256(Json.canonicalBytes(observation, maximumBytes))), check);

        String dependencyId = prefix + "-pe-import-dependency";
        Path actualPath = store.bundleRoot().resolve(R8EvidenceStore.relative(archive.location())).normalize();
        grant.require(R8Policy.Action.READ_INPUT);
        R8Policy.Root actualRoot = grant.approvedRoot(R8Policy.RootAccess.READ_ONLY, actualPath, true);
        R8Policy.verifyIdentity(actualRoot);
        Map<String,Object> acquisition = Json.obj("kind", "PRODUCT_DERIVED_NATIVE_IMPORT_LIBRARY", "content_ref", archive.wire(),
                "absolute_path", actualPath.toString(), "root_identity", actualRoot.stableIdentity(), "file_identity", R8Policy.stableFileIdentity(actualPath),
                "provider_identity", null, "proof_ref", derivation.wire());
        ContentRef lock = retain(store, grant, prefix + "-pe-import-lock", Json.obj("kind", "DependencyLock", "owner_module_id", "AICompiler.native-consumer", "owner_module_version", "R8",
                        "dependency_id", dependencyId, "dependency_kind", "STATIC", "identity", Json.obj("kind", "NATIVE_ARTIFACT", "release_version", "1"),
                        "content_ref", archive.wire(), "abi_profile", abi, "acquisition", acquisition,
                        "derived_from_loader_dependency_id", loader.id(), "derivation_ref", derivation.wire()), check);
        ContentRef resolution = retain(store, grant, prefix + "-pe-import-resolution", Json.obj("kind", "DependencyResolution", "owner_module_id", "AICompiler.native-consumer", "owner_module_version", "R8",
                        "dependency_id", dependencyId, "lock_ref", lock.wire(), "authorization_ref", Json.object(store.readJson(loader.resolution()).get("authorization_ref")),
                        "approval_source_identity", derivation.sha256(), "actual_acquisition", acquisition,
                        "target_profile", Json.obj("id", target.id), "abi_profile", abi,
                        "product_derived", true, "source_loader_dependency_id", loader.id(), "derivation_ref", derivation.wire()), check);
        R8NativeLinkBindings.LockedArtifact artifact = new R8NativeLinkBindings.LockedArtifact(dependencyId, "IMPORT_LIBRARY", archive,
                lock, resolution, observation, List.of(loader.id()));
        DependencyLock dependency = new DependencyLock(dependencyId, "1", archive.sha256(), Json.text(abi.get("sha256")), "STATIC");
        return new Derived(artifact, dependency);
    }

    private static void require(boolean condition, String message) {
        if (!condition) throw new AicException("E_ENFORCEMENT_UNAVAILABLE", message);
    }

    private static ContentRef retain(R8EvidenceStore store, R8Policy.Grant grant, String id, Object value, Checkpoint check) {
        return store.putBytes(id, "application/json", Json.canonicalBytes(value, grant.profile().cap("per_file_bytes"),
                Math.toIntExact(grant.profile().cap("parse_depth")), check::check));
    }
}
