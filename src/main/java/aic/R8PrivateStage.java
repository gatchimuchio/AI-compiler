package aic;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.FileTime;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
import java.time.Instant;
import java.math.BigDecimal;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/** Owned worker staging and separate no-replace publication. */
final class R8PrivateStage {
    private static final LinkOption NOFOLLOW = LinkOption.NOFOLLOW_LINKS;
    enum PublicationState { COMMITTED, CONFLICT, FAILED, UNKNOWN }
    record Prepared(String slot, Path path, long bytes, String sha256, String fileKey, FileTime modified) {}
    record Reservation(String slot, Path path, long maximumBytes, long maximumWriteBytes, long maximumEntries) {}
    record Publication(PublicationState state, Path destination, String sha256,
                       Instant startedAt, Instant observedAt, boolean deadlineExceeded, String diagnostic) {}

    /** Sequential forwarding relay; the guarded worker computes its content hash. */
    static final class ImportRelay {
        private final Reservation reservation;
        private final FileChannel channel;
        private long forwarded;
        private String closedIdentity;
        private FileTime closedModified;

        private ImportRelay(Reservation reservation, FileChannel channel) {
            this.reservation = reservation; this.channel = channel;
        }
        String slot() { return reservation.slot(); }
        long forwarded() { return forwarded; }
    }

    record Imported(Prepared source, Prepared relay, Prepared workerReceipt) {}
    record ProducedPayload(Prepared payload,Prepared receipt,R8GuardChannel.Ref declared) {}
    record ObservedMetadata(Prepared item,R8GuardChannel.Ref ref) {}

    private final R8Policy.Grant grant;
    private final R8Budget budget;
    private final Set<String> stageRootIds;
    private final String runId;
    private final Path root;
    private final Path directory;
    private final String directoryKey;
    private final UserPrincipal owner;
    private final boolean posix;
    private final R8WindowsWorkerAccess windowsAccess;
    private final long perFileLimit;
    private final long aggregateLimit;
    private final int fileLimit;
    private final Map<String,Reservation> pending = new LinkedHashMap<>();
    private final Map<String,Prepared> prepared = new LinkedHashMap<>();
    private final Set<String> measuredWorkerDigests=new java.util.HashSet<>();
    private final Set<String> settledNativeDigests=new java.util.HashSet<>();
    private final Set<Prepared> outputAliasesAttempted=new java.util.HashSet<>();
    private final Map<Publication,Prepared> observedPublications = new java.util.IdentityHashMap<>();
    private final Map<String,SlotBudget> reservations = new LinkedHashMap<>();
    private final Map<String,R8EffectBroker.Lease> nativeReservations = new LinkedHashMap<>();
    private long reserved;
    private long stored;
    private boolean sealed;
    private boolean poisoned;
    private boolean workerAccessRetired;

    private record SlotBudget(R8Budget.Reservation bytes, R8Budget.FileReservation entries) {}

    private R8PrivateStage(R8Policy.Grant grant, R8Budget budget, Set<String> stageRootIds,
                           String runId, Path root, Path directory,
                           String directoryKey, UserPrincipal owner, boolean posix,
                           R8WindowsWorkerAccess windowsAccess,long perFileLimit, long aggregateLimit, int fileLimit) {
        this.grant = grant;
        this.budget = budget;
        this.stageRootIds = Set.copyOf(stageRootIds);
        this.runId = runId;
        this.root = root;
        this.directory = directory;
        this.directoryKey = directoryKey;
        this.owner = owner;
        this.posix = posix;
        this.windowsAccess=windowsAccess;
        this.perFileLimit = perFileLimit;
        this.aggregateLimit = aggregateLimit;
        this.fileLimit = fileLimit;
    }

    static R8PrivateStage create(R8Policy.Grant grant, R8Budget budget, String runId, Path stageRoot) {
        return create(grant,budget,runId,stageRoot,null);
    }

    /** Shared run staging has an actual provider-approved worker principal. */
    static R8PrivateStage createShared(R8HostProviders.Bound host,R8Budget budget,String runId,Path stageRoot) {
        R8Policy.Grant grant=host.grant;
        grant.requireRoot(R8Policy.RootAccess.CREATE_PRIVATE,stageRoot,true);
        if(host.prepared.install.facilities() instanceof R8HostProviders.WindowsFacilities)
            return create(grant,budget,runId,stageRoot,R8WindowsWorkerAccess.fromBound(host,stageRoot));
        if(host.prepared.install.facilities() instanceof R8HostProviders.LinuxFacilities linux) {
            try {
                UserPrincipal worker=stageRoot.getFileSystem().getUserPrincipalLookupService().lookupPrincipalByName(linux.sandboxUser());
                if(!worker.equals(Files.getOwner(stageRoot,NOFOLLOW)))
                    throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual Linux worker cannot enter owner-private staging root");
            } catch(IOException failure){throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Linux worker principal unavailable");}
        }
        return create(grant,budget,runId,stageRoot,null);
    }

    private static R8PrivateStage create(R8Policy.Grant grant, R8Budget budget, String runId, Path stageRoot,
                                         R8WindowsWorkerAccess windowsAccess) {
        if (grant.profile() != budget.profile()) throw new AicException("E_PERMISSION", "Staging budget does not match the approved resource profile");
        long perFileLimit = budget.profile().cap("artifact_bytes");
        long aggregateLimit = budget.profile().cap("total_artifact_bytes");
        int fileLimit = Math.toIntExact(budget.profile().cap("per_path_file_count"));
        if (runId == null || runId.isBlank() || perFileLimit <= 0 || aggregateLimit <= 0 || fileLimit <= 0) {
            throw new AicException("E_SCHEMA", "Invalid private staging identity or limits");
        }
        grant.require(R8Policy.Action.WRITE_STAGING);
        Path root = grant.requireRoot(R8Policy.RootAccess.CREATE_PRIVATE, stageRoot, true);
        Set<String> rootIds = grant.coveringRootIdentities(R8Policy.RootAccess.CREATE_PRIVATE, root, true);
        Archive.directoryAttributes(root);
        boolean posix = Files.getFileAttributeView(root, PosixFileAttributeView.class, NOFOLLOW) != null;
        Path directory = root.resolve(".aic-r8-stage-" + UUID.randomUUID());
        R8Budget.FileReservation entry = budget.reserveFileEntries(rootIds,1);
        boolean creationStarted = false;
        boolean entrySettled = false;
        try {
            FileAttribute<?> attr = posix
                    ? PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------"))
                    : windowsAccess==null?Archive.ownerOnlyAcl(root):windowsAccess.directoryAttribute();
            grant.require(R8Policy.Action.WRITE_STAGING);
            grant.requireRoot(R8Policy.RootAccess.CREATE_PRIVATE, root, true);
            creationStarted = true;
            Files.createDirectory(directory, attr);
            budget.consumeFileEntries(entry,1);
            budget.settleFileEntries(entry,R8Budget.Settlement.KNOWN_COMPLETE);
            entrySettled = true;
            Archive.directoryAttributes(directory);
            String identity = R8FileIdentity.identity(directory);
            UserPrincipal owner = Files.getOwner(directory, NOFOLLOW);
            if (!(windowsAccess==null?Archive.privateDirectory(directory,posix):windowsAccess.directoryMatches(directory))
                    || !owner.equals(Files.getOwner(root, NOFOLLOW))) {
                throw new AicException("E_ENFORCEMENT_UNAVAILABLE", "Private staging protection not established");
            }
            return new R8PrivateStage(grant, budget, rootIds, runId, root, directory, identity, owner,
                    posix, windowsAccess,perFileLimit, aggregateLimit, fileLimit);
        } catch (FileAlreadyExistsException e) {
            if (!entrySettled) budget.settleFileEntries(entry,R8Budget.Settlement.PROVEN_UNSENT);
            throw new AicException("E_ARTIFACT_CONFLICT", "Private staging directory already exists");
        } catch (IOException | UnsupportedOperationException e) {
            if (!entrySettled) budget.settleFileEntries(entry, creationStarted
                    ? R8Budget.Settlement.UNKNOWN : R8Budget.Settlement.PROVEN_UNSENT);
            throw new AicException("E_ENFORCEMENT_UNAVAILABLE", "Cannot establish owned private staging");
        } catch (AicException e) {
            if (!entrySettled) budget.settleFileEntries(entry, creationStarted
                    ? R8Budget.Settlement.UNKNOWN : R8Budget.Settlement.PROVEN_UNSENT);
            throw e;
        }
    }

    Path directory() { return directory; }
    String runId() { return runId; }
    synchronized List<Prepared> artifacts() { return List.copyOf(prepared.values()); }
    synchronized long storedBytes() { return stored; }

    /** Revalidate the actual retained producer identity without hashing useful
     * payload in the controller after its measured worker observation. */
    synchronized void verifyPreparedIdentity(Prepared item) {
        if(item==null||prepared.get(item.slot)!=item)throw new AicException("E_ARTIFACT_CONFLICT","Unregistered actual prepared item");
        requireOwnedDirectory();verifyIdentity(item);
    }

    synchronized Map<String,Object> contentRef(Prepared artifact, String artifactId, String mediaType) {
        if (artifact == null || prepared.get(artifact.slot) != artifact || artifactId == null || artifactId.isBlank()
                || mediaType == null || mediaType.isBlank()) {
            throw new AicException("E_SCHEMA", "Content reference requires an actual verified artifact and identity");
        }
        return Map.copyOf(Json.obj("availability", "PRESENT", "artifact_id", artifactId,
                "media_type", mediaType, "size_bytes", Long.toString(artifact.bytes), "sha256", artifact.sha256,
                "location", artifact.slot));
    }

    synchronized Map<String,Object> guardRef(Prepared artifact, String artifactId, String mediaType) {
        return guardRef(artifact,artifactId,mediaType,directory);
    }

    /** Guard and D19 references share one exact stable run-bundle location. */
    synchronized Map<String,Object> guardRef(Prepared artifact,String artifactId,String mediaType,Path bundleRoot) {
        Map<String,Object> ref = new LinkedHashMap<>(contentRef(artifact,artifactId,mediaType));
        ref.remove("availability");
        Path root=grant.requireRoot(R8Policy.RootAccess.CREATE_PRIVATE,bundleRoot,true);
        if(!artifact.path.startsWith(root)||artifact.path.equals(root))throw new AicException("E_ARTIFACT_CONFLICT","Guard reference outside actual run bundle");
        String relative=root.relativize(artifact.path).toString().replace('\\','/');
        ref.put("location",relative);
        return Map.copyOf(ref);
    }

    /** Reserve a slot and worst-case bytes before a worker or tool creates it. */
    synchronized Reservation reserve(String slot, long maximumBytes) {
        return reserve(slot, maximumBytes, maximumBytes, 1);
    }

    synchronized Reservation reserve(String slot, long maximumBytes, long maximumWriteBytes, long maximumEntries) {
        requireWorkerOpen();
        validateSlot(slot);
        if (prepared.containsKey(slot) || pending.containsKey(slot)) {
            throw new AicException("E_ARTIFACT_CONFLICT", "Staging slot already reserved: " + slot);
        }
        if (maximumBytes < 0 || maximumWriteBytes < 0 || maximumEntries <= 0
                || maximumBytes > perFileLimit || maximumBytes > aggregateLimit - stored - reserved
                || prepared.size() + pending.size() >= fileLimit) {
            throw new AicException("E_LIMIT", "Staging reservation exceeds file or byte limits");
        }
        Path path = directory.resolve(slot);
        requireAbsent(path);
        R8Budget.Reservation bytes = budget.reserve(Map.of("total_artifact_bytes", maximumBytes,
                "filesystem_write_bytes", maximumWriteBytes), BigDecimal.ZERO);
        R8Budget.FileReservation entries;
        try {
            entries = budget.reserveFileEntries(stageRootIds, maximumEntries);
        } catch (RuntimeException e) {
            budget.settle(bytes, R8Budget.Settlement.PROVEN_UNSENT, BigDecimal.ZERO);
            throw e;
        }
        Reservation reservation = new Reservation(slot, path, maximumBytes, maximumWriteBytes, maximumEntries);
        reservations.put(slot,new SlotBudget(bytes,entries));
        pending.put(slot, reservation);
        reserved += maximumBytes;
        return reservation;
    }

    /** The admitted native process already holds the common byte and file ledger; do not reserve it twice. */
    synchronized Reservation reserveNativeSlot(R8EffectBroker.Lease lease,String slot,long maximumBytes,long maximumWriteBytes,long maximumEntries){
        requireWorkerOpen();validateSlot(slot);
        if(prepared.containsKey(slot)||pending.containsKey(slot))throw new AicException("E_ARTIFACT_CONFLICT","Native staging slot already reserved: "+slot);
        if(maximumBytes<0||maximumWriteBytes<0||maximumEntries<=0||maximumBytes>perFileLimit||maximumBytes>aggregateLimit-stored-reserved||prepared.size()+pending.size()>=fileLimit)
            throw new AicException("E_LIMIT","Native staging reservation exceeds file or byte limits");
        Reservation reservation=new Reservation(slot,directory.resolve(slot),maximumBytes,maximumWriteBytes,maximumEntries);
        requireAbsent(reservation.path());lease.requireNativeSlot(runId,reservation);
        nativeReservations.put(slot,lease);pending.put(slot,reservation);reserved+=maximumBytes;return reservation;
    }

    synchronized Prepared acceptSettledNativeSlot(R8EffectBroker.Lease lease,Reservation reservation,
                                                  R8ExecutionGuard.Outcome outcome,R8GuardedWriteReceipt receipt){
        requireWorkerOpen();
        try{
            if(reservation==null||pending.get(reservation.slot())!=reservation||nativeReservations.get(reservation.slot())!=lease)
                throw new AicException("E_SCHEMA","Native output lacks its exact reserved slot");
            lease.requireSettledNativeWrite(reservation,outcome,receipt);
            if(!matchingReceipt(reservation,outcome,receipt)||outcome.status()!=R8ExecutionGuard.Status.COMPLETE||receipt.state()!=R8GuardedWriteReceipt.State.KNOWN_COMPLETE)
                throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual native output has no complete guarded write evidence");
            if(receipt.finalFileBytes()>reservation.maximumBytes()||receipt.physicalWriteBytes()>reservation.maximumWriteBytes()||receipt.cumulativeCreatedEntries()>reservation.maximumEntries())
                throw new AicException("E_LIMIT","Native output exceeds its exact pre-reserved slot");
            BasicFileAttributes initial=Archive.fileAttributes(reservation.path());requirePrivateFile(reservation.path());
            if(!receipt.fileEntryIdentity().equals(R8Policy.stableFileIdentity(reservation.path()))||initial.size()!=receipt.finalFileBytes())throw new AicException("E_ARTIFACT_CONFLICT","Actual native file identity or extent differs");
            byte[] bytes=R8FileIdentity.read(reservation.path(),reservation.maximumBytes());BasicFileAttributes completed=Archive.fileAttributes(reservation.path());
            if(!receipt.fileEntryIdentity().equals(R8FileIdentity.identity(reservation.path()))||initial.size()!=completed.size()||!initial.lastModifiedTime().equals(completed.lastModifiedTime())||!Archive.sha256(bytes).equals(receipt.finalFileSha256()))
                throw new AicException("E_ARTIFACT_HASH","Native output differs from its actual cumulative write receipt");
            Prepared result=finishPrepared(reservation,bytes,completed);nativeReservations.remove(reservation.slot());settledNativeDigests.add(result.slot());return result;
        }catch(RuntimeException failure){poisoned=true;throw failure;}
    }

    synchronized void cancelSettledNativeSlot(R8EffectBroker.Lease lease,Reservation reservation){
        requireWorkerOpen();lease.requireSettledNativeUnstarted();
        if(reservation==null||pending.get(reservation.slot())!=reservation||nativeReservations.get(reservation.slot())!=lease)
            throw new AicException("E_SCHEMA","Unstarted native output lacks its exact reserved slot");
        requireAbsent(reservation.path());nativeReservations.remove(reservation.slot());pending.remove(reservation.slot());reserved-=reservation.maximumBytes();
    }

    synchronized void cancelSettledAbsentNativeSlot(R8EffectBroker.Lease lease,Reservation reservation){
        requireWorkerOpen();
        if(reservation==null||pending.get(reservation.slot())!=reservation||nativeReservations.get(reservation.slot())!=lease)
            throw new AicException("E_SCHEMA","Absent native output lacks its exact reserved slot");
        lease.requireSettledNativeAbsent(reservation);requireAbsent(reservation.path());nativeReservations.remove(reservation.slot());pending.remove(reservation.slot());reserved-=reservation.maximumBytes();
    }

    synchronized Prepared write(String slot, byte[] bytes) {
        if (bytes == null) throw new AicException("E_SCHEMA", "Missing artifact bytes");
        Reservation reservation = reserve(slot, bytes.length);
        return writeReserved(reservation,bytes);
    }

    /** One controller-owned sequential write consumes the original actual slot reservation. */
    synchronized Prepared writeReserved(Reservation reservation,byte[] bytes) {
        if(reservation==null||pending.get(reservation.slot)!=reservation||!reservations.containsKey(reservation.slot)||nativeReservations.containsKey(reservation.slot)||bytes==null)
            throw new AicException("E_SCHEMA","Actual controller-controlled slot reservation unavailable");
        if(bytes.length>reservation.maximumBytes||bytes.length>reservation.maximumWriteBytes||reservation.maximumEntries<1)
            throw new AicException("E_LIMIT","Actual controller artifact exceeds its pre-reserved limits");
        FileAttribute<?>[] attrs = controllerFileAttributes();
        try {
            requireWorkerOpen();
        } catch (AicException e) {
            settleUncreated(reservation);
            throw e;
        }
        try (FileChannel channel = FileChannel.open(reservation.path,
                Set.of(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE, NOFOLLOW), attrs)) {
            ByteBuffer data = ByteBuffer.wrap(bytes);
            while (data.hasRemaining()) {
                if (channel.write(data) <= 0) throw new IOException("Private write made no progress");
            }
            channel.force(true);
        } catch (FileAlreadyExistsException e) {
            settleUncreated(reservation);
            poisoned = true;
            throw new AicException("E_ARTIFACT_CONFLICT", "Staging slot already exists");
        } catch (IOException | UnsupportedOperationException e) {
            holdUnknown(reservation);
            throw new AicException("E_RESULT_COMMIT", "Private staging write failed");
        }
        Prepared file = verifyControlledWrite(reservation);
        if (!file.sha256.equals(Archive.sha256(bytes))) {
            poisoned = true;
            throw new AicException("E_ARTIFACT_HASH", "Staged bytes differ from worker content");
        }
        return file;
    }

    synchronized ImportRelay beginImportRelay(Reservation reservation) {
        requireWorkerOpen();
        if (reservation == null || pending.get(reservation.slot) != reservation || !reservation.slot.endsWith(".relay"))
            throw new AicException("E_SCHEMA", "Import relay lacks its actual pre-reserved slot");
        FileAttribute<?>[] attrs = controllerFileAttributes();
        try {
            return new ImportRelay(reservation, FileChannel.open(reservation.path,
                    Set.of(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE, NOFOLLOW), attrs));
        } catch (FileAlreadyExistsException collision) {
            settleUncreated(reservation); poisoned = true;
            throw new AicException("E_ARTIFACT_CONFLICT", "Private relay slot already exists");
        } catch (IOException | UnsupportedOperationException failure) {
            holdUnknown(reservation);
            throw new AicException("E_ENFORCEMENT_UNAVAILABLE", "Private relay creation unavailable");
        }
    }

    synchronized void writeImportChunk(ImportRelay relay, long offset, byte[] bytes) {
        requireWorkerOpen(); requireRelay(relay);
        if (relay.closedIdentity != null || offset != relay.forwarded || bytes == null || bytes.length < 1
                || bytes.length > R8GuardChannel.MAX_IMPORT_CHUNK_BYTES || bytes.length > relay.reservation.maximumBytes-relay.forwarded
                || bytes.length > relay.reservation.maximumWriteBytes-relay.forwarded)
            throw new AicException("E_LIMIT", "Import chunk exceeds ordered forwarding allowance");
        try {
            ByteBuffer buffer = ByteBuffer.wrap(bytes);
            while (buffer.hasRemaining()) {
                int count = relay.channel.write(buffer);
                if (count <= 0) throw new IOException("Import forwarding made no progress");
                relay.forwarded += count;
            }
        } catch (IOException failure) {
            failRelay(relay);
            throw new AicException("E_ENFORCEMENT_UNAVAILABLE", "Private import forwarding incomplete");
        }
    }

    synchronized void finishImportRelay(ImportRelay relay) {
        requireWorkerOpen(); requireRelay(relay);
        if (relay.closedIdentity != null || relay.forwarded != relay.reservation.maximumBytes)
            throw new AicException("E_SCHEMA", "Incomplete or repeated import relay finish");
        try {
            relay.channel.force(true); relay.channel.close();
            requirePrivateFile(relay.reservation.path);
            BasicFileAttributes actual = Archive.fileAttributes(relay.reservation.path);
            if (actual.size() != relay.forwarded) throw new AicException("E_ARTIFACT_CONFLICT", "Forwarded relay size differs");
            relay.closedIdentity = R8FileIdentity.identity(relay.reservation.path);
            relay.closedModified = actual.lastModifiedTime();
        } catch (IOException | AicException failure) {
            failRelay(relay);
            throw new AicException("E_ENFORCEMENT_UNAVAILABLE", "Actual import relay close not established");
        }
        // Reservation remains held until the independently observed worker digest.
    }

    private void requireRelay(ImportRelay relay) {
        if (relay == null || pending.get(relay.reservation.slot) != relay.reservation)
            throw new AicException("E_SCHEMA", "Unrecognized private import reservation");
    }

    private void failRelay(ImportRelay relay) {
        try { relay.channel.close(); } catch (IOException ignored) { /* unknown remains */ }
        holdUnknown(relay.reservation);
    }

    synchronized void abortImportRelay(ImportRelay relay, Reservation source, Reservation receipt) {
        if (relay != null && pending.get(relay.reservation.slot) == relay.reservation) failRelay(relay);
        if (source != null && pending.get(source.slot) == source) holdUnknown(source);
        if (receipt != null && pending.get(receipt.slot) == receipt) holdUnknown(receipt);
    }

    /** Actual bounded control metadata emitted by the admitted internal worker. */
    synchronized Prepared acceptWorkerMetadata(Reservation reservation,R8GuardChannel.Ref ref,
                                                R8ExecutionGuard.WorkerPipe pipe,R8ExecutionGuard.Sample current) {
        if(ref==null||reservation==null)throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual worker metadata reference unavailable");
        R8GuardWorker.MetadataSlot permit=new R8GuardWorker.MetadataSlot(reservation.slot,ref.artifactId(),ref.mediaType(),reservation.maximumBytes);
        return acceptObservedWorkerMetadata(reservation,permit,ref,pipe,current).item();
    }
    synchronized ObservedMetadata acceptObservedWorkerMetadata(Reservation reservation,R8GuardWorker.MetadataSlot permit,R8GuardChannel.Ref expected,
                                                               R8ExecutionGuard.WorkerPipe pipe,R8ExecutionGuard.Sample current){
        requireWorkerOpen();
        if(reservation==null || pending.get(reservation.slot)!=reservation || permit==null||!reservation.slot.equals(permit.slot())||reservation.maximumBytes!=permit.maxBytes()
                || !"application/json".equals(permit.mediaType()) || pipe==null || current==null || !current.complete()
                || !current.processIds().contains(pipe.pid()))
            throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual reserved control metadata or worker membership unavailable");
        try {
            requirePrivateFile(reservation.path);
            BasicFileAttributes before=Archive.fileAttributes(reservation.path);
            String fileIdentity=R8FileIdentity.identity(reservation.path);
            if(before.size()>reservation.maximumBytes||before.size()>reservation.maximumWriteBytes)throw new AicException("E_LIMIT","Actual worker metadata exceeds its reservation");
            byte[] bytes=R8FileIdentity.read(reservation.path,reservation.maximumBytes);
            BasicFileAttributes after=Archive.fileAttributes(reservation.path);
            R8GuardChannel.Ref actual=new R8GuardChannel.Ref(permit.artifactId(),Archive.sha256(bytes),bytes.length,permit.mediaType(),permit.slot());
            if(expected!=null&&!expected.equals(actual)||bytes.length!=before.size()||!fileIdentity.equals(R8FileIdentity.identity(reservation.path))||!sameFileAttributes(before,after))
                throw new AicException("E_ARTIFACT_HASH","Actual worker metadata differs from its reference");
            Json.parse(bytes); // Bounded control metadata is actual complete strict JSON, not a partial raw body.
            recordObservedUsage(reservation,bytes.length,bytes.length,1);
            Prepared item=finishPrepared(reservation,bytes,after);if(!fileIdentity.equals(item.fileKey()))throw new AicException("E_ARTIFACT_CONFLICT","Actual worker metadata identity changed during sealing");
            return new ObservedMetadata(item,actual);
        } catch(RuntimeException failure) {
            retainPartialObserved(reservation);poisoned=true;
            throw failure;
        }
    }

    /** A physical absence observation is usable only once the actual worker is quiescent. */
    synchronized boolean payloadFilesAbsent(Reservation payload,Reservation receipt){
        requireOwnedDirectory();requirePayloadReservations(payload,receipt);
        return Files.notExists(payload.path,NOFOLLOW)&&Files.notExists(receipt.path,NOFOLLOW);
    }
    synchronized boolean workerSlotAbsent(Reservation reservation){
        requireOwnedDirectory();if(reservation==null||pending.get(reservation.slot)!=reservation)throw new AicException("E_ARTIFACT_CONFLICT","Missing exact worker metadata reservation");
        return Files.notExists(reservation.path,NOFOLLOW);
    }
    /** Finalize an unreferenced metadata slot after actual worker quiescence. */
    synchronized boolean cancelUncreatedWorkerSlot(Reservation reservation){
        try{
            requireOwnedDirectory();if(reservation==null||pending.get(reservation.slot)!=reservation||!reservations.containsKey(reservation.slot)){poisoned=true;return false;}
            if(!Files.notExists(reservation.path,NOFOLLOW)){retainPartialObserved(reservation);poisoned=true;return false;}
            settleUncreated(reservation);return true;
        }catch(RuntimeException unavailable){retainUnresolvedWorkerSlot(reservation);return false;}
    }
    synchronized void retainUnresolvedWorkerSlot(Reservation reservation){retainPartialObserved(reservation);poisoned=true;}
    /** Controller validates actual worker receipt metadata and file identity only; payload hash comes from measured worker reread. */
    synchronized ProducedPayload acceptWorkerPayload(Reservation payload,Reservation receipt,R8GuardWorker.PayloadSlot permit,
                                                       R8GuardChannel.Ref expected,R8ExecutionGuard.WorkerPipe pipe,R8ExecutionGuard.Sample current,
                                                       Map<String,Object> identity,R8GuardChannel.Ref binding){
        requireWorkerOpen();requirePayloadReservations(payload,receipt);
        if(!payload.slot.equals(permit.slot())||!receipt.slot.equals(permit.receiptSlot())||payload.maximumBytes!=permit.maxBytes()
                ||receipt.maximumBytes!=permit.receiptMaxBytes()||pipe==null||current==null||!current.complete()||!current.processIds().contains(pipe.pid())
                ||!runId.equals(identity.get("run_id"))||binding==null)throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual worker payload slot or member unavailable");
        try{
            requirePrivateFile(receipt.path);BasicFileAttributes receiptBefore=Archive.fileAttributes(receipt.path);String receiptIdentity=R8FileIdentity.identity(receipt.path);
            byte[] proof=R8FileIdentity.read(receipt.path,receipt.maximumBytes);BasicFileAttributes receiptAfter=Archive.fileAttributes(receipt.path);
            if(!receiptIdentity.equals(R8FileIdentity.identity(receipt.path))||!sameFileAttributes(receiptBefore,receiptAfter)||proof.length!=receiptAfter.size())throw new AicException("E_ARTIFACT_CONFLICT","Actual worker payload receipt changed");
            Map<String,Object> m=Json.object(Json.parse(proof));
            if(!m.keySet().equals(Set.of("schema","run_identity","binding_ref","payload_ref","receipt_slot","receipt_artifact_id","worker_pid","worker_local_pid","worker_generation","written_bytes","write_operations","reread_bytes","created_entries","created_at","modified_at","worker_file_key"))
                    ||!"AIC.GuardedPayloadReceipt/1".equals(m.get("schema"))||!identity.equals(m.get("run_identity"))||!binding.wire().equals(m.get("binding_ref"))
                    ||!permit.receiptSlot().equals(m.get("receipt_slot"))||!permit.receiptArtifactId().equals(m.get("receipt_artifact_id"))
                    ||!Long.toString(pipe.pid()).equals(m.get("worker_pid"))||!String.valueOf(pipe.evidence().get("localPid")).equals(m.get("worker_local_pid"))||!pipe.processGeneration().equals(m.get("worker_generation")))
                throw new AicException("E_ARTIFACT_CONFLICT","Actual payload receipt identity differs");
            R8GuardChannel.Ref declared=R8GuardChannel.Ref.read(m.get("payload_ref"));long written=R8Budget.unsigned(m.get("written_bytes")),operations=R8Budget.unsigned(m.get("write_operations")),reread=R8Budget.unsigned(m.get("reread_bytes")),entries=R8Budget.unsigned(m.get("created_entries"));
            if(expected!=null&&!expected.equals(declared)||!permit.artifactId().equals(declared.artifactId())||!permit.mediaType().equals(declared.mediaType())||!permit.slot().equals(declared.location())
                    ||written!=declared.sizeBytes()||reread!=written||entries!=1||operations>written||written>0&&operations==0)
                throw new AicException("E_ARTIFACT_CONFLICT","Actual payload receipt extent, media or write observation differs");
            requirePrivateFile(payload.path);BasicFileAttributes before=Archive.fileAttributes(payload.path);String actualIdentity=R8FileIdentity.identity(payload.path);
            Map<String,Object> key=Json.object(m.get("worker_file_key"));
            if("KNOWN".equals(key.get("state"))){if(!key.keySet().equals(Set.of("state","value"))||Json.text(key.get("value")).isBlank()||before.fileKey()!=null&&!before.fileKey().toString().equals(key.get("value")))throw new AicException("E_ARTIFACT_CONFLICT","Actual worker payload file key differs");}
            else if(!"NOT_APPLICABLE".equals(key.get("state"))||!key.keySet().equals(Set.of("state","reason"))||Json.text(key.get("reason")).isBlank())throw new AicException("E_ARTIFACT_CONFLICT","Actual worker NIO file-key observation differs");
            BasicFileAttributes after=Archive.fileAttributes(payload.path);
            if(before.size()!=written||!sameFileAttributes(before,after)||!actualIdentity.equals(R8FileIdentity.identity(payload.path))
                    ||!before.creationTime().toInstant().toString().equals(m.get("created_at"))||!before.lastModifiedTime().toInstant().toString().equals(m.get("modified_at")))
                throw new AicException("E_ARTIFACT_CONFLICT","Actual payload identity, extent or generation differs from worker reread");
            recordObservedUsage(payload,written,written,entries);Prepared item=finishObserved(payload,written,declared.sha256(),after);
            if(!actualIdentity.equals(item.fileKey()))throw new AicException("E_ARTIFACT_CONFLICT","Actual payload identity changed while sealing");
            recordObservedUsage(receipt,proof.length,proof.length,1);Prepared evidence=finishPrepared(receipt,proof,receiptAfter);
            if(!receiptIdentity.equals(evidence.fileKey()))throw new AicException("E_ARTIFACT_CONFLICT","Actual payload receipt identity changed while sealing");
            return new ProducedPayload(item,evidence,declared);
        }catch(RuntimeException failure){
            retainUnresolvedPayload(payload,receipt);throw failure;
        }
    }
    /** Actual quiescence must be supplied by the caller; partial file/receipt never releases a hold. */
    synchronized boolean cancelUncreatedPayload(Reservation payload,Reservation receipt){
        try{
            requireOwnedDirectory();
            if(payload==null||receipt==null||payload==receipt)throw new AicException("E_ARTIFACT_CONFLICT","Missing exact two-file payload reservation");
            if(pending.get(payload.slot)!=payload||pending.get(receipt.slot)!=receipt||!reservations.containsKey(payload.slot)||!reservations.containsKey(receipt.slot)
                    ||!Files.notExists(payload.path,NOFOLLOW)||!Files.notExists(receipt.path,NOFOLLOW)){retainUnresolvedPayload(payload,receipt);return false;}
            settleUncreated(payload);settleUncreated(receipt);return true;
        }catch(RuntimeException unavailable){retainUnresolvedPayload(payload,receipt);return false;}
    }
    synchronized void retainUnresolvedPayload(Reservation payload,Reservation receipt){
        retainPartialObserved(payload);retainPartialObserved(receipt);
        poisoned=true;
    }
    private void retainPartialObserved(Reservation reservation){
        if(reservation==null||pending.get(reservation.slot)!=reservation||!reservations.containsKey(reservation.slot))return;
        SlotBudget charges=reservations.get(reservation.slot);
        try{
            requireOwnedDirectory();
            if(Files.isRegularFile(reservation.path,NOFOLLOW)){
                requirePrivateFile(reservation.path);BasicFileAttributes actual=Archive.fileAttributes(reservation.path);
                // Current file extent and one existing entry are observed lower bounds. Cumulative writes remain unresolved.
                try{budget.observeConsumption(charges.bytes,"total_artifact_bytes",actual.size());}catch(AicException knownLimit){/* Actual violation retained in budget. */}
                try{budget.consumeFileEntries(charges.entries,1);}catch(AicException knownLimit){/* Actual violation retained in budget. */}
            }
        }catch(RuntimeException unavailable){/* No synthetic size or entry charge. */}
        finally{holdUnknown(reservation);}
    }
    private void requirePayloadReservations(Reservation payload,Reservation receipt){
        if(payload==null||receipt==null||payload==receipt||pending.get(payload.slot)!=payload||pending.get(receipt.slot)!=receipt)throw new AicException("E_ARTIFACT_CONFLICT","Missing exact two-file payload reservation");
    }
    private static boolean sameFileAttributes(BasicFileAttributes a,BasicFileAttributes b){
        return b.isRegularFile()&&a.size()==b.size()&&a.creationTime().equals(b.creationTime())&&a.lastModifiedTime().equals(b.lastModifiedTime())&&java.util.Objects.equals(a.fileKey(),b.fileKey());
    }

    /** Accept the physical worker's immutable import receipt. Controller
     * verifies identity and count without hashing compiler payload. */
    synchronized Imported acceptImportedSource(ImportRelay relay, Reservation source, Reservation workerReceipt,
                                                 R8ExecutionGuard.WorkerPipe pipe, R8ExecutionGuard.Sample current,
                                                 R8GuardChannel.Ref binding, String inputId, String importId,
                                                 String callerDigest) {
        requireWorkerOpen(); requireRelay(relay);
        if (relay.closedIdentity == null || source == null || workerReceipt == null
                || pending.get(source.slot) != source || pending.get(workerReceipt.slot) != workerReceipt
                || !relay.reservation.slot.equals(source.slot + ".relay") || !workerReceipt.slot.equals(source.slot + ".receipt.json")
                || pipe == null || current == null || !current.complete() || !current.processIds().contains(pipe.pid()))
            throw new AicException("E_ENFORCEMENT_UNAVAILABLE", "Actual monitored worker or reserved import identity unavailable");
        try {
            requirePrivateFile(workerReceipt.path);
            byte[] receiptBytes = R8FileIdentity.read(workerReceipt.path,workerReceipt.maximumBytes);
            Map<String,Object> receipt = Json.object(Json.parse(receiptBytes));
            if (!receipt.keySet().equals(Set.of("schema","run_id","input_id","import_id","binding_ref","source_slot",
                    "size_bytes","sha256","worker_pid","worker_generation"))
                    || !"AIC.GuardedImportReceipt/1".equals(receipt.get("schema"))
                    || !runId.equals(receipt.get("run_id")) || !inputId.equals(receipt.get("input_id"))
                    || !importId.equals(receipt.get("import_id")) || !binding.wire().equals(receipt.get("binding_ref"))
                    || !source.slot.equals(receipt.get("source_slot")) || !Long.toString(pipe.pid()).equals(receipt.get("worker_pid"))
                    || !pipe.processGeneration().equals(receipt.get("worker_generation"))
                    || !Long.toString(relay.forwarded).equals(receipt.get("size_bytes")))
                throw new AicException("E_ARTIFACT_CONFLICT", "Worker import receipt identity differs");
            String digest = Json.text(receipt.get("sha256"));
            if (!digest.matches("[0-9a-f]{64}") || callerDigest != null && !callerDigest.equals(digest))
                throw new AicException("E_ARTIFACT_HASH", "Actual worker import digest differs");
            requirePrivateFile(source.path); requirePrivateFile(relay.reservation.path);
            BasicFileAttributes sourceAttrs=Archive.fileAttributes(source.path);
            BasicFileAttributes relayAttrs=Archive.fileAttributes(relay.reservation.path);
            if (sourceAttrs.size()!=relay.forwarded || relayAttrs.size()!=relay.forwarded
                    || !relay.closedIdentity.equals(R8FileIdentity.identity(relay.reservation.path))
                    || !relay.closedModified.equals(relayAttrs.lastModifiedTime()) || relay.forwarded>source.maximumBytes
                    || relay.forwarded>source.maximumWriteBytes || receiptBytes.length>workerReceipt.maximumWriteBytes)
                throw new AicException("E_ARTIFACT_CONFLICT", "Source or relay identity and reservation differ");
            recordObservedUsage(relay.reservation,relay.forwarded,relay.forwarded,1);
            Prepared relayItem=finishObserved(relay.reservation,relay.forwarded,digest,relayAttrs);
            recordObservedUsage(source,relay.forwarded,relay.forwarded,1);
            Prepared sourceItem=finishObserved(source,relay.forwarded,digest,sourceAttrs);
            recordObservedUsage(workerReceipt,receiptBytes.length,receiptBytes.length,1);
            Prepared receiptItem=finishPrepared(workerReceipt,receiptBytes,Archive.fileAttributes(workerReceipt.path));
            return new Imported(sourceItem,relayItem,receiptItem);
        } catch (AicException error) {
            if (reservations.containsKey(relay.reservation.slot)) holdUnknown(relay.reservation);
            if (reservations.containsKey(source.slot)) holdUnknown(source);
            if (reservations.containsKey(workerReceipt.slot)) holdUnknown(workerReceipt);
            throw error;
        }
    }

    private Prepared finishObserved(Reservation reservation,long bytes,String digest,BasicFileAttributes completed) {
        completed=sealWorkerFile(reservation.path,completed);
        Prepared item=new Prepared(reservation.slot,reservation.path,bytes,digest,
                R8FileIdentity.identity(reservation.path),completed.lastModifiedTime());
        pending.remove(reservation.slot); reserved-=reservation.maximumBytes; stored+=bytes;
        prepared.put(item.slot,item);
        measuredWorkerDigests.add(item.slot);
        return item;
    }

    // Used only after this in-process writer performs exactly one sequential write.
    // A tool-created file alone cannot prove cumulative filesystem write consumption.
    private Prepared verifyControlledWrite(Reservation reservation) {
        requireWorkerOpen();
        if (reservation == null || pending.get(reservation.slot) != reservation) {
            throw new AicException("E_SCHEMA", "Artifact lacks an actual staging reservation");
        }
        BasicFileAttributes completed;
        byte[] bytes;
        try {
            BasicFileAttributes initial = Archive.fileAttributes(reservation.path);
            requirePrivateFile(reservation.path);
            String initialIdentity = R8FileIdentity.identity(reservation.path);
            if (initial.size() > reservation.maximumBytes) {
                recordObservedUsage(reservation, initial.size(), initial.size(), 1);
                throw new AicException("E_LIMIT", "Artifact exceeds reserved bytes");
            }
            bytes = R8FileIdentity.read(reservation.path, reservation.maximumBytes);
            completed = Archive.fileAttributes(reservation.path);
            if (!initialIdentity.equals(R8FileIdentity.identity(reservation.path)) || initial.size() != completed.size()
                    || !initial.lastModifiedTime().equals(completed.lastModifiedTime()) || bytes.length != completed.size()) {
                throw new AicException("E_ARTIFACT_CONFLICT", "Staged artifact changed during verification");
            }
            recordObservedUsage(reservation, bytes.length, bytes.length, 1);
        } catch (AicException e) {
            if (reservations.containsKey(reservation.slot)) holdUnknown(reservation);
            poisoned = true;
            throw e;
        }
        return finishPrepared(reservation, bytes, completed);
    }

    private Prepared finishPrepared(Reservation reservation, byte[] bytes, BasicFileAttributes completed) {
        completed=sealWorkerFile(reservation.path,completed);
        Prepared item = new Prepared(reservation.slot, reservation.path, bytes.length, Archive.sha256(bytes),
                R8FileIdentity.identity(reservation.path), completed.lastModifiedTime());
        pending.remove(reservation.slot);
        reserved -= reservation.maximumBytes;
        stored += bytes.length;
        prepared.put(item.slot, item);
        return item;
    }

    synchronized Prepared acceptGuarded(Reservation reservation, R8ExecutionGuard.Outcome outcome,
                                        R8GuardedWriteReceipt receipt) {
        requireWorkerOpen();
        if (reservation == null || pending.get(reservation.slot) != reservation) {
            throw new AicException("E_SCHEMA", "Guarded artifact lacks its actual reservation");
        }
        if (outcome != null && !outcome.started() && runId.equals(outcome.runId()) && isAbsent(reservation.path)) {
            settleUncreated(reservation);
            throw new AicException("E_ENFORCEMENT_UNAVAILABLE", "Guarded writer did not start");
        }
        if (!matchingReceipt(reservation, outcome, receipt)) {
            holdUnknown(reservation);
            throw new AicException("E_ENFORCEMENT_UNAVAILABLE", "Actual guarded write receipt unavailable or mismatched");
        }
        if (outcome.status() != R8ExecutionGuard.Status.COMPLETE || receipt.state() != R8GuardedWriteReceipt.State.KNOWN_COMPLETE
                || !outcome.stop().complete() || !outcome.stop().quiescent()) {
            observePartial(reservation, receipt);
            holdUnknown(reservation);
            throw new AicException("E_ENFORCEMENT_UNAVAILABLE", "Guarded write did not reach complete verified settlement");
        }
        try {
            if (receipt.finalFileBytes() > reservation.maximumBytes || receipt.physicalWriteBytes() > reservation.maximumWriteBytes
                    || receipt.cumulativeCreatedEntries() > reservation.maximumEntries) {
                recordObservedUsage(reservation, receipt.finalFileBytes(), receipt.physicalWriteBytes(), receipt.cumulativeCreatedEntries());
                throw new AicException("E_LIMIT", "Guarded writer exceeded its pre-reserved limits");
            }
            BasicFileAttributes initial = Archive.fileAttributes(reservation.path);
            requirePrivateFile(reservation.path);
            if (!receipt.fileEntryIdentity().equals(R8Policy.stableFileIdentity(reservation.path))
                    || initial.size() != receipt.finalFileBytes()) {
                throw new AicException("E_ARTIFACT_CONFLICT", "Observed guarded file identity or size differs");
            }
            byte[] bytes = R8FileIdentity.read(reservation.path, reservation.maximumBytes);
            BasicFileAttributes completed = Archive.fileAttributes(reservation.path);
            if (!receipt.fileEntryIdentity().equals(R8FileIdentity.identity(reservation.path)) || initial.size() != completed.size()
                    || !initial.lastModifiedTime().equals(completed.lastModifiedTime())
                    || !Archive.sha256(bytes).equals(receipt.finalFileSha256())) {
                throw new AicException("E_ARTIFACT_HASH", "Guarded output differs from the actual write receipt");
            }
            recordObservedUsage(reservation, bytes.length, receipt.physicalWriteBytes(), receipt.cumulativeCreatedEntries());
            return finishPrepared(reservation, bytes, completed);
        } catch (AicException e) {
            if (reservations.containsKey(reservation.slot)) holdUnknown(reservation);
            poisoned = true;
            throw e;
        }
    }

    private boolean matchingReceipt(Reservation reservation, R8ExecutionGuard.Outcome outcome,
                                    R8GuardedWriteReceipt receipt) {
        if (outcome == null || receipt == null || outcome.stop() == null || !outcome.started()
                || !runId.equals(outcome.runId()) || !runId.equals(receipt.runId())
                || !outcome.operationId().equals(receipt.operationId()) || !reservation.slot.equals(receipt.slotId())
                || !reservation.path.equals(receipt.path())) return false;
        Object broker = outcome.stop().evidence().get("effectBroker");
        if (!(broker instanceof Map<?,?> proof) || !runId.equals(proof.get("runId"))
                || !outcome.operationId().equals(proof.get("operationId"))
                || !receipt.producerGuardIdentity().equals(proof.get("guardIdentity"))) return false;
        Object observed = proof.get("writeReceipts");
        return observed instanceof List<?> reports && reports.stream().anyMatch(report -> receipt.evidence().equals(report));
    }

    private void observePartial(Reservation reservation, R8GuardedWriteReceipt receipt) {
        SlotBudget charges = reservations.get(reservation.slot);
        if (receipt.finalFileBytes() != null) {
            try { budget.observeConsumption(charges.bytes, "total_artifact_bytes", receipt.finalFileBytes()); }
            catch (AicException e) { /* Ledger retains the known violation. */ }
        }
        try { budget.observeConsumption(charges.bytes, "filesystem_write_bytes", receipt.physicalWriteBytes()); }
        catch (AicException e) { /* Ledger retains the known violation. */ }
        try { budget.consumeFileEntries(charges.entries,receipt.cumulativeCreatedEntries()); }
        catch (AicException e) { /* Ledger retains the known violation. */ }
    }

    synchronized void cancelNotCreated(Reservation reservation) {
        requireWorkerOpen();
        if (reservation == null || pending.get(reservation.slot) != reservation) {
            throw new AicException("E_SCHEMA", "Unrecognized staging reservation");
        }
        requireAbsent(reservation.path);
        settleUncreated(reservation);
    }

    private void settleUncreated(Reservation reservation) {
        SlotBudget charges = reservations.remove(reservation.slot);
        budget.settle(charges.bytes, R8Budget.Settlement.PROVEN_UNSENT, BigDecimal.ZERO);
        budget.settleFileEntries(charges.entries, R8Budget.Settlement.PROVEN_UNSENT);
        pending.remove(reservation.slot);
        reserved -= reservation.maximumBytes;
    }

    private void holdUnknown(Reservation reservation) {
        SlotBudget charges = reservations.remove(reservation.slot);
        if (charges != null) {
            budget.settle(charges.bytes, R8Budget.Settlement.UNKNOWN, null);
            budget.settleFileEntries(charges.entries, R8Budget.Settlement.UNKNOWN);
        }
        poisoned = true;
    }

    private void recordObservedUsage(Reservation reservation, long artifactSize, long writes, long entries) {
        SlotBudget charges = reservations.get(reservation.slot);
        AicException failure = null;
        try { budget.observeConsumption(charges.bytes, "total_artifact_bytes", artifactSize); }
        catch (AicException e) { failure = e; }
        try { budget.observeConsumption(charges.bytes, "filesystem_write_bytes", writes); }
        catch (AicException e) { failure = e; }
        try { budget.consumeFileEntries(charges.entries,entries); }
        catch (AicException e) { failure = e; }
        budget.settle(charges.bytes, R8Budget.Settlement.KNOWN_COMPLETE, BigDecimal.ZERO);
        budget.settleFileEntries(charges.entries, R8Budget.Settlement.KNOWN_COMPLETE);
        reservations.remove(reservation.slot);
        if (failure != null) throw failure;
    }

    /** Complete all worker-side content verification and test hard links inside private storage. */
    synchronized void seal() {
        requireWorkerOpen();
        if (!pending.isEmpty() || prepared.isEmpty()) {
            throw new AicException("E_RESULT_COMMIT", "Not all staging slots were verified");
        }
        try (var entries = Files.newDirectoryStream(directory)) {
            for (Path entry : entries) {
                Prepared artifact = prepared.get(entry.getFileName().toString());
                if (artifact == null || !artifact.path.equals(entry)) {
                    throw new AicException("E_ARTIFACT_CONFLICT", "Unexpected private staging entry");
                }
            }
        } catch (IOException e) {
            throw new AicException("E_RESULT_COMMIT", "Private staging enumeration failed");
        }
        for (Prepared item : prepared.values()) {
            verifyIdentity(item);
            if(measuredWorkerDigests.contains(item.slot))continue; // Actual guarded worker already reread and digested these payload bytes.
            byte[] bytes = R8FileIdentity.read(item.path, item.bytes);
            if (bytes.length != item.bytes || !Archive.sha256(bytes).equals(item.sha256)) {
                throw new AicException("E_ARTIFACT_HASH", "Staged content changed before sealing");
            }
        }
        probeNoReplace(prepared.values().iterator().next());
        sealed = true;
    }

    private void probeNoReplace(Prepared source) {
        if (prepared.size() >= fileLimit) {
            throw new AicException("E_LIMIT", "No file-entry allowance for publication preflight");
        }
        Path probe = directory.resolve(".aic-link-probe-" + UUID.randomUUID());
        requireAbsent(probe);
        R8Budget.FileReservation probeEntry = budget.reserveFileEntries(stageRootIds, 1);
        boolean linked = false;
        try {
            requireWorkerOpen();
        } catch (AicException e) {
            budget.settleFileEntries(probeEntry,R8Budget.Settlement.PROVEN_UNSENT);
            throw e;
        }
        try {
            Files.createLink(probe, source.path);
            budget.consumeFileEntries(probeEntry,1);
            budget.settleFileEntries(probeEntry,R8Budget.Settlement.KNOWN_COMPLETE);
            linked = true;
            Archive.fileAttributes(probe);
            if (!source.fileKey.equals(R8FileIdentity.identity(probe))) {
                throw new AicException("E_ENFORCEMENT_UNAVAILABLE", "Hard-link identity not established");
            }
            requireOwnedDirectory();
            Files.delete(probe); // verified private temporary probe
        } catch (FileAlreadyExistsException e) {
            if (!linked) budget.settleFileEntries(probeEntry,R8Budget.Settlement.PROVEN_UNSENT);
            poisoned = true;
            throw new AicException("E_ARTIFACT_CONFLICT", "Publication preflight slot conflicted");
        } catch (IOException | UnsupportedOperationException e) {
            if (!linked) budget.settleFileEntries(probeEntry,R8Budget.Settlement.UNKNOWN);
            poisoned = true;
            throw new AicException("E_ENFORCEMENT_UNAVAILABLE", "Atomic no-replace unavailable on staging volume");
        }
    }

    /** Minimal publisher action after actual guarded-worker completion. */
    synchronized Publication publish(Prepared item, Path destination,
                                     R8ExecutionGuard.PublicationProof proof) {
        Publication actual=publishOnce(item,destination,proof,false);
        if(actual.state()==PublicationState.COMMITTED)observedPublications.put(actual,item);
        return actual;
    }

    /** Direct compile's explicit output path is a no-replace alias of the
     * unchanged measured payload. It is not the ordinary result marker. */
    synchronized Publication publishOutputAlias(Prepared item,Path destination,R8ExecutionGuard.PublicationProof proof){
        if(item==null||prepared.get(item.slot)!=item||!(measuredWorkerDigests.contains(item.slot)||settledNativeDigests.contains(item.slot))
                ||poisoned||!pending.isEmpty()||!outputAliasesAttempted.add(item))
            throw new AicException("E_RESULT_COMMIT","Actual one-shot measured compile output unavailable");
        if(proof==null||!runId.equals(proof.runId()))throw new AicException("E_RESULT_COMMIT","Missing exact guarded-run output proof");
        proof.requireEligible();retireSharedAccess(proof);verifyIdentity(item);
        probeNoReplace(item);
        Publication actual=publishOnce(item,destination,proof,true);
        if(actual.state()==PublicationState.COMMITTED)observedPublications.put(actual,item);
        return actual;
    }

    synchronized void requireObservedPublication(Prepared item,Publication actual){
        if(actual==null||observedPublications.get(actual)!=item||actual.state()!=PublicationState.COMMITTED)
            throw new AicException("E_RESULT_COMMIT","Actual committed marker occurrence unavailable");
        if(item==null||prepared.get(item.slot)!=item)throw new AicException("E_RESULT_COMMIT","Actual registered prepared marker unavailable");
    }
    synchronized void verifyPublishedIdentity(Prepared item,Publication actual) {
        requireObservedPublication(item,actual);
        verifyPreparedIdentity(item);
        Path target=grant.requireRoot(R8Policy.RootAccess.COMMIT_DESTINATION,actual.destination(),true);
        BasicFileAttributes current=Archive.fileAttributes(target);
        if(!item.fileKey.equals(R8FileIdentity.identity(target))||current.size()!=item.bytes
                ||!item.modified.equals(current.lastModifiedTime())||!item.sha256.equals(actual.sha256()))
            throw new AicException("E_ARTIFACT_CONFLICT","Current committed marker identity differs");
    }

    private Publication publishOnce(Prepared item, Path destination,
                                     R8ExecutionGuard.PublicationProof proof,boolean measuredOutputAlias) {
        if ((!sealed&&!measuredOutputAlias) || item == null || prepared.get(item.slot) != item) {
            throw new AicException("E_RESULT_COMMIT", "Publication requires verified sealed staging");
        }
        if (proof == null || !runId.equals(proof.runId())) {
            throw new AicException("E_RESULT_COMMIT", "Missing exact guarded-run publication proof");
        }
        proof.requireEligible();
        retireSharedAccess(proof);
        if (!budget.evidenceComplete() || budget.limitViolated()) {
            throw new AicException("E_ENFORCEMENT_UNAVAILABLE", "Required worker resource accounting not complete");
        }
        grant.require(R8Policy.Action.COMMIT_ARTIFACT);
        Path target = grant.requireRoot(R8Policy.RootAccess.COMMIT_DESTINATION, destination, false);
        if (target.startsWith(directory) || target.getParent() == null) {
            throw new AicException("E_ACTION_NOT_ALLOWED", "Publication destination aliases staging");
        }
        requireOwnedDirectory();
        verifyIdentity(item);
        Archive.directoryAttributes(target.getParent());
        String parentIdentity=R8FileIdentity.identity(target.getParent());
        if (!R8FileIdentity.sameVolume(item.path,target.getParent())) {
            throw new AicException("E_ENFORCEMENT_UNAVAILABLE", "Publication requires verified staging volume");
        }
        if (!isAbsent(target)) {
            return new Publication(PublicationState.CONFLICT, target, item.sha256, null,Instant.now(),
                    false, "E_ARTIFACT_CONFLICT");
        }
        grant.require(R8Policy.Action.COMMIT_ARTIFACT);
        grant.requireRoot(R8Policy.RootAccess.COMMIT_DESTINATION, target, false);
        if (!parentIdentity.equals(R8FileIdentity.identity(target.getParent()))) {
            throw new AicException("E_ARTIFACT_CONFLICT", "Publication directory changed before start");
        }
        Set<String> destinationRoots = grant.coveringRootIdentities(R8Policy.RootAccess.COMMIT_DESTINATION, target, false);
        R8Budget.FileReservation publicationEntry = budget.reserveFileEntries(destinationRoots,1);
        try {
            grant.require(R8Policy.Action.COMMIT_ARTIFACT);
            grant.requireRoot(R8Policy.RootAccess.COMMIT_DESTINATION, target, false);
            budget.requireCommitStart();
        } catch (AicException e) {
            budget.settleFileEntries(publicationEntry,R8Budget.Settlement.PROVEN_UNSENT);
            throw e;
        }
        Instant actualStart=Instant.now();
        try {
            Files.createLink(target, item.path);
        } catch (FileAlreadyExistsException e) {
            budget.settleFileEntries(publicationEntry,R8Budget.Settlement.PROVEN_UNSENT);
            return new Publication(PublicationState.CONFLICT, target, item.sha256,actualStart, Instant.now(),
                    budget.deadlineReached(), "E_ARTIFACT_CONFLICT");
        } catch (IOException | UnsupportedOperationException e) {
            // An action can succeed although its completion is unobserved.
            Publication observed = observeUncertainPublication(item, target, budget,actualStart);
            if (observed.state == PublicationState.COMMITTED) {
                String accounting = settlePublishedEntry(publicationEntry);
                if (accounting != null) return new Publication(PublicationState.COMMITTED, target, item.sha256,
                        actualStart,observed.observedAt, observed.deadlineExceeded, accounting);
            } else {
                budget.settleFileEntries(publicationEntry,R8Budget.Settlement.UNKNOWN);
            }
            return observed;
        }
        // Success is the actual commit fact, even when the deadline passed or a later
        // independent observation is unavailable. Neither can undo the installed marker.
        Instant observed = Instant.now();
        boolean exceeded = budget.deadlineReached();
        String diagnostic = settlePublishedEntry(publicationEntry);
        try {
            BasicFileAttributes actual = Archive.fileAttributes(target);
            if (!item.fileKey.equals(R8FileIdentity.identity(target)) || actual.size() != item.bytes
                    || !actual.lastModifiedTime().equals(item.modified)) {
                if (diagnostic == null) diagnostic = "E_ARTIFACT_CONFLICT";
            }
        } catch (AicException e) {
            if (diagnostic == null) diagnostic = "E_RESULT_COMMIT";
        }
        return new Publication(PublicationState.COMMITTED, target, item.sha256,actualStart, observed, exceeded, diagnostic);
    }

    private String settlePublishedEntry(R8Budget.FileReservation reservation) {
        try {
            budget.consumeFileEntries(reservation,1);
            budget.settleFileEntries(reservation,R8Budget.Settlement.KNOWN_COMPLETE);
            return null;
        } catch (RuntimeException e) {
            try { budget.settleFileEntries(reservation,R8Budget.Settlement.UNKNOWN); }
            catch (RuntimeException ignored) { /* Preserve known commit fact; no retry. */ }
            return "E_RESULT_COMMIT";
        }
    }

    private Publication observeUncertainPublication(Prepared item, Path target, R8Budget budget,Instant actualStart) {
        Instant observed = Instant.now();
        boolean exceeded = budget.deadlineReached();
        try {
            BasicFileAttributes actual = Archive.fileAttributes(target);
            if (item.fileKey.equals(R8FileIdentity.identity(target)) && actual.size() == item.bytes
                    && actual.lastModifiedTime().equals(item.modified)) {
                return new Publication(PublicationState.COMMITTED, target, item.sha256,actualStart, observed, exceeded, null);
            }
        } catch (AicException e) {
            // Do not infer non-publication from a missing or unreadable observation.
        }
        return new Publication(PublicationState.UNKNOWN, target, item.sha256,actualStart, observed, exceeded, "E_RESULT_COMMIT");
    }

    private void requireWorkerOpen() {
        if (sealed || poisoned) throw new AicException("E_ARTIFACT_CONFLICT", "Private staging is sealed or failed verification");
        grant.require(R8Policy.Action.WRITE_STAGING);
        requireOwnedDirectory();
    }

    private void requireOwnedDirectory() {
        grant.requireRoot(R8Policy.RootAccess.CREATE_PRIVATE, root, true);
        Archive.directoryAttributes(directory);
        try {
            if (!directoryKey.equals(R8FileIdentity.identity(directory))
                    || !(windowsAccess==null?Archive.privateDirectory(directory,posix)
                        :workerAccessRetired?windowsAccess.ownerDirectoryMatches(directory):windowsAccess.directoryMatches(directory))
                    || !owner.equals(Files.getOwner(directory, NOFOLLOW))) {
                throw new AicException("E_ARTIFACT_CONFLICT", "Owned staging directory changed");
            }
        } catch (IOException e) {
            throw new AicException("E_ENFORCEMENT_UNAVAILABLE", "Cannot verify staging owner");
        }
    }

    private void verifyIdentity(Prepared item) {
        BasicFileAttributes actual = Archive.fileAttributes(item.path);
        requirePrivateFile(item.path);
        if (!item.fileKey.equals(R8FileIdentity.identity(item.path)) || item.bytes != actual.size()
                || !item.modified.equals(actual.lastModifiedTime())) {
            throw new AicException("E_ARTIFACT_CONFLICT", "Staged file identity changed");
        }
    }

    private void requirePrivateFile(Path path) {
        try {
            if (!owner.equals(Files.getOwner(path, NOFOLLOW))) {
                throw new AicException("E_ARTIFACT_CONFLICT", "Private file owner changed");
            }
            if (posix) {
                var permissions = Files.getPosixFilePermissions(path, NOFOLLOW);
                if (!permissions.contains(java.nio.file.attribute.PosixFilePermission.OWNER_READ)
                        || permissions.stream().anyMatch(permission -> !permission.name().startsWith("OWNER_"))) {
                    throw new AicException("E_ENFORCEMENT_UNAVAILABLE", "Private artifact permissions not owner-only");
                }
            } else if (!(windowsAccess==null?Archive.privateDirectory(path,false)
                    :workerAccessRetired?windowsAccess.ownerFileMatches(path):windowsAccess.fileMatches(path))) {
                throw new AicException("E_ENFORCEMENT_UNAVAILABLE", "Private artifact ACL not owner-only");
            }
        } catch (IOException | UnsupportedOperationException e) {
            throw new AicException("E_ENFORCEMENT_UNAVAILABLE", "Cannot establish private artifact permissions");
        }
    }

    private FileAttribute<?>[] controllerFileAttributes() {
        if(posix)return new FileAttribute<?>[]{PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------"))};
        if(windowsAccess!=null){
            if(!workerAccessRetired)return new FileAttribute<?>[]{windowsAccess.controllerFileAttribute()};
            try{return new FileAttribute<?>[]{Archive.ownerOnlyAcl(directory)};}
            catch(IOException failure){throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Retired private stage owner ACL unavailable");}
        }
        return new FileAttribute<?>[0];
    }

    private BasicFileAttributes sealWorkerFile(Path path,BasicFileAttributes before) {
        if(windowsAccess==null||workerAccessRetired)return before;
        try {
            windowsAccess.sealFile(path);
            BasicFileAttributes after=Archive.fileAttributes(path);
            if(before.size()!=after.size()||!before.lastModifiedTime().equals(after.lastModifiedTime()))
                throw new AicException("E_ARTIFACT_CONFLICT","Worker file changed during actual ACL sealing");
            return after;
        }catch(RuntimeException failure){poisoned=true;throw failure;}
    }

    /** Remove this completed run's package access before ordinary visibility. */
    synchronized void retireSharedAccess(R8ExecutionGuard.PublicationProof proof) {
        if(windowsAccess==null||workerAccessRetired)return;
        if(proof==null||!runId.equals(proof.runId()))throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual run quiescence proof required");
        proof.requireEligible();
        requireOwnedDirectory();
        if(poisoned||!pending.isEmpty())throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Shared stage has unresolved slots");
        try {
            try(var entries=Files.newDirectoryStream(directory)){
                for(Path entry:entries){
                    Prepared item=prepared.get(entry.getFileName().toString());
                    if(item==null||!item.path.equals(entry))throw new AicException("E_ARTIFACT_CONFLICT","Unregistered shared stage entry");
                    verifyIdentity(item);
                }
            }
            for(Prepared item:prepared.values())windowsAccess.revokeFile(item.path);
            windowsAccess.revokeDirectory(directory);
            workerAccessRetired=true;
            requireOwnedDirectory();
            for(Prepared item:prepared.values())verifyIdentity(item);
        }catch(IOException|RuntimeException failure){
            poisoned=true;
            throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Shared worker access retirement was not established");
        }
    }

    private static void validateSlot(String slot) {
        if (slot == null || slot.length() > 128 || !slot.matches("[A-Za-z0-9][A-Za-z0-9._-]*")
                || slot.endsWith(".") || slot.endsWith(" ")) {
            throw new AicException("E_ACTION_NOT_ALLOWED", "Invalid private staging slot");
        }
        String base = slot.split("\\.", 2)[0].toUpperCase(java.util.Locale.ROOT);
        if (Set.of("CON", "PRN", "AUX", "NUL").contains(base) || base.matches("COM[1-9]|LPT[1-9]")) {
            throw new AicException("E_ACTION_NOT_ALLOWED", "Reserved platform device name");
        }
    }

    private static void requireAbsent(Path path) {
        if (!isAbsent(path)) throw new AicException("E_ARTIFACT_CONFLICT", "Existing artifact protected");
    }

    private static boolean isAbsent(Path path) {
        try {
            Files.readAttributes(path, BasicFileAttributes.class, NOFOLLOW);
            return false;
        } catch (NoSuchFileException e) {
            return true;
        } catch (IOException | UnsupportedOperationException e) {
            throw new AicException("E_ENFORCEMENT_UNAVAILABLE", "Cannot establish artifact absence");
        }
    }
}
