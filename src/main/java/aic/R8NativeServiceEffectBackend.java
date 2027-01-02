package aic;

import aic.R8EffectBroker.EffectKey;
import aic.R8GuardChannel.Ref;
import aic.R8NativeServiceEvidenceRegistry.Key;
import aic.R8NativeServiceEvidenceRegistry.Ticket;
import java.io.IOException;
import java.nio.file.Path;
import java.util.Map;

/** Native side-effect operations consumed by the shared service terminal publisher. */
abstract class R8NativeServiceEffectBackend {
    abstract R8LinuxServiceEffects.OpenAdmission inspectOpen(EffectKey effect, Path root, byte[] relative,
            R8LinuxServiceEffects.OpenMode mode, R8Policy.RootAccess rootAccess, String expectedRoot, long deadline) throws IOException;
    abstract R8LinuxServiceEffects.OpenAdmission inspectIdentity(EffectKey effect, Path root, byte[] relative,
            R8Policy.RootAccess rootAccess, String expectedRoot, long deadline) throws IOException;
    abstract R8LinuxServiceCallback.DeleteRefusal deleteStartPermission(EffectKey effect, long deadline);
    abstract R8LinuxServiceEffects.DeleteInspection inspectDelete(EffectKey effect, Path root, byte[] relative,
            R8Policy.RootAccess rootAccess, String expectedRoot, long deadline) throws IOException;
    abstract R8LinuxServiceEffects.IdentityKey identityForClaim(Path root, byte[] relative, String observationId,
            String rootIdentity, String identitySha256) throws IOException;
    abstract EffectKey countedEffect(R8LinuxServiceEffects.HandleKey handle, String effectId, String service);
    abstract EffectKey seekEffect(R8LinuxServiceEffects.HandleKey handle, String effectId);
    abstract EffectKey flushEffect(R8LinuxServiceEffects.HandleKey handle, String effectId);
    abstract EffectKey closeEffect(R8LinuxServiceEffects.HandleKey handle, String effectId);
    abstract R8LinuxServiceEffects.IdentityKey heldIdentity(R8LinuxServiceEffects.Result terminal) throws IOException;
    abstract void verifyIdentityRetired(R8LinuxServiceEffects.IdentityKey key);
    abstract void verifyIdentityHeld(R8LinuxServiceEffects.IdentityKey key) throws IOException;
    abstract R8LinuxServiceEffects.HandleKey verifyOpened(EffectKey effect, R8LinuxServiceEffects.OpenAdmission expected,
            R8LinuxServiceEffects.OpenMode mode, R8LinuxServiceEffects.Result terminal) throws IOException;
    abstract void verifyClosed(R8LinuxServiceEffects.HandleKey handle, EffectKey effect, R8LinuxServiceEffects.Result terminal);
    abstract R8LinuxServiceEffects.Result open(Ticket ticket, EffectKey effect, Path root, byte[] relative,
            R8LinuxServiceEffects.OpenMode mode, Map<String,Long> otherCounters, Map<String,Long> otherFiles,
            R8LinuxServiceEffects.OpenAdmission expected, long deadline);
    abstract R8LinuxServiceEffects.Result observeIdentity(Ticket ticket, EffectKey effect, Path root, byte[] relative,
            R8LinuxServiceEffects.OpenAdmission expected, long deadline);
    abstract R8LinuxServiceEffects.Result delete(Ticket ticket, EffectKey effect, Path root, byte[] relative,
            R8LinuxServiceEffects.IdentityKey expected, R8LinuxServiceEffects.OpenAdmission admittedPath, long deadline);
    abstract R8LinuxServiceEffects.Result read(Ticket ticket, EffectKey effect, R8LinuxServiceEffects.HandleKey handle,
            long requested, Map<String,Long> otherCounters, long deadline);
    abstract R8LinuxServiceEffects.Result write(Ticket ticket, EffectKey effect, R8LinuxServiceEffects.HandleKey handle,
            byte[] bytes, Map<String,Long> otherCounters, long deadline);
    abstract R8LinuxServiceEffects.Result seek(Ticket ticket, EffectKey effect, R8LinuxServiceEffects.HandleKey handle,
            long offset, R8LinuxServiceEffects.Origin origin, long deadline);
    abstract R8LinuxServiceEffects.Result flush(Ticket ticket, EffectKey effect, R8LinuxServiceEffects.HandleKey handle,
            long deadline);
    abstract R8LinuxServiceEffects.Result closeHandle(Ticket ticket, EffectKey effect,
            R8LinuxServiceEffects.HandleKey handle, long deadline);
    abstract R8LinuxServiceEffects.CountedAdmission inspectCounted(R8LinuxServiceEffects.HandleKey handle, EffectKey effect,
            boolean receiving, long requested, long deadline) throws IOException;
    abstract void preflightCountedCounters(R8LinuxServiceEffects.CountedAdmission admitted,
            Map<String,Long> otherCounters, long deadline) throws IOException;
    abstract R8LinuxServiceEffects.Result countedResourceRefusal(R8LinuxServiceEffects.CountedAdmission admitted,
            Map<String,Long> otherCounters, long deadline) throws IOException;
    abstract R8LinuxServiceEffects.SeekAdmission inspectSeek(R8LinuxServiceEffects.HandleKey handle, EffectKey effect,
            R8LinuxServiceEffects.Origin origin, long deadline) throws IOException;
    abstract R8LinuxServiceEffects.CloseAdmission inspectClose(R8LinuxServiceEffects.HandleKey handle, EffectKey effect,
            long deadline) throws IOException;
    abstract R8LinuxServiceEffects.FlushAdmission inspectFlush(R8LinuxServiceEffects.HandleKey handle, EffectKey effect,
            long deadline) throws IOException;
    abstract Ref holdOpenUnresolved(Key ticket, EffectKey effect, R8LinuxServiceEffects.Result terminal, Ref observation);
    abstract Ref holdCountedUnresolved(R8LinuxServiceEffects.CountedAdmission admitted,
            R8LinuxServiceEffects.Result terminal, Ref controllerObservation);
    abstract Ref holdCloseUnresolved(R8LinuxServiceEffects.HandleKey handle, EffectKey effect,
            R8LinuxServiceEffects.Result terminal, Ref observation);
}
