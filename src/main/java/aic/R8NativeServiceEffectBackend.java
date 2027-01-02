package aic;

import aic.R8EffectBroker.EffectKey;
import aic.R8GuardChannel.Ref;
import aic.R8NativeServiceEvidenceRegistry.Key;
import aic.R8NativeServiceEvidenceRegistry.Ticket;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.file.Path;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/** Host-neutral typed effect boundary consumed by the shared native service terminal publisher. */
abstract class R8NativeServiceEffectBackend {
    enum OpenMode { OPEN_EXISTING_R,OPEN_EXISTING_W,OPEN_EXISTING_RW,CREATE_NEW_RW,APPEND_EXISTING,TRUNCATE_EXISTING_W }
    enum Origin { BEGIN,CURRENT,END }
    record HandleKey(BigInteger id,BigInteger generation){
        HandleKey{require(id.signum()>0&&generation.signum()>0,"Actual owned service handle identity missing");}
    }
    record IdentityKey(HandleKey lease,String rootIdentity,String pathSha256,String identitySha256,Ref observation){ }
    record Result(R8EffectRuntime.Start start,R8EffectRuntime.Kind kind,int nativeError,Ref evidence,Map<String,Object> facts,byte[] returned){
        Result{facts=Collections.unmodifiableMap(new LinkedHashMap<>(facts));returned=returned==null?null:returned.clone();}
        @Override public byte[] returned(){return returned==null?null:returned.clone();}
    }
    record SeekAdmission(HandleKey handle,String fileSlot,EffectKey effect,long cursor,long originBase,Ref evidence){ }
    record CloseAdmission(HandleKey handle,String fileSlot,EffectKey effect,Ref evidence){ }
    record FlushAdmission(HandleKey handle,String fileSlot,EffectKey effect,R8RootedFileIdentity identity,long cursor,Ref evidence){ }
    record CountedAdmission(HandleKey handle,String fileSlot,EffectKey effect,long requested,boolean receiving,Ref evidence){ }
    record OpenAdmission(String fileSlot,String pathSha256,String rootIdentity,R8Policy.RootAccess rootAccess,
            R8RootedFileIdentity rootFileIdentity,R8RootedFileIdentity parentFileIdentity,R8RootedFileIdentity target,Ref evidence){ }
    record DeleteRefusal(R8NativeFileBroker.Failure failure,Ref evidence,int nativeErrno){
        DeleteRefusal(R8NativeFileBroker.Failure failure,Ref evidence){this(failure,evidence,0);}
        DeleteRefusal{require(failure!=null&&evidence!=null&&nativeErrno>=0,"Actual prestart observed native errno differs");}
    }
    record DeleteInspection(OpenAdmission admission,DeleteRefusal refusal){
        DeleteInspection{require((admission==null)!=(refusal==null),"Actual delete preflight has no definitive bound decision");}
    }

    abstract OpenAdmission inspectOpen(EffectKey effect,Path root,byte[] relative,OpenMode mode,
            R8Policy.RootAccess rootAccess,String expectedRoot,long deadline)throws IOException;
    abstract OpenAdmission inspectIdentity(EffectKey effect,Path root,byte[] relative,
            R8Policy.RootAccess rootAccess,String expectedRoot,long deadline)throws IOException;
    abstract DeleteRefusal deleteStartPermission(EffectKey effect,long deadline);
    abstract DeleteInspection inspectDelete(EffectKey effect,Path root,byte[] relative,
            R8Policy.RootAccess rootAccess,String expectedRoot,long deadline)throws IOException;
    abstract IdentityKey identityForClaim(Path root,byte[] relative,String observationId,String rootIdentity,String identitySha256)throws IOException;
    abstract EffectKey countedEffect(HandleKey handle,String effectId,String service);
    void registerConsole(HandleKey handle,String resourceId,boolean receiving,long deadline)throws IOException{throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual inherited console endpoint is unavailable on this host");}
    abstract EffectKey seekEffect(HandleKey handle,String effectId);
    abstract EffectKey flushEffect(HandleKey handle,String effectId);
    abstract EffectKey closeEffect(HandleKey handle,String effectId);
    abstract IdentityKey heldIdentity(Result terminal)throws IOException;
    abstract void verifyIdentityRetired(IdentityKey key);
    abstract void verifyIdentityHeld(IdentityKey key)throws IOException;
    abstract HandleKey verifyOpened(EffectKey effect,OpenAdmission expected,OpenMode mode,Result terminal)throws IOException;
    abstract void verifyClosed(HandleKey handle,EffectKey effect,Result terminal);
    abstract Result open(Ticket ticket,EffectKey effect,Path root,byte[] relative,OpenMode mode,
            Map<String,Long> otherCounters,Map<String,Long> otherFiles,OpenAdmission expected,long deadline);
    abstract Result observeIdentity(Ticket ticket,EffectKey effect,Path root,byte[] relative,OpenAdmission expected,long deadline);
    abstract Result delete(Ticket ticket,EffectKey effect,Path root,byte[] relative,IdentityKey expected,OpenAdmission admittedPath,long deadline);
    abstract Result read(Ticket ticket,EffectKey effect,HandleKey handle,long requested,Map<String,Long> otherCounters,long deadline);
    abstract Result write(Ticket ticket,EffectKey effect,HandleKey handle,byte[] bytes,Map<String,Long> otherCounters,long deadline);
    abstract Result seek(Ticket ticket,EffectKey effect,HandleKey handle,long offset,Origin origin,long deadline);
    abstract Result flush(Ticket ticket,EffectKey effect,HandleKey handle,long deadline);
    abstract Result closeHandle(Ticket ticket,EffectKey effect,HandleKey handle,long deadline);
    abstract CountedAdmission inspectCounted(HandleKey handle,EffectKey effect,boolean receiving,long requested,long deadline)throws IOException;
    abstract void preflightCountedCounters(CountedAdmission admitted,Map<String,Long> otherCounters,long deadline)throws IOException;
    abstract Result countedResourceRefusal(CountedAdmission admitted,Map<String,Long> otherCounters,long deadline)throws IOException;
    abstract SeekAdmission inspectSeek(HandleKey handle,EffectKey effect,Origin origin,long deadline)throws IOException;
    abstract CloseAdmission inspectClose(HandleKey handle,EffectKey effect,long deadline)throws IOException;
    abstract FlushAdmission inspectFlush(HandleKey handle,EffectKey effect,long deadline)throws IOException;
    abstract Ref holdOpenUnresolved(Key ticket,EffectKey effect,Result terminal,Ref observation);
    abstract Ref holdCountedUnresolved(CountedAdmission admitted,Result terminal,Ref controllerObservation);
    abstract Ref holdCloseUnresolved(HandleKey handle,EffectKey effect,Result terminal,Ref observation);

    private static void require(boolean valid,String message){
        if(!valid)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",message);
    }
}
