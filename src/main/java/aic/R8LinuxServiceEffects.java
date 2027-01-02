package aic;

import aic.R8EffectBroker.EffectKey;
import aic.R8EffectBroker.FileAllowance;
import aic.R8EffectBroker.Usage;
import aic.R8GuardChannel.Ref;
import aic.R8NativeServiceEvidenceRegistry.Admission;
import aic.R8NativeServiceEvidenceRegistry.Ticket;
import jdk.incubator.foreign.*;

import java.io.IOException;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodType;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.*;

/** Supervisor side of the adopted Linux D20 rooted-file and owned-stream service
 * actions. Kernel file descriptors never become caller capabilities. One protected
 * native service ticket identifies one actual dispatch. */
final class R8LinuxServiceEffects extends R8NativeServiceEffectBackend {
    record FileIdentity(long device,long inode,int mode,long size,long links) implements R8RootedFileIdentity{
        @Override public boolean regular(){return (mode&0170000)==0100000;}
        @Override public boolean sameFile(R8RootedFileIdentity other){return other instanceof FileIdentity actual&&device==actual.device&&inode==actual.inode;}
        @Override public Map<String,Object> wire(){return Json.obj("device",Long.toUnsignedString(device),"inode",Long.toUnsignedString(inode),"mode",Integer.toOctalString(mode),"size_bytes",Long.toString(size),"links",Long.toString(links));}
    }
    private record Handle(HandleKey key,FileAllowance allowance,OpenMode mode,int fd,FileIdentity identity,String pathSha256,String resourceId){}
    private record ConsoleKey(HandleKey handle,boolean receiving){}
    private record ConsoleHandle(HandleKey key,String resourceId,boolean receiving,int targetFd,int fd,FileIdentity identity,Ref registration){}
    private static final class Identity {IdentityKey key;final FileIdentity actual,root,parent;final FileAllowance allowance;final int fd;Identity(FileIdentity actual,FileIdentity root,FileIdentity parent,FileAllowance allowance,int fd){this.actual=actual;this.root=root;this.parent=parent;this.allowance=allowance;this.fd=fd;}}
    private record ScopedFile(FileAllowance allowance,Path root,String rootIdentity,R8Policy.RootAccess rootAccess,byte[] relative,String pathHash){ScopedFile{relative=relative.clone();}}
    private record Pending(Admission admission,EffectKey effect,Ref start){ }
    private record Actual(R8EffectRuntime.Kind kind,int errno,Map<String,Object> facts,byte[] returned){
        static Actual completed(Map<String,Object> facts){return new Actual(R8EffectRuntime.Kind.COMPLETED,0,facts,null);}
    }
    @FunctionalInterface private interface Action {Actual run()throws IOException;}
    private static final int O_RDONLY=0,O_WRONLY=1,O_RDWR=2,O_CREAT=64,O_EXCL=128,O_APPEND=1024,O_NONBLOCK=2048,O_DIRECTORY=65536,O_NOFOLLOW=131072,O_CLOEXEC=524288,O_PATH=2097152;
    private static final long SYS_OPENAT2=437,RESOLVE_BENEATH_NO_LINKS_NO_XDEV=0x0f;
    private static final int ENOENT=2,EEXIST=17,AT_SYMLINK_NOFOLLOW=0x100;
    private final R8GuardSupervisor supervisor;private final R8LinuxStartupCoordinator.Target target;private final R8EffectBroker.Lease effectLease;private final R8NativeServiceEvidenceRegistry registry;private final R8Policy.Grant grant;private final Native api;
    private final Map<HandleKey,Handle> handles=new LinkedHashMap<>();private final Map<ConsoleKey,ConsoleHandle> consoleHandles=new LinkedHashMap<>();private final Map<HandleKey,Identity> identities=new LinkedHashMap<>();
    private final Map<HandleKey,Map<String,Integer>> unresolvedOpenDescriptors=new LinkedHashMap<>();
    private final Map<HandleKey,Handle> confirmedClosedHandles=new LinkedHashMap<>();
    private final Map<String,Long> counters=new LinkedHashMap<>(),files=new LinkedHashMap<>();private final Map<EffectKey,Usage> effects=new LinkedHashMap<>();private final List<Ref> observations=new ArrayList<>();private boolean unknown,retired;
    private Set<String> serviceFileSlots;

    R8LinuxServiceEffects(R8GuardSupervisor supervisor,R8LinuxStartupCoordinator.Target actual,R8EffectBroker.Lease lease,R8NativeServiceEvidenceRegistry registry){
        this.supervisor=Objects.requireNonNull(supervisor);target=Objects.requireNonNull(actual);effectLease=Objects.requireNonNull(lease);this.registry=Objects.requireNonNull(registry);grant=target.local().binding().grant();
        require(grant.host()==R8Product.Host.LINUX&&Set.of(R8Product.Target.T_LX,R8Product.Target.T_LA,R8Product.Target.T_LR).contains(grant.target())&&lease.plan.equals(target.local().binding().plan())&&lease.id.equals(target.local().lease().leaseId())&&lease.reservation.managed() instanceof R8ProtectedNativeManagedPlan,"Actual protected Linux service parent lease differs");
        if(grant.target()==R8Product.Target.T_LR)R8LinuxClock.requireRv64Binding();
        supervisor.verifyControllerNativeProof(target.local().plan().exclusiveRoot());api=new Native();api.verifyInstallation(target.local().plan().libc(),grant.profile().cap("per_file_bytes"));
    }
    synchronized void bindServiceFileSlots(Set<String> slots){
        require(serviceFileSlots==null&&!unknown&&!retired&&effects.isEmpty()&&handles.isEmpty(),"Actual file slot ownership was already established or execution started");
        Set<String> reserved=effectLease.reservation.files().stream().map(FileAllowance::slotId).collect(java.util.stream.Collectors.toSet());
        require(reserved.containsAll(slots),"Actual controller-owned service file slots differ from the lease");
        serviceFileSlots=Set.copyOf(slots);
    }

    synchronized OpenAdmission inspectOpen(EffectKey effect,Path root,byte[] relative,OpenMode mode,R8Policy.RootAccess rootAccess,String expectedRoot,long deadline)throws IOException{
        require(!unknown&&!retired&&System.nanoTime()-deadline<0&&Instant.now().isBefore(grant.expiry()),"Actual file open custody closed or expired");
        require("io.file.open".equals(effect.serviceId()),"Actual file open effect differs");
        grant.requireEffect(effect.effectId(),effect.serviceId(),effectLease.plan.operationId(),effect.resourceId());
        Usage limit=effectLease.reservation.effects().get(effect),used=effects.getOrDefault(effect,new Usage(0,0));
        require(limit!=null&&used.uses()<limit.uses(),"Actual file open effect reservation exhausted or absent");
        ScopedFile scoped=file(root,relative,mode!=OpenMode.OPEN_EXISTING_R,mode==OpenMode.CREATE_NEW_RW,rootAccess,expectedRoot);
        return inspectOpen(effect,root,scoped);
    }
    synchronized OpenAdmission inspectIdentity(EffectKey effect,Path root,byte[] relative,R8Policy.RootAccess rootAccess,String expectedRoot,long deadline)throws IOException{
        require(!unknown&&!retired&&System.nanoTime()-deadline<0&&Instant.now().isBefore(grant.expiry())&&"file.identity.observe".equals(effect.serviceId()),"Actual file identity custody closed or expired");
        grant.requireEffect(effect.effectId(),effect.serviceId(),effectLease.plan.operationId(),effect.resourceId());Usage limit=effectLease.reservation.effects().get(effect),used=effects.getOrDefault(effect,new Usage(0,0));require(limit!=null&&used.uses()<limit.uses(),"Actual file identity effect reservation exhausted or absent");
        return inspectOpen(effect,root,file(root,relative,false,false,rootAccess,expectedRoot));
    }
    private DeleteRefusal deleteRefusal(EffectKey effect,R8NativeFileBroker.Failure failure,String reason,Map<String,Object> actual){return deleteRefusal(effect,failure,reason,actual,0);}
    private DeleteRefusal deleteRefusal(EffectKey effect,R8NativeFileBroker.Failure failure,String reason,Map<String,Object> actual,int observedNativeErrno){
        long tag=R8NativeFileBroker.serviceFailureTag(failure);
        Ref proof=supervisor.retainMetadata("linux-service-delete-prestart-refusal",Json.obj("kind","ACTUAL_LINUX_DELETE_PRESTART_REFUSAL","identity",effectLease.plan.identity(),"lease_id",effectLease.id,"actual_effect_id",effect.effectId(),"actual_service_id",effect.serviceId(),"actual_resource_id",effect.resourceId(),"actual_failure_tag",Long.toString(tag),"registered_code",R8NativeFileBroker.serviceFailureCode(tag),"reason",reason,"actual_decision",actual,"actual_native_dispatch_started",false,"actual_delete_endpoint_started",false,"actual_prestart_native_errno",Integer.toString(observedNativeErrno)));
        return new DeleteRefusal(failure,proof,observedNativeErrno);
    }
    @Override synchronized DeleteRefusal deleteStartPermission(EffectKey effect,long deadline){
        require(!unknown&&!retired&&System.nanoTime()-deadline<0&&"io.file.delete".equals(effect.serviceId()),"Actual delete custody or hard deadline unresolved");
        try{grant.requireEffect(effect.effectId(),effect.serviceId(),effectLease.plan.operationId(),effect.resourceId());}
        catch(AicException denied){
            if(!Set.of("E_PERMISSION","E_DEADLINE").contains(denied.code()))throw denied;
            return deleteRefusal(effect,R8NativeFileBroker.Failure.PERMISSION,"Exact effect grant absent or expired",Json.obj("actual_authorization_ref",effectLease.plan.authorization().wire(),"actual_grant_expiry",grant.expiry().toString(),"actual_authorization_status",denied.code(),"actual_observed_at",Instant.now().toString()));
        }
        Usage limit=effectLease.reservation.effects().get(effect),used=effects.getOrDefault(effect,new Usage(0,0));
        if(limit==null)return deleteRefusal(effect,R8NativeFileBroker.Failure.PERMISSION,"Exact effect reservation absent",Json.obj("actual_effect_reserved",false,"actual_authorization_ref",effectLease.plan.authorization().wire()));
        if(used.uses()>=limit.uses())return deleteRefusal(effect,R8NativeFileBroker.Failure.RESOURCE_LIMIT,"Actual reserved delete-use population exhausted",Json.obj("actual_use_limit",Long.toString(limit.uses()),"actual_uses",Long.toString(used.uses())));
        return null;
    }
    synchronized DeleteInspection inspectDelete(EffectKey effect,Path root,byte[] relative,R8Policy.RootAccess rootAccess,String expectedRoot,long deadline)throws IOException{
        var refusal=deleteStartPermission(effect,deadline);if(refusal!=null)return new DeleteInspection(null,refusal);
        require(serviceFileSlots!=null,"Actual rooted delete file-slot inventory unavailable");
        var matches=effectLease.reservation.files().stream().filter(slot->serviceFileSlots.contains(slot.slotId())&&!slot.writeSlot()&&slot.path().startsWith(root)&&slot.access()==R8Policy.RootAccess.CREATE_PRIVATE&&Arrays.equals(root.relativize(slot.path()).toString().getBytes(StandardCharsets.UTF_8),relative)).toList();
        require(matches.size()<=1,"Actual delete path reservation ambiguous");
        if(rootAccess!=R8Policy.RootAccess.CREATE_PRIVATE||matches.isEmpty())return new DeleteInspection(null,deleteRefusal(effect,R8NativeFileBroker.Failure.PERMISSION,"No exact held writable root and controller-owned path allowance",Json.obj("actual_root_access",rootAccess.name(),"actual_root_identity",expectedRoot,"actual_path_sha256",Archive.sha256(relative),"actual_writable_matches",Integer.toString(matches.size()))));
        try{
            grant.requireRoot(matches.get(0).access(),matches.get(0).path(),matches.get(0).existing());
        }catch(AicException denied){
            if(!Set.of("E_PERMISSION","E_DEADLINE").contains(denied.code()))throw denied;
            return new DeleteInspection(null,deleteRefusal(effect,R8NativeFileBroker.Failure.PERMISSION,"Actual target outside current root grant",Json.obj("actual_file_slot",matches.get(0).slotId(),"actual_root_authorization_status",denied.code(),"actual_path_sha256",Archive.sha256(relative))));
        }
        ScopedFile scoped=file(root,relative,true,false,rootAccess,expectedRoot);
        try{return new DeleteInspection(inspectOpen(effect,root,scoped),null);}
        catch(NativeFailure observed){
            // Only a directly observed pre-unlink endpoint error, with all
            // actually opened guard descriptors known closed, may be refused.
            if(observed.getSuppressed().length!=0||observed.endpoint==null)throw observed;
            R8NativeFileBroker.Failure code=switch(observed.error){case 2->R8NativeFileBroker.Failure.NOT_FOUND;case 1,13->R8NativeFileBroker.Failure.ACCESS_DENIED;case 20,36,40->R8NativeFileBroker.Failure.INVALID_PATH;case 4->R8NativeFileBroker.Failure.INTERRUPTED;case 11->R8NativeFileBroker.Failure.TEMPORARY_UNAVAILABLE;case 12,23,24,28->R8NativeFileBroker.Failure.RESOURCE_LIMIT;case 38->R8NativeFileBroker.Failure.UNSUPPORTED;case 5->R8NativeFileBroker.Failure.IO_FAILURE;default->R8NativeFileBroker.Failure.NATIVE_UNCLASSIFIED;};
            return new DeleteInspection(null,deleteRefusal(effect,code,"Actual prestart rooted identity observation failed",Json.obj("actual_file_slot",scoped.allowance().slotId(),"actual_path_sha256",scoped.pathHash(),"actual_prestart_native_errno",Integer.toString(observed.error),"actual_prestart_native_endpoint",observed.endpoint,"actual_native_delete_endpoint_started",false,"actual_guard_cleanup_known",true),observed.error));
        }
    }
    synchronized IdentityKey identityForClaim(Path root,byte[] relative,String observationId,String rootIdentity,String identitySha256)throws IOException{
        require(!unknown&&!retired&&Instant.now().isBefore(grant.expiry()),"Actual file identity custody closed or expired");if(!rootIdentity.equals(R8FileIdentity.identity(root)))return null;
        String pathHash=Archive.sha256(relative);List<Identity> matches=identities.values().stream().filter(value->value.key!=null&&value.key.rootIdentity().equals(rootIdentity)&&value.key.pathSha256().equals(pathHash)&&value.key.identitySha256().equals(identitySha256)&&value.key.observation().artifactId().equals(observationId)).toList();
        require(matches.size()<=1,"Actual PathTarget identity claim has ambiguous retained leases");if(matches.isEmpty())return null;Identity held=matches.get(0);require(held.key!=null&&held.actual.sameFile(identity(held.fd)),"Actual claimed identity lease descriptor changed");return held.key;
    }
    synchronized void verifyIdentityRetired(IdentityKey key){require(!identities.containsKey(key.lease()),"Actual deleted file identity lease remains live");}
    synchronized void verifyIdentityHeld(IdentityKey key)throws IOException{
        Identity held=identities.get(key.lease());require(held!=null&&key.equals(held.key)&&held.actual.sameFile(identity(held.fd)),"Actual unchanged delete did not preserve the held identity descriptor");
    }
    private OpenAdmission inspectOpen(EffectKey effect,Path root,ScopedFile scoped)throws IOException{
        require(root.equals(scoped.root()),"Actual dedicated root differs from admitted file scope");
        try(RootHandle rootFd=rootHandle(scoped.root())){
            FileIdentity actualRoot=identity(rootFd.fd()),parent;
            int slash=lastSlash(scoped.relative());
            int parentFd=slash<0?rootFd.fd():api.openAt2(rootFd.fd(),Arrays.copyOf(scoped.relative(),slash),O_PATH|O_NOFOLLOW|O_CLOEXEC|O_DIRECTORY,0);
            FileIdentity existing;
            try{
                parent=identity(parentFd);require((parent.mode()&0170000)==0040000,"Actual rooted file parent is not a directory");
                try{byte[] name=Arrays.copyOfRange(scoped.relative(),slash+1,scoped.relative().length);existing="io.file.delete".equals(effect.serviceId())?metadataAny(parentFd,name):metadata(parentFd,name);}
                catch(NativeFailure absent){if(absent.error!=ENOENT)throw absent;existing=null;}
            }finally{if(slash>=0)api.closeKnown(parentFd);}
            String rootIdentity=R8FileIdentity.identity(root);require(rootIdentity.equals(scoped.rootIdentity()),"Actual rooted file namespace changed during observation");
            boolean observing="file.identity.observe".equals(effect.serviceId()),deleting="io.file.delete".equals(effect.serviceId());
            Ref proof=supervisor.retainMetadata(deleting?"linux-owned-file-delete-admission":observing?"linux-owned-file-identity-admission":"linux-owned-file-open-admission",Json.obj("kind",deleting?"ACTUAL_LINUX_OWNED_FILE_DELETE_ADMISSION":observing?"ACTUAL_LINUX_OWNED_FILE_IDENTITY_ADMISSION":"ACTUAL_LINUX_OWNED_FILE_OPEN_ADMISSION","identity",effectLease.plan.identity(),"lease_id",effectLease.id,"effect_id",effect.effectId(),"resource_id",effect.resourceId(),"actual_file_slot",scoped.allowance().slotId(),"actual_relative_path_sha256",scoped.pathHash(),"actual_file_root_identity",rootIdentity,"actual_root_access",scoped.rootAccess().name(),"actual_root_file_identity",actualRoot.wire(),"actual_parent_file_identity",parent.wire(),"actual_target_file_identity",existing==null?null:existing.wire(),"actual_dispatch_started",false));
            return new OpenAdmission(scoped.allowance().slotId(),scoped.pathHash(),rootIdentity,scoped.rootAccess(),actualRoot,parent,existing,proof);
        }
    }
    synchronized Result open(Ticket ticket,EffectKey effect,Path root,byte[] relative,OpenMode mode,Map<String,Long> otherCounters,Map<String,Long> otherFiles,long deadline){
        return open(ticket,effect,root,relative,mode,otherCounters,otherFiles,null,deadline);
    }
    synchronized Result open(Ticket ticket,EffectKey effect,Path root,byte[] relative,OpenMode mode,Map<String,Long> otherCounters,Map<String,Long> otherFiles,OpenAdmission expected,long deadline){
        Objects.requireNonNull(mode);Admission admitted=admit(ticket,effect,"io.file.open",0,deadline);boolean write=mode!=OpenMode.OPEN_EXISTING_R,create=mode==OpenMode.CREATE_NEW_RW;ScopedFile scoped=file(root,relative,write,create,expected==null?null:expected.rootAccess(),expected==null?null:expected.rootIdentity());verifyFileResource(admitted,scoped);if(create)roomFile(scoped.allowance(),otherFiles);
        if(expected!=null){supervisor.verifyControllerNativeProof(expected.evidence());require(expected.fileSlot().equals(scoped.allowance().slotId())&&expected.pathSha256().equals(scoped.pathHash())&&expected.rootIdentity().equals(scoped.rootIdentity()),"Actual rooted file open admission identity differs");}
        Pending started=begin(ticket,admitted,effect,Json.obj("actual_open_mode",mode.name(),"actual_path_sha256",scoped.pathHash(),"actual_file_slot",scoped.allowance().slotId(),"actual_open_admission_ref",expected==null?null:expected.evidence().wire()));
        return execute(started,()->openActual(admitted,effect,scoped,mode,expected));
    }

    /** A final open/truncate is never retried. Logical issuance occurs only
     * after the exact name, file state and all temporary descriptors settle. */
    private Actual openActual(Admission admitted,EffectKey effect,ScopedFile scoped,OpenMode mode,OpenAdmission expected){
        boolean create=mode==OpenMode.CREATE_NEW_RW,truncate=mode==OpenMode.TRUNCATE_EXISTING_W;
        Map<String,Object> facts=new LinkedHashMap<>(Json.obj("actual_file_slot",scoped.allowance().slotId(),"actual_path_sha256",scoped.pathHash(),"actual_open_mode",mode.name(),"actual_final_open_endpoint_started",false,"actual_final_open_returned_fd",false,"actual_truncate_endpoint_started",false,"actual_truncate_returned_success",false,"actual_name_unchanged",false,"actual_mutation_confirmed",false,"actual_name_identity_confirmed",false,"actual_file_entry_accounted",false,"created",false,"truncated",false,"handle_issued",false));
        Map<String,Integer> unresolved=new LinkedHashMap<>();HandleKey key=key(admitted);int rootFd=-1,parentFd=-1,fd=-1,errno=0;
        FileIdentity openedIdentity=null;R8EffectRuntime.Kind outcome=R8EffectRuntime.Kind.UNKNOWN;
        try{
            rootFd=api.openRoot(scoped.root());FileIdentity actualRoot=identity(rootFd);Map<String,Object> rootAttributes=Files.readAttributes(scoped.root(),"unix:dev,ino,mode");require(actualRoot.device()==((Number)rootAttributes.get("dev")).longValue()&&actualRoot.inode()==((Number)rootAttributes.get("ino")).longValue()&&(actualRoot.mode()&0170000)==0040000&&scoped.rootIdentity().equals(R8FileIdentity.identity(scoped.root()))&&(expected==null||expected.rootFileIdentity().sameFile(actualRoot)),"Actual held root changed before open");facts.put("actual_root_identity",actualRoot.wire());
            int slash=lastSlash(scoped.relative());byte[] name=Arrays.copyOfRange(scoped.relative(),slash+1,scoped.relative().length);
            parentFd=slash<0?rootFd:api.openAt2(rootFd,Arrays.copyOf(scoped.relative(),slash),O_PATH|O_NOFOLLOW|O_CLOEXEC|O_DIRECTORY,0);
            FileIdentity parent=identity(parentFd);require((parent.mode()&0170000)==0040000&&(expected==null||expected.parentFileIdentity().sameFile(parent)),"Actual held parent changed before open");facts.put("actual_parent_identity",parent.wire());facts.put("actual_parent_fd_shared_with_root",parentFd==rootFd);
            FileIdentity before=null;try{before=metadata(parentFd,name);}catch(NativeFailure failure){if(failure.error!=ENOENT)throw failure;}
            require(create?before==null:before!=null&&(expected==null||expected.target()!=null&&expected.target().sameFile(before)),"Actual selected name changed before final open");facts.put("actual_file_identity_before",before==null?null:before.wire());
            int flags=switch(mode){case OPEN_EXISTING_R->O_RDONLY;case OPEN_EXISTING_W,TRUNCATE_EXISTING_W->O_WRONLY;case OPEN_EXISTING_RW->O_RDWR;case CREATE_NEW_RW->O_RDWR|O_CREAT|O_EXCL;case APPEND_EXISTING->O_WRONLY|O_APPEND;};
            facts.put("actual_final_open_endpoint_started",true);
            try{fd=api.openAt2(parentFd,name,flags|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK,create?0600:0);facts.put("actual_final_open_returned_fd",true);}
            catch(NativeFailure failure){
                errno=failure.error;facts.put("actual_final_openat2_failure",true);facts.put("actual_final_open_native_errno",Integer.toString(errno));
                FileIdentity after=null;try{after=metadata(parentFd,name);}catch(NativeFailure observed){if(observed.error!=ENOENT)throw observed;}
                facts.put("actual_file_identity_after",after==null?null:after.wire());
                if(Objects.equals(before,after)&&parent.sameFile(identity(parentFd))&&actualRoot.sameFile(identity(rootFd))&&scoped.rootIdentity().equals(R8FileIdentity.identity(scoped.root()))){facts.put("actual_name_unchanged",true);outcome=R8EffectRuntime.Kind.KNOWN_ERROR;}
            }
            if(fd>=0){
                if(create){facts.put("created",true);files.merge(scoped.allowance().slotId(),1L,Math::addExact);facts.put("actual_file_entry_accounted",true);}
                openedIdentity=identity(fd);facts.put("actual_file_identity",openedIdentity.wire());
                require(openedIdentity.regular()&&(!create||((openedIdentity.mode()&077)==0&&openedIdentity.links()==1))&&(before==null||before.sameFile(openedIdentity)),"Actual opened file identity or regular-file proof differs");
                if(truncate){
                    facts.put("actual_truncate_endpoint_started",true);
                    try{api.truncate(fd);facts.put("actual_truncate_returned_success",true);}
                    catch(NativeFailure failure){errno=failure.error;facts.put("actual_truncate_native_errno",Integer.toString(errno));}
                    FileIdentity after=identity(fd);facts.put("actual_file_identity_after",after.wire());require(openedIdentity.sameFile(after),"Actual truncation identity differs");
                    if(errno==0){require(after.size()==0,"Actual native truncation extent differs");facts.put("truncated",true);openedIdentity=after;}
                    else{require(openedIdentity.equals(after),"Actual failed truncation state is unresolved");facts.put("actual_truncate_failure_unchanged",true);}
                }
                facts.put("actual_file_identity",openedIdentity.wire());
                require(parent.sameFile(identity(parentFd))&&actualRoot.sameFile(identity(rootFd))&&scoped.rootIdentity().equals(R8FileIdentity.identity(scoped.root()))&&openedIdentity.equals(metadata(parentFd,name))&&openedIdentity.equals(metadata(rootFd,scoped.relative())),"Actual exact opened name or rooted parent differs from held object");
                facts.put("actual_name_identity_confirmed",true);facts.put("actual_mutation_confirmed",create||truncate&&errno==0);
                if(errno==0)outcome=R8EffectRuntime.Kind.COMPLETED;
                else{facts.put("actual_name_unchanged",true);outcome=R8EffectRuntime.Kind.KNOWN_ERROR;}
            }
        }catch(NativeFailure failure){if(errno==0)errno=failure.error;facts.put("actual_native_errno",Integer.toString(failure.error));facts.put("actual_native_failure_endpoint",failure.endpoint);outcome=R8EffectRuntime.Kind.UNKNOWN;}
        catch(IOException|RuntimeException failure){facts.put("actual_failure_class",failure.getClass().getName());outcome=R8EffectRuntime.Kind.UNKNOWN;}
        // Observe each temporary descriptor's one close. Only confirmed absence
        // can support known partial; ambiguous cleanup retains custody.
        for(var guard:List.of(Map.entry("actual_parent_fd",parentFd==rootFd?-1:parentFd),Map.entry("actual_root_fd",rootFd)))if(guard.getValue()>=0){
            try{DeleteClose close=closeDeleteDescriptor(guard.getValue(),facts,guard.getKey());if(!close.known()){unresolved.put(guard.getKey(),guard.getValue());outcome=R8EffectRuntime.Kind.UNKNOWN;}if(close.nativeError()>0&&errno==0)errno=close.nativeError();}
            catch(RuntimeException failure){facts.put(guard.getKey()+"_closure_observation_failure",failure.getClass().getName());unresolved.put(guard.getKey(),guard.getValue());outcome=R8EffectRuntime.Kind.UNKNOWN;}
        }
        if(outcome==R8EffectRuntime.Kind.COMPLETED&&errno>0){outcome=Boolean.TRUE.equals(facts.get("actual_mutation_confirmed"))?R8EffectRuntime.Kind.PARTIAL:R8EffectRuntime.Kind.KNOWN_ERROR;if(outcome==R8EffectRuntime.Kind.KNOWN_ERROR)facts.put("actual_name_unchanged",true);}
        if(fd>=0&&outcome!=R8EffectRuntime.Kind.COMPLETED){
            if(outcome==R8EffectRuntime.Kind.UNKNOWN){unresolved.put("actual_opened_fd",fd);facts.put("actual_opened_fd_retired",false);}
            else try{DeleteClose close=closeDeleteDescriptor(fd,facts,"actual_opened_fd");if(!close.known()){unresolved.put("actual_opened_fd",fd);outcome=R8EffectRuntime.Kind.UNKNOWN;}if(errno==0)errno=close.nativeError();}
            catch(RuntimeException failure){facts.put("actual_opened_fd_closure_observation_failure",failure.getClass().getName());unresolved.put("actual_opened_fd",fd);outcome=R8EffectRuntime.Kind.UNKNOWN;}
        }
        if(outcome==R8EffectRuntime.Kind.COMPLETED){
            try{require(fd>=0&&openedIdentity!=null&&handles.putIfAbsent(key,new Handle(key,scoped.allowance(),mode,fd,openedIdentity,scoped.pathHash(),effect.resourceId()))==null,"Actual owned handle repeated");facts.put("owned_handle",keyWire(key));facts.put("handle_issued",true);}
            catch(RuntimeException failure){unresolved.put("actual_opened_fd",fd);facts.put("actual_failure_class",failure.getClass().getName());outcome=R8EffectRuntime.Kind.UNKNOWN;}
        }
        if(outcome==R8EffectRuntime.Kind.PARTIAL)require(Boolean.TRUE.equals(facts.get("actual_mutation_confirmed"))&&Boolean.TRUE.equals(facts.get("actual_opened_fd_retired"))&&errno>0,"Actual partial open lacks confirmed mutation and unissued descriptor retirement");
        if(outcome==R8EffectRuntime.Kind.UNKNOWN){if(!unresolved.isEmpty())unresolvedOpenDescriptors.put(key,Map.copyOf(unresolved));facts.put("actual_unresolved_descriptor_roles",List.copyOf(unresolved.keySet()));facts.put("actual_started_action_outcome_unresolved",true);}
        return new Actual(outcome,errno,facts,null);
    }

    synchronized Ref holdOpenUnresolved(R8NativeServiceEvidenceRegistry.Key ticket,EffectKey effect,Result terminal,Ref observation){
        supervisor.verifyControllerNativeProof(observation);if(terminal!=null)supervisor.verifyControllerNativeProof(terminal.evidence());
        require("io.file.open".equals(effect.serviceId()),"Actual open UNKNOWN effect differs");unknown=true;
        HandleKey key=new HandleKey(ticket.ticket(),ticket.generation());Handle existing=handles.get(key);
        return supervisor.retainMetadata("linux-open-backend-unknown-hold",Json.obj("kind","ACTUAL_LINUX_OPEN_BACKEND_UNKNOWN_HOLD","identity",effectLease.plan.identity(),"lease_id",effectLease.id,"actual_handle_key",keyWire(key),"actual_effect_id",effect.effectId(),"actual_kernel_terminal_ref",terminal==null?null:terminal.evidence().wire(),"actual_controller_observation_ref",observation.wire(),"actual_unresolved_descriptor_roles",unresolvedOpenDescriptors.getOrDefault(key,Map.of()).keySet().stream().sorted().toList(),"actual_backend_handle_registry_held",existing!=null,"actual_held_counters",Map.copyOf(counters),"actual_held_file_entries",Map.copyOf(files),"actual_held_effect_usage",effectRows(),"actual_unused_reservation_released",false,"actual_handle_reuse_permitted",false));
    }

    synchronized Result observeIdentity(Ticket ticket,EffectKey effect,Path root,byte[] relative,OpenAdmission expected,long deadline){
        Admission admitted=admit(ticket,effect,"file.identity.observe",0,deadline);ScopedFile scoped=file(root,relative,false,false,expected.rootAccess(),expected.rootIdentity());verifyFileResource(admitted,scoped);supervisor.verifyControllerNativeProof(expected.evidence());
        require(expected.fileSlot().equals(scoped.allowance().slotId())&&expected.pathSha256().equals(scoped.pathHash())&&(expected.target()==null||expected.target().regular()),"Actual identity target is not an admitted regular file or an admitted absent name");
        require(identities.size()<grant.profile().cap("record_count"),"Actual file identity lease population exhausted");
        Pending started=begin(ticket,admitted,effect,Json.obj("actual_path_sha256",scoped.pathHash(),"actual_file_slot",scoped.allowance().slotId(),"actual_rooted_identity_admission_ref",expected.evidence().wire()));
        Result result=execute(started,()->{try(RootHandle rootFd=rootHandle(root)){
            FileIdentity observedRoot=identity(rootFd.fd());require(expected.rootFileIdentity().sameFile(observedRoot),"Actual identity root changed");
            int slash=lastSlash(scoped.relative()),parentFd=slash<0?rootFd.fd():api.openAt2(rootFd.fd(),Arrays.copyOf(scoped.relative(),slash),O_PATH|O_NOFOLLOW|O_CLOEXEC|O_DIRECTORY,0);
            try{
                FileIdentity parent=identity(parentFd);require(expected.parentFileIdentity().sameFile(parent),"Actual identity parent changed");
                byte[] name=Arrays.copyOfRange(scoped.relative(),slash+1,scoped.relative().length);
                int fd;
                try{fd=api.openAt2(parentFd,name,O_PATH|O_NOFOLLOW|O_CLOEXEC,0);}
                catch(NativeFailure failure){
                    if(failure.error!=ENOENT)throw failure;
                    boolean stillAbsent;
                    try{metadata(parentFd,name);stillAbsent=false;}
                    catch(NativeFailure observed){if(observed.error!=ENOENT)throw observed;stillAbsent=true;}
                    require(expected.parentFileIdentity().sameFile(identity(parentFd))&&expected.rootFileIdentity().sameFile(identity(rootFd.fd())),"Actual absent identity name lost its rooted parent observation");
                    if(stillAbsent)return new Actual(R8EffectRuntime.Kind.KNOWN_ERROR,ENOENT,Json.obj("actual_identity_observation_failure",true,"actual_final_openat2_failure",true,"actual_name_unchanged",true,"actual_identity_descriptor_held",false,"actual_file_slot",scoped.allowance().slotId(),"actual_path_sha256",scoped.pathHash()),null);
                    return new Actual(R8EffectRuntime.Kind.UNKNOWN,ENOENT,Json.obj("actual_identity_observation_failure",true,"actual_final_openat2_failure",true,"actual_name_unchanged",false,"actual_identity_descriptor_held",false,"actual_started_action_outcome_unresolved",true),null);
                }
                boolean held=false;
                try{
                    FileIdentity actual=identity(fd);require((expected.target()==null||expected.target().sameFile(actual))&&actual.regular()&&actual.sameFile(metadata(parentFd,name))&&expected.parentFileIdentity().sameFile(identity(parentFd)),"Actual identity target or parent changed");
                    HandleKey key=key(admitted);require(identities.putIfAbsent(key,new Identity(actual,observedRoot,parent,scoped.allowance(),fd))==null,"Actual identity lease already issued");held=true;
                    return Actual.completed(Json.obj("identity_lease",keyWire(key),"authorized_root_id",R8FileIdentity.identity(root),"actual_path_sha256",scoped.pathHash(),"actual_file_slot",scoped.allowance().slotId(),"actual_root_file_identity",observedRoot.wire(),"actual_parent_file_identity",parent.wire(),"actual_file_identity",actual.wire(),"expected_identity_sha256",identityDigest(root,scoped,actual),"actual_identity_descriptor_held",true));
                }finally{if(!held)api.closeKnown(fd);}
            }finally{if(slash>=0)api.closeKnown(parentFd);}
        }});
        if(result.kind()==R8EffectRuntime.Kind.COMPLETED){HandleKey key=key(admitted);Identity identity=identities.get(key);require(identity!=null&&identity.key==null,"Actual retained identity lease not found");identity.key=new IdentityKey(key,R8FileIdentity.identity(root),scoped.pathHash(),Json.text(result.facts().get("expected_identity_sha256")),result.evidence());}
        return result;
    }
    synchronized IdentityKey heldIdentity(Result terminal)throws IOException{
        supervisor.verifyControllerNativeProof(terminal.evidence());var data=Json.object(terminal.facts().get("identity_lease"));
        HandleKey key=new HandleKey(new BigInteger(Json.text(data.get("id"))),new BigInteger(Json.text(data.get("generation"))));Identity current=identities.get(key);
        require(current!=null&&current.key!=null&&current.key.observation().equals(terminal.evidence())&&current.actual.sameFile(identity(current.fd)),"Actual held identity registry or descriptor changed");return current.key;
    }
    synchronized Result delete(Ticket ticket,EffectKey effect,Path root,byte[] relative,IdentityKey expected,OpenAdmission admittedPath,long deadline){
        Admission admitted=admit(ticket,effect,"io.file.delete",0,deadline);Objects.requireNonNull(expected);
        ScopedFile scoped=file(root,relative,true,false,admittedPath.rootAccess(),admittedPath.rootIdentity());verifyFileResource(admitted,scoped);
        Identity held=identities.get(expected.lease());require(held!=null&&expected.equals(held.key)&&held.allowance.path().equals(scoped.allowance().path())&&expected.rootIdentity().equals(R8FileIdentity.identity(root))&&expected.pathSha256().equals(scoped.pathHash()),"Actual held file identity lease differs or was consumed");
        supervisor.verifyControllerNativeProof(expected.observation());supervisor.verifyControllerNativeProof(admittedPath.evidence());
        require(admittedPath.fileSlot().equals(scoped.allowance().slotId())&&admittedPath.pathSha256().equals(scoped.pathHash()),"Actual delete path differs from rooted admission");
        Pending started=begin(ticket,admitted,effect,Json.obj("actual_file_slot",scoped.allowance().slotId(),"actual_path_sha256",scoped.pathHash(),"actual_file_root_identity",scoped.rootIdentity(),"actual_identity_observation_ref",expected.observation().wire(),"expected_identity_sha256",expected.identitySha256(),"actual_identity_lease",keyWire(expected.lease()),"actual_delete_admission_ref",admittedPath.evidence().wire()));
        return execute(started,()->deleteActual(scoped,admittedPath,expected,held));
    }
    /** Close exactly once. A native error is known only if the exact descriptor
     * is independently observed absent in this controller's descriptor table. */
    private record DeleteClose(boolean known,int nativeError){}
    private DeleteClose closeDeleteDescriptor(int fd,Map<String,Object> facts,String role){
        try{api.close(fd);facts.put(role+"_retired",true);facts.put(role+"_close_native_errno","0");return new DeleteClose(true,0);}
        catch(NativeFailure failure){
            facts.put(role+"_close_native_errno",Integer.toString(failure.error));boolean absent=false;
            try{Files.readAttributes(Path.of("/proc/self/fd",Integer.toString(fd)),java.nio.file.attribute.BasicFileAttributes.class,java.nio.file.LinkOption.NOFOLLOW_LINKS);}
            catch(java.nio.file.NoSuchFileException observed){
                try{absent=Files.readAttributes(Path.of("/proc/self/fd"),java.nio.file.attribute.BasicFileAttributes.class).isDirectory();}
                catch(IOException|RuntimeException unresolved){facts.put(role+"_closure_observation_failure",unresolved.getClass().getName());}
            }
            catch(IOException|RuntimeException unresolved){facts.put(role+"_closure_observation_failure",unresolved.getClass().getName());}
            facts.put(role+"_descriptor_absence_observed",absent);facts.put(role+"_retired",absent);return new DeleteClose(absent,failure.error);
        }
    }
    private Actual deleteActual(ScopedFile scoped,OpenAdmission admittedPath,IdentityKey expected,Identity held){
        Map<String,Object> facts=new LinkedHashMap<>(Json.obj("actual_file_slot",scoped.allowance().slotId(),"actual_path_sha256",scoped.pathHash(),"actual_file_root_identity",scoped.rootIdentity(),"actual_identity_lease",keyWire(expected.lease()),"actual_delete_endpoint_started",false,"actual_unlink_returned_success",false,"actual_name_absence_observed",false,"actual_identity_fd_retired",false,"removed",false));
        int rootFd=-1,parentFd=-1,errno=0;R8EffectRuntime.Kind outcome=R8EffectRuntime.Kind.UNKNOWN;
        try{
            rootFd=rootHandle(scoped.root()).fd();FileIdentity rootIdentity=identity(rootFd);require(admittedPath.rootFileIdentity().sameFile(rootIdentity),"Actual delete root changed");facts.put("actual_root_file_identity",rootIdentity.wire());
            int slash=lastSlash(scoped.relative());byte[] name=Arrays.copyOfRange(scoped.relative(),slash+1,scoped.relative().length);
            parentFd=slash<0?rootFd:api.openAt2(rootFd,Arrays.copyOf(scoped.relative(),slash),O_PATH|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW,0);
            FileIdentity parent=identity(parentFd);require(admittedPath.parentFileIdentity().sameFile(parent),"Actual delete parent changed");facts.put("actual_parent_file_identity",parent.wire());facts.put("actual_parent_fd_shared_with_root",parentFd==rootFd);
            require(held.actual.sameFile(identity(held.fd)),"Actual delete identity lease descriptor changed");
            FileIdentity selected=null;boolean targetKnownAbsent=false;
            try{selected=metadata(parentFd,name);}catch(NativeFailure failure){if(failure.error!=ENOENT)throw failure;errno=failure.error;targetKnownAbsent=true;}
            if(targetKnownAbsent){
                require(parent.sameFile(identity(parentFd))&&held.actual.sameFile(identity(held.fd)),"Actual absent-name delete observation lost its held guard");
                facts.put("actual_delete_no_action",true);facts.put("actual_name_unchanged",true);facts.put("actual_target_absent",true);facts.put("actual_identity_lease_still_held",true);outcome=R8EffectRuntime.Kind.KNOWN_ERROR;
            }else if(admittedPath.target()==null||!admittedPath.target().sameFile(selected)||!held.root.sameFile(rootIdentity)||!held.parent.sameFile(parent)||!held.actual.sameFile(selected)||!expected.identitySha256().equals(identityDigest(scoped.root(),scoped,selected))){
                require(parent.sameFile(identity(parentFd))&&held.actual.sameFile(identity(held.fd)),"Actual changed-identity delete observation lost its guard");
                facts.put("actual_file_identity",selected.wire());facts.put("actual_delete_no_action",true);facts.put("actual_delete_identity_changed",true);facts.put("actual_name_unchanged",true);facts.put("actual_identity_lease_still_held",true);facts.put("registered_code","INVALIDATED.HANDLE_OR_GENERATION");outcome=R8EffectRuntime.Kind.KNOWN_ERROR;
            }else{
                api.verifyFstatat(parentFd,name,selected);facts.put("actual_file_identity",selected.wire());facts.put("actual_delete_endpoint_started",true);
                boolean unlinked=false;
                try{api.unlink(parentFd,name);unlinked=true;facts.put("actual_unlink_returned_success",true);}
                catch(NativeFailure failure){
                    errno=failure.error;facts.put("actual_unlink_native_errno",Integer.toString(errno));
                    try{FileIdentity after=metadata(parentFd,name);
                        if(selected.equals(after)&&held.actual.sameFile(identity(held.fd))&&parent.sameFile(identity(parentFd))){facts.put("actual_delete_no_action",true);facts.put("actual_name_unchanged",true);facts.put("actual_identity_lease_still_held",true);outcome=R8EffectRuntime.Kind.KNOWN_ERROR;}
                        else facts.put("actual_file_identity_after",after.wire());
                    }catch(NativeFailure recheck){facts.put("actual_identity_recheck_errno",Integer.toString(recheck.error));}
                }
                if(unlinked){
                    boolean absent=false;
                    try{facts.put("actual_file_identity_after",metadata(parentFd,name).wire());}
                    catch(NativeFailure recheck){facts.put("actual_identity_recheck_errno",Integer.toString(recheck.error));absent=recheck.error==ENOENT;}
                    if(absent){
                        require(parent.sameFile(identity(parentFd))&&rootIdentity.sameFile(identity(rootFd))&&held.actual.sameFile(identity(held.fd)),"Actual removed-name proof lost its held identity or namespace guard");
                        facts.put("actual_name_absence_observed",true);facts.put("removed",true);
                        DeleteClose close=closeDeleteDescriptor(held.fd,facts,"actual_identity_fd");if(close.known()){
                            require(identities.remove(expected.lease())==held,"Actual identity lease retirement changed");
                            errno=close.nativeError();outcome=errno==0?R8EffectRuntime.Kind.COMPLETED:R8EffectRuntime.Kind.PARTIAL;
                        }else{errno=close.nativeError();outcome=R8EffectRuntime.Kind.UNKNOWN;}
                    }
                }
            }
        }catch(NativeFailure failure){
            errno=failure.error;facts.put("actual_native_errno",Integer.toString(errno));outcome=R8EffectRuntime.Kind.UNKNOWN;
            if(Boolean.FALSE.equals(facts.get("actual_delete_endpoint_started"))){
                try{if(held.actual.sameFile(identity(held.fd))){facts.put("actual_delete_preunlink_failure",true);facts.put("actual_delete_no_action",true);facts.put("actual_identity_lease_still_held",true);outcome=R8EffectRuntime.Kind.KNOWN_ERROR;}}
                catch(IOException|RuntimeException missing){facts.put("actual_identity_recheck_failure",missing.getClass().getName());}
            }
        }
        catch(IOException|RuntimeException failure){facts.put("actual_failure_class",failure.getClass().getName());outcome=R8EffectRuntime.Kind.UNKNOWN;}
        // Finish both namespace guards without erasing an already observed unlink
        // or retrying an uncertain descriptor action. Unknown cleanup holds the run.
        for(int fd:new int[]{parentFd==rootFd?-1:parentFd,rootFd}){
            if(fd<0)continue;String role=fd==rootFd?"actual_root_fd":"actual_parent_fd";
            try{DeleteClose close=closeDeleteDescriptor(fd,facts,role);
                if(!close.known())outcome=R8EffectRuntime.Kind.UNKNOWN;
                if(close.nativeError()>0){if(errno==0)errno=close.nativeError();if(outcome==R8EffectRuntime.Kind.COMPLETED)outcome=R8EffectRuntime.Kind.PARTIAL;}
            }catch(RuntimeException unresolved){facts.put(role+"_closure_observation_failure",unresolved.getClass().getName());outcome=R8EffectRuntime.Kind.UNKNOWN;}
        }
        if(outcome==R8EffectRuntime.Kind.UNKNOWN){facts.put("actual_delete_outcome_unknown",true);facts.put("actual_started_action_outcome_unresolved",true);}
        else require(outcome==R8EffectRuntime.Kind.KNOWN_ERROR?Boolean.TRUE.equals(facts.get("actual_delete_no_action")):Boolean.TRUE.equals(facts.get("removed"))&&Boolean.TRUE.equals(facts.get("actual_identity_fd_retired")),"Actual rooted-delete terminal lacks known concrete effects and custody");
        return new Actual(outcome,errno,facts,null);
    }

    private synchronized Result consoleRead(Ticket ticket,EffectKey effect,HandleKey handle,long requested,Map<String,Long> otherCounters,long deadline){
        Admission admitted=admit(ticket,effect,"io.console.read",requested,deadline);ConsoleHandle actual=console(handle,true);require(Objects.equals(actual.resourceId(),effect.resourceId()),"Actual console read resource differs");verifyConsoleBeforeStart(actual);boundedTransfer(requested);room("io_bytes",requested,otherCounters);
        Pending started=begin(ticket,admitted,effect,Json.obj("owned_handle",keyWire(handle),"target_standard_fd",Integer.toString(actual.targetFd()),"requested",Long.toString(requested),"actual_console_registration_ref",actual.registration().wire()));
        return execute(started,()->{Map<String,Object> facts=countedFacts(handle,requested);facts.put("target_standard_fd",Integer.toString(actual.targetFd()));facts.put("actual_console_registration_ref",actual.registration().wire());byte[] returned=null;int errno=0;
            try{verifyConsole(actual);facts.put("actual_endpoint_started",true);try{returned=api.read(actual.fd(),Math.toIntExact(requested));}
                catch(NativeFailure failure){errno=failure.error;facts.put("actual_endpoint_returned_failure",true);facts.put("actual_native_errno",Integer.toString(errno));facts.put("count","0");facts.put("actual_count_known",true);facts.put("eof",false);facts.put("temporary",errno==11);return new Actual(R8EffectRuntime.Kind.KNOWN_ERROR,errno,facts,null);}
                facts.put("actual_endpoint_returned_success",true);facts.put("count",Integer.toString(returned.length));facts.put("actual_count_known",true);facts.put("eof",requested>0&&returned.length==0);facts.put("temporary",false);facts.put("actual_returned_sha256",Archive.sha256(returned));
                consume("io_bytes",returned.length);consumeEffect(effect,returned.length);facts.put("actual_prefix_counter_observed",true);verifyConsole(actual);return new Actual(R8EffectRuntime.Kind.COMPLETED,0,facts,returned);
            }catch(IOException|RuntimeException unresolved){facts.put("actual_observer_failure",unresolved.getClass().getName());return countedUnknown(facts,errno,returned,"Actual inherited console read observation or accounting unavailable");}});
    }
    private synchronized Result consoleWrite(Ticket ticket,EffectKey effect,HandleKey handle,byte[] bytes,Map<String,Long> otherCounters,long deadline){
        byte[] exact=bytes.clone();Admission admitted=admit(ticket,effect,"io.console.write",exact.length,deadline);ConsoleHandle actual=console(handle,false);require(Objects.equals(actual.resourceId(),effect.resourceId()),"Actual console write resource differs");verifyConsoleBeforeStart(actual);boundedTransfer(exact.length);String outputCounter=consoleOutputCounter(actual);room("io_bytes",exact.length,otherCounters);room(outputCounter,exact.length,otherCounters);
        Pending started=begin(ticket,admitted,effect,Json.obj("owned_handle",keyWire(handle),"target_standard_fd",Integer.toString(actual.targetFd()),"requested",Integer.toString(exact.length),"actual_input_sha256",Archive.sha256(exact),"actual_console_registration_ref",actual.registration().wire()));
        return execute(started,()->{Map<String,Object> facts=countedFacts(handle,exact.length);facts.put("target_standard_fd",Integer.toString(actual.targetFd()));facts.put("actual_console_registration_ref",actual.registration().wire());int errno=0;
            try{verifyConsole(actual);facts.put("actual_endpoint_started",true);long count;
                try{count=api.write(actual.fd(),exact);}catch(NativeFailure failure){errno=failure.error;facts.put("actual_endpoint_returned_failure",true);facts.put("actual_native_errno",Integer.toString(errno));facts.put("count","0");facts.put("actual_count_known",true);facts.put("temporary",errno==11);return new Actual(R8EffectRuntime.Kind.KNOWN_ERROR,errno,facts,null);}
                facts.put("actual_endpoint_returned_success",true);facts.put("actual_native_count",Long.toString(count));if(count<0||count>exact.length)return countedUnknown(facts,0,null,"Actual console write count exceeds initialized input");
                facts.put("count",Long.toString(count));facts.put("actual_count_known",true);facts.put("actual_input_prefix_sha256",Archive.sha256(Arrays.copyOf(exact,Math.toIntExact(count))));facts.put("temporary",false);
                consume("io_bytes",count);consume(outputCounter,count);consumeEffect(effect,count);facts.put("actual_output_counter",outputCounter);facts.put("actual_prefix_counter_observed",true);verifyConsole(actual);
                return new Actual(count==exact.length?R8EffectRuntime.Kind.COMPLETED:R8EffectRuntime.Kind.PARTIAL,0,facts,null);
            }catch(IOException|RuntimeException unresolved){facts.put("actual_observer_failure",unresolved.getClass().getName());return countedUnknown(facts,errno,null,"Actual inherited console write observation or accounting unavailable");}});
    }
    synchronized Result read(Ticket ticket,EffectKey effect,HandleKey handle,long requested,Map<String,Long> otherCounters,long deadline){
        if("io.console.read".equals(effect.serviceId()))return consoleRead(ticket,effect,handle,requested,otherCounters,deadline);
        Admission admitted=admit(ticket,effect,"io.stream.read",requested,deadline);Handle actual=handle(handle,true,false);verifyHandleResource(admitted,actual);boundedTransfer(requested);room("io_bytes",requested,otherCounters);Pending started=begin(ticket,admitted,effect,Json.obj("owned_handle",keyWire(handle),"requested",Long.toString(requested)));
        return execute(started,()->{
            Map<String,Object> facts=countedFacts(handle,requested);byte[] returned=null;int errno=0;
            try{
                verifyHandle(actual);FileIdentity before=identity(actual.fd());long prior=cursor(actual.fd(),before);facts.put("actual_file_identity_before",before.wire());facts.put("actual_cursor_before",Long.toString(prior));facts.put("actual_endpoint_started",true);
                try{returned=api.read(actual.fd(),Math.toIntExact(requested));}
                catch(NativeFailure failure){
                    errno=failure.error;facts.put("actual_endpoint_returned_failure",true);facts.put("actual_native_errno",Integer.toString(errno));
                    FileIdentity after=identity(actual.fd());long current=cursor(actual.fd(),after);facts.put("actual_file_identity_after",after.wire());facts.put("actual_cursor_after",Long.toString(current));
                    if(before.sameFile(after)&&current==prior){
                        facts.put("count","0");facts.put("actual_count_known",true);facts.put("actual_cursor_confirmed",true);facts.put("eof",false);facts.put("temporary",errno==11);return new Actual(R8EffectRuntime.Kind.KNOWN_ERROR,errno,facts,null);
                    }
                    return countedUnknown(facts,errno,null,"Failed read cursor or held file changed");
                }
                // The actual native return supplies the received count and the
                // privately held bytes. Preserve them even if later observation
                // or accounting cannot establish a usable product result.
                facts.put("actual_endpoint_returned_success",true);facts.put("count",Integer.toString(returned.length));facts.put("actual_count_known",true);facts.put("eof",requested>0&&returned.length==0);facts.put("temporary",false);
                consume("io_bytes",returned.length);consumeEffect(effect,returned.length);facts.put("actual_prefix_counter_observed",true);
                FileIdentity after=identity(actual.fd());long current=cursor(actual.fd(),after);facts.put("actual_file_identity_after",after.wire());facts.put("actual_cursor_after",Long.toString(current));
                if(!before.sameFile(after)||current!=Math.addExact(prior,returned.length))return countedUnknown(facts,0,returned,"Actual received count does not establish its serialized cursor");
                facts.put("actual_cursor_confirmed",true);
                // A single positive, short POSIX read is a bounded read result.
                // EOF is observed only from the real zero return; no second read.
                return new Actual(R8EffectRuntime.Kind.COMPLETED,0,facts,returned);
            }catch(IOException|RuntimeException unresolved){facts.put("actual_observer_failure",unresolved.getClass().getName());return countedUnknown(facts,errno,returned,"Actual read observation or accounting unavailable");}
        });
    }
    synchronized Result write(Ticket ticket,EffectKey effect,HandleKey handle,byte[] bytes,Map<String,Long> otherCounters,long deadline){
        if("io.console.write".equals(effect.serviceId()))return consoleWrite(ticket,effect,handle,bytes,otherCounters,deadline);
        byte[] exact=bytes.clone();Admission admitted=admit(ticket,effect,"io.stream.write",exact.length,deadline);Handle actual=handle(handle,false,true);verifyHandleResource(admitted,actual);boundedTransfer(exact.length);room("io_bytes",exact.length,otherCounters);room("filesystem_write_bytes",exact.length,otherCounters);Pending started=begin(ticket,admitted,effect,Json.obj("owned_handle",keyWire(handle),"requested",Integer.toString(exact.length),"actual_input_sha256",Archive.sha256(exact)));
        return execute(started,()->{
            Map<String,Object> facts=countedFacts(handle,exact.length);int errno=0;
            try{
                verifyHandle(actual);FileIdentity before=identity(actual.fd());long prior=cursor(actual.fd(),before),base=actual.mode()==OpenMode.APPEND_EXISTING?before.size():prior,count;
                facts.put("actual_file_identity_before",before.wire());facts.put("actual_cursor_before",Long.toString(prior));facts.put("actual_write_base",Long.toString(base));facts.put("actual_endpoint_started",true);
                try{count=api.write(actual.fd(),exact);}catch(NativeFailure failure){
                    errno=failure.error;facts.put("actual_endpoint_returned_failure",true);facts.put("actual_native_errno",Integer.toString(errno));
                    FileIdentity after=identity(actual.fd());long current=cursor(actual.fd(),after);facts.put("actual_file_identity_after",after.wire());facts.put("actual_cursor_after",Long.toString(current));
                    if((errno==4||errno==11)&&before.sameFile(after)&&after.size()==before.size()&&current==prior){
                        facts.put("count","0");facts.put("actual_count_known",true);facts.put("actual_cursor_confirmed",true);facts.put("temporary",errno==11);return new Actual(R8EffectRuntime.Kind.KNOWN_ERROR,errno,facts,null);
                    }
                    return countedUnknown(facts,errno,null,"Failed send lacks a confirmed empty accepted prefix");
                }
                facts.put("actual_endpoint_returned_success",true);facts.put("actual_native_count",Long.toString(count));
                if(count<0||count>exact.length)return countedUnknown(facts,0,null,"Actual native return exceeds admitted write extent");
                facts.put("count",Long.toString(count));facts.put("actual_count_known",true);facts.put("actual_input_prefix_sha256",Archive.sha256(Arrays.copyOf(exact,Math.toIntExact(count))));facts.put("temporary",false);
                consume("io_bytes",count);consume("filesystem_write_bytes",count);consumeEffect(effect,count);facts.put("actual_prefix_counter_observed",true);
                FileIdentity after=identity(actual.fd());long current=cursor(actual.fd(),after),end=Math.addExact(base,count);
                facts.put("actual_file_identity_after",after.wire());facts.put("actual_cursor_after",Long.toString(current));
                if(!before.sameFile(after)||current!=(count==0?prior:end)||after.size()!=(count==0?before.size():Math.max(before.size(),end)))return countedUnknown(facts,0,null,"Actual accepted write count does not establish its serialized cursor and sink extent");
                facts.put("actual_cursor_confirmed",true);
                // POSIX supplies one accepted count. A short result is PARTIAL;
                // errno is not interpreted after a nonnegative native return.
                return new Actual(count==exact.length?R8EffectRuntime.Kind.COMPLETED:R8EffectRuntime.Kind.PARTIAL,0,facts,null);
            }catch(IOException|RuntimeException unresolved){facts.put("actual_observer_failure",unresolved.getClass().getName());return countedUnknown(facts,errno,null,"Actual write observation or accounting unavailable");}
        });
    }
    private static Map<String,Object> countedFacts(HandleKey handle,long requested){
        return new LinkedHashMap<>(Json.obj("owned_handle",keyWire(handle),"actual_requested",Long.toString(requested),"actual_endpoint_started",false,"actual_count_known",false,"actual_cursor_confirmed",false,"actual_prefix_counter_observed",false));
    }
    private static Actual countedUnknown(Map<String,Object> facts,int errno,byte[] returned,String reason){
        facts.put("actual_started_action_outcome_unresolved",true);facts.put("actual_count_usable_for_result",false);facts.put("actual_unknown_reason",reason);
        return new Actual(R8EffectRuntime.Kind.UNKNOWN,errno,facts,returned);
    }
    synchronized Ref holdCountedUnresolved(CountedAdmission admitted,Result terminal,Ref controllerObservation){
        supervisor.verifyControllerNativeProof(admitted.evidence());supervisor.verifyControllerNativeProof(controllerObservation);if(terminal!=null)supervisor.verifyControllerNativeProof(terminal.evidence());
        require(Set.of("io.stream.read","io.stream.write","io.console.read","io.console.write").contains(admitted.effect().serviceId())&&(handles.containsKey(admitted.handle())||consoleHandles.values().stream().anyMatch(actual->actual.key().equals(admitted.handle()))),"Actual unresolved counted scope lacks its retained handle identity");
        unknown=true;
        return supervisor.retainMetadata("linux-counted-backend-unknown-hold",Json.obj("kind","ACTUAL_LINUX_COUNTED_BACKEND_UNKNOWN_HOLD","identity",effectLease.plan.identity(),"lease_id",effectLease.id,"owned_handle",keyWire(admitted.handle()),"actual_effect_id",admitted.effect().effectId(),"actual_service_id",admitted.effect().serviceId(),"actual_counted_admission_ref",admitted.evidence().wire(),"actual_kernel_terminal_ref",terminal==null?null:terminal.evidence().wire(),"actual_controller_observation_ref",controllerObservation.wire(),"actual_held_counters",Map.copyOf(counters),"actual_held_effect_usage",effectRows(),"actual_unused_reservation_released",false,"actual_handle_or_effect_reuse_permitted",false));
    }
    synchronized void registerConsole(HandleKey key,String resourceId,boolean receiving,long deadline)throws IOException{
        require(!unknown&&!retired&&System.nanoTime()-deadline<0&&Instant.now().isBefore(grant.expiry())&&!resourceId.isBlank(),"Actual Linux console custody closed or expired");
        int targetFd=consoleTargetFd(resourceId,receiving);ConsoleKey routeKey=new ConsoleKey(key,receiving);ConsoleHandle existing=consoleHandles.get(routeKey);
        if(existing!=null){require(existing.resourceId().equals(resourceId)&&existing.receiving()==receiving&&existing.targetFd()==targetFd,"Actual console capability was rebound to another stream");verifyConsole(existing);return;}
        int fd=api.duplicateTargetDescriptor(Math.toIntExact(target.gate().pid()),targetFd);boolean held=false;
        try{
            FileIdentity identity=identity(fd);Ref registration=supervisor.retainMetadata("linux-console-handle-registration",Json.obj("kind","ACTUAL_LINUX_CONSOLE_HANDLE_REGISTRATION","identity",effectLease.plan.identity(),"lease_id",effectLease.id,"native_gate_ref",target.gate().proof().evidence().wire(),"native_gate_pid",Long.toString(target.gate().pid()),"owned_handle",keyWire(key),"resource_id",resourceId,"service_direction",receiving?"READ":"WRITE","target_standard_fd",Integer.toString(targetFd),"actual_duplicated_fd",Integer.toString(fd),"actual_file_identity",identity.wire(),"actual_native_registration_started",false));
            supervisor.verifyControllerNativeProof(registration);ConsoleHandle actual=new ConsoleHandle(key,resourceId,receiving,targetFd,fd,identity,registration);
            require(consoleHandles.putIfAbsent(routeKey,actual)==null,"Actual console handle identity was already registered");held=true;
        }finally{if(!held)api.closeKnown(fd);}
    }
    private ConsoleHandle console(HandleKey key,boolean receiving){
        ConsoleHandle actual=consoleHandles.get(new ConsoleKey(key,receiving));require(actual!=null&&actual.key().equals(key)&&actual.receiving()==receiving,"Actual registered console stream is unavailable");return actual;
    }
    private static int consoleTargetFd(String resourceId,boolean receiving){
        int targetFd=switch(resourceId){case "stdin"->0;case "stdout"->1;case "stderr"->2;default->throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual console resource does not identify an inherited standard stream");};
        require(receiving?targetFd==0:targetFd==1||targetFd==2,"Actual console stream direction differs from its exact resource identity");return targetFd;
    }
    private static String consoleOutputCounter(ConsoleHandle handle){
        require(!handle.receiving()&&(handle.targetFd()==1||handle.targetFd()==2),"Actual console output stream identity differs");
        return handle.targetFd()==2?"stderr_bytes":"stdout_bytes";
    }
    private void verifyConsole(ConsoleHandle actual)throws IOException{
        supervisor.verifyControllerNativeProof(actual.registration());FileIdentity held=identity(actual.fd());require(actual.identity().sameFile(held),"Actual duplicated console descriptor identity changed");
        int current=api.duplicateTargetDescriptor(Math.toIntExact(target.gate().pid()),actual.targetFd());try{require(actual.identity().sameFile(identity(current)),"Actual inherited console descriptor was replaced");}finally{api.closeKnown(current);}
    }
    private void verifyConsoleBeforeStart(ConsoleHandle actual){try{verifyConsole(actual);}catch(IOException unavailable){throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual inherited console endpoint cannot be independently resolved before start");}}
    synchronized EffectKey countedEffect(HandleKey key,String effectId,String service){
        require(Set.of("io.stream.read","io.stream.write","io.console.read","io.console.write").contains(service),"Actual counted stream service differs");
        String resource;
        if(service.startsWith("io.console."))resource=console(key,service.equals("io.console.read")).resourceId();
        else resource=handle(key,service.equals("io.stream.read"),service.equals("io.stream.write")).resourceId();
        var effect=new EffectKey(effectId,service,resource);require(effectLease.reservation.effects().containsKey(effect),"Actual held stream has no exact counted service reservation");return effect;
    }
    synchronized CountedAdmission inspectCounted(HandleKey key,EffectKey effect,boolean receiving,long requested,long deadline)throws IOException{
        require(!unknown&&!retired&&System.nanoTime()-deadline<0&&Instant.now().isBefore(grant.expiry()),"Actual Linux counted stream custody closed or expired");
        boolean console=effect.serviceId().startsWith("io.console.");String expected=console?(receiving?"io.console.read":"io.console.write"):(receiving?"io.stream.read":"io.stream.write");
        require(expected.equals(effect.serviceId()),"Actual counted stream effect differs");
        grant.requireEffect(effect.effectId(),effect.serviceId(),effectLease.plan.operationId(),effect.resourceId());Usage limit=effectLease.reservation.effects().get(effect),used=effects.getOrDefault(effect,new Usage(0,0));
        require(limit!=null&&requested>=0&&(requested==0?used.uses()<=limit.uses():used.uses()<limit.uses())&&requested<=limit.bytes()-used.bytes(),"Actual counted stream effect reservation exhausted or absent");boundedTransfer(requested);
        if(console){ConsoleHandle actual=console(key,receiving);require(Objects.equals(actual.resourceId(),effect.resourceId()),"Actual counted console resource differs from entry capability");verifyConsole(actual);
            String slot="console:"+actual.targetFd()+":"+actual.resourceId();Ref proof=supervisor.retainMetadata("linux-console-counted-admission",Json.obj("kind","ACTUAL_LINUX_CONSOLE_COUNTED_ADMISSION","identity",effectLease.plan.identity(),"lease_id",effectLease.id,"effect_id",effect.effectId(),"service_id",effect.serviceId(),"resource_id",effect.resourceId(),"owned_handle",keyWire(key),"target_standard_fd",Integer.toString(actual.targetFd()),"actual_file_identity",actual.identity().wire(),"actual_requested",Long.toString(requested),"actual_receiving",receiving,"actual_dispatch_started",false,"actual_console_registration_ref",actual.registration().wire()));
            return new CountedAdmission(key,slot,effect,requested,receiving,proof);
        }
        Handle actual=handle(key,receiving,!receiving);require(Objects.equals(actual.resourceId(),effect.resourceId()),"Actual counted stream resource differs from file issuance");verifyHandle(actual);
        Ref proof=supervisor.retainMetadata("linux-owned-file-counted-admission",Json.obj("kind","ACTUAL_LINUX_OWNED_FILE_COUNTED_ADMISSION","identity",effectLease.plan.identity(),"lease_id",effectLease.id,"effect_id",effect.effectId(),"resource_id",effect.resourceId(),"owned_handle",keyWire(key),"actual_file_slot",actual.allowance().slotId(),"actual_file_identity",identity(actual.fd()).wire(),"actual_requested",Long.toString(requested),"actual_receiving",receiving,"actual_dispatch_started",false));
        return new CountedAdmission(key,actual.allowance().slotId(),effect,requested,receiving,proof);
    }
    synchronized void preflightCountedCounters(CountedAdmission admitted,Map<String,Long> otherCounters,long deadline)throws IOException{
        var current=inspectCounted(admitted.handle(),admitted.effect(),admitted.receiving(),admitted.requested(),deadline);
        require(admitted.fileSlot().equals(current.fileSlot()),"Actual counted stream resource changed before start");
        room("io_bytes",admitted.requested(),otherCounters);if(!admitted.receiving()){String output=admitted.effect().serviceId().equals("io.console.write")?consoleOutputCounter(console(admitted.handle(),false)):"filesystem_write_bytes";room(output,admitted.requested(),otherCounters);}
    }
    synchronized Result countedResourceRefusal(CountedAdmission admitted,Map<String,Long> otherCounters,long deadline)throws IOException{
        var current=inspectCounted(admitted.handle(),admitted.effect(),admitted.receiving(),admitted.requested(),deadline);
        require(admitted.fileSlot().equals(current.fileSlot()),"Actual counted stream resource changed before start");
        String outputCounter=admitted.effect().serviceId().equals("io.console.write")?consoleOutputCounter(console(admitted.handle(),false)):"filesystem_write_bytes";
        List<String> metrics=admitted.receiving()?List.of("io_bytes"):List.of("io_bytes",outputCounter);
        for(String metric:metrics){
            long bound=effectLease.reservation.managed().bounds().getOrDefault(metric,effectLease.reservation.counters().getOrDefault(metric,0L));long used=Math.addExact(counters.getOrDefault(metric,0L),otherCounters.getOrDefault(metric,0L));
            require(used>=0&&used<=bound,"Actual service counter prior usage exceeds protected bound");if(admitted.requested()<=bound-used)continue;
            var facts=Json.obj("registered_code","RESOURCE.LIMIT","metric",metric,"bound",Long.toString(bound),"already_consumed",Long.toString(used),"requested",Long.toString(admitted.requested()),"actual_dispatch_started",false,"actual_count_known",true,"count","0","actual_counted_admission_ref",current.evidence().wire());
            Ref proof=supervisor.retainMetadata("linux-counted-resource-refusal",Json.obj("kind","ACTUAL_LINUX_COUNTED_PRESTART_RESOURCE_REFUSAL","identity",effectLease.plan.identity(),"lease_id",effectLease.id,"effect_id",admitted.effect().effectId(),"service_id",admitted.effect().serviceId(),"actual_resource_refusal",facts));
            return new Result(R8EffectRuntime.Start.NOT_STARTED,R8EffectRuntime.Kind.NOT_STARTED,0,proof,facts,null);
        }return null;
    }
    synchronized SeekAdmission inspectSeek(HandleKey key,EffectKey effect,Origin origin,long deadline)throws IOException{
        Objects.requireNonNull(origin);
        require(!unknown&&!retired&&System.nanoTime()-deadline<0&&Instant.now().isBefore(grant.expiry()),"Actual Linux seek custody closed or expired");
        require("io.stream.seek".equals(effect.serviceId()),"Actual seek effect differs");
        grant.requireEffect(effect.effectId(),effect.serviceId(),effectLease.plan.operationId(),effect.resourceId());
        Usage bound=effectLease.reservation.effects().get(effect),used=effects.getOrDefault(effect,new Usage(0,0));
        require(bound!=null&&used.uses()<bound.uses(),"Actual seek effect reservation exhausted or absent");
        Handle actual=handle(key,false,false);require(Objects.equals(actual.resourceId(),effect.resourceId()),"Actual seek resource differs from the trusted handle issuance");FileIdentity identity=identity(actual.fd());
        require(identity.regular()&&actual.identity().sameFile(identity)&&identity.size()>=0,"Actual seek file identity or extent differs");
        long cursor=cursor(actual.fd(),identity),base=switch(origin){case BEGIN->0;case CURRENT->cursor;case END->identity.size();};
        Ref proof=supervisor.retainMetadata("linux-owned-stream-seek-admission",Json.obj("kind","ACTUAL_LINUX_OWNED_STREAM_SEEK_ADMISSION","identity",effectLease.plan.identity(),"lease_id",effectLease.id,"effect_id",effect.effectId(),"resource_id",effect.resourceId(),"owned_handle",keyWire(key),"actual_file_slot",actual.allowance().slotId(),"actual_file_identity",identity.wire(),"actual_cursor",Long.toString(cursor),"actual_origin",origin.name(),"actual_origin_base",Long.toString(base),"actual_dispatch_started",false));
        return new SeekAdmission(key,actual.allowance().slotId(),effect,cursor,base,proof);
    }
    synchronized EffectKey seekEffect(HandleKey key,String effectId){
        Handle actual=handle(key,false,false);
        EffectKey effect=new EffectKey(effectId,"io.stream.seek",actual.resourceId());
        require(effectLease.reservation.effects().containsKey(effect),"Actual held stream has no exact seek effect reservation");
        return effect;
    }
    synchronized EffectKey closeEffect(HandleKey key,String effectId){
        Handle actual=handle(key,false,false);var effect=new EffectKey(effectId,"io.handle.close",actual.resourceId());require(effectLease.reservation.effects().containsKey(effect),"Actual held file has no exact close reservation");return effect;
    }
    synchronized CloseAdmission inspectClose(HandleKey key,EffectKey effect,long deadline)throws IOException{
        require(!unknown&&!retired&&System.nanoTime()-deadline<0&&Instant.now().isBefore(grant.expiry()),"Actual Linux close custody closed or expired");
        require("io.handle.close".equals(effect.serviceId()),"Actual close effect differs");grant.requireEffect(effect.effectId(),effect.serviceId(),effectLease.plan.operationId(),effect.resourceId());
        Usage limit=effectLease.reservation.effects().get(effect),used=effects.getOrDefault(effect,new Usage(0,0));require(limit!=null&&used.uses()<limit.uses(),"Actual close effect reservation exhausted or absent");
        Handle actual=handle(key,false,false);require(Objects.equals(actual.resourceId(),effect.resourceId()),"Actual close resource differs from file issuance");verifyHandle(actual);
        Ref proof=supervisor.retainMetadata("linux-owned-file-close-admission",Json.obj("kind","ACTUAL_LINUX_OWNED_FILE_CLOSE_ADMISSION","identity",effectLease.plan.identity(),"lease_id",effectLease.id,"effect_id",effect.effectId(),"resource_id",effect.resourceId(),"owned_handle",keyWire(key),"actual_file_slot",actual.allowance().slotId(),"actual_file_identity",identity(actual.fd()).wire(),"actual_unbuffered_pending_bytes","0","actual_dispatch_started",false));
        return new CloseAdmission(key,actual.allowance().slotId(),effect,proof);
    }
    synchronized HandleKey verifyOpened(EffectKey effect,OpenAdmission expected,OpenMode mode,Result terminal)throws IOException{
        require(terminal.kind()==R8EffectRuntime.Kind.COMPLETED&&terminal.start()==R8EffectRuntime.Start.STARTED&&terminal.nativeError()==0&&Boolean.TRUE.equals(terminal.facts().get("handle_issued")),"Actual file open did not issue a known handle");
        supervisor.verifyControllerNativeProof(terminal.evidence());Map<String,Object> issued=Json.object(terminal.facts().get("owned_handle"));
        HandleKey key=new HandleKey(new BigInteger(Json.text(issued.get("id"))),new BigInteger(Json.text(issued.get("generation"))));
        Handle held=handle(key,false,false);require(held.mode()==mode&&held.allowance().slotId().equals(expected.fileSlot())&&held.pathSha256().equals(expected.pathSha256())&&Objects.equals(held.resourceId(),effect.resourceId()),"Actual retained native file handle differs from selected open scope");
        verifyHandle(held);require(held.identity().wire().equals(terminal.facts().get("actual_file_identity")),"Actual retained native file identity differs from open observation");
        return key;
    }
    synchronized Result seek(Ticket ticket,EffectKey effect,HandleKey handle,long offset,Origin origin,long deadline){
        Admission admitted=admit(ticket,effect,"io.stream.seek",0,deadline);Handle actual=handle(handle,false,false);
        verifyHandleResource(admitted,actual);Objects.requireNonNull(origin);
        SeekAdmission before;
        try{before=inspectSeek(handle,effect,origin,deadline);}catch(IOException failure){throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual seek pre-dispatch cursor observation unavailable");}
        Pending started=begin(ticket,admitted,effect,Json.obj("owned_handle",keyWire(handle),"offset",Long.toString(offset),"origin",origin.name(),"actual_seek_admission_ref",before.evidence().wire()));
        return execute(started,()->{
            FileIdentity identity=identity(actual.fd());require(actual.identity().sameFile(identity)&&identity.regular(),"Actual seek file identity changed");
            long prior=cursor(actual.fd(),identity);require(prior==before.cursor()&&(origin!=Origin.END||identity.size()==before.originBase()),"Actual serialized seek origin changed before dispatch");
            long position;
            try{position=api.seek(actual.fd(),offset,origin.ordinal());}
            catch(NativeFailure failure){
                FileIdentity after=identity(actual.fd());require(identity.sameFile(after)&&cursor(actual.fd(),after)==prior,"Actual failed seek cursor changed or became unobservable");
                return new Actual(R8EffectRuntime.Kind.KNOWN_ERROR,failure.error,Json.obj("owned_handle",keyWire(handle),"actual_native_errno",Integer.toString(failure.error),"actual_position_known",false,"actual_origin_base_known",true,"actual_origin_base",Long.toString(before.originBase()),"actual_cursor_after",Long.toString(prior),"actual_cursor_unchanged",true,"actual_seek_admission_ref",before.evidence().wire()),null);
            }
            FileIdentity after=identity(actual.fd());long observed=cursor(actual.fd(),after);
            require(identity.sameFile(after)&&position>=0&&position==observed&&position==Math.addExact(before.originBase(),offset)&&(origin!=Origin.END||after.size()==identity.size()),"Actual native seek result differs from observed serialized cursor or origin");
            return Actual.completed(Json.obj("owned_handle",keyWire(handle),"actual_position_known",true,"actual_position",Long.toString(position),"actual_origin_base_known",true,"actual_origin_base",Long.toString(before.originBase()),"actual_cursor_before",Long.toString(prior),"actual_cursor_after",Long.toString(observed),"actual_cursor_committed",true,"actual_seek_admission_ref",before.evidence().wire()));
        });
    }
    synchronized EffectKey flushEffect(HandleKey key,String effectId){
        Handle actual=handle(key,false,true);var effect=new EffectKey(effectId,"io.stream.flush",actual.resourceId());require(effectLease.reservation.effects().containsKey(effect),"Actual held file has no exact flush reservation");return effect;
    }
    synchronized FlushAdmission inspectFlush(HandleKey key,EffectKey effect,long deadline)throws IOException{
        require(!unknown&&!retired&&System.nanoTime()-deadline<0&&Instant.now().isBefore(grant.expiry())&&"io.stream.flush".equals(effect.serviceId()),"Actual flush custody closed or expired");
        grant.requireEffect(effect.effectId(),effect.serviceId(),effectLease.plan.operationId(),effect.resourceId());
        Usage limit=effectLease.reservation.effects().get(effect),used=effects.getOrDefault(effect,new Usage(0,0));
        require(limit!=null&&used.uses()<limit.uses(),"Actual flush effect reservation exhausted or absent");
        Handle actual=handle(key,false,true);verifyHandle(actual);require(Objects.equals(actual.resourceId(),effect.resourceId()),"Actual flush resource differs");
        FileIdentity before=identity(actual.fd());long cursor=cursor(actual.fd(),before);
        // These controller-owned file handles are raw descriptors. The write
        // service passes each accepted prefix directly to write(2), with no
        // userspace pending queue. Empty flush does not invoke a write endpoint.
        Ref proof=supervisor.retainMetadata("linux-owned-stream-flush-admission",Json.obj("kind","ACTUAL_LINUX_OWNED_STREAM_FLUSH_ADMISSION","identity",effectLease.plan.identity(),"lease_id",effectLease.id,"effect_id",effect.effectId(),"resource_id",effect.resourceId(),"owned_handle",keyWire(key),"actual_file_slot",actual.allowance().slotId(),"actual_file_identity",before.wire(),"actual_cursor",Long.toString(cursor),"actual_unbuffered_descriptor",true,"actual_unbuffered_pending_bytes","0","actual_dispatch_started",false));
        return new FlushAdmission(key,actual.allowance().slotId(),effect,before,cursor,proof);
    }
    synchronized Result flush(Ticket ticket,EffectKey effect,HandleKey handle,long deadline){
        Admission admitted=admit(ticket,effect,"io.stream.flush",0,deadline);Handle actual=handle(handle,false,true);verifyHandleResource(admitted,actual);
        FlushAdmission before;try{before=inspectFlush(handle,effect,deadline);}catch(IOException failure){throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual flush prestart file observation unavailable");}
        Pending started=begin(ticket,admitted,effect,Json.obj("owned_handle",keyWire(handle),"actual_flush_admission_ref",before.evidence().wire()));
        return execute(started,()->{
            verifyHandle(actual);FileIdentity after=identity(actual.fd());long observed=cursor(actual.fd(),after);
            require(before.identity().equals(after)&&observed==before.cursor(),"Actual empty flush file identity or cursor changed");
            return Actual.completed(Json.obj("owned_handle",keyWire(handle),"actual_flush_admission_ref",before.evidence().wire(),"actual_file_identity",after.wire(),"actual_cursor_before",Long.toString(before.cursor()),"actual_cursor_after",Long.toString(observed),"actual_unbuffered_pending_bytes","0","actual_written_bytes","0","actual_write_endpoint_starts","0","actual_flush_completed",true,"durability_requested",false));
        });
    }
    synchronized Result closeHandle(Ticket ticket,EffectKey effect,HandleKey handle,long deadline){
        Admission admitted=admit(ticket,effect,"io.handle.close",0,deadline);Handle actual=handle(handle,false,false);verifyHandleResource(admitted,actual);
        Map<String,Object> material=ticketMaterial(admitted);Ref prestart=Ref.read(material.get("actual_close_admission_ref"));supervisor.verifyControllerNativeProof(prestart);Map<String,Object> prior=supervisor.readNativeAdmissionContent(prestart);
        require("ACTUAL_LINUX_OWNED_FILE_CLOSE_ADMISSION".equals(prior.get("kind"))&&keyWire(handle).equals(prior.get("owned_handle"))&&effect.effectId().equals(prior.get("effect_id"))&&actual.allowance().slotId().equals(prior.get("actual_file_slot")),"Actual exact close admission differs from stopped ticket");
        Pending started=begin(ticket,admitted,effect,Json.obj("owned_handle",keyWire(handle),"actual_close_admission_ref",prestart.wire()));
        return execute(started,()->closeActual(actual,prior));
    }
    private Actual closeActual(Handle actual,Map<String,Object> prior){
        Map<String,Object> facts=new LinkedHashMap<>(Json.obj("owned_handle",keyWire(actual.key()),"actual_file_slot",actual.allowance().slotId(),"actual_close_endpoint_started",false,"actual_close_state_known",false,"actual_handle_closed",false,"actual_handle_registry_retired",false,"actual_unbuffered_pending_bytes","0","actual_write_endpoint_starts","0","actual_written_bytes","0","actual_delivered_count_known",true,"actual_flush_completed",false));int errno=0;
        try{
            verifyHandle(actual);FileIdentity file=identity(actual.fd());require(file.wire().equals(prior.get("actual_file_identity")),"Actual held file changed since close admission");facts.put("actual_file_identity",file.wire());
            // This broker issues writes immediately and owns no buffered writes.
            // The empty flush is observed independently of any close result.
            facts.put("actual_flush_completed",true);facts.put("actual_close_endpoint_started",true);
            DeleteClose observed=closeDeleteDescriptor(actual.fd(),facts,"actual_owned_fd");errno=observed.nativeError();
            if(observed.known()){
                facts.put("actual_close_state_known",true);facts.put("actual_handle_closed",true);
                require(handles.remove(actual.key(),actual)&&confirmedClosedHandles.putIfAbsent(actual.key(),actual)==null,"Actual known close attempted repeated generation retirement");facts.put("actual_handle_registry_retired",true);
                // A native close error with confirmed retirement keeps its
                // known closed state and diagnostic. No accepted flush prefix
                // exists in this unbuffered route to classify as a partial write.
                return new Actual(errno==0?R8EffectRuntime.Kind.COMPLETED:R8EffectRuntime.Kind.KNOWN_ERROR,errno,facts,null);
            }
        }catch(NativeFailure failure){errno=failure.error;facts.put("actual_native_errno",Integer.toString(errno));facts.put("actual_native_failure_endpoint",failure.endpoint);}
        catch(IOException|RuntimeException failure){facts.put("actual_failure_class",failure.getClass().getName());}
        facts.put("actual_started_action_outcome_unresolved",true);facts.put("actual_held_handle_registry_entry",handles.containsKey(actual.key()));facts.put("actual_known_closed_generation_retained",confirmedClosedHandles.containsKey(actual.key()));
        return new Actual(R8EffectRuntime.Kind.UNKNOWN,errno,facts,null);
    }
    synchronized Ref holdCloseUnresolved(HandleKey handle,EffectKey effect,Result terminal,Ref observation){
        supervisor.verifyControllerNativeProof(observation);if(terminal!=null)supervisor.verifyControllerNativeProof(terminal.evidence());require("io.handle.close".equals(effect.serviceId()),"Actual owned close UNKNOWN effect differs");unknown=true;
        Handle held=handles.get(handle),closed=confirmedClosedHandles.get(handle);require(held==null||closed==null,"Actual close handle has conflicting custody");
        return supervisor.retainMetadata("linux-close-backend-unknown-hold",Json.obj("kind","ACTUAL_LINUX_CLOSE_BACKEND_UNKNOWN_HOLD","identity",effectLease.plan.identity(),"lease_id",effectLease.id,"actual_owned_handle",keyWire(handle),"actual_effect_id",effect.effectId(),"actual_kernel_terminal_ref",terminal==null?null:terminal.evidence().wire(),"actual_controller_observation_ref",observation.wire(),"actual_unresolved_handle_registry_held",held!=null,"actual_observed_closed_generation_held",closed!=null,"actual_held_counters",Map.copyOf(counters),"actual_held_effect_usage",effectRows(),"actual_unused_reservation_released",false,"actual_close_retry_permitted",false));
    }
    synchronized void verifyClosed(HandleKey handle,EffectKey effect,Result terminal){
        supervisor.verifyControllerNativeProof(terminal.evidence());Handle closed=confirmedClosedHandles.get(handle);require(closed!=null&&!handles.containsKey(handle)&&Objects.equals(closed.resourceId(),effect.resourceId())&&Boolean.TRUE.equals(terminal.facts().get("actual_handle_closed"))&&Boolean.TRUE.equals(terminal.facts().get("actual_handle_registry_retired"))&&keyWire(handle).equals(terminal.facts().get("owned_handle")),"Actual physical close generation retirement differs");
    }

    private Admission admit(Ticket ticket,EffectKey effect,String service,long bytes,long deadline){
        require(!unknown&&!retired&&System.nanoTime()-deadline<0&&Instant.now().isBefore(grant.expiry()),"Actual Linux service admission is closed or expired");Admission admitted=registry.inspectDispatch(ticket);long numeric=admitted.key().site().longValueExact();var selected=target.local().startupSources().services().get(numeric);require(selected!=null&&service.equals(selected.service())&&service.equals(effect.serviceId())&&effect.effectId().equals(admitted.effectId())&&selected.plan().pinned().get("service_binding_ref").equals(admitted.serviceBinding())&&target.local().startupSources().catalog().equals(admitted.actualSemanticCatalog()),"Actual service ticket does not match selected retained typed operation");
        supervisor.verifyControllerNativeProof(admitted.providerRegistration());Map<String,Object> actual=ticketMaterial(admitted);require(actual.containsKey("actual_effect_resource_id")&&Objects.equals(actual.get("actual_effect_resource_id"),effect.resourceId()),"Actual protected service ticket resource identity differs");grant.requireEffect(effect.effectId(),service,effectLease.plan.operationId(),effect.resourceId());Usage bound=effectLease.reservation.effects().get(effect),used=effects.getOrDefault(effect,new Usage(0,0));require(bound!=null&&used.uses()<bound.uses()&&bytes>=0&&bytes<=bound.bytes()-used.bytes(),"Actual service effect reservation exhausted or absent");return admitted;
    }
    private Map<String,Object> ticketMaterial(Admission admitted){supervisor.verifyControllerNativeProof(admitted.actualTicketReservation());Map<String,Object> material=supervisor.readNativeAdmissionContent(admitted.actualTicketReservation());require("ACTUAL_NATIVE_SERVICE_TERMINAL_TICKET_RESERVATION".equals(material.get("kind"))&&effectLease.id.equals(material.get("lease_id"))&&admitted.key().wire().equals(material.get("key")),"Actual service ticket reservation scope differs");return material;}
    private void verifyFileResource(Admission admitted,ScopedFile file){Map<String,Object> material=ticketMaterial(admitted);require(file.allowance().slotId().equals(material.get("actual_file_slot"))&&file.pathHash().equals(material.get("actual_relative_path_sha256"))&&file.rootIdentity().equals(material.get("actual_file_root_identity")),"Actual typed rooted file operand differs from ticket reservation");}
    private void verifyHandleResource(Admission admitted,Handle handle){Map<String,Object> material=ticketMaterial(admitted);require(handle.allowance().slotId().equals(material.get("actual_file_slot"))&&keyWire(handle.key()).equals(material.get("actual_owned_service_handle"))&&Objects.equals(handle.resourceId(),material.get("actual_effect_resource_id")),"Actual typed owned service handle differs from ticket reservation");}
    private Pending begin(Ticket ticket,Admission admitted,EffectKey effect,Map<String,Object> request){
        require(registry.claimDispatch(ticket)==admitted,"Actual service dispatch ticket occurrence changed");Ref started=supervisor.retainMetadata("linux-os-service-dispatch-intent",Json.obj("kind","ACTUAL_LINUX_OS_SERVICE_DISPATCH_INTENT","identity",effectLease.plan.identity(),"lease_id",effectLease.id,"key",admitted.key().wire(),"actual_provider_registration_ref",admitted.providerRegistration().wire(),"actual_ticket_reservation_ref",admitted.actualTicketReservation().wire(),"effect_id",effect.effectId(),"service_id",effect.serviceId(),"resource_id",effect.resourceId(),"actual_operand_scope",request));Usage used=effects.getOrDefault(effect,new Usage(0,0));effects.put(effect,new Usage(Math.addExact(used.uses(),1),used.bytes()));return new Pending(admitted,effect,started);
    }
    private Result execute(Pending started,Action operation){
        Actual actual;try{actual=operation.run();}catch(NativeFailure failure){boolean ambiguous=Set.of("io.file.open","file.identity.observe","io.file.delete","io.stream.read","io.stream.write","io.console.read","io.console.write","io.stream.seek","io.handle.close","io.stream.flush").contains(started.effect().serviceId());actual=new Actual(ambiguous?R8EffectRuntime.Kind.UNKNOWN:R8EffectRuntime.Kind.KNOWN_ERROR,failure.error,Json.obj("actual_native_errno",Integer.toString(failure.error)),null);}catch(IOException|RuntimeException failure){unknown=true;actual=new Actual(R8EffectRuntime.Kind.UNKNOWN,0,Json.obj("actual_failure_class",failure.getClass().getName(),"actual_started_action_outcome_unresolved",true),null);}
        if(actual.kind()==R8EffectRuntime.Kind.UNKNOWN)unknown=true;Map<String,Object> facts=new LinkedHashMap<>(actual.facts());if(actual.returned()!=null){facts.put("actual_returned_bytes",Integer.toString(actual.returned().length));facts.put("actual_returned_sha256",Archive.sha256(actual.returned()));
            if(actual.kind()==R8EffectRuntime.Kind.UNKNOWN&&actual.returned().length>0){
                try{facts.put("actual_returned_raw_capture_ref",supervisor.retainNativeWitnessBytes("linux-counted-unknown-returned-prefix","application/octet-stream",actual.returned()).wire());}
                catch(RuntimeException unavailable){facts.put("actual_returned_raw_capture_state","UNAVAILABLE");facts.put("actual_returned_raw_capture_failure",unavailable.getClass().getName());}
            }
        }
        Ref terminal;try{terminal=supervisor.retainMetadata("linux-os-service-terminal-observation",Json.obj("kind","ACTUAL_LINUX_OS_SERVICE_TERMINAL_OBSERVATION","identity",effectLease.plan.identity(),"lease_id",effectLease.id,"key",started.admission().key().wire(),"actual_dispatch_intent_ref",started.start().wire(),"service_id",started.effect().serviceId(),"effect_id",started.effect().effectId(),"start","STARTED","outcome",actual.kind().name(),"native_errno",Integer.toString(actual.errno()),"actual_kernel_observation",facts,"cumulative_counters",Map.copyOf(counters),"cumulative_file_entries",Map.copyOf(files),"cumulative_effects",effectRows(),"result_visibility","NOT_OBSERVED"));observations.add(terminal);}catch(RuntimeException failure){unknown=true;throw failure;}
        return new Result(R8EffectRuntime.Start.STARTED,actual.kind(),actual.errno(),terminal,facts,actual.returned());
    }
    private ScopedFile file(Path root,byte[] relative,boolean write,boolean create){return file(root,relative,write,create,null,null);}
    private ScopedFile file(Path root,byte[] relative,boolean write,boolean create,R8Policy.RootAccess issuedAccess,String expectedRoot){
        // The service namespace is the independently approved dedicated root.
        // It must remain disjoint from the randomly allocated evidence stage
        // and inaccessible to the native sandbox account.
        Path stage=target.local().plan().approvedRoot();require(root.isAbsolute()&&root.equals(root.normalize())&&!root.startsWith(stage)&&!stage.startsWith(root),"Actual dedicated file service root overlaps the evidence stage");
        require(serviceFileSlots!=null,"Actual service file slot ownership partition is unavailable");
        byte[] exact=relative.clone();validatePath(exact);List<FileAllowance> accepted=effectLease.reservation.files().stream().filter(f->serviceFileSlots.contains(f.slotId())&&!f.writeSlot()&&f.path().startsWith(root)&&(!write||f.access()==R8Policy.RootAccess.CREATE_PRIVATE)&&(!create||!f.existing())&&Arrays.equals(root.relativize(f.path()).toString().getBytes(StandardCharsets.UTF_8),exact)).toList();require(accepted.size()==1,"Actual POSIX path is outside exact reserved controller-owned service file slots");FileAllowance allowance=accepted.get(0);
        Map<String,Object> controller=supervisor.readNativeAdmissionContent(target.local().binding().actualControllerAdmission());Ref containment=Ref.read(controller.get("actual_containment_ref"));supervisor.verifyControllerNativeProof(containment);
        R8Policy.RootAccess rootAccess=issuedAccess==null?allowance.access():issuedAccess;require(!write||rootAccess==R8Policy.RootAccess.CREATE_PRIVATE,"Actual dedicated ROOT lacks mutation authority");
        String rootIdentity=expectedRoot==null?R8FileIdentity.identity(root):expectedRoot;require(rootIdentity.equals(R8LinuxServiceRoot.verify(supervisor,grant,containment,root,rootIdentity,rootAccess)),"Actual dedicated file service root identity differs");
        grant.requireRoot(allowance.access(),allowance.path(),!create&&allowance.existing());return new ScopedFile(allowance,root,rootIdentity,rootAccess,exact,Archive.sha256(exact));
    }
    private static void validatePath(byte[] path){require(path.length>0&&path.length<=4095,"Actual POSIX path exceeds Linux openat2 extent");int start=0;for(int i=0;i<=path.length;i++){if(i<path.length)require(path[i]!=0,"NUL in service path");if(i==path.length||path[i]=='/'){int n=i-start;require(n>0&&!(n==1&&path[start]=='.')&&!(n==2&&path[start]=='.'&&path[start+1]=='.'),"Exact POSIX root-relative path components required");start=i+1;}}}
    private static int lastSlash(byte[] path){for(int i=path.length-1;i>=0;i--)if(path[i]=='/')return i;return -1;}
    private RootHandle rootHandle(Path root)throws IOException{int fd=api.openRoot(root);try{FileIdentity actual=identity(fd);Map<String,Object> expected=Files.readAttributes(root,"unix:dev,ino,mode");require(actual.device()==((Number)expected.get("dev")).longValue()&&actual.inode()==((Number)expected.get("ino")).longValue()&&(actual.mode()&0170000)==0040000,"Actual retained root descriptor differs");return new RootHandle(fd);}catch(IOException|RuntimeException failure){try{api.closeKnown(fd);}catch(RuntimeException close){failure.addSuppressed(close);}throw failure;}}
    private final class RootHandle implements AutoCloseable {private final int fd;RootHandle(int fd){this.fd=fd;}int fd(){return fd;}public void close(){api.closeKnown(fd);}}
    private FileIdentity metadataAny(int root,byte[] relative)throws IOException{int fd=api.openAt2(root,relative,O_PATH|O_NOFOLLOW|O_CLOEXEC,0);try{return identity(fd);}finally{api.closeKnown(fd);}}
    private FileIdentity metadata(int root,byte[] relative)throws IOException{FileIdentity result=metadataAny(root,relative);require(result.regular(),"Actual target is not an admitted regular file");return result;}
    private static FileIdentity identity(int fd)throws IOException{Map<String,Object> row=Files.readAttributes(Path.of("/proc/self/fd",Integer.toString(fd)),"unix:dev,ino,mode,size,nlink");return new FileIdentity(((Number)row.get("dev")).longValue(),((Number)row.get("ino")).longValue(),((Number)row.get("mode")).intValue(),((Number)row.get("size")).longValue(),((Number)row.get("nlink")).longValue());}
    private static long cursor(int fd,FileIdentity expected)throws IOException{
        // The held controller descriptor is observed without another lseek or
        // dispatch. Bounded fdinfo must identify the same open file.
        byte[] raw;try(var in=Files.newInputStream(Path.of("/proc/self/fdinfo",Integer.toString(fd)))){raw=in.readNBytes(4097);}
        require(raw.length<=4096,"Actual stream fdinfo exceeds observation bound");
        Map<String,String> values=new HashMap<>();
        for(String line:new String(raw,StandardCharsets.US_ASCII).split("\\R")){
            int colon=line.indexOf(':');if(colon>0){String key=line.substring(0,colon);require(values.putIfAbsent(key,line.substring(colon+1).trim())==null,"Actual stream fdinfo key repeated");}
        }
        String position=values.get("pos"),inode=values.get("ino");
        require(position!=null&&position.matches("[0-9]+")&&inode!=null&&inode.equals(Long.toUnsignedString(expected.inode()))&&expected.sameFile(identity(fd)),"Actual stream fdinfo position or inode differs");
        return Long.parseLong(position);
    }
    private static String identityDigest(Path root,ScopedFile file,FileIdentity actual){return Archive.sha256(Json.bytes(Json.obj("root_identity",R8FileIdentity.identity(root),"path_sha256",file.pathHash(),"device",Long.toUnsignedString(actual.device()),"inode",Long.toUnsignedString(actual.inode()))));}
    private Handle handle(HandleKey key,boolean read,boolean write){Handle actual=handles.get(key);require(actual!=null&&(!read||Set.of(OpenMode.OPEN_EXISTING_R,OpenMode.OPEN_EXISTING_RW,OpenMode.CREATE_NEW_RW).contains(actual.mode()))&&(!write||actual.mode()!=OpenMode.OPEN_EXISTING_R),"Actual owned service handle identity or access right differs");return actual;}
    private void verifyHandle(Handle handle)throws IOException{FileIdentity current=identity(handle.fd());require(current.regular()&&handle.identity().sameFile(current),"Actual owned service descriptor identity changed");}
    private static HandleKey key(Admission admitted){return new HandleKey(admitted.key().ticket(),admitted.key().generation());}
    private static Map<String,Object> keyWire(HandleKey key){return Json.obj("id",key.id().toString(),"generation",key.generation().toString());}
    private void boundedTransfer(long n){require(n>=0&&n<=grant.profile().cap("per_file_bytes")&&n<=Integer.MAX_VALUE-8L,"Actual Linux service transfer extent exceeds bound");}
    private void room(String metric,long amount,Map<String,Long> other){long bound=effectLease.reservation.managed().bounds().getOrDefault(metric,effectLease.reservation.counters().getOrDefault(metric,0L));long used=Math.addExact(counters.getOrDefault(metric,0L),other.getOrDefault(metric,0L));require(amount>=0&&used>=0&&used<=bound&&amount<=bound-used,"Actual service counter reservation exhausted: "+metric);}
    private void roomFile(FileAllowance allowance,Map<String,Long> other){long used=Math.addExact(files.getOrDefault(allowance.slotId(),0L),other.getOrDefault(allowance.slotId(),0L));require(used<allowance.maximumEntries(),"Actual service file creation slot exhausted");}
    private void consume(String metric,long n){counters.merge(metric,n,Math::addExact);}
    private void consumeEffect(EffectKey key,long n){Usage old=effects.get(key);effects.put(key,new Usage(old.uses(),Math.addExact(old.bytes(),n)));}
    private List<Map<String,Object>> effectRows(){return effects.entrySet().stream().map(e->Json.obj("effect_id",e.getKey().effectId(),"service_id",e.getKey().serviceId(),"resource_id",e.getKey().resourceId(),"uses",Long.toString(e.getValue().uses()),"bytes",Long.toString(e.getValue().bytes()))).toList();}
    synchronized Map<String,Long> cumulativeCounters(){return Map.copyOf(counters);}
    synchronized Map<String,Long> cumulativeFileEntries(){return Map.copyOf(files);}
    synchronized Map<EffectKey,Usage> cumulativeEffects(){return Map.copyOf(effects);}
    synchronized List<Ref> observations(){return List.copyOf(observations);}
    synchronized boolean unknown(){return unknown;}
    synchronized boolean ownedStreamAvailable(){return !unknown&&!retired&&(!handles.isEmpty()||!consoleHandles.isEmpty());}
    synchronized void retireAfterKnownQuiescence(Ref terminal){supervisor.verifyControllerNativeProof(terminal);var ledger=supervisor.nativeActorAuthority().ledger().snapshot();require(!ledger.nativeDelegated()&&!ledger.unresolved()&&ledger.actors().stream().noneMatch(row->row.actor().admission().intent().domain()==R8ActorLedger.Domain.NATIVE&&row.state()!=R8ActorLedger.State.RETIRED),"Actual service actor history has not retired");require(!unknown&&!retired,"Actual service custody retirement unknown or already attempted");retired=true;try{for(Handle actual:handles.values()){verifyHandleUnchecked(actual);api.closeKnown(actual.fd());}for(ConsoleHandle actual:consoleHandles.values()){verifyConsole(actual);api.closeKnown(actual.fd());}for(Identity actual:identities.values()){require(actual.actual.sameFile(identity(actual.fd)),"Actual held file identity retirement differs");api.closeKnown(actual.fd);}handles.clear();consoleHandles.clear();identities.clear();supervisor.retainMetadata("linux-native-service-custody-retirement",Json.obj("kind","ACTUAL_LINUX_NATIVE_SERVICE_CUSTODY_RETIREMENT","identity",effectLease.plan.identity(),"lease_id",effectLease.id,"actual_native_terminal_ref",terminal.wire(),"actual_all_owned_handles_closed",true,"service_observation_refs",observations.stream().map(Ref::wire).toList()));}catch(IOException|RuntimeException failure){unknown=true;throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual native service custody retirement unresolved");}}
    private void verifyHandleUnchecked(Handle handle){try{verifyHandle(handle);}catch(IOException failure){unknown=true;throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual native service handle retirement identity unresolved");}}

    private static final class NativeFailure extends RuntimeException {final int error;final String endpoint;NativeFailure(int error){this(error,null);}NativeFailure(int error,String endpoint){super("Linux OS service errno "+error);this.error=error;this.endpoint=endpoint;}}
    private static final class Native {
        private static final MemoryLayout INT=CLinker.C_INT,LONG=CLinker.C_LONG,PTR=CLinker.C_POINTER;
        private final CLinker c=CLinker.getInstance();private final Map<String,MemoryAddress> entryPoints=new LinkedHashMap<>();
        final MethodHandle open=bind("open",int.class,INT,new Class<?>[]{MemoryAddress.class,int.class},PTR,INT);
        final MethodHandle openat2=bind("syscall",long.class,LONG,new Class<?>[]{long.class,int.class,MemoryAddress.class,MemoryAddress.class,long.class},LONG,CLinker.asVarArg(INT),CLinker.asVarArg(PTR),CLinker.asVarArg(PTR),CLinker.asVarArg(LONG));
        final MethodHandle pidfdOpen=bind("syscall",long.class,LONG,new Class<?>[]{long.class,int.class,int.class},LONG,CLinker.asVarArg(INT),CLinker.asVarArg(INT));
        final MethodHandle pidfdGetfd=bind("syscall",long.class,LONG,new Class<?>[]{long.class,int.class,int.class,int.class},LONG,CLinker.asVarArg(INT),CLinker.asVarArg(INT),CLinker.asVarArg(INT));
        final MethodHandle read=bind("read",long.class,LONG,new Class<?>[]{int.class,MemoryAddress.class,long.class},INT,PTR,LONG);
        final MethodHandle write=bind("write",long.class,LONG,new Class<?>[]{int.class,MemoryAddress.class,long.class},INT,PTR,LONG);
        final MethodHandle seek=bind("lseek",long.class,LONG,new Class<?>[]{int.class,long.class,int.class},INT,LONG,INT);
        final MethodHandle truncate=bind("ftruncate",int.class,INT,new Class<?>[]{int.class,long.class},INT,LONG);
        final MethodHandle fstatat=bind("fstatat",int.class,INT,new Class<?>[]{int.class,MemoryAddress.class,MemoryAddress.class,int.class},INT,PTR,PTR,INT);
        final MethodHandle unlink=bind("unlinkat",int.class,INT,new Class<?>[]{int.class,MemoryAddress.class,int.class},INT,PTR,INT);
        final MethodHandle close=bind("close",int.class,INT,new Class<?>[]{int.class},INT);
        final MethodHandle errno=bind("__errno_location",MemoryAddress.class,PTR,new Class<?>[]{});
        private MethodHandle bind(String name,Class<?> type,MemoryLayout result,Class<?>[] arguments,MemoryLayout... layouts){MemoryAddress address=CLinker.systemLookup().lookup(name).orElseThrow(()->new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual Linux native service symbol unavailable: "+name));entryPoints.put(name,address);return c.downcallHandle(address,MethodType.methodType(type,arguments),FunctionDescriptor.of(result,layouts));}
        void verifyInstallation(R8HostProviders.PinnedFile libc,long limit){try{String identity=R8FileIdentity.identity(libc.path());require(libc.sizeBytes()<=limit&&Archive.sha256(R8FileIdentity.read(libc.path(),libc.sizeBytes())).equals(libc.sha256()),"Actual pinned libc service image differs");Map<String,Object> attrs=Files.readAttributes(libc.path(),"unix:dev,ino");long dev=((Number)attrs.get("dev")).longValue();String inode=Long.toUnsignedString(((Number)attrs.get("ino")).longValue());long major=(dev>>>8&0xfff)|(dev>>>32&0xfffff000L),minor=(dev&0xff)|(dev>>>12&0xffffff00L);require(limit>0&&limit<Integer.MAX_VALUE-8L,"Actual libc entry point readback extent unavailable");byte[] raw;try(var in=Files.newInputStream(Path.of("/proc/self/maps"))){raw=in.readNBytes(Math.toIntExact(limit+1));}require(raw.length<=limit,"Actual libc service map evidence exceeds limit");List<String> maps=new String(raw,StandardCharsets.UTF_8).lines().toList();for(MemoryAddress pointer:entryPoints.values()){long at=pointer.toRawLongValue();require(maps.stream().anyMatch(line->{String[] row=line.trim().split("\\s+",6);if(row.length!=6||!"r-xp".equals(row[1])||!inode.equals(row[4])||!libc.path().toString().equals(row[5]))return false;String[] device=row[3].split(":"),range=row[0].split("-");return device.length==2&&range.length==2&&Long.parseLong(device[0],16)==major&&Long.parseLong(device[1],16)==minor&&Long.compareUnsigned(at,Long.parseUnsignedLong(range[0],16))>=0&&Long.compareUnsigned(at,Long.parseUnsignedLong(range[1],16))<0;}),"Actual service native entry point lies outside pinned libc mapping");}require(identity.equals(R8FileIdentity.identity(libc.path())),"Actual libc service image changed during observation");}catch(IOException failure){throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual pinned service libc mapping unavailable");}}
        private Object invoke(MethodHandle h,Object...args){try{return h.invokeWithArguments(args);}catch(Throwable failure){throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual Linux native service syscall outcome unknown");}}
        private int check(int n){if(n<0)throw new NativeFailure(error());return n;}private long check(long n){if(n<0)throw new NativeFailure(error());return n;}private long check(long n,String endpoint){if(n<0)throw new NativeFailure(error(),endpoint);return n;}
        private int error(){MemoryAddress at=(MemoryAddress)invoke(errno);require(!at.equals(MemoryAddress.NULL),"Actual libc errno storage unavailable");try(ResourceScope scope=ResourceScope.newConfinedScope()){return MemoryAccess.getInt(at.asSegment(INT.byteSize(),scope));}}
        private MemorySegment path(byte[] bytes,ResourceScope scope){MemorySegment nativeBytes=MemorySegment.allocateNative(bytes.length+1L,1,scope);nativeBytes.fill((byte)0);nativeBytes.asSlice(0,bytes.length).copyFrom(MemorySegment.ofArray(bytes));return nativeBytes;}
        int openRoot(Path root){try(ResourceScope scope=ResourceScope.newConfinedScope()){return Math.toIntExact(check((int)invoke(open,CLinker.toCString(root.toString(),scope).address(),O_PATH|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC),"open"));}}
        int openAt2(int dir,byte[] relative,int flags,int mode){try(ResourceScope scope=ResourceScope.newConfinedScope()){MemorySegment how=MemorySegment.allocateNative(24,8,scope);MemoryAccess.setLongAtOffset(how,0,flags);MemoryAccess.setLongAtOffset(how,8,mode);MemoryAccess.setLongAtOffset(how,16,RESOLVE_BENEATH_NO_LINKS_NO_XDEV);return Math.toIntExact(check((long)invoke(openat2,SYS_OPENAT2,dir,path(relative,scope).address(),how.address(),24L),"openat2"));}}
        byte[] read(int fd,int n){try(ResourceScope scope=ResourceScope.newConfinedScope()){MemorySegment out=MemorySegment.allocateNative(Math.max(1,n),8,scope);long count=check((long)invoke(read,fd,out.address(),(long)n),"read");require(count<=n,"Actual native read exceeds admitted extent");return out.asSlice(0,count).toByteArray();}}
        long write(int fd,byte[] data){try(ResourceScope scope=ResourceScope.newConfinedScope()){MemorySegment in=MemorySegment.allocateNative(Math.max(1,data.length),8,scope);if(data.length>0)in.asSlice(0,data.length).copyFrom(MemorySegment.ofArray(data));return check((long)invoke(write,fd,in.address(),(long)data.length),"write");}}
        int duplicateTargetDescriptor(int pid,int targetFd){int pidfd=-1;try{pidfd=Math.toIntExact(check((long)invoke(pidfdOpen,434L,pid,0),"pidfd_open"));return Math.toIntExact(check((long)invoke(pidfdGetfd,438L,pidfd,targetFd,0),"pidfd_getfd"));}finally{if(pidfd>=0)closeKnown(pidfd);}}
        long seek(int fd,long offset,int origin){return check((long)invoke(seek,fd,offset,origin));}
        void truncate(int fd){check((int)invoke(truncate,fd,0L),"ftruncate");}
        void verifyFstatat(int parent,byte[] name,FileIdentity held){try(ResourceScope scope=ResourceScope.newConfinedScope()){MemorySegment stat=MemorySegment.allocateNative(256,8,scope);stat.fill((byte)0);check((int)invoke(fstatat,parent,path(name,scope).address(),stat.address(),AT_SYMLINK_NOFOLLOW));require(MemoryAccess.getLongAtOffset(stat,0)==held.device()&&MemoryAccess.getLongAtOffset(stat,8)==held.inode(),"Actual fstatat device/inode differs from the independently observed held descriptor");}}
        void unlink(int parent,byte[] name){try(ResourceScope scope=ResourceScope.newConfinedScope()){check((int)invoke(unlink,parent,path(name,scope).address(),0));}}
        void close(int fd){require(check((int)invoke(close,fd),"close")==0,"Actual close return status is unresolved");}
        void closeKnown(int fd){try{close(fd);}catch(NativeFailure failure){throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual Linux descriptor close result unresolved");}}
    }
    private static void require(boolean actual,String reason){if(!actual)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",reason);}
}
