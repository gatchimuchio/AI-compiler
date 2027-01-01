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
final class R8LinuxServiceEffects {
    enum OpenMode { OPEN_EXISTING_R,OPEN_EXISTING_W,OPEN_EXISTING_RW,CREATE_NEW_RW,APPEND_EXISTING,TRUNCATE_EXISTING_W }
    enum Origin { BEGIN,CURRENT,END }
    record HandleKey(BigInteger id,BigInteger generation){HandleKey{require(id.signum()>0&&generation.signum()>0,"Actual owned service handle identity missing");}}
    record FileIdentity(long device,long inode,int mode,long size,long links){
        boolean regular(){return (mode&0170000)==0100000;}
        boolean sameFile(FileIdentity other){return other!=null&&device==other.device&&inode==other.inode;}
        Map<String,Object> wire(){return Json.obj("device",Long.toUnsignedString(device),"inode",Long.toUnsignedString(inode),"mode",Integer.toOctalString(mode),"size_bytes",Long.toString(size),"links",Long.toString(links));}
    }
    record IdentityKey(HandleKey lease,String rootIdentity,String pathSha256,String identitySha256,Ref observation){}
    record Result(R8EffectRuntime.Start start,R8EffectRuntime.Kind kind,int nativeError,Ref evidence,Map<String,Object> facts,byte[] returned){
        Result{facts=Collections.unmodifiableMap(new LinkedHashMap<>(facts));returned=returned==null?null:returned.clone();}
        @Override public byte[] returned(){return returned==null?null:returned.clone();}
    }
    /** Actual serialized cursor and held file identity, observed before dispatch. */
    record SeekAdmission(HandleKey handle,String fileSlot,EffectKey effect,long cursor,long originBase,Ref evidence){}
    record CloseAdmission(HandleKey handle,String fileSlot,EffectKey effect,Ref evidence){}
    record FlushAdmission(HandleKey handle,String fileSlot,EffectKey effect,FileIdentity identity,long cursor,Ref evidence){}
    record CountedAdmission(HandleKey handle,String fileSlot,EffectKey effect,long requested,boolean receiving,Ref evidence){}
    /** The exclusive namespace, exact authorized name and identities observed before effect start. */
    record OpenAdmission(String fileSlot,String pathSha256,String rootIdentity,R8Policy.RootAccess rootAccess,FileIdentity rootFileIdentity,FileIdentity parentFileIdentity,FileIdentity target,Ref evidence){}
    private record Handle(HandleKey key,FileAllowance allowance,OpenMode mode,int fd,FileIdentity identity,String pathSha256,String resourceId){}
    private static final class Identity {IdentityKey key;final FileIdentity actual;final FileAllowance allowance;final int fd;Identity(FileIdentity actual,FileAllowance allowance,int fd){this.actual=actual;this.allowance=allowance;this.fd=fd;}}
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
    private final Map<HandleKey,Handle> handles=new LinkedHashMap<>();private final Map<HandleKey,Identity> identities=new LinkedHashMap<>();
    private final Map<String,Long> counters=new LinkedHashMap<>(),files=new LinkedHashMap<>();private final Map<EffectKey,Usage> effects=new LinkedHashMap<>();private final List<Ref> observations=new ArrayList<>();private boolean unknown,retired;
    private Set<String> serviceFileSlots;

    R8LinuxServiceEffects(R8GuardSupervisor supervisor,R8LinuxStartupCoordinator.Target actual,R8EffectBroker.Lease lease,R8NativeServiceEvidenceRegistry registry){
        this.supervisor=Objects.requireNonNull(supervisor);target=Objects.requireNonNull(actual);effectLease=Objects.requireNonNull(lease);this.registry=Objects.requireNonNull(registry);grant=target.local().binding().grant();
        require(grant.host()==R8Product.Host.LINUX&&Set.of(R8Product.Target.T_LX,R8Product.Target.T_LA).contains(grant.target())&&lease.plan.equals(target.local().binding().plan())&&lease.id.equals(target.local().lease().leaseId())&&lease.reservation.managed() instanceof R8ProtectedNativeManagedPlan,"Actual protected Linux service parent lease differs");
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
    private OpenAdmission inspectOpen(EffectKey effect,Path root,ScopedFile scoped)throws IOException{
        require(root.equals(scoped.root()),"Actual dedicated root differs from admitted file scope");
        try(RootHandle rootFd=rootHandle(scoped.root())){
            FileIdentity actualRoot=identity(rootFd.fd()),parent;
            int slash=lastSlash(scoped.relative());
            int parentFd=slash<0?rootFd.fd():api.openAt2(rootFd.fd(),Arrays.copyOf(scoped.relative(),slash),O_PATH|O_NOFOLLOW|O_CLOEXEC|O_DIRECTORY,0);
            FileIdentity existing;
            try{
                parent=identity(parentFd);require((parent.mode()&0170000)==0040000,"Actual rooted file parent is not a directory");
                try{existing=metadata(parentFd,Arrays.copyOfRange(scoped.relative(),slash+1,scoped.relative().length));}
                catch(NativeFailure absent){if(absent.error!=ENOENT)throw absent;existing=null;}
            }finally{if(slash>=0)api.closeKnown(parentFd);}
            String rootIdentity=R8FileIdentity.identity(root);require(rootIdentity.equals(scoped.rootIdentity()),"Actual rooted file namespace changed during observation");
            boolean observing="file.identity.observe".equals(effect.serviceId());
            Ref proof=supervisor.retainMetadata(observing?"linux-owned-file-identity-admission":"linux-owned-file-open-admission",Json.obj("kind",observing?"ACTUAL_LINUX_OWNED_FILE_IDENTITY_ADMISSION":"ACTUAL_LINUX_OWNED_FILE_OPEN_ADMISSION","identity",effectLease.plan.identity(),"lease_id",effectLease.id,"effect_id",effect.effectId(),"resource_id",effect.resourceId(),"actual_file_slot",scoped.allowance().slotId(),"actual_relative_path_sha256",scoped.pathHash(),"actual_file_root_identity",rootIdentity,"actual_root_access",scoped.rootAccess().name(),"actual_root_file_identity",actualRoot.wire(),"actual_parent_file_identity",parent.wire(),"actual_target_file_identity",existing==null?null:existing.wire(),"actual_dispatch_started",false));
            return new OpenAdmission(scoped.allowance().slotId(),scoped.pathHash(),rootIdentity,scoped.rootAccess(),actualRoot,parent,existing,proof);
        }
    }
    synchronized Result open(Ticket ticket,EffectKey effect,Path root,byte[] relative,OpenMode mode,Map<String,Long> otherCounters,Map<String,Long> otherFiles,long deadline){
        return open(ticket,effect,root,relative,mode,otherCounters,otherFiles,null,deadline);
    }
    synchronized Result open(Ticket ticket,EffectKey effect,Path root,byte[] relative,OpenMode mode,Map<String,Long> otherCounters,Map<String,Long> otherFiles,OpenAdmission expected,long deadline){
        Objects.requireNonNull(mode);Admission admitted=admit(ticket,effect,"io.file.open",0,deadline);boolean write=mode!=OpenMode.OPEN_EXISTING_R,create=mode==OpenMode.CREATE_NEW_RW;ScopedFile scoped=file(root,relative,write,create,expected==null?null:expected.rootAccess(),expected==null?null:expected.rootIdentity());verifyFileResource(admitted,scoped);if(create)roomFile(scoped.allowance(),otherFiles);
        if(expected!=null){
            supervisor.verifyControllerNativeProof(expected.evidence());
            OpenAdmission current;
            try{current=inspectOpen(effect,root,scoped);}catch(IOException failed){throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual rooted file pre-dispatch readback unavailable");}
            require(expected.fileSlot().equals(current.fileSlot())&&expected.pathSha256().equals(current.pathSha256())&&expected.rootIdentity().equals(current.rootIdentity())&&expected.rootFileIdentity().sameFile(current.rootFileIdentity())&&expected.parentFileIdentity().sameFile(current.parentFileIdentity())&&(expected.target()==null?current.target()==null:expected.target().sameFile(current.target())),"Actual rooted file identity changed before dispatch");
        }
        Pending started=begin(ticket,admitted,effect,Json.obj("actual_open_mode",mode.name(),"actual_path_sha256",scoped.pathHash(),"actual_file_slot",scoped.allowance().slotId(),"actual_open_admission_ref",expected==null?null:expected.evidence().wire()));
        return execute(started,()->{
            int fd=-1;boolean published=false,created=false,truncated=false;FileIdentity identity=null;
            try (RootHandle rootFd=rootHandle(scoped.root())) {
                FileIdentity actualRoot=identity(rootFd.fd());require(scoped.rootIdentity().equals(R8FileIdentity.identity(scoped.root()))&&(expected==null||expected.rootFileIdentity().sameFile(actualRoot)),"Actual held dedicated root changed before open");
                int slash=lastSlash(scoped.relative());int parentFd=slash<0?rootFd.fd():api.openAt2(rootFd.fd(),Arrays.copyOf(scoped.relative(),slash),O_PATH|O_NOFOLLOW|O_CLOEXEC|O_DIRECTORY,0);
                try{
                    FileIdentity parent=identity(parentFd);require((parent.mode()&0170000)==0040000&&(expected==null||expected.parentFileIdentity().sameFile(parent)),"Actual held parent changed before open");
                    byte[] name=Arrays.copyOfRange(scoped.relative(),slash+1,scoped.relative().length);
                    FileIdentity before=create?null:metadata(parentFd,name);require(create||expected==null||expected.target()!=null&&expected.target().sameFile(before),"Actual selected existing file changed before open");
                    int flags=switch(mode){case OPEN_EXISTING_R->O_RDONLY;case OPEN_EXISTING_W,TRUNCATE_EXISTING_W->O_WRONLY;case OPEN_EXISTING_RW->O_RDWR;case CREATE_NEW_RW->O_RDWR|O_CREAT|O_EXCL;case APPEND_EXISTING->O_WRONLY|O_APPEND;};
                    try{fd=api.openAt2(parentFd,name,flags|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK,create?0600:0);}catch(NativeFailure failure){
                        // The errno belongs to this exact final openat2 call, before
                        // a descriptor or subsequent truncate can be issued.
                        boolean unchanged;if(create){try{metadata(parentFd,name);unchanged=false;}catch(NativeFailure absent){unchanged=absent.error==ENOENT;}}else unchanged=before.sameFile(metadata(parentFd,name));
                        require(unchanged&&parent.sameFile(identity(parentFd))&&actualRoot.sameFile(identity(rootFd.fd())),"Actual failed final open no-action proof unavailable");
                        return new Actual(R8EffectRuntime.Kind.KNOWN_ERROR,failure.error,Json.obj("created",false,"truncated",false,"handle_issued",false,"actual_final_openat2_failure",true,"actual_name_unchanged",true,"actual_file_slot",scoped.allowance().slotId()),null);
                    }created=create;
                    if(created){files.merge(scoped.allowance().slotId(),1L,Math::addExact);}identity=identity(fd);require(identity.regular()&&(!created||((identity.mode()&077)==0&&identity.links()==1))&&(before==null||before.sameFile(identity)),"Actual opened file identity or regular-file proof differs");
                    if(mode==OpenMode.TRUNCATE_EXISTING_W){api.truncate(fd);truncated=true;FileIdentity after=identity(fd);require(identity.sameFile(after)&&after.size()==0,"Actual native truncation readback differs");identity=after;}
                    require(parent.sameFile(identity(parentFd))&&actualRoot.sameFile(identity(rootFd.fd()))&&scoped.rootIdentity().equals(R8FileIdentity.identity(scoped.root()))&&identity.sameFile(metadata(parentFd,name))&&identity.sameFile(metadata(rootFd.fd(),scoped.relative())),"Actual exact opened name or rooted parent differs from held object");
                    HandleKey key=key(admitted);require(handles.putIfAbsent(key,new Handle(key,scoped.allowance(),mode,fd,identity,scoped.pathHash(),effect.resourceId()))==null,"Actual owned handle repeated");
                    published=true;return Actual.completed(Json.obj("owned_handle",keyWire(key),"actual_file_identity",identity.wire(),"created",created,"truncated",truncated,"handle_issued",true,"file_slot",scoped.allowance().slotId(),"actual_root_identity",actualRoot.wire(),"actual_parent_identity",parent.wire()));
                }finally{if(slash>=0)api.closeKnown(parentFd);}
            }catch(NativeFailure failure){if(created||truncated)return new Actual(R8EffectRuntime.Kind.PARTIAL,failure.error,Json.obj("created",created,"truncated",truncated,"handle_issued",false,"actual_file_identity",identity==null?null:identity.wire()),null);throw failure;}
            finally{if(fd>=0&&!published)api.closeKnown(fd);}
        });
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
                    HandleKey key=key(admitted);require(identities.putIfAbsent(key,new Identity(actual,scoped.allowance(),fd))==null,"Actual identity lease already issued");held=true;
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
    synchronized Result delete(Ticket ticket,EffectKey effect,Path root,byte[] relative,IdentityKey expected,long deadline){
        Admission admitted=admit(ticket,effect,"io.file.delete",0,deadline);ScopedFile scoped=file(root,relative,true,false);verifyFileResource(admitted,scoped);Identity old=identities.get(expected.lease());require(old!=null&&expected.equals(old.key)&&old.allowance.path().equals(scoped.allowance().path())&&expected.rootIdentity().equals(R8FileIdentity.identity(root))&&expected.pathSha256().equals(scoped.pathHash()),"Actual held file identity lease differs or was consumed");supervisor.verifyControllerNativeProof(expected.observation());
        Pending started=begin(ticket,admitted,effect,Json.obj("actual_path_sha256",scoped.pathHash(),"actual_identity_observation_ref",expected.observation().wire(),"expected_identity_sha256",expected.identitySha256()));
        Result result=execute(started,()->{try(RootHandle rootFd=rootHandle(root)){
            int slash=lastSlash(scoped.relative());byte[] parent=slash<0?null:Arrays.copyOf(scoped.relative(),slash),name=Arrays.copyOfRange(scoped.relative(),slash+1,scoped.relative().length);int parentFd=rootFd.fd();boolean closeParent=false;
            try{if(parent!=null){parentFd=api.openAt2(rootFd.fd(),parent,O_PATH|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW,0);closeParent=true;}FileIdentity actual=metadata(parentFd,name);require(actual.regular()&&old.actual.sameFile(identity(old.fd))&&old.actual.sameFile(actual)&&expected.identitySha256().equals(identityDigest(root,scoped,actual)),"Actual delete target differs from held identity");api.verifyFstatat(parentFd,name,actual);api.unlink(parentFd,name);
                try{metadata(parentFd,name);return new Actual(R8EffectRuntime.Kind.PARTIAL,0,Json.obj("actual_unlink_result_known",true,"removed_observation","NAME_STILL_PRESENT","actual_file_identity",actual.wire()),null);}catch(NativeFailure absent){if(absent.error!=ENOENT)return new Actual(R8EffectRuntime.Kind.PARTIAL,absent.error,Json.obj("actual_unlink_result_known",true,"removed_observation","UNKNOWN","actual_file_identity",actual.wire()),null);}
                identities.remove(expected.lease());api.closeKnown(old.fd);return Actual.completed(Json.obj("removed",true,"actual_file_identity",actual.wire(),"actual_file_slot",scoped.allowance().slotId(),"actual_identity_lease",keyWire(expected.lease())));
            }finally{if(closeParent)api.closeKnown(parentFd);}
        }});
        return result;
    }

    synchronized Result read(Ticket ticket,EffectKey effect,HandleKey handle,long requested,Map<String,Long> otherCounters,long deadline){
        Admission admitted=admit(ticket,effect,"io.stream.read",requested,deadline);Handle actual=handle(handle,true,false);verifyHandleResource(admitted,actual);boundedTransfer(requested);room("io_bytes",requested,otherCounters);Pending started=begin(ticket,admitted,effect,Json.obj("owned_handle",keyWire(handle),"requested",Long.toString(requested)));
        return execute(started,()->{verifyHandle(actual);FileIdentity before=identity(actual.fd());long prior=cursor(actual.fd(),before);byte[] bytes;
            try{bytes=api.read(actual.fd(),Math.toIntExact(requested));}catch(NativeFailure failure){FileIdentity after=identity(actual.fd());require(before.sameFile(after)&&cursor(actual.fd(),after)==prior,"Actual failed read changed held file cursor");return new Actual(R8EffectRuntime.Kind.KNOWN_ERROR,failure.error,Json.obj("owned_handle",keyWire(handle),"count","0","actual_count_known",true,"eof",false,"temporary",failure.error==11,"actual_cursor_before",Long.toString(prior),"actual_cursor_after",Long.toString(prior)),null);}
            consume("io_bytes",bytes.length);consumeEffect(effect,bytes.length);FileIdentity after=identity(actual.fd());long current=cursor(actual.fd(),after);require(before.sameFile(after)&&current==Math.addExact(prior,bytes.length),"Actual received file prefix differs from observed cursor");
            return new Actual(R8EffectRuntime.Kind.COMPLETED,0,Json.obj("owned_handle",keyWire(handle),"count",Integer.toString(bytes.length),"actual_count_known",true,"eof",requested>0&&bytes.length==0,"temporary",false,"actual_cursor_before",Long.toString(prior),"actual_cursor_after",Long.toString(current)),bytes);});
    }
    synchronized Result write(Ticket ticket,EffectKey effect,HandleKey handle,byte[] bytes,Map<String,Long> otherCounters,long deadline){
        byte[] exact=bytes.clone();Admission admitted=admit(ticket,effect,"io.stream.write",exact.length,deadline);Handle actual=handle(handle,false,true);verifyHandleResource(admitted,actual);boundedTransfer(exact.length);room("io_bytes",exact.length,otherCounters);room("filesystem_write_bytes",exact.length,otherCounters);Pending started=begin(ticket,admitted,effect,Json.obj("owned_handle",keyWire(handle),"requested",Integer.toString(exact.length),"actual_input_sha256",Archive.sha256(exact)));
        return execute(started,()->{verifyHandle(actual);FileIdentity before=identity(actual.fd());long prior=cursor(actual.fd(),before),base=actual.mode()==OpenMode.APPEND_EXISTING?before.size():prior,count;
            try{count=api.write(actual.fd(),exact);}catch(NativeFailure failure){
                FileIdentity after=identity(actual.fd());long current=cursor(actual.fd(),after);
                // EINTR/EAGAIN before any accepted byte have a known empty
                // prefix; other failure types do not justify an empty-write claim.
                if((failure.error==4||failure.error==11)&&before.sameFile(after)&&after.size()==before.size()&&current==prior)
                    return new Actual(R8EffectRuntime.Kind.KNOWN_ERROR,failure.error,Json.obj("owned_handle",keyWire(handle),"count","0","actual_count_known",true,"actual_cursor_before",Long.toString(prior),"actual_cursor_after",Long.toString(current)),null);
                return new Actual(R8EffectRuntime.Kind.UNKNOWN,failure.error,Json.obj("owned_handle",keyWire(handle),"actual_count_known",false,"actual_started_action_outcome_unresolved",true),null);
            }
            require(count>=0&&count<=exact.length,"Actual native write count differs from admitted extent");consume("io_bytes",count);consume("filesystem_write_bytes",count);consumeEffect(effect,count);
            FileIdentity after=identity(actual.fd());long current=cursor(actual.fd(),after),end=Math.addExact(base,count);require(before.sameFile(after)&&current==(count==0?prior:end)&&after.size()==(count==0?before.size():Math.max(before.size(),end)),"Actual accepted write prefix differs from observed file cursor or length");
            return new Actual(count==exact.length?R8EffectRuntime.Kind.COMPLETED:R8EffectRuntime.Kind.PARTIAL,0,Json.obj("owned_handle",keyWire(handle),"count",Long.toString(count),"actual_count_known",true,"actual_input_prefix_sha256",Archive.sha256(Arrays.copyOf(exact,Math.toIntExact(count))),"actual_cursor_before",Long.toString(prior),"actual_cursor_after",Long.toString(current)),null);});
    }
    synchronized EffectKey countedEffect(HandleKey key,String effectId,String service){
        require(Set.of("io.stream.read","io.stream.write").contains(service),"Actual counted stream service differs");
        Handle actual=handle(key,service.equals("io.stream.read"),service.equals("io.stream.write"));var effect=new EffectKey(effectId,service,actual.resourceId());require(effectLease.reservation.effects().containsKey(effect),"Actual held file has no exact counted service reservation");return effect;
    }
    synchronized CountedAdmission inspectCounted(HandleKey key,EffectKey effect,boolean receiving,long requested,long deadline)throws IOException{
        require(!unknown&&!retired&&System.nanoTime()-deadline<0&&Instant.now().isBefore(grant.expiry()),"Actual Linux counted stream custody closed or expired");
        require((receiving?"io.stream.read":"io.stream.write").equals(effect.serviceId()),"Actual counted stream effect differs");
        grant.requireEffect(effect.effectId(),effect.serviceId(),effectLease.plan.operationId(),effect.resourceId());Usage limit=effectLease.reservation.effects().get(effect),used=effects.getOrDefault(effect,new Usage(0,0));
        require(limit!=null&&requested>=0&&(requested==0?used.uses()<=limit.uses():used.uses()<limit.uses())&&requested<=limit.bytes()-used.bytes(),"Actual counted stream effect reservation exhausted or absent");boundedTransfer(requested);
        Handle actual=handle(key,receiving,!receiving);require(Objects.equals(actual.resourceId(),effect.resourceId()),"Actual counted stream resource differs from file issuance");verifyHandle(actual);
        Ref proof=supervisor.retainMetadata("linux-owned-file-counted-admission",Json.obj("kind","ACTUAL_LINUX_OWNED_FILE_COUNTED_ADMISSION","identity",effectLease.plan.identity(),"lease_id",effectLease.id,"effect_id",effect.effectId(),"resource_id",effect.resourceId(),"owned_handle",keyWire(key),"actual_file_slot",actual.allowance().slotId(),"actual_file_identity",identity(actual.fd()).wire(),"actual_requested",Long.toString(requested),"actual_receiving",receiving,"actual_dispatch_started",false));
        return new CountedAdmission(key,actual.allowance().slotId(),effect,requested,receiving,proof);
    }
    synchronized void preflightCountedCounters(CountedAdmission admitted,Map<String,Long> otherCounters,long deadline)throws IOException{
        var current=inspectCounted(admitted.handle(),admitted.effect(),admitted.receiving(),admitted.requested(),deadline);
        require(admitted.fileSlot().equals(current.fileSlot()),"Actual counted stream resource changed before start");
        room("io_bytes",admitted.requested(),otherCounters);if(!admitted.receiving())room("filesystem_write_bytes",admitted.requested(),otherCounters);
    }
    synchronized Result countedResourceRefusal(CountedAdmission admitted,Map<String,Long> otherCounters,long deadline)throws IOException{
        var current=inspectCounted(admitted.handle(),admitted.effect(),admitted.receiving(),admitted.requested(),deadline);
        require(admitted.fileSlot().equals(current.fileSlot()),"Actual counted stream resource changed before start");
        for(String metric:admitted.receiving()?List.of("io_bytes"):List.of("io_bytes","filesystem_write_bytes")){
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
        Admission admitted=admit(ticket,effect,"io.handle.close",0,deadline);Handle actual=handle(handle,false,false);verifyHandleResource(admitted,actual);Pending started=begin(ticket,admitted,effect,Json.obj("owned_handle",keyWire(handle)));return execute(started,()->{verifyHandle(actual);handles.remove(handle);try{api.close(actual.fd());}catch(NativeFailure failure){unknown=true;return new Actual(R8EffectRuntime.Kind.UNKNOWN,failure.error,Json.obj("owned_handle",keyWire(handle),"close_result_unknown",true),null);}return Actual.completed(Json.obj("owned_handle",keyWire(handle),"actual_handle_closed",true,"actual_unbuffered_pending_bytes","0","actual_written_bytes","0","actual_flush_completed",true));});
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
        Actual actual;try{actual=operation.run();}catch(NativeFailure failure){boolean ambiguous=Set.of("io.file.open","file.identity.observe","io.stream.read","io.stream.write","io.stream.seek","io.handle.close","io.stream.flush").contains(started.effect().serviceId());actual=new Actual(ambiguous?R8EffectRuntime.Kind.UNKNOWN:R8EffectRuntime.Kind.KNOWN_ERROR,failure.error,Json.obj("actual_native_errno",Integer.toString(failure.error)),null);}catch(IOException|RuntimeException failure){unknown=true;actual=new Actual(R8EffectRuntime.Kind.UNKNOWN,0,Json.obj("actual_failure_class",failure.getClass().getName(),"actual_started_action_outcome_unresolved",true),null);}
        if(actual.kind()==R8EffectRuntime.Kind.UNKNOWN)unknown=true;Map<String,Object> facts=new LinkedHashMap<>(actual.facts());if(actual.returned()!=null){facts.put("actual_returned_bytes",Integer.toString(actual.returned().length));facts.put("actual_returned_sha256",Archive.sha256(actual.returned()));}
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
    private FileIdentity metadata(int root,byte[] relative)throws IOException{int fd=api.openAt2(root,relative,O_PATH|O_NOFOLLOW|O_CLOEXEC,0);try{FileIdentity result=identity(fd);require(result.regular(),"Actual target is not an admitted regular file");return result;}finally{api.closeKnown(fd);}}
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
    synchronized boolean ownedStreamAvailable(){return !unknown&&!retired&&!handles.isEmpty();}
    synchronized void retireAfterKnownQuiescence(Ref terminal){supervisor.verifyControllerNativeProof(terminal);var ledger=supervisor.nativeActorAuthority().ledger().snapshot();require(!ledger.nativeDelegated()&&!ledger.unresolved()&&ledger.actors().stream().noneMatch(row->row.actor().admission().intent().domain()==R8ActorLedger.Domain.NATIVE&&row.state()!=R8ActorLedger.State.RETIRED),"Actual service actor history has not retired");require(!retired,"Actual service custody retirement already attempted");retired=true;try{for(Handle actual:handles.values()){verifyHandleUnchecked(actual);api.closeKnown(actual.fd());}for(Identity actual:identities.values()){require(actual.actual.sameFile(identity(actual.fd)),"Actual held file identity retirement differs");api.closeKnown(actual.fd);}handles.clear();identities.clear();supervisor.retainMetadata("linux-native-service-custody-retirement",Json.obj("kind","ACTUAL_LINUX_NATIVE_SERVICE_CUSTODY_RETIREMENT","identity",effectLease.plan.identity(),"lease_id",effectLease.id,"actual_native_terminal_ref",terminal.wire(),"actual_all_owned_handles_closed",true,"service_observation_refs",observations.stream().map(Ref::wire).toList()));}catch(IOException|RuntimeException failure){unknown=true;throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual native service custody retirement unresolved");}}
    private void verifyHandleUnchecked(Handle handle){try{verifyHandle(handle);}catch(IOException failure){unknown=true;throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual native service handle retirement identity unresolved");}}

    private static final class NativeFailure extends RuntimeException {final int error;NativeFailure(int error){super("Linux OS service errno "+error);this.error=error;}}
    private static final class Native {
        private static final MemoryLayout INT=CLinker.C_INT,LONG=CLinker.C_LONG,PTR=CLinker.C_POINTER;
        private final CLinker c=CLinker.getInstance();private final Map<String,MemoryAddress> entryPoints=new LinkedHashMap<>();
        final MethodHandle open=bind("open",int.class,INT,new Class<?>[]{MemoryAddress.class,int.class},PTR,INT);
        final MethodHandle openat2=bind("syscall",long.class,LONG,new Class<?>[]{long.class,int.class,MemoryAddress.class,MemoryAddress.class,long.class},LONG,CLinker.asVarArg(INT),CLinker.asVarArg(PTR),CLinker.asVarArg(PTR),CLinker.asVarArg(LONG));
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
        private int check(int n){if(n<0)throw new NativeFailure(error());return n;}private long check(long n){if(n<0)throw new NativeFailure(error());return n;}
        private int error(){MemoryAddress at=(MemoryAddress)invoke(errno);require(!at.equals(MemoryAddress.NULL),"Actual libc errno storage unavailable");try(ResourceScope scope=ResourceScope.newConfinedScope()){return MemoryAccess.getInt(at.asSegment(INT.byteSize(),scope));}}
        private MemorySegment path(byte[] bytes,ResourceScope scope){MemorySegment nativeBytes=MemorySegment.allocateNative(bytes.length+1L,1,scope);nativeBytes.fill((byte)0);nativeBytes.asSlice(0,bytes.length).copyFrom(MemorySegment.ofArray(bytes));return nativeBytes;}
        int openRoot(Path root){try(ResourceScope scope=ResourceScope.newConfinedScope()){return check((int)invoke(open,CLinker.toCString(root.toString(),scope).address(),O_PATH|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC));}}
        int openAt2(int dir,byte[] relative,int flags,int mode){try(ResourceScope scope=ResourceScope.newConfinedScope()){MemorySegment how=MemorySegment.allocateNative(24,8,scope);MemoryAccess.setLongAtOffset(how,0,flags);MemoryAccess.setLongAtOffset(how,8,mode);MemoryAccess.setLongAtOffset(how,16,RESOLVE_BENEATH_NO_LINKS_NO_XDEV);return Math.toIntExact(check((long)invoke(openat2,SYS_OPENAT2,dir,path(relative,scope).address(),how.address(),24L)));}}
        byte[] read(int fd,int n){try(ResourceScope scope=ResourceScope.newConfinedScope()){MemorySegment out=MemorySegment.allocateNative(Math.max(1,n),8,scope);long count=check((long)invoke(read,fd,out.address(),(long)n));require(count<=n,"Actual native read exceeds admitted extent");return out.asSlice(0,count).toByteArray();}}
        long write(int fd,byte[] data){try(ResourceScope scope=ResourceScope.newConfinedScope()){MemorySegment in=MemorySegment.allocateNative(Math.max(1,data.length),8,scope);if(data.length>0)in.asSlice(0,data.length).copyFrom(MemorySegment.ofArray(data));return check((long)invoke(write,fd,in.address(),(long)data.length));}}
        long seek(int fd,long offset,int origin){return check((long)invoke(seek,fd,offset,origin));}
        void truncate(int fd){check((int)invoke(truncate,fd,0L));}
        void verifyFstatat(int parent,byte[] name,FileIdentity held){try(ResourceScope scope=ResourceScope.newConfinedScope()){MemorySegment stat=MemorySegment.allocateNative(256,8,scope);stat.fill((byte)0);check((int)invoke(fstatat,parent,path(name,scope).address(),stat.address(),AT_SYMLINK_NOFOLLOW));require(MemoryAccess.getLongAtOffset(stat,0)==held.device()&&MemoryAccess.getLongAtOffset(stat,8)==held.inode(),"Actual fstatat device/inode differs from the independently observed held descriptor");}}
        void unlink(int parent,byte[] name){try(ResourceScope scope=ResourceScope.newConfinedScope()){check((int)invoke(unlink,parent,path(name,scope).address(),0));}}
        void close(int fd){check((int)invoke(close,fd));}
        void closeKnown(int fd){try{close(fd);}catch(NativeFailure failure){throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual Linux descriptor close result unresolved");}}
    }
    private static void require(boolean actual,String reason){if(!actual)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",reason);}
}
