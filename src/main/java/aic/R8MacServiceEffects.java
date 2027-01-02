package aic;

import aic.R8EffectBroker.EffectKey;
import aic.R8EffectBroker.FileAllowance;
import aic.R8EffectBroker.Usage;
import aic.R8GuardChannel.Ref;
import aic.R8NativeServiceEvidenceRegistry.Admission;
import aic.R8NativeServiceEvidenceRegistry.Key;
import aic.R8NativeServiceEvidenceRegistry.Ticket;
import java.io.IOException;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodType;
import java.math.BigInteger;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.HashSet;
import jdk.incubator.foreign.CLinker;
import jdk.incubator.foreign.FunctionDescriptor;
import jdk.incubator.foreign.MemoryAccess;
import jdk.incubator.foreign.MemoryAddress;
import jdk.incubator.foreign.MemoryLayout;
import jdk.incubator.foreign.MemorySegment;
import jdk.incubator.foreign.ResourceScope;

/** Darwin implementation of the selected rooted identity effect route.
 * Other service kinds remain unavailable until their own native endpoints exist. */
final class R8MacServiceEffects extends R8NativeServiceEffectBackend {
    private static final int S_IFMT=0170000,S_IFDIR=0040000,S_IFREG=0100000;
    private final R8MacStartupCoordinator.Target target;
    private final R8EffectBroker.Lease lease;
    private final R8NativeServiceEvidenceRegistry registry;
    private final R8GuardSupervisor supervisor;
    private final R8Policy.Grant grant;
    private final Native nativeApi=new Native();
    private final Map<HandleKey,Identity> held=new LinkedHashMap<>();
    private final Map<HandleKey,Handle> handles=new LinkedHashMap<>();
    private final Map<ConsoleKey,ConsoleHandle> consoleHandles=new LinkedHashMap<>();
    private final Map<HandleKey,Handle> confirmedClosedHandles=new LinkedHashMap<>();
    private final Map<HandleKey,Map<String,Integer>> unresolvedOpenDescriptors=new LinkedHashMap<>();
    private final Map<String,Long> counters=new LinkedHashMap<>(),files=new LinkedHashMap<>();
    private final Map<EffectKey,R8EffectBroker.Usage> effects=new LinkedHashMap<>();
    private final List<Ref> observations=new ArrayList<>();
    private Set<String> serviceFileSlots;
    private record Handle(HandleKey key,FileAllowance allowance,OpenMode mode,int fd,FileIdentity identity,String pathSha256,String resourceId){ }
    private record ConsoleKey(HandleKey handle,boolean receiving){ }
    private record ConsoleHandle(HandleKey key,String resourceId,boolean receiving,int targetFd,int fd,FileIdentity identity,Ref registration){ }
    private record ScopedFile(FileAllowance allowance,Path root,String rootIdentity,R8Policy.RootAccess rootAccess,byte[] relative,String pathHash){ScopedFile{relative=relative.clone();}}
    private record Pending(Admission admission,EffectKey effect,Ref start){ }
    private record Actual(R8EffectRuntime.Kind kind,int errno,Map<String,Object> facts,byte[] returned){static Actual completed(Map<String,Object> facts){return new Actual(R8EffectRuntime.Kind.COMPLETED,0,facts,null);}}
    @FunctionalInterface private interface Action{Actual run()throws IOException;}
    private boolean unknown,retired;

    record FileIdentity(long device,long inode,int mode,long size,long links) implements R8RootedFileIdentity {
        boolean directory(){return (mode&S_IFMT)==S_IFDIR;}
        @Override public boolean regular(){return (mode&S_IFMT)==S_IFREG;}
        @Override public boolean sameFile(R8RootedFileIdentity other){return other instanceof FileIdentity value&&device==value.device&&inode==value.inode&&mode==value.mode;}
        @Override public Map<String,Object> wire(){return Json.obj("device",Long.toUnsignedString(device),"inode",Long.toUnsignedString(inode),"mode",Integer.toOctalString(mode),"size_bytes",Long.toString(size),"links",Long.toString(links));}
    }
    private record Held(int fd,String component,boolean directory,FileIdentity identity,Map<String,Object> opened){ }
    private static final class Identity {
        final Path root;final byte[] relative;final String rootIdentity,pathHash;final R8EffectBroker.FileAllowance allowance;
        final Observation observation;final IdentityKey key;
        Identity(Path root,byte[] relative,String rootIdentity,R8EffectBroker.FileAllowance allowance,Observation observation,IdentityKey key){
            this.root=root;this.relative=relative.clone();this.rootIdentity=rootIdentity;this.allowance=allowance;this.observation=observation;this.key=key;
            this.pathHash=Archive.sha256(relative);
        }
        FileIdentity rootFileIdentity()throws IOException{observation.verifiedFacts();require(!observation.chain.isEmpty(),"Actual Darwin identity chain has no ROOT descriptor");return observation.chain.get(0).identity();}
        FileIdentity targetIdentity()throws IOException{observation.verifiedFacts();require(observation.present&&!observation.chain.isEmpty(),"Actual Darwin identity lease has no held target");return observation.chain.get(observation.chain.size()-1).identity();}
        int targetFd()throws IOException{observation.verifiedFacts();require(observation.present&&!observation.chain.isEmpty(),"Actual Darwin identity lease has no held target descriptor");return observation.chain.get(observation.chain.size()-1).fd();}
    }
    private record OpenedChain(List<Held> chain,boolean present,int nativeError){OpenedChain{chain=List.copyOf(chain);}}

    R8MacServiceEffects(R8MacStartupCoordinator.Target target,R8EffectBroker.Lease lease,R8NativeServiceEvidenceRegistry registry){
        this.target=Objects.requireNonNull(target);this.lease=Objects.requireNonNull(lease);this.registry=Objects.requireNonNull(registry);
        supervisor=target.local().supervisor();grant=target.local().binding().grant();
        require(grant.host()==R8Product.Host.MACOS&&Set.of(R8Product.Target.T_MX,R8Product.Target.T_MA).contains(grant.target())
                &&lease.plan.equals(target.local().binding().plan())&&lease.id.equals(target.local().lease().leaseId()),"Actual Darwin service lease or target differs");
    }
    boolean belongsTo(R8MacStartupCoordinator.Target actual){return target==actual&&lease.id.equals(actual.local().lease().leaseId())&&lease.plan.equals(actual.local().binding().plan());}

    synchronized void bindServiceFileSlots(Set<String> slots){
        require(serviceFileSlots==null&&!unknown&&!retired&&effects.isEmpty()&&held.isEmpty(),"Actual Darwin service file inventory was already bound");
        Set<String> reserved=lease.reservation.files().stream().map(R8EffectBroker.FileAllowance::slotId).collect(java.util.stream.Collectors.toSet());
        require(reserved.containsAll(slots),"Actual Darwin service file slots differ from the lease");serviceFileSlots=Set.copyOf(slots);
    }

    private static int consoleTargetFd(String resourceId,boolean receiving){
        int descriptor=switch(resourceId){case "stdin"->0;case "stdout"->1;case "stderr"->2;default->throw unavailable("Actual Darwin console resource does not identify an inherited standard stream");};
        require(receiving?descriptor==0:descriptor==1||descriptor==2,"Actual Darwin console direction differs from the inherited stream");return descriptor;
    }
    private static String consoleOutputCounter(ConsoleHandle actual){
        require(!actual.receiving()&&(actual.targetFd()==1||actual.targetFd()==2),"Actual Darwin console output identity differs");
        return actual.targetFd()==2?"stderr_bytes":"stdout_bytes";
    }
    private ConsoleHandle console(HandleKey key,boolean receiving){
        ConsoleHandle actual=consoleHandles.get(new ConsoleKey(key,receiving));
        require(actual!=null&&actual.key().equals(key)&&actual.receiving()==receiving,"Actual Darwin registered console stream is unavailable");return actual;
    }
    @Override synchronized void registerConsole(HandleKey key,String resourceId,boolean receiving,long deadline)throws IOException{
        ensureOpen(deadline);require(resourceId!=null&&!resourceId.isBlank(),"Actual Darwin console resource is absent");int descriptor=consoleTargetFd(resourceId,receiving);
        ConsoleKey selected=new ConsoleKey(key,receiving);ConsoleHandle prior=consoleHandles.get(selected);
        if(prior!=null){require(prior.resourceId().equals(resourceId)&&prior.targetFd()==descriptor,"Actual Darwin console capability was rebound to another stream");verifyConsole(prior);return;}
        int fd;try{fd=target.gate().duplicateInheritedStandardStream(descriptor);}catch(Exception failure){throw new IOException("Actual Darwin inherited standard stream duplication failed",failure);}
        boolean heldDescriptor=false;
        try{
            FileIdentity identity=nativeApi.identity(fd);
            Ref registration=supervisor.retainMetadata("darwin-console-handle-registration",Json.obj("kind","ACTUAL_DARWIN_CONSOLE_HANDLE_REGISTRATION","identity",lease.plan.identity(),"lease_id",lease.id,
                    "actual_native_gate_ref",target.gate().proof().evidence().wire(),"owned_handle",keyWire(key),"resource_id",resourceId,"service_direction",receiving?"READ":"WRITE",
                    "target_standard_fd",Integer.toString(descriptor),"actual_retained_fd",Integer.toString(fd),"actual_file_identity",identity.wire(),"actual_native_registration_started",false));
            supervisor.verifyControllerNativeProof(registration);ConsoleHandle actual=new ConsoleHandle(key,resourceId,receiving,descriptor,fd,identity,registration);
            require(consoleHandles.putIfAbsent(selected,actual)==null,"Actual Darwin console handle identity was already registered");heldDescriptor=true;
        }finally{if(!heldDescriptor)nativeApi.closeKnown(fd);}
    }
    private void verifyConsole(ConsoleHandle actual)throws IOException{
        supervisor.verifyControllerNativeProof(actual.registration());FileIdentity retained=nativeApi.identity(actual.fd());require(actual.identity().sameFile(retained),"Actual Darwin retained console descriptor identity changed");
        int current;try{current=target.gate().duplicateInheritedStandardStream(actual.targetFd());}catch(Exception failure){throw new IOException("Actual Darwin inherited console source is unavailable",failure);}
        try{require(actual.identity().sameFile(nativeApi.identity(current)),"Actual Darwin inherited console source identity changed");}finally{nativeApi.closeKnown(current);}
    }
    private void verifyConsoleBeforeStart(ConsoleHandle actual){try{verifyConsole(actual);}catch(IOException unavailable){throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual Darwin inherited console endpoint cannot be resolved before start");}}

    @Override synchronized OpenAdmission inspectIdentity(EffectKey effect,Path root,byte[] relative,R8Policy.RootAccess rootAccess,String expectedRoot,long deadline)throws IOException{
        ensureOpen(deadline);require("file.identity.observe".equals(effect.serviceId())&&serviceFileSlots!=null,"Actual Darwin identity admission scope differs");
        grant.requireEffect(effect.effectId(),effect.serviceId(),lease.plan.operationId(),effect.resourceId());
        R8EffectBroker.Usage limit=lease.reservation.effects().get(effect),used=effects.getOrDefault(effect,new R8EffectBroker.Usage(0,0));
        require(limit!=null&&used.uses()<limit.uses()&&limit.bytes()==0,"Actual Darwin identity effect reservation exhausted or absent");
        R8EffectBroker.FileAllowance allowance=allowance(root,relative,rootAccess,null);
        grant.requireRoot(allowance.access(),allowance.path(),allowance.existing());
        require(expectedRoot.equals(R8Policy.stableDirectoryIdentity(root)),"Actual Darwin approved ROOT identity changed");
        OpenedChain opened=openChain(root,relative,false);
        try{
            verifyNames(opened.chain(),opened.present(),relative);
            FileIdentity rootId=opened.chain().get(0).identity(),parentId=opened.chain().get(opened.chain().size()-(opened.present()?2:1)).identity();
            FileIdentity file=opened.present()?opened.chain().get(opened.chain().size()-1).identity():null;
            Ref evidence=supervisor.retainMetadata("darwin-owned-file-identity-admission",Json.obj(
                    "kind","ACTUAL_DARWIN_OWNED_FILE_IDENTITY_ADMISSION","identity",lease.plan.identity(),"lease_id",lease.id,
                    "effect_id",effect.effectId(),"resource_id",effect.resourceId(),"actual_file_slot",allowance.slotId(),
                    "actual_relative_path_sha256",Archive.sha256(relative),"actual_file_root_identity",expectedRoot,
                    "actual_root_access",rootAccess.name(),"actual_root_file_identity",rootId.wire(),"actual_parent_file_identity",parentId.wire(),
                    "actual_target_file_identity",file==null?null:file.wire(),"actual_relative_name_reobservations",nameFacts(opened.chain(),opened.present()),
                    "actual_preflight_handles_retired",true,"actual_dispatch_started",false));
            return new OpenAdmission(allowance.slotId(),Archive.sha256(relative),expectedRoot,rootAccess,rootId,parentId,file,evidence);
        }finally{closeChain(opened.chain());}
    }

    @Override synchronized Result observeIdentity(Ticket ticket,EffectKey effect,Path root,byte[] relative,OpenAdmission expected,long deadline){
        Observation observation=null;
        try{
            ensureOpen(deadline);Admission admitted=registry.inspectDispatch(ticket);Map<String,Object> reserved=ticketMaterial(admitted);
            require(admitted.siteIdentity().equals(currentSite(admitted.key().site()))&&admitted.effectId().equals(effect.effectId())
                    &&"file.identity.observe".equals(effect.serviceId())&&effect.equals(currentEffect(admitted.key().site(),effect))
                    &&expected.fileSlot().equals(reserved.get("actual_file_slot"))&&Archive.sha256(relative).equals(reserved.get("actual_relative_path_sha256"))
                    &&effect.resourceId().equals(reserved.get("actual_effect_resource_id")),"Actual Darwin identity ticket/source binding differs");
            grant.requireEffect(effect.effectId(),effect.serviceId(),lease.plan.operationId(),effect.resourceId());
            R8EffectBroker.Usage limit=lease.reservation.effects().get(effect),used=effects.getOrDefault(effect,new R8EffectBroker.Usage(0,0));
            require(limit!=null&&used.uses()<limit.uses()&&limit.bytes()==0,"Actual Darwin identity dispatch reservation exhausted");
            R8EffectBroker.FileAllowance allowance=allowance(root,relative,expected.rootAccess(),null);
            require(allowance.slotId().equals(expected.fileSlot())&&registry.claimDispatch(ticket)==admitted,"Actual Darwin identity dispatch slot or ticket changed");
            OpenedChain opened=openChain(root,relative,true);
            observation=new Observation(root,expected.rootIdentity(),relative,allowance,opened,deadline);
            Map<String,Object> facts=observation.verifiedFacts();
            if(!opened.present()){
                Ref proof=supervisor.retainMetadata("darwin-rooted-identity-missing-terminal",Json.obj("kind","ACTUAL_DARWIN_ROOTED_IDENTITY_MISSING_TERMINAL",
                        "identity",lease.plan.identity(),"lease_id",lease.id,"actual_ticket_reservation_ref",ticket.reservation().wire(),
                        "actual_identity_observation",facts,"actual_native_callback_continue_permitted",true));
                observation.retire();effects.put(effect,new R8EffectBroker.Usage(Math.addExact(used.uses(),1),used.bytes()));
                return new Result(R8EffectRuntime.Start.STARTED,R8EffectRuntime.Kind.KNOWN_ERROR,2,proof,
                        Map.of("actual_file_slot",allowance.slotId(),"actual_path_sha256",Archive.sha256(relative),"actual_identity_target_present",false,
                                "actual_darwin_identity_facts",facts),null);
            }
            Key key=admitted.key();HandleKey handle=new HandleKey(key.ticket(),key.generation());
            String digest=identityDigest(expected.rootIdentity(),relative,opened.chain().get(opened.chain().size()-1).identity());
            Ref proof=supervisor.retainMetadata("darwin-rooted-identity-terminal",Json.obj("kind","ACTUAL_DARWIN_ROOTED_IDENTITY_TERMINAL_OBSERVATION",
                    "identity",lease.plan.identity(),"lease_id",lease.id,"actual_ticket_reservation_ref",ticket.reservation().wire(),
                    "actual_source_site",key.site().toString(),"actual_effect_id",effect.effectId(),"actual_service_id",effect.serviceId(),
                    "actual_file_slot",allowance.slotId(),"actual_path_sha256",Archive.sha256(relative),"actual_observation",facts,
                    "actual_endpoint","Darwin openat/fstat no-follow identity chain","actual_handle_lease_held",true));
            IdentityKey identityKey=new IdentityKey(handle,expected.rootIdentity(),Archive.sha256(relative),digest,proof);
            require(held.putIfAbsent(handle,new Identity(root,relative,expected.rootIdentity(),allowance,observation,identityKey))==null,"Actual Darwin identity lease generation already exists");
            effects.put(effect,new R8EffectBroker.Usage(Math.addExact(used.uses(),1),used.bytes()));observations.add(proof);
            return new Result(R8EffectRuntime.Start.STARTED,R8EffectRuntime.Kind.COMPLETED,0,proof,
                    Map.of("identity_lease",Json.obj("id",handle.id().toString(),"generation",handle.generation().toString()),
                            "authorized_root_id",expected.rootIdentity(),"actual_path_sha256",Archive.sha256(relative),"actual_file_slot",allowance.slotId(),
                            "expected_identity_sha256",digest,"actual_identity_descriptor_held",true,"actual_darwin_identity_facts",facts),null);
        }catch(IOException|RuntimeException failure){
            unknown=true;if(observation!=null)try{observation.holdUnknown();}catch(RuntimeException close){failure.addSuppressed(close);}
            Ref proof=supervisor.retainMetadata("darwin-identity-dispatch-unknown",Json.obj("kind","ACTUAL_DARWIN_ROOTED_IDENTITY_DISPATCH_UNKNOWN",
                    "identity",lease.plan.identity(),"lease_id",lease.id,"actual_ticket_reservation_ref",ticket==null?null:ticket.reservation().wire(),
                    "actual_effect_id",effect==null?null:effect.effectId(),"actual_failure_class",failure.getClass().getName(),"actual_native_callback_continue_permitted",false));
            return new Result(R8EffectRuntime.Start.STARTED,R8EffectRuntime.Kind.UNKNOWN,0,proof,Map.of("actual_started_action_outcome_unresolved",true,"actual_identity_descriptor_held",false),null);
        }
    }

    @Override synchronized IdentityKey heldIdentity(Result terminal)throws IOException{
        supervisor.verifyControllerNativeProof(terminal.evidence());Map<String,Object> raw=Json.object(terminal.facts().get("identity_lease"));
        HandleKey handle=new HandleKey(new BigInteger(Json.text(raw.get("id"))),new BigInteger(Json.text(raw.get("generation"))));Identity identity=held.get(handle);
        require(identity!=null&&identity.key.observation().equals(terminal.evidence()),"Actual Darwin identity descriptor lease unavailable");
        Map<String,Object> facts=identity.observation.verifiedFacts();require(Boolean.TRUE.equals(facts.get("actual_identity_descriptor_held"))
                &&identity.key.identitySha256().equals(facts.get("expected_identity_sha256")),"Actual Darwin held identity changed");return identity.key;
    }
    @Override synchronized IdentityKey identityForClaim(Path root,byte[] relative,String observationId,String rootIdentity,String identitySha256)throws IOException{
        require(!unknown&&!retired,"Actual Darwin identity custody is closed");List<IdentityKey> matches=held.values().stream().map(value->value.key)
                .filter(key->key.rootIdentity().equals(rootIdentity)&&key.pathSha256().equals(Archive.sha256(relative))&&key.identitySha256().equals(identitySha256)
                        &&key.observation().artifactId().equals(observationId)).toList();require(matches.size()<=1,"Actual Darwin identity claim is ambiguous");
        if(matches.isEmpty())return null;Identity actual=held.get(matches.get(0).lease());require(actual.root.equals(root)&&Arrays.equals(actual.relative,relative),"Actual Darwin identity claim path differs");actual.observation.verifiedFacts();return actual.key;
    }
    @Override synchronized void verifyIdentityRetired(IdentityKey key){require(!held.containsKey(key.lease()),"Actual Darwin identity lease remains live");}
    @Override synchronized void verifyIdentityHeld(IdentityKey key)throws IOException{Identity actual=held.get(key.lease());require(actual!=null&&actual.key.equals(key),"Actual Darwin identity lease differs");Map<String,Object> facts=actual.observation.verifiedFacts();require(Boolean.TRUE.equals(facts.get("actual_identity_descriptor_held"))&&key.identitySha256().equals(facts.get("expected_identity_sha256")),"Actual Darwin identity descriptor revalidation differs");}

    private R8EffectBroker.FileAllowance allowance(Path root,byte[] relative,R8Policy.RootAccess access,Boolean existing)throws IOException{
        validatePath(relative);List<R8EffectBroker.FileAllowance> matches=lease.reservation.files().stream()
                .filter(file->serviceFileSlots.contains(file.slotId())&&!file.writeSlot()&&file.path().startsWith(root)
                        &&file.access()==access&&(existing==null||file.existing()==existing)
                        &&Arrays.equals(root.relativize(file.path()).toString().getBytes(StandardCharsets.UTF_8),relative))
                .toList();require(matches.size()==1,"Actual Darwin identity path is outside one exact service file slot");
        return matches.get(0);
    }
    private String currentSite(BigInteger id){
        var site=target.local().startupSources().services().get(id.longValueExact());if(site==null)return "";
        Map<String,Object> attributes=supervisor.readNativeAdmissionContent(site.attributes());Map<String,Object> source=Json.object(attributes.get("source"));
        String function=Json.text(Json.array(source.get("function_scope")).get(0)),node=Json.text(source.get("original_id"));
        return R8ServiceDomain.bindingIdentity(site.module().moduleId(),function,node,site.service());
    }
    private EffectKey currentEffect(BigInteger id,EffectKey effect){var site=target.local().startupSources().services().get(id.longValueExact());if(site==null||!site.service().equals(effect.serviceId()))return null;return effect;}
    private Map<String,Object> ticketMaterial(Admission admitted){supervisor.verifyControllerNativeProof(admitted.actualTicketReservation());Map<String,Object> value=supervisor.readNativeAdmissionContent(admitted.actualTicketReservation());
        require("ACTUAL_NATIVE_SERVICE_TERMINAL_TICKET_RESERVATION".equals(value.get("kind"))&&lease.id.equals(value.get("lease_id"))&&admitted.key().wire().equals(value.get("key")),"Actual Darwin service ticket reservation differs");return value;}
    private static String identityDigest(String root,byte[] path,FileIdentity file){return Archive.sha256(Json.bytes(Json.obj("root_identity",root,"path_sha256",Archive.sha256(path),"device",Long.toUnsignedString(file.device()),"inode",Long.toUnsignedString(file.inode()))));}
    private OpenedChain openChain(Path root,byte[] path,boolean hold)throws IOException{
        List<Held> chain=new ArrayList<>();try{
            String expected=R8Policy.stableDirectoryIdentity(root);int rootFd=nativeApi.openAbsoluteDirectory(root);FileIdentity rootId=nativeApi.identity(rootFd);
            Map<String,Object> rootAttrs=Files.readAttributes(root,"unix:dev,ino,mode",LinkOption.NOFOLLOW_LINKS);require(rootId.directory()&&rootId.device()==((Number)rootAttrs.get("dev")).longValue()&&rootId.inode()==((Number)rootAttrs.get("ino")).longValue()&&expected.equals(R8Policy.stableDirectoryIdentity(root)),"Actual Darwin opened ROOT differs from approved stable identity");
            chain.add(new Held(rootFd,"",true,rootId,Json.obj("endpoint","openat(root-component)","native_error","0")));
            List<String> parts=components(path);for(int i=0;i<parts.size()-1;i++){
                int fd=nativeApi.openAt(chain.get(chain.size()-1).fd(),parts.get(i),Native.DIRECTORY_FLAGS);FileIdentity id=nativeApi.identity(fd);require(id.directory(),"Actual Darwin parent component is not a directory");
                chain.add(new Held(fd,parts.get(i),true,id,Json.obj("endpoint","openat(parent)","native_error","0")));
            }
            String last=parts.get(parts.size()-1);try{
                int fd=nativeApi.openAt(chain.get(chain.size()-1).fd(),last,Native.FILE_FLAGS);FileIdentity id=nativeApi.identity(fd);require(id.regular(),"Actual Darwin identity target is not a regular file");
                chain.add(new Held(fd,last,false,id,Json.obj("endpoint","openat(target)","native_error","0")));verifyNames(chain,true,path);
                if(!hold) return new OpenedChain(List.copyOf(chain),true,0);return new OpenedChain(List.copyOf(chain),true,0);
            }catch(NativeFailure missing){if(missing.error()!=2)throw missing;verifyNames(chain,false,path);return new OpenedChain(List.copyOf(chain),false,missing.error());}
        }catch(IOException|RuntimeException failure){if(!hold)try{closeChain(chain);}catch(RuntimeException close){failure.addSuppressed(close);}else try{closeChain(chain);}catch(RuntimeException close){failure.addSuppressed(close);}throw failure;}
    }
    private void verifyNames(List<Held> chain,boolean present,byte[] relative)throws IOException{
        for(int i=1;i<chain.size();i++){
            Held expected=chain.get(i);int fd=nativeApi.openAt(chain.get(i-1).fd(),expected.component(),expected.directory()?Native.DIRECTORY_FLAGS:Native.FILE_FLAGS);
            try{FileIdentity found=nativeApi.identity(fd);require(expected.identity().sameFile(found),"Actual Darwin relative name no longer identifies its held object");}
            finally{nativeApi.closeKnown(fd);}
        }
        if(!present){List<String> parts=components(relative);try{int fd=nativeApi.openAt(chain.get(chain.size()-1).fd(),parts.get(parts.size()-1),Native.FILE_FLAGS);nativeApi.closeKnown(fd);throw unavailable("Actual Darwin identity missing-name recheck changed");}
            catch(NativeFailure absent){require(absent.error()==2,"Actual Darwin identity missing-name recheck is inconclusive");}}
    }
    private List<Map<String,Object>> nameFacts(List<Held> chain,boolean present){return chain.stream().map(row->Json.obj("component",row.component(),"identity",row.identity().wire(),"native_open",row.opened())).toList();}
    private void closeChain(List<Held> chain){RuntimeException failure=null;for(int i=chain.size()-1;i>=0;i--){try{nativeApi.closeKnown(chain.get(i).fd());}catch(RuntimeException close){if(failure==null)failure=close;else failure.addSuppressed(close);}}if(failure!=null)throw failure;}
    private static List<String> components(byte[] path)throws IOException{
        require(path.length>0&&path.length<=4095,"Actual Darwin POSIX path extent differs");final String decoded;
        try{decoded=StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT).decode(java.nio.ByteBuffer.wrap(path)).toString();}
        catch(CharacterCodingException failure){throw new IOException("Actual Darwin path is not canonical UTF-8",failure);}
        require(Arrays.equals(path,decoded.getBytes(StandardCharsets.UTF_8)),"Actual Darwin path UTF-8 roundtrip differs");String[] parts=decoded.split("/",-1);List<String> result=List.of(parts);
        require(result.size()>0&&result.size()<=1024,"Actual Darwin path component count differs");for(String part:result)require(!part.isEmpty()&&!part.equals(".")&&!part.equals("..")&&!part.contains("\\")&&part.indexOf('\0')<0&&part.getBytes(StandardCharsets.UTF_8).length<=255,"Actual Darwin root-relative path component invalid");return result;
    }
    private static void validatePath(byte[] path)throws IOException{components(path);}
    private static AicException unavailable(String message){return new AicException("E_ENFORCEMENT_UNAVAILABLE",message);}
    private static void require(boolean accepted,String reason){if(!accepted)throw unavailable(reason);}
    @Override synchronized OpenAdmission inspectOpen(EffectKey effect,Path root,byte[] relative,OpenMode mode,R8Policy.RootAccess access,String expectedRoot,long deadline)throws IOException{
        ensureOpen(deadline);require("io.file.open".equals(effect.serviceId()),"Actual Darwin open effect differs");grant.requireEffect(effect.effectId(),effect.serviceId(),lease.plan.operationId(),effect.resourceId());
        Usage bound=lease.reservation.effects().get(effect),used=effects.getOrDefault(effect,new Usage(0,0));require(bound!=null&&used.uses()<bound.uses(),"Actual Darwin open reservation exhausted or absent");
        ScopedFile scoped=file(root,relative,mode!=OpenMode.OPEN_EXISTING_R,mode==OpenMode.CREATE_NEW_RW,access,expectedRoot);
        OpenAdmission admitted=inspectPath(effect,scoped);boolean create=mode==OpenMode.CREATE_NEW_RW;
        require(create?admitted.target()==null:admitted.target()!=null&&admitted.target().regular(),"Actual Darwin selected open name existence or file type differs from mode");
        return admitted;
    }
    @Override synchronized DeleteRefusal deleteStartPermission(EffectKey effect,long deadline){
        ensureOpen(deadline);require("io.file.delete".equals(effect.serviceId()),"Actual Darwin delete effect differs");
        try{grant.requireEffect(effect.effectId(),effect.serviceId(),lease.plan.operationId(),effect.resourceId());}
        catch(AicException denied){if(!Set.of("E_PERMISSION","E_DEADLINE").contains(denied.code()))throw denied;return deleteRefusal(effect,R8NativeFileBroker.Failure.PERMISSION,"Exact Darwin delete grant absent or expired",Json.obj("authorization_ref",lease.plan.authorization().wire(),"status",denied.code()));}
        Usage bound=lease.reservation.effects().get(effect),used=effects.getOrDefault(effect,new Usage(0,0));
        if(bound==null)return deleteRefusal(effect,R8NativeFileBroker.Failure.PERMISSION,"Exact Darwin delete reservation absent",Json.obj("actual_effect_reserved",false));
        if(used.uses()>=bound.uses())return deleteRefusal(effect,R8NativeFileBroker.Failure.RESOURCE_LIMIT,"Darwin delete-use reservation exhausted",Json.obj("use_limit",Long.toString(bound.uses()),"uses",Long.toString(used.uses())));
        return null;
    }
    @Override synchronized DeleteInspection inspectDelete(EffectKey effect,Path root,byte[] relative,R8Policy.RootAccess access,String expectedRoot,long deadline)throws IOException{
        DeleteRefusal refusal=deleteStartPermission(effect,deadline);if(refusal!=null)return new DeleteInspection(null,refusal);
        require(access==R8Policy.RootAccess.CREATE_PRIVATE,"Actual Darwin delete requires a controller-private writable ROOT");
        ScopedFile scoped;
        try{scoped=file(root,relative,true,false,access,expectedRoot);}
        catch(AicException denied){if(Set.of("E_PERMISSION","E_DEADLINE","E_ENFORCEMENT_UNAVAILABLE").contains(denied.code()))return new DeleteInspection(null,deleteRefusal(effect,R8NativeFileBroker.Failure.PERMISSION,"Exact Darwin delete path grant unavailable",Json.obj("status",denied.code(),"path_sha256",Archive.sha256(relative))));throw denied;}
        try{OpenAdmission admitted=inspectPath(effect,scoped);if(admitted.target()==null)return new DeleteInspection(null,deleteRefusal(effect,R8NativeFileBroker.Failure.NOT_FOUND,"Darwin delete target is absent",Json.obj("file_slot",scoped.allowance().slotId(),"path_sha256",scoped.pathHash())));return new DeleteInspection(admitted,null);}
        catch(NativeFailure failure){R8NativeFileBroker.Failure code=deleteFailure(failure.error());return new DeleteInspection(null,deleteRefusal(effect,code,"Darwin prestart rooted identity observation failed",Json.obj("file_slot",scoped.allowance().slotId(),"path_sha256",scoped.pathHash(),"native_errno",Integer.toString(failure.error()),"native_endpoint",failure.endpoint)));}
    }
    @Override synchronized EffectKey countedEffect(HandleKey handle,String effectId,String service){return countedEffectActual(handle,effectId,service);}
    @Override synchronized EffectKey seekEffect(HandleKey handle,String effectId){Handle actual=handle(handle,false,false);EffectKey effect=new EffectKey(effectId,"io.stream.seek",actual.resourceId());require(lease.reservation.effects().containsKey(effect),"Actual Darwin handle has no exact seek reservation");return effect;}
    @Override synchronized EffectKey flushEffect(HandleKey handle,String effectId){Handle actual=handle(handle,false,true);EffectKey effect=new EffectKey(effectId,"io.stream.flush",actual.resourceId());require(lease.reservation.effects().containsKey(effect),"Actual Darwin handle has no exact flush reservation");return effect;}
    @Override synchronized EffectKey closeEffect(HandleKey handle,String effectId){Handle actual=handle(handle,false,false);EffectKey effect=new EffectKey(effectId,"io.handle.close",actual.resourceId());require(lease.reservation.effects().containsKey(effect),"Actual Darwin handle has no exact close reservation");return effect;}
    @Override synchronized HandleKey verifyOpened(EffectKey effect,OpenAdmission expected,OpenMode mode,Result terminal)throws IOException{
        require(terminal.kind()==R8EffectRuntime.Kind.COMPLETED&&terminal.start()==R8EffectRuntime.Start.STARTED&&terminal.nativeError()==0&&Boolean.TRUE.equals(terminal.facts().get("handle_issued")),"Actual Darwin open did not issue a known handle");supervisor.verifyControllerNativeProof(terminal.evidence());
        Map<String,Object> raw=Json.object(terminal.facts().get("owned_handle"));HandleKey key=new HandleKey(new BigInteger(Json.text(raw.get("id"))),new BigInteger(Json.text(raw.get("generation"))));Handle held=handle(key,false,false);
        require(held.mode()==mode&&held.allowance().slotId().equals(expected.fileSlot())&&held.pathSha256().equals(expected.pathSha256())&&Objects.equals(held.resourceId(),effect.resourceId()),"Actual Darwin retained handle differs from selected open scope");verifyHandle(held);require(held.identity().wire().equals(terminal.facts().get("actual_file_identity")),"Actual Darwin opened handle identity differs");return key;
    }
    @Override synchronized void verifyClosed(HandleKey key,EffectKey effect,Result terminal){
        supervisor.verifyControllerNativeProof(terminal.evidence());Handle closed=confirmedClosedHandles.get(key);require(closed!=null&&!handles.containsKey(key)&&Objects.equals(closed.resourceId(),effect.resourceId())&&Boolean.TRUE.equals(terminal.facts().get("actual_handle_closed"))&&Boolean.TRUE.equals(terminal.facts().get("actual_handle_registry_retired"))&&keyWire(key).equals(terminal.facts().get("owned_handle")),"Actual Darwin physical close generation retirement differs");
    }
    @Override synchronized Result open(Ticket ticket,EffectKey effect,Path root,byte[] relative,OpenMode mode,Map<String,Long> otherCounters,Map<String,Long> otherFiles,OpenAdmission expected,long deadline){
        Objects.requireNonNull(mode);Admission admitted=admit(ticket,effect,"io.file.open",0,deadline);ScopedFile scoped=file(root,relative,mode!=OpenMode.OPEN_EXISTING_R,mode==OpenMode.CREATE_NEW_RW,expected==null?null:expected.rootAccess(),expected==null?null:expected.rootIdentity());verifyFileResource(admitted,scoped);if(mode==OpenMode.CREATE_NEW_RW)roomFile(scoped.allowance(),otherFiles);
        if(expected!=null){supervisor.verifyControllerNativeProof(expected.evidence());require(expected.fileSlot().equals(scoped.allowance().slotId())&&expected.pathSha256().equals(scoped.pathHash())&&expected.rootIdentity().equals(scoped.rootIdentity()),"Actual Darwin open preflight differs");}
        Pending started=begin(ticket,admitted,effect,Json.obj("open_mode",mode.name(),"path_sha256",scoped.pathHash(),"file_slot",scoped.allowance().slotId(),"open_admission_ref",expected==null?null:expected.evidence().wire()));return execute(started,()->openActual(admitted,effect,scoped,mode,expected));
    }
    @Override synchronized Result delete(Ticket ticket,EffectKey effect,Path root,byte[] relative,IdentityKey expected,OpenAdmission admittedPath,long deadline){return deleteActualDispatch(ticket,effect,root,relative,expected,admittedPath,deadline);}
    @Override synchronized Result read(Ticket ticket,EffectKey effect,HandleKey handle,long requested,Map<String,Long> otherCounters,long deadline){return "io.console.read".equals(effect.serviceId())?consoleRead(ticket,effect,handle,requested,otherCounters,deadline):readActual(ticket,effect,handle,requested,otherCounters,deadline);}
    @Override synchronized Result write(Ticket ticket,EffectKey effect,HandleKey handle,byte[] bytes,Map<String,Long> otherCounters,long deadline){return "io.console.write".equals(effect.serviceId())?consoleWrite(ticket,effect,handle,bytes,otherCounters,deadline):writeActual(ticket,effect,handle,bytes,otherCounters,deadline);}
    @Override synchronized Result seek(Ticket ticket,EffectKey effect,HandleKey handle,long offset,Origin origin,long deadline){return seekActual(ticket,effect,handle,offset,origin,deadline);}
    @Override synchronized Result flush(Ticket ticket,EffectKey effect,HandleKey handle,long deadline){return flushActual(ticket,effect,handle,deadline);}
    @Override synchronized Result closeHandle(Ticket ticket,EffectKey effect,HandleKey handle,long deadline){return closeActualDispatch(ticket,effect,handle,deadline);}
    @Override synchronized CountedAdmission inspectCounted(HandleKey handle,EffectKey effect,boolean receiving,long requested,long deadline)throws IOException{return inspectCountedActual(handle,effect,receiving,requested,deadline);}
    @Override synchronized void preflightCountedCounters(CountedAdmission admitted,Map<String,Long> otherCounters,long deadline)throws IOException{CountedAdmission current=inspectCountedActual(admitted.handle(),admitted.effect(),admitted.receiving(),admitted.requested(),deadline);require(admitted.fileSlot().equals(current.fileSlot()),"Actual Darwin counted service resource changed");room("io_bytes",admitted.requested(),otherCounters);if(!admitted.receiving()){String metric=admitted.effect().serviceId().equals("io.console.write")?consoleOutputCounter(console(admitted.handle(),false)):"filesystem_write_bytes";room(metric,admitted.requested(),otherCounters);}}
    @Override synchronized Result countedResourceRefusal(CountedAdmission admitted,Map<String,Long> otherCounters,long deadline)throws IOException{return countedRefusal(admitted,otherCounters,deadline);}
    @Override synchronized SeekAdmission inspectSeek(HandleKey handle,EffectKey effect,Origin origin,long deadline)throws IOException{return inspectSeekActual(handle,effect,origin,deadline);}
    @Override synchronized CloseAdmission inspectClose(HandleKey handle,EffectKey effect,long deadline)throws IOException{return inspectCloseActual(handle,effect,deadline);}
    @Override synchronized FlushAdmission inspectFlush(HandleKey handle,EffectKey effect,long deadline)throws IOException{return inspectFlushActual(handle,effect,deadline);}
    @Override synchronized Ref holdOpenUnresolved(Key ticket,EffectKey effect,Result terminal,Ref observation){return holdOpen(ticket,effect,terminal,observation);}
    @Override synchronized Ref holdCountedUnresolved(CountedAdmission admitted,Result terminal,Ref observation){return holdCounted(admitted,terminal,observation);}
    @Override synchronized Ref holdCloseUnresolved(HandleKey handle,EffectKey effect,Result terminal,Ref observation){return holdClose(handle,effect,terminal,observation);}

    private void ensureOpen(long deadline){require(!unknown&&!retired&&System.nanoTime()-deadline<0&&Instant.now().isBefore(grant.expiry()),"Actual Darwin service custody is closed or expired");}
    private DeleteRefusal deleteRefusal(EffectKey effect,R8NativeFileBroker.Failure failure,String reason,Map<String,Object> actual){
        long tag=R8NativeFileBroker.serviceFailureTag(failure);Ref proof=supervisor.retainMetadata("darwin-service-delete-prestart-refusal",Json.obj("kind","ACTUAL_DARWIN_DELETE_PRESTART_REFUSAL","identity",lease.plan.identity(),"lease_id",lease.id,"effect_id",effect.effectId(),"service_id",effect.serviceId(),"resource_id",effect.resourceId(),"failure_tag",Long.toString(tag),"registered_code",R8NativeFileBroker.serviceFailureCode(tag),"reason",reason,"actual_decision",actual,"dispatch_started",false,"delete_endpoint_started",false));return new DeleteRefusal(failure,proof);
    }
    private static R8NativeFileBroker.Failure deleteFailure(int errno){return switch(errno){case 2->R8NativeFileBroker.Failure.NOT_FOUND;case 1,13->R8NativeFileBroker.Failure.ACCESS_DENIED;case 20,36,62,63->R8NativeFileBroker.Failure.INVALID_PATH;case 4->R8NativeFileBroker.Failure.INTERRUPTED;case 35->R8NativeFileBroker.Failure.TEMPORARY_UNAVAILABLE;case 12,23,24,28->R8NativeFileBroker.Failure.RESOURCE_LIMIT;case 45->R8NativeFileBroker.Failure.UNSUPPORTED;case 5->R8NativeFileBroker.Failure.IO_FAILURE;default->R8NativeFileBroker.Failure.NATIVE_UNCLASSIFIED;};}
    private OpenAdmission inspectPath(EffectKey effect,ScopedFile scoped)throws IOException{
        try(RootHandle root=rootHandle(scoped.root())){
            FileIdentity rootId=nativeApi.identity(root.fd());List<Held> directories=new ArrayList<>();directories.add(new Held(root.fd(),"",true,rootId,Map.of("endpoint","open(root)")));
            List<String> parts=components(scoped.relative());int parent=root.fd();
            try{
                for(int i=0;i<parts.size()-1;i++){int fd=nativeApi.openAt(parent,parts.get(i),Native.DIRECTORY_FLAGS);FileIdentity id=nativeApi.identity(fd);require(id.directory(),"Actual Darwin rooted parent is not a directory");directories.add(new Held(fd,parts.get(i),true,id,Map.of("endpoint","openat(parent)")));parent=fd;}
                FileIdentity target=null;String name=parts.get(parts.size()-1);try{target=nativeApi.metadataAt(parent,name);}catch(NativeFailure missing){if(missing.error()!=2)throw missing;}
                verifyDirectoryNames(directories);FileIdentity after=null;try{after=nativeApi.metadataAt(parent,name);}catch(NativeFailure missing){if(missing.error()!=2)throw missing;}
                require(Objects.equals(target,after),"Actual Darwin selected name changed during preflight");
                FileIdentity parentId=directories.get(directories.size()-1).identity();boolean deleting="io.file.delete".equals(effect.serviceId());Ref evidence=supervisor.retainMetadata(deleting?"darwin-owned-file-delete-admission":"darwin-owned-file-open-admission",Json.obj("kind",deleting?"ACTUAL_DARWIN_OWNED_FILE_DELETE_ADMISSION":"ACTUAL_DARWIN_OWNED_FILE_OPEN_ADMISSION","identity",lease.plan.identity(),"lease_id",lease.id,"effect_id",effect.effectId(),"resource_id",effect.resourceId(),"file_slot",scoped.allowance().slotId(),"path_sha256",scoped.pathHash(),"root_identity",scoped.rootIdentity(),"root_access",scoped.rootAccess().name(),"root_file_identity",rootId.wire(),"parent_file_identity",parentId.wire(),"target_file_identity",target==null?null:target.wire(),"dispatch_started",false));
                return new OpenAdmission(scoped.allowance().slotId(),scoped.pathHash(),scoped.rootIdentity(),scoped.rootAccess(),rootId,parentId,target,evidence);
            }finally{for(int i=directories.size()-1;i>=1;i--)nativeApi.closeKnown(directories.get(i).fd());}
        }
    }
    private void verifyDirectoryNames(List<Held> directories)throws IOException{
        for(int i=1;i<directories.size();i++){Held expected=directories.get(i);int fd=nativeApi.openAt(directories.get(i-1).fd(),expected.component(),Native.DIRECTORY_FLAGS);try{require(expected.identity().sameFile(nativeApi.identity(fd)),"Actual Darwin parent path no longer identifies its held directory");}finally{nativeApi.closeKnown(fd);}}
    }
    private ScopedFile file(Path root,byte[] relative,boolean write,boolean create,R8Policy.RootAccess issuedAccess,String expectedRoot){
        Path stage=target.local().plan().approvedRoot();require(root.isAbsolute()&&root.equals(root.normalize())&&!root.startsWith(stage)&&!stage.startsWith(root),"Actual Darwin service ROOT overlaps the compiler evidence stage");
        require(serviceFileSlots!=null,"Actual Darwin service file-slot inventory unavailable");try{validatePath(relative);}catch(IOException failure){throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual Darwin root-relative path cannot be validated");}
        List<FileAllowance> matches=lease.reservation.files().stream().filter(slot->serviceFileSlots.contains(slot.slotId())&&!slot.writeSlot()&&slot.path().startsWith(root)&&(!write||slot.access()==R8Policy.RootAccess.CREATE_PRIVATE)&&(!create||!slot.existing())&&(issuedAccess==null||slot.access()==issuedAccess)&&Arrays.equals(root.relativize(slot.path()).toString().getBytes(StandardCharsets.UTF_8),relative)).toList();
        require(matches.size()==1,"Actual Darwin path is outside one exact controller-owned service file slot");FileAllowance allowance=matches.get(0);R8Policy.RootAccess access=issuedAccess==null?allowance.access():issuedAccess;require(!write||access==R8Policy.RootAccess.CREATE_PRIVATE,"Actual Darwin ROOT lacks private-write authority");String rootId=expectedRoot==null?R8Policy.stableDirectoryIdentity(root):expectedRoot;
        try{require(root.equals(root.toRealPath())&&Files.isDirectory(root,LinkOption.NOFOLLOW_LINKS)&&Archive.privateDirectory(root,true)&&rootId.equals(R8Policy.stableDirectoryIdentity(root)),"Actual Darwin service ROOT is not a controller-private directory");}catch(IOException failure){throw unavailable("Actual Darwin service ROOT identity unavailable");}
        grant.requireRoot(allowance.access(),allowance.path(),!create&&allowance.existing());return new ScopedFile(allowance,root,rootId,access,relative,Archive.sha256(relative));
    }
    private static int lastSlash(byte[] path){for(int i=path.length-1;i>=0;i--)if(path[i]=='/')return i;return -1;}
    private final class RootHandle implements AutoCloseable{private final int fd;RootHandle(int fd){this.fd=fd;}int fd(){return fd;}@Override public void close(){nativeApi.closeKnown(fd);}}
    private RootHandle rootHandle(Path root)throws IOException{
        int fd=nativeApi.openAbsoluteDirectory(root);try{FileIdentity actual=nativeApi.identity(fd);Map<String,Object> attrs=Files.readAttributes(root,"unix:dev,ino,mode");require(actual.directory()&&actual.device()==(((Number)attrs.get("dev")).longValue()&0xffffffffL)&&actual.inode()==((Number)attrs.get("ino")).longValue()&&(actual.mode()&S_IFMT)==(((Number)attrs.get("mode")).intValue()&S_IFMT),"Actual Darwin opened service ROOT differs from its host identity");return new RootHandle(fd);}catch(IOException|RuntimeException failure){try{nativeApi.closeKnown(fd);}catch(RuntimeException close){failure.addSuppressed(close);}throw failure;}
    }
    private FileIdentity metadataAt(int parent,String name)throws IOException{return nativeApi.metadataAt(parent,name);}
    private static Map<String,Object> keyWire(HandleKey key){return Json.obj("id",key.id().toString(),"generation",key.generation().toString());}
    private static HandleKey key(Admission admission){return new HandleKey(admission.key().ticket(),admission.key().generation());}
    private Handle handle(HandleKey key,boolean read,boolean write){Handle actual=handles.get(key);require(actual!=null&&(!read||Set.of(OpenMode.OPEN_EXISTING_R,OpenMode.OPEN_EXISTING_RW,OpenMode.CREATE_NEW_RW).contains(actual.mode()))&&(!write||actual.mode()!=OpenMode.OPEN_EXISTING_R),"Actual Darwin owned file handle or access right differs");return actual;}
    private void verifyHandle(Handle handle)throws IOException{FileIdentity actual=nativeApi.identity(handle.fd());require(actual.regular()&&handle.identity().sameFile(actual),"Actual Darwin opened file identity changed");}
    private void verifyFileResource(Admission admitted,ScopedFile scoped){Map<String,Object> material=ticketMaterial(admitted);require(scoped.allowance().slotId().equals(material.get("actual_file_slot"))&&scoped.pathHash().equals(material.get("actual_relative_path_sha256"))&&scoped.rootIdentity().equals(material.get("actual_file_root_identity")),"Actual Darwin typed file operand differs from ticket reservation");}
    private void verifyHandleResource(Admission admitted,Handle handle){Map<String,Object> material=ticketMaterial(admitted);require(handle.allowance().slotId().equals(material.get("actual_file_slot"))&&keyWire(handle.key()).equals(material.get("actual_owned_service_handle"))&&Objects.equals(handle.resourceId(),material.get("actual_effect_resource_id")),"Actual Darwin typed handle differs from protected ticket");}
    private Admission admit(Ticket ticket,EffectKey effect,String service,long bytes,long deadline){
        ensureOpen(deadline);Admission admitted=registry.inspectDispatch(ticket);long siteId=admitted.key().site().longValueExact();var selected=target.local().startupSources().services().get(siteId);require(selected!=null&&service.equals(selected.service())&&service.equals(effect.serviceId())&&effect.effectId().equals(admitted.effectId())&&Objects.equals(selected.plan().pinned().get("service_binding_ref"),admitted.serviceBinding())&&target.local().startupSources().catalog().equals(admitted.actualSemanticCatalog()),"Actual Darwin service ticket differs from selected typed operation");supervisor.verifyControllerNativeProof(admitted.providerRegistration());Map<String,Object> material=ticketMaterial(admitted);require(Objects.equals(material.get("actual_effect_resource_id"),effect.resourceId()),"Actual Darwin protected ticket resource differs");grant.requireEffect(effect.effectId(),service,lease.plan.operationId(),effect.resourceId());Usage bound=lease.reservation.effects().get(effect),used=effects.getOrDefault(effect,new Usage(0,0));require(bound!=null&&used.uses()<bound.uses()&&bytes>=0&&bytes<=bound.bytes()-used.bytes(),"Actual Darwin effect budget exhausted or absent");return admitted;
    }
    private Pending begin(Ticket ticket,Admission admitted,EffectKey effect,Map<String,Object> request){
        require(registry.claimDispatch(ticket)==admitted,"Actual Darwin service ticket occurrence changed");Ref started=supervisor.retainMetadata("darwin-native-service-dispatch-intent",Json.obj("kind","ACTUAL_DARWIN_NATIVE_SERVICE_DISPATCH_INTENT","identity",lease.plan.identity(),"lease_id",lease.id,"key",admitted.key().wire(),"provider_registration_ref",admitted.providerRegistration().wire(),"ticket_reservation_ref",admitted.actualTicketReservation().wire(),"effect_id",effect.effectId(),"service_id",effect.serviceId(),"resource_id",effect.resourceId(),"operand_scope",request));Usage old=effects.getOrDefault(effect,new Usage(0,0));effects.put(effect,new Usage(Math.addExact(old.uses(),1),old.bytes()));return new Pending(admitted,effect,started);
    }
    private Result execute(Pending started,Action action){
        Actual actual;try{actual=action.run();}catch(NativeFailure failure){unknown=true;actual=new Actual(R8EffectRuntime.Kind.UNKNOWN,failure.error(),Json.obj("native_errno",Integer.toString(failure.error()),"native_endpoint",failure.endpoint,"started_action_outcome_unresolved",true),null);}catch(IOException|RuntimeException failure){unknown=true;actual=new Actual(R8EffectRuntime.Kind.UNKNOWN,0,Json.obj("failure_class",failure.getClass().getName(),"started_action_outcome_unresolved",true),null);}
        if(actual.kind()==R8EffectRuntime.Kind.UNKNOWN)unknown=true;Map<String,Object> facts=new LinkedHashMap<>(actual.facts());if(actual.returned()!=null){facts.put("actual_returned_bytes",Integer.toString(actual.returned().length));facts.put("actual_returned_sha256",Archive.sha256(actual.returned()));if(actual.kind()==R8EffectRuntime.Kind.UNKNOWN&&actual.returned().length>0)try{facts.put("actual_returned_raw_capture_ref",supervisor.retainNativeWitnessBytes("darwin-counted-unknown-returned-prefix","application/octet-stream",actual.returned()).wire());}catch(RuntimeException failure){facts.put("actual_returned_raw_capture_state","UNAVAILABLE");facts.put("actual_returned_raw_capture_failure",failure.getClass().getName());}}
        canonicalServiceFacts(facts);
        Ref terminal=supervisor.retainMetadata("darwin-os-service-terminal-observation",Json.obj("kind","ACTUAL_DARWIN_OS_SERVICE_TERMINAL_OBSERVATION","identity",lease.plan.identity(),"lease_id",lease.id,"key",started.admission().key().wire(),"dispatch_intent_ref",started.start().wire(),"service_id",started.effect().serviceId(),"effect_id",started.effect().effectId(),"start","STARTED","outcome",actual.kind().name(),"native_errno",Integer.toString(actual.errno()),"kernel_observation",facts,"cumulative_counters",Map.copyOf(counters),"cumulative_file_entries",Map.copyOf(files),"cumulative_effects",effectRows(),"result_visibility","NOT_OBSERVED"));observations.add(terminal);return new Result(R8EffectRuntime.Start.STARTED,actual.kind(),actual.errno(),terminal,facts,actual.returned());
    }
    private static void canonicalServiceFacts(Map<String,Object> facts){
        Map<String,String> aliases=Map.ofEntries(Map.entry("file_slot","actual_file_slot"),Map.entry("path_sha256","actual_path_sha256"),Map.entry("open_mode","actual_open_mode"),Map.entry("root_file_identity","actual_root_file_identity"),Map.entry("parent_file_identity","actual_parent_file_identity"),Map.entry("file_identity","actual_file_identity"),Map.entry("file_identity_before","actual_file_identity_before"),Map.entry("file_identity_after","actual_file_identity_after"),Map.entry("final_open_endpoint_started","actual_final_open_endpoint_started"),Map.entry("final_open_returned_fd","actual_final_open_returned_fd"),Map.entry("final_open_native_errno","actual_final_open_native_errno"),Map.entry("truncate_endpoint_started","actual_truncate_endpoint_started"),Map.entry("truncate_returned_success","actual_truncate_returned_success"),Map.entry("truncate_native_errno","actual_truncate_native_errno"),Map.entry("truncate_failure_unchanged","actual_truncate_failure_unchanged"),Map.entry("name_unchanged","actual_name_unchanged"),Map.entry("mutation_confirmed","actual_mutation_confirmed"),Map.entry("name_identity_confirmed","actual_name_identity_confirmed"),Map.entry("file_entry_accounted","actual_file_entry_accounted"),Map.entry("parent_fd_shared_with_root","actual_parent_fd_shared_with_root"),Map.entry("root_fd_retired","actual_root_fd_retired"),Map.entry("parent_fd_retired","actual_parent_fd_retired"),Map.entry("opened_fd_retired","actual_opened_fd_retired"),Map.entry("unresolved_descriptor_roles","actual_unresolved_descriptor_roles"),Map.entry("native_errno","actual_native_errno"),Map.entry("native_endpoint","actual_native_failure_endpoint"),Map.entry("failure_class","actual_failure_class"),Map.entry("delete_endpoint_started","actual_delete_endpoint_started"),Map.entry("unlink_returned_success","actual_unlink_returned_success"),Map.entry("name_absence_observed","actual_name_absence_observed"),Map.entry("identity_fd_retired","actual_identity_fd_retired"),Map.entry("delete_no_action","actual_delete_no_action"),Map.entry("delete_identity_changed","actual_delete_identity_changed"),Map.entry("identity_lease_still_held","actual_identity_lease_still_held"),Map.entry("target_absent","actual_target_absent"),Map.entry("delete_outcome_unknown","actual_delete_outcome_unknown"),Map.entry("identity_lease","actual_identity_lease"),Map.entry("endpoint_started","actual_endpoint_started"),Map.entry("endpoint_returned_failure","actual_endpoint_returned_failure"),Map.entry("endpoint_returned_success","actual_endpoint_returned_success"),Map.entry("count_known","actual_count_known"),Map.entry("cursor_confirmed","actual_cursor_confirmed"),Map.entry("prefix_counter_observed","actual_prefix_counter_observed"),Map.entry("count_usable_for_result","actual_count_usable_for_result"),Map.entry("unknown_reason","actual_unknown_reason"),Map.entry("native_count","actual_native_count"),Map.entry("input_prefix_sha256","actual_input_prefix_sha256"),Map.entry("observer_failure","actual_observer_failure"),Map.entry("cursor_before","actual_cursor_before"),Map.entry("cursor_after","actual_cursor_after"),Map.entry("write_base","actual_write_base"),Map.entry("position_known","actual_position_known"),Map.entry("origin_base_known","actual_origin_base_known"),Map.entry("origin_base","actual_origin_base"),Map.entry("position","actual_position"),Map.entry("cursor_unchanged","actual_cursor_unchanged"),Map.entry("cursor_committed","actual_cursor_committed"),Map.entry("flush_admission_ref","actual_flush_admission_ref"),Map.entry("seek_admission_ref","actual_seek_admission_ref"),Map.entry("close_endpoint_started","actual_close_endpoint_started"),Map.entry("close_state_known","actual_close_state_known"),Map.entry("handle_closed","actual_handle_closed"),Map.entry("handle_registry_retired","actual_handle_registry_retired"),Map.entry("unbuffered_pending_bytes","actual_unbuffered_pending_bytes"),Map.entry("written_bytes","actual_written_bytes"),Map.entry("write_endpoint_starts","actual_write_endpoint_starts"),Map.entry("flush_completed","actual_flush_completed"),Map.entry("delivered_count_known","actual_delivered_count_known"),Map.entry("owned_fd_close_native_errno","actual_owned_fd_close_native_errno"),Map.entry("owned_fd_descriptor_absence_observed","actual_owned_fd_descriptor_absence_observed"),Map.entry("started_action_outcome_unresolved","actual_started_action_outcome_unresolved"));
        for(var alias:aliases.entrySet())if(facts.containsKey(alias.getKey())&&!facts.containsKey(alias.getValue()))facts.put(alias.getValue(),facts.get(alias.getKey()));
    }
    private void boundedTransfer(long count){require(count>=0&&count<=grant.profile().cap("per_file_bytes")&&count<=Integer.MAX_VALUE-8L,"Actual Darwin service transfer extent exceeds bound");}
    private long limit(String metric){return lease.reservation.managed().bounds().getOrDefault(metric,lease.reservation.counters().getOrDefault(metric,0L));}
    private void room(String metric,long amount,Map<String,Long> other){long used=Math.addExact(counters.getOrDefault(metric,0L),other.getOrDefault(metric,0L)),bound=limit(metric);require(amount>=0&&used>=0&&used<=bound&&amount<=bound-used,"Actual Darwin service counter reservation exhausted: "+metric);}
    private void roomFile(FileAllowance allowance,Map<String,Long> other){long used=Math.addExact(files.getOrDefault(allowance.slotId(),0L),other.getOrDefault(allowance.slotId(),0L));require(used<allowance.maximumEntries(),"Actual Darwin file-entry reservation exhausted");}
    private void consume(String metric,long amount){counters.merge(metric,amount,Math::addExact);}
    private void consumeEffect(EffectKey effect,long amount){Usage old=effects.get(effect);effects.put(effect,new Usage(old.uses(),Math.addExact(old.bytes(),amount)));}
    private List<Map<String,Object>> effectRows(){return effects.entrySet().stream().map(entry->Json.obj("effect_id",entry.getKey().effectId(),"service_id",entry.getKey().serviceId(),"resource_id",entry.getKey().resourceId(),"uses",Long.toString(entry.getValue().uses()),"bytes",Long.toString(entry.getValue().bytes()))).toList();}
    private static Map<String,Object> countedFacts(HandleKey handle,long requested){return new LinkedHashMap<>(Json.obj("owned_handle",keyWire(handle),"requested",Long.toString(requested),"endpoint_started",false,"count_known",false,"cursor_confirmed",false,"prefix_counter_observed",false));}
    private static Actual countedUnknown(Map<String,Object> facts,int errno,byte[] returned,String reason){facts.put("started_action_outcome_unresolved",true);facts.put("count_usable_for_result",false);facts.put("unknown_reason",reason);return new Actual(R8EffectRuntime.Kind.UNKNOWN,errno,facts,returned);}

    private Actual openActual(Admission admitted,EffectKey effect,ScopedFile scoped,OpenMode mode,OpenAdmission expected){
        boolean create=mode==OpenMode.CREATE_NEW_RW,truncate=mode==OpenMode.TRUNCATE_EXISTING_W;HandleKey key=key(admitted);Map<String,Object> facts=new LinkedHashMap<>(Json.obj("file_slot",scoped.allowance().slotId(),"path_sha256",scoped.pathHash(),"open_mode",mode.name(),"final_open_endpoint_started",false,"final_open_returned_fd",false,"truncate_endpoint_started",false,"truncate_returned_success",false,"name_unchanged",false,"mutation_confirmed",false,"name_identity_confirmed",false,"file_entry_accounted",false,"created",false,"truncated",false,"handle_issued",false));
        int rootFd=-1,parentFd=-1,fd=-1,errno=0;R8EffectRuntime.Kind outcome=R8EffectRuntime.Kind.UNKNOWN;FileIdentity opened=null;Map<String,Integer> unresolved=new LinkedHashMap<>();List<Integer> directoryFds=new ArrayList<>();
        try{
            rootFd=nativeApi.openAbsoluteDirectory(scoped.root());directoryFds.add(rootFd);FileIdentity rootIdentity=nativeApi.identity(rootFd);require(rootIdentity.directory()&&scoped.rootIdentity().equals(R8Policy.stableDirectoryIdentity(scoped.root()))&&(expected==null||expected.rootFileIdentity().sameFile(rootIdentity)),"Actual Darwin open ROOT identity changed");facts.put("root_file_identity",rootIdentity.wire());
            List<String> parts=components(scoped.relative());parentFd=rootFd;for(int i=0;i<parts.size()-1;i++){parentFd=nativeApi.openAt(parentFd,parts.get(i),Native.DIRECTORY_FLAGS);directoryFds.add(parentFd);require(nativeApi.identity(parentFd).directory(),"Actual Darwin open parent is not a directory");}
            FileIdentity parent=nativeApi.identity(parentFd);if(expected!=null)require(expected.parentFileIdentity().sameFile(parent),"Actual Darwin open parent differs from preflight");facts.put("parent_file_identity",parent.wire());String name=parts.get(parts.size()-1);FileIdentity before=null;
            try{before=nativeApi.metadataAt(parentFd,name);}catch(NativeFailure failure){if(failure.error()!=2)throw failure;}
            if(create)require(before==null,"Actual Darwin create-new name already exists");else require(before!=null&&(expected==null||expected.target()!=null&&expected.target().sameFile(before)),"Actual Darwin existing open target changed");facts.put("file_identity_before",before==null?null:before.wire());
            int flags=switch(mode){case OPEN_EXISTING_R->Native.O_RDONLY;case OPEN_EXISTING_W,TRUNCATE_EXISTING_W->Native.O_WRONLY;case OPEN_EXISTING_RW->Native.O_RDWR;case CREATE_NEW_RW->Native.O_RDWR|Native.O_CREAT|Native.O_EXCL;case APPEND_EXISTING->Native.O_WRONLY|Native.O_APPEND;};
            facts.put("final_open_endpoint_started",true);
            try{fd=nativeApi.openAt(parentFd,name,flags|Native.O_NOFOLLOW|Native.O_CLOEXEC|Native.O_NONBLOCK,create?0600:0);facts.put("final_open_returned_fd",true);}
            catch(NativeFailure failure){errno=failure.error();facts.put("final_open_native_errno",Integer.toString(errno));FileIdentity after=null;try{after=nativeApi.metadataAt(parentFd,name);}catch(NativeFailure recheck){if(recheck.error()!=2)throw recheck;}facts.put("file_identity_after",after==null?null:after.wire());require(Objects.equals(before,after)&&parent.sameFile(nativeApi.identity(parentFd))&&rootIdentity.sameFile(nativeApi.identity(rootFd))&&scoped.rootIdentity().equals(R8Policy.stableDirectoryIdentity(scoped.root())),"Actual Darwin failed open changed the selected name or namespace");facts.put("name_unchanged",true);outcome=R8EffectRuntime.Kind.KNOWN_ERROR;}
            if(fd>=0){opened=nativeApi.identity(fd);facts.put("file_identity",opened.wire());require(opened.regular()&&(before==null||before.sameFile(opened))&&(!create||(opened.links()==1&&(opened.mode()&077)==0)),"Actual Darwin opened file identity or create mode differs");if(create){facts.put("created",true);files.merge(scoped.allowance().slotId(),1L,Math::addExact);facts.put("file_entry_accounted",true);}
                if(truncate){facts.put("truncate_endpoint_started",true);try{nativeApi.truncate(fd);facts.put("truncate_returned_success",true);}catch(NativeFailure failure){errno=failure.error();facts.put("truncate_native_errno",Integer.toString(errno));}
                    FileIdentity after=nativeApi.identity(fd);facts.put("file_identity_after",after.wire());require(opened.sameFile(after),"Actual Darwin truncate identity changed");if(errno==0){require(after.size()==0,"Actual Darwin truncate extent differs");facts.put("truncated",true);opened=after;}else{require(opened.equals(after),"Actual Darwin failed truncate state is unresolved");facts.put("truncate_failure_unchanged",true);}}
                FileIdentity named=nativeApi.metadataAt(parentFd,name);require(parent.sameFile(nativeApi.identity(parentFd))&&rootIdentity.sameFile(nativeApi.identity(rootFd))&&scoped.rootIdentity().equals(R8Policy.stableDirectoryIdentity(scoped.root()))&&opened.sameFile(named),"Actual Darwin open no longer names its held descriptor");facts.put("name_identity_confirmed",true);facts.put("mutation_confirmed",create||truncate&&errno==0);facts.put("file_identity",opened.wire());outcome=errno==0?R8EffectRuntime.Kind.COMPLETED:R8EffectRuntime.Kind.KNOWN_ERROR;
            }
        }catch(NativeFailure failure){if(errno==0)errno=failure.error();facts.put("native_errno",Integer.toString(failure.error()));facts.put("native_endpoint",failure.endpoint);outcome=R8EffectRuntime.Kind.UNKNOWN;}
        catch(IOException|RuntimeException failure){facts.put("failure_class",failure.getClass().getName());outcome=R8EffectRuntime.Kind.UNKNOWN;}
        facts.put("parent_fd_shared_with_root",directoryFds.size()==1);
        for(int i=directoryFds.size()-1;i>=0;i--){int guard=directoryFds.get(i);if(guard<0||guard==fd)continue;try{nativeApi.closeAndConfirm(guard);if(i==0)facts.put("root_fd_retired",true);else if(i==directoryFds.size()-1)facts.put("parent_fd_retired",true);}catch(NativeFailure failure){facts.put("directory_fd_close_errno",Integer.toString(failure.error()));unresolved.put("directory_fd_"+i,guard);outcome=R8EffectRuntime.Kind.UNKNOWN;}catch(IOException|RuntimeException failure){facts.put("directory_fd_close_failure_class",failure.getClass().getName());unresolved.put("directory_fd_"+i,guard);outcome=R8EffectRuntime.Kind.UNKNOWN;}}
        if(fd>=0&&outcome!=R8EffectRuntime.Kind.COMPLETED){try{nativeApi.closeAndConfirm(fd);facts.put("opened_fd_retired",true);}catch(NativeFailure failure){facts.put("opened_fd_close_errno",Integer.toString(failure.error()));unresolved.put("opened_fd",fd);outcome=R8EffectRuntime.Kind.UNKNOWN;}catch(IOException|RuntimeException failure){facts.put("opened_fd_close_failure_class",failure.getClass().getName());unresolved.put("opened_fd",fd);outcome=R8EffectRuntime.Kind.UNKNOWN;}}
        if(outcome==R8EffectRuntime.Kind.COMPLETED){try{require(fd>=0&&opened!=null&&handles.putIfAbsent(key,new Handle(key,scoped.allowance(),mode,fd,opened,scoped.pathHash(),effect.resourceId()))==null,"Actual Darwin owned handle repeated");facts.put("owned_handle",keyWire(key));facts.put("handle_issued",true);}catch(RuntimeException failure){unresolved.put("opened_fd",fd);facts.put("failure_class",failure.getClass().getName());outcome=R8EffectRuntime.Kind.UNKNOWN;}}
        if(outcome==R8EffectRuntime.Kind.UNKNOWN){if(!unresolved.isEmpty())unresolvedOpenDescriptors.put(key,Map.copyOf(unresolved));facts.put("unresolved_descriptor_roles",List.copyOf(unresolved.keySet()));facts.put("started_action_outcome_unresolved",true);}
        return new Actual(outcome,errno,facts,null);
    }

    private Result deleteActualDispatch(Ticket ticket,EffectKey effect,Path root,byte[] relative,IdentityKey expected,OpenAdmission admittedPath,long deadline){
        Admission admitted=admit(ticket,effect,"io.file.delete",0,deadline);Objects.requireNonNull(expected);ScopedFile scoped=file(root,relative,true,false,admittedPath.rootAccess(),admittedPath.rootIdentity());verifyFileResource(admitted,scoped);Identity identity=held.get(expected.lease());require(identity!=null&&expected.equals(identity.key)&&identity.allowance.path().equals(scoped.allowance().path())&&expected.rootIdentity().equals(R8Policy.stableDirectoryIdentity(root))&&expected.pathSha256().equals(scoped.pathHash()),"Actual Darwin held identity lease differs or was consumed");supervisor.verifyControllerNativeProof(expected.observation());supervisor.verifyControllerNativeProof(admittedPath.evidence());require(admittedPath.fileSlot().equals(scoped.allowance().slotId())&&admittedPath.pathSha256().equals(scoped.pathHash()),"Actual Darwin delete path differs from preflight");
        Pending started=begin(ticket,admitted,effect,Json.obj("file_slot",scoped.allowance().slotId(),"path_sha256",scoped.pathHash(),"root_identity",scoped.rootIdentity(),"identity_observation_ref",expected.observation().wire(),"identity_sha256",expected.identitySha256(),"identity_lease",keyWire(expected.lease()),"delete_admission_ref",admittedPath.evidence().wire()));return execute(started,()->deleteActual(scoped,admittedPath,expected,identity));
    }
    private record DescriptorClose(boolean known,int nativeError){ }
    private DescriptorClose closeDeleteDescriptor(int fd,Map<String,Object> facts,String role){try{nativeApi.closeAndConfirm(fd);facts.put(role+"_retired",true);facts.put(role+"_close_errno","0");facts.put(role+"_descriptor_absence_observed",true);return new DescriptorClose(true,0);}catch(NativeFailure failure){facts.put(role+"_close_errno",Integer.toString(failure.error()));facts.put(role+"_retired",false);facts.put(role+"_descriptor_absence_observed",false);return new DescriptorClose(false,failure.error());}catch(IOException|RuntimeException failure){facts.put(role+"_close_failure_class",failure.getClass().getName());facts.put(role+"_retired",false);facts.put(role+"_descriptor_absence_observed",false);return new DescriptorClose(false,0);}}
    private Actual deleteActual(ScopedFile scoped,OpenAdmission admittedPath,IdentityKey expected,Identity identity){
        Map<String,Object> facts=new LinkedHashMap<>(Json.obj("file_slot",scoped.allowance().slotId(),"path_sha256",scoped.pathHash(),"delete_endpoint_started",false,"unlink_returned_success",false,"name_absence_observed",false,"identity_fd_retired",false,"identity_chain_retired",false,"removed",false));
        int rootFd=-1,parentFd=-1,errno=0;R8EffectRuntime.Kind outcome=R8EffectRuntime.Kind.UNKNOWN;List<Integer> directoryFds=new ArrayList<>();
        try{
            int heldTargetFd=identity.targetFd();FileIdentity heldTarget=identity.targetIdentity(),heldRoot=identity.rootFileIdentity();
            rootFd=nativeApi.openAbsoluteDirectory(scoped.root());directoryFds.add(rootFd);FileIdentity root=nativeApi.identity(rootFd);
            require(admittedPath.rootFileIdentity().sameFile(root)&&heldRoot.sameFile(root),"Actual Darwin delete ROOT changed");
            List<String> parts=components(scoped.relative());parentFd=rootFd;
            for(int i=0;i<parts.size()-1;i++){parentFd=nativeApi.openAt(parentFd,parts.get(i),Native.DIRECTORY_FLAGS);directoryFds.add(parentFd);}
            FileIdentity parent=nativeApi.identity(parentFd);require(admittedPath.parentFileIdentity().sameFile(parent)&&heldTarget.sameFile(nativeApi.identity(heldTargetFd)),"Actual Darwin delete parent or held identity changed");
            String name=parts.get(parts.size()-1);FileIdentity selected=null;
            try{selected=nativeApi.metadataAt(parentFd,name);}catch(NativeFailure failure){if(failure.error()!=2)throw failure;errno=failure.error();}
            if(selected==null){facts.put("delete_no_action",true);facts.put("name_unchanged",true);facts.put("target_absent",true);facts.put("identity_lease_still_held",true);outcome=R8EffectRuntime.Kind.KNOWN_ERROR;}
            else if(admittedPath.target()==null||!admittedPath.target().sameFile(selected)||!heldTarget.sameFile(selected)||!identity.observation.verifiedFacts().get("actual_parent_file_identity").equals(admittedPath.parentFileIdentity().wire())||!expected.identitySha256().equals(identityDigest(expected.rootIdentity(),scoped.relative(),selected))){
                require(parent.sameFile(nativeApi.identity(parentFd))&&heldTarget.sameFile(nativeApi.identity(heldTargetFd)),"Actual Darwin changed delete identity guard");facts.put("file_identity",selected.wire());facts.put("delete_no_action",true);facts.put("delete_identity_changed",true);facts.put("name_unchanged",true);facts.put("identity_lease_still_held",true);outcome=R8EffectRuntime.Kind.KNOWN_ERROR;
            }else{
                nativeApi.verifyFstatAt(parentFd,name,selected);facts.put("file_identity",selected.wire());facts.put("delete_endpoint_started",true);
                try{nativeApi.unlinkAt(parentFd,name);facts.put("unlink_returned_success",true);}
                catch(NativeFailure failure){errno=failure.error();facts.put("unlink_native_errno",Integer.toString(errno));FileIdentity after=null;try{after=nativeApi.metadataAt(parentFd,name);}catch(NativeFailure recheck){if(recheck.error()!=2)throw recheck;}if(Objects.equals(after,selected)&&heldTarget.sameFile(nativeApi.identity(heldTargetFd))&&parent.sameFile(nativeApi.identity(parentFd))){facts.put("delete_no_action",true);facts.put("name_unchanged",true);facts.put("identity_lease_still_held",true);outcome=R8EffectRuntime.Kind.KNOWN_ERROR;}else facts.put("file_identity_after",after==null?null:after.wire());}
                if(Boolean.TRUE.equals(facts.get("unlink_returned_success"))){boolean absent=false;try{facts.put("file_identity_after",nativeApi.metadataAt(parentFd,name).wire());}catch(NativeFailure recheck){facts.put("identity_recheck_errno",Integer.toString(recheck.error()));absent=recheck.error()==2;}if(absent){require(parent.sameFile(nativeApi.identity(parentFd))&&root.sameFile(nativeApi.identity(rootFd))&&heldTarget.sameFile(nativeApi.identity(heldTargetFd)),"Actual Darwin unlink confirmation lost its held guards");facts.put("name_absence_observed",true);facts.put("removed",true);identity.observation.retire();require(held.remove(expected.lease())==identity,"Actual Darwin identity lease retirement changed");facts.put("identity_fd_retired",true);facts.put("identity_chain_retired",true);outcome=R8EffectRuntime.Kind.COMPLETED;}}
            }
        }catch(NativeFailure failure){errno=failure.error();facts.put("native_errno",Integer.toString(errno));facts.put("native_endpoint",failure.endpoint);if(!Boolean.TRUE.equals(facts.get("delete_endpoint_started"))){try{if(identity.targetIdentity().sameFile(nativeApi.identity(identity.targetFd()))){facts.put("delete_no_action",true);facts.put("name_unchanged",true);facts.put("identity_lease_still_held",true);outcome=R8EffectRuntime.Kind.KNOWN_ERROR;}}catch(IOException|RuntimeException unresolved){facts.put("identity_recheck_failure",unresolved.getClass().getName());}}}
        catch(IOException|RuntimeException failure){facts.put("failure_class",failure.getClass().getName());}
        for(int i=directoryFds.size()-1;i>=0;i--){DescriptorClose close=closeDeleteDescriptor(directoryFds.get(i),facts,i==0?"root_fd":"parent_fd_"+i);if(!close.known())outcome=R8EffectRuntime.Kind.UNKNOWN;else if(errno==0)errno=close.nativeError();}
        if(outcome==R8EffectRuntime.Kind.UNKNOWN){facts.put("delete_outcome_unknown",true);facts.put("started_action_outcome_unresolved",true);}else require(outcome==R8EffectRuntime.Kind.KNOWN_ERROR?Boolean.TRUE.equals(facts.get("delete_no_action")):Boolean.TRUE.equals(facts.get("removed"))&&Boolean.TRUE.equals(facts.get("identity_fd_retired")),"Actual Darwin delete terminal lacks concrete effect and custody");return new Actual(outcome,errno,facts,null);
    }

    private Result readActual(Ticket ticket,EffectKey effect,HandleKey key,long requested,Map<String,Long> other,long deadline){
        Admission admitted=admit(ticket,effect,"io.stream.read",requested,deadline);Handle actual=handle(key,true,false);verifyHandleResource(admitted,actual);boundedTransfer(requested);room("io_bytes",requested,other);Pending started=begin(ticket,admitted,effect,Json.obj("owned_handle",keyWire(key),"requested",Long.toString(requested)));
        return execute(started,()->{Map<String,Object> facts=countedFacts(key,requested);byte[] returned=null;int errno=0;try{verifyHandle(actual);FileIdentity before=nativeApi.identity(actual.fd());long prior=nativeApi.seek(actual.fd(),0,1);facts.put("file_identity_before",before.wire());facts.put("cursor_before",Long.toString(prior));facts.put("endpoint_started",true);
                try{returned=nativeApi.read(actual.fd(),Math.toIntExact(requested));}catch(NativeFailure failure){errno=failure.error();facts.put("endpoint_returned_failure",true);facts.put("native_errno",Integer.toString(errno));FileIdentity after=nativeApi.identity(actual.fd());long current=nativeApi.seek(actual.fd(),0,1);facts.put("file_identity_after",after.wire());facts.put("cursor_after",Long.toString(current));if(before.sameFile(after)&&current==prior){facts.put("count","0");facts.put("count_known",true);facts.put("cursor_confirmed",true);facts.put("eof",false);facts.put("temporary",errno==4||errno==35);return new Actual(R8EffectRuntime.Kind.KNOWN_ERROR,errno,facts,null);}return countedUnknown(facts,errno,null,"Darwin read failure changed cursor or file identity");}
                facts.put("endpoint_returned_success",true);facts.put("count",Integer.toString(returned.length));facts.put("count_known",true);facts.put("eof",requested>0&&returned.length==0);facts.put("temporary",false);consume("io_bytes",returned.length);consumeEffect(effect,returned.length);facts.put("prefix_counter_observed",true);FileIdentity after=nativeApi.identity(actual.fd());long current=nativeApi.seek(actual.fd(),0,1);facts.put("file_identity_after",after.wire());facts.put("cursor_after",Long.toString(current));if(!before.sameFile(after)||current!=Math.addExact(prior,returned.length))return countedUnknown(facts,0,returned,"Darwin read count does not establish its cursor");facts.put("cursor_confirmed",true);return new Actual(R8EffectRuntime.Kind.COMPLETED,0,facts,returned);
            }catch(IOException|RuntimeException unresolved){facts.put("observer_failure",unresolved.getClass().getName());return countedUnknown(facts,errno,returned,"Darwin read observation or accounting unavailable");}});
    }
    private Result writeActual(Ticket ticket,EffectKey effect,HandleKey key,byte[] bytes,Map<String,Long> other,long deadline){
        byte[] exact=bytes.clone();Admission admitted=admit(ticket,effect,"io.stream.write",exact.length,deadline);Handle actual=handle(key,false,true);verifyHandleResource(admitted,actual);boundedTransfer(exact.length);room("io_bytes",exact.length,other);room("filesystem_write_bytes",exact.length,other);Pending started=begin(ticket,admitted,effect,Json.obj("owned_handle",keyWire(key),"requested",Integer.toString(exact.length),"input_sha256",Archive.sha256(exact)));
        return execute(started,()->{Map<String,Object> facts=countedFacts(key,exact.length);int errno=0;try{verifyHandle(actual);FileIdentity before=nativeApi.identity(actual.fd());long prior=nativeApi.seek(actual.fd(),0,1),base=actual.mode()==OpenMode.APPEND_EXISTING?before.size():prior;facts.put("file_identity_before",before.wire());facts.put("cursor_before",Long.toString(prior));facts.put("write_base",Long.toString(base));facts.put("endpoint_started",true);long count;
                try{count=nativeApi.write(actual.fd(),exact);}catch(NativeFailure failure){errno=failure.error();facts.put("endpoint_returned_failure",true);facts.put("native_errno",Integer.toString(errno));FileIdentity after=nativeApi.identity(actual.fd());long current=nativeApi.seek(actual.fd(),0,1);facts.put("file_identity_after",after.wire());facts.put("cursor_after",Long.toString(current));if(before.sameFile(after)&&after.size()==before.size()&&current==prior){facts.put("count","0");facts.put("count_known",true);facts.put("cursor_confirmed",true);facts.put("temporary",errno==4||errno==35);return new Actual(R8EffectRuntime.Kind.KNOWN_ERROR,errno,facts,null);}return countedUnknown(facts,errno,null,"Darwin write failure lacks a confirmed empty accepted prefix");}
                facts.put("endpoint_returned_success",true);facts.put("native_count",Long.toString(count));if(count<0||count>exact.length)return countedUnknown(facts,0,null,"Darwin native write count exceeds request");facts.put("count",Long.toString(count));facts.put("count_known",true);facts.put("input_prefix_sha256",Archive.sha256(Arrays.copyOf(exact,Math.toIntExact(count))));facts.put("temporary",false);consume("io_bytes",count);consume("filesystem_write_bytes",count);consumeEffect(effect,count);facts.put("prefix_counter_observed",true);FileIdentity after=nativeApi.identity(actual.fd());long current=nativeApi.seek(actual.fd(),0,1),end=Math.addExact(base,count);facts.put("file_identity_after",after.wire());facts.put("cursor_after",Long.toString(current));if(!before.sameFile(after)||current!=(count==0?prior:end)||after.size()!=(count==0?before.size():Math.max(before.size(),end)))return countedUnknown(facts,0,null,"Darwin write count does not establish cursor and sink extent");facts.put("cursor_confirmed",true);return new Actual(count==exact.length?R8EffectRuntime.Kind.COMPLETED:R8EffectRuntime.Kind.PARTIAL,0,facts,null);
            }catch(IOException|RuntimeException unresolved){facts.put("observer_failure",unresolved.getClass().getName());return countedUnknown(facts,errno,null,"Darwin write observation or accounting unavailable");}});
    }
    private Result consoleRead(Ticket ticket,EffectKey effect,HandleKey key,long requested,Map<String,Long> other,long deadline){
        Admission admitted=admit(ticket,effect,"io.console.read",requested,deadline);ConsoleHandle actual=console(key,true);require(Objects.equals(actual.resourceId(),effect.resourceId()),"Actual Darwin console read resource differs");verifyConsoleBeforeStart(actual);boundedTransfer(requested);room("io_bytes",requested,other);
        Pending started=begin(ticket,admitted,effect,Json.obj("owned_handle",keyWire(key),"target_standard_fd",Integer.toString(actual.targetFd()),"requested",Long.toString(requested),"actual_console_registration_ref",actual.registration().wire()));
        return execute(started,()->{Map<String,Object> facts=countedFacts(key,requested);facts.put("target_standard_fd",Integer.toString(actual.targetFd()));facts.put("actual_console_registration_ref",actual.registration().wire());byte[] returned=null;int errno=0;
            try{verifyConsole(actual);facts.put("actual_endpoint_started",true);
                try{returned=nativeApi.read(actual.fd(),Math.toIntExact(requested));}catch(NativeFailure failure){errno=failure.error();facts.put("actual_endpoint_returned_failure",true);facts.put("actual_native_errno",Integer.toString(errno));facts.put("count","0");facts.put("actual_count_known",true);facts.put("eof",false);facts.put("temporary",errno==4||errno==35);return new Actual(R8EffectRuntime.Kind.KNOWN_ERROR,errno,facts,null);}
                facts.put("actual_endpoint_returned_success",true);facts.put("count",Integer.toString(returned.length));facts.put("actual_count_known",true);facts.put("eof",requested>0&&returned.length==0);facts.put("temporary",false);facts.put("actual_returned_sha256",Archive.sha256(returned));
                consume("io_bytes",returned.length);consumeEffect(effect,returned.length);facts.put("actual_prefix_counter_observed",true);verifyConsole(actual);return new Actual(R8EffectRuntime.Kind.COMPLETED,0,facts,returned);
            }catch(IOException|RuntimeException unresolved){facts.put("actual_observer_failure",unresolved.getClass().getName());return countedUnknown(facts,errno,returned,"Actual Darwin inherited console read observation or accounting unavailable");}});
    }
    private Result consoleWrite(Ticket ticket,EffectKey effect,HandleKey key,byte[] bytes,Map<String,Long> other,long deadline){
        byte[] exact=bytes.clone();Admission admitted=admit(ticket,effect,"io.console.write",exact.length,deadline);ConsoleHandle actual=console(key,false);require(Objects.equals(actual.resourceId(),effect.resourceId()),"Actual Darwin console write resource differs");verifyConsoleBeforeStart(actual);boundedTransfer(exact.length);String outputCounter=consoleOutputCounter(actual);room("io_bytes",exact.length,other);room(outputCounter,exact.length,other);
        Pending started=begin(ticket,admitted,effect,Json.obj("owned_handle",keyWire(key),"target_standard_fd",Integer.toString(actual.targetFd()),"requested",Integer.toString(exact.length),"actual_input_sha256",Archive.sha256(exact),"actual_console_registration_ref",actual.registration().wire()));
        return execute(started,()->{Map<String,Object> facts=countedFacts(key,exact.length);facts.put("target_standard_fd",Integer.toString(actual.targetFd()));facts.put("actual_console_registration_ref",actual.registration().wire());int errno=0;
            try{verifyConsole(actual);facts.put("actual_endpoint_started",true);long count;
                try{count=nativeApi.write(actual.fd(),exact);}catch(NativeFailure failure){errno=failure.error();facts.put("actual_endpoint_returned_failure",true);facts.put("actual_native_errno",Integer.toString(errno));facts.put("count","0");facts.put("actual_count_known",true);facts.put("temporary",errno==4||errno==35);return new Actual(R8EffectRuntime.Kind.KNOWN_ERROR,errno,facts,null);}
                facts.put("actual_endpoint_returned_success",true);facts.put("actual_native_count",Long.toString(count));if(count<0||count>exact.length)return countedUnknown(facts,0,null,"Actual Darwin console write count exceeds initialized input");
                facts.put("count",Long.toString(count));facts.put("actual_count_known",true);facts.put("actual_input_prefix_sha256",Archive.sha256(Arrays.copyOf(exact,Math.toIntExact(count))));facts.put("temporary",false);consume("io_bytes",count);consume(outputCounter,count);consumeEffect(effect,count);facts.put("actual_output_counter",outputCounter);facts.put("actual_prefix_counter_observed",true);verifyConsole(actual);
                return new Actual(count==exact.length?R8EffectRuntime.Kind.COMPLETED:R8EffectRuntime.Kind.PARTIAL,0,facts,null);
            }catch(IOException|RuntimeException unresolved){facts.put("actual_observer_failure",unresolved.getClass().getName());return countedUnknown(facts,errno,null,"Actual Darwin inherited console write observation or accounting unavailable");}});
    }
    private EffectKey countedEffectActual(HandleKey key,String effectId,String service){
        require(Set.of("io.stream.read","io.stream.write","io.console.read","io.console.write").contains(service),"Actual Darwin counted service differs");
        String resource;if(service.startsWith("io.console."))resource=console(key,service.equals("io.console.read")).resourceId();else resource=handle(key,service.equals("io.stream.read"),service.equals("io.stream.write")).resourceId();
        EffectKey effect=new EffectKey(effectId,service,resource);require(lease.reservation.effects().containsKey(effect),"Actual Darwin handle has no exact counted service reservation");return effect;
    }
    private CountedAdmission inspectCountedActual(HandleKey key,EffectKey effect,boolean receiving,long requested,long deadline)throws IOException{
        ensureOpen(deadline);boolean consoleService=effect.serviceId().startsWith("io.console.");String expected=consoleService?(receiving?"io.console.read":"io.console.write"):(receiving?"io.stream.read":"io.stream.write");
        require(expected.equals(effect.serviceId()),"Actual Darwin counted effect differs");grant.requireEffect(effect.effectId(),effect.serviceId(),lease.plan.operationId(),effect.resourceId());
        Usage limit=lease.reservation.effects().get(effect),used=effects.getOrDefault(effect,new Usage(0,0));require(limit!=null&&requested>=0&&(requested==0?used.uses()<=limit.uses():used.uses()<limit.uses())&&requested<=limit.bytes()-used.bytes(),"Actual Darwin counted effect reservation exhausted or absent");boundedTransfer(requested);
        if(consoleService){ConsoleHandle actual=console(key,receiving);require(Objects.equals(actual.resourceId(),effect.resourceId()),"Actual Darwin counted console resource differs");verifyConsole(actual);String slot="console:"+actual.targetFd()+":"+actual.resourceId();
            Ref proof=supervisor.retainMetadata("darwin-console-counted-admission",Json.obj("kind","ACTUAL_DARWIN_CONSOLE_COUNTED_ADMISSION","identity",lease.plan.identity(),"lease_id",lease.id,"effect_id",effect.effectId(),"service_id",effect.serviceId(),"resource_id",effect.resourceId(),"owned_handle",keyWire(key),"target_standard_fd",Integer.toString(actual.targetFd()),"actual_file_identity",actual.identity().wire(),"actual_requested",Long.toString(requested),"actual_receiving",receiving,"actual_dispatch_started",false,"actual_console_registration_ref",actual.registration().wire()));
            return new CountedAdmission(key,slot,effect,requested,receiving,proof);
        }
        Handle actual=handle(key,receiving,!receiving);require(Objects.equals(actual.resourceId(),effect.resourceId()),"Actual Darwin counted handle resource differs");verifyHandle(actual);Ref proof=supervisor.retainMetadata("darwin-owned-file-counted-admission",Json.obj("kind","ACTUAL_DARWIN_OWNED_FILE_COUNTED_ADMISSION","identity",lease.plan.identity(),"lease_id",lease.id,"effect_id",effect.effectId(),"resource_id",effect.resourceId(),"owned_handle",keyWire(key),"file_slot",actual.allowance().slotId(),"file_identity",nativeApi.identity(actual.fd()).wire(),"requested",Long.toString(requested),"receiving",receiving,"dispatch_started",false));return new CountedAdmission(key,actual.allowance().slotId(),effect,requested,receiving,proof);
    }
    private Result countedRefusal(CountedAdmission admitted,Map<String,Long> other,long deadline)throws IOException{
        CountedAdmission current=inspectCountedActual(admitted.handle(),admitted.effect(),admitted.receiving(),admitted.requested(),deadline);require(current.fileSlot().equals(admitted.fileSlot()),"Actual Darwin counted resource changed before refusal");
        List<String> metrics=admitted.receiving()?List.of("io_bytes"):List.of("io_bytes",admitted.effect().serviceId().equals("io.console.write")?consoleOutputCounter(console(admitted.handle(),false)):"filesystem_write_bytes");
        for(String metric:metrics){long bound=limit(metric),used=Math.addExact(counters.getOrDefault(metric,0L),other.getOrDefault(metric,0L));require(used>=0&&used<=bound,"Actual Darwin counter prior use exceeds protected bound");if(admitted.requested()<=bound-used)continue;Map<String,Object> facts=Json.obj("registered_code","RESOURCE.LIMIT","metric",metric,"bound",Long.toString(bound),"already_consumed",Long.toString(used),"requested",Long.toString(admitted.requested()),"dispatch_started",false,"count_known",true,"count","0","counted_admission_ref",current.evidence().wire());Ref proof=supervisor.retainMetadata("darwin-counted-resource-refusal",Json.obj("kind","ACTUAL_DARWIN_COUNTED_PRESTART_RESOURCE_REFUSAL","identity",lease.plan.identity(),"lease_id",lease.id,"effect_id",admitted.effect().effectId(),"service_id",admitted.effect().serviceId(),"resource_refusal",facts));return new Result(R8EffectRuntime.Start.NOT_STARTED,R8EffectRuntime.Kind.NOT_STARTED,0,proof,facts,null);}return null;
    }
    private Ref holdCounted(CountedAdmission admitted,Result terminal,Ref observation){supervisor.verifyControllerNativeProof(admitted.evidence());supervisor.verifyControllerNativeProof(observation);if(terminal!=null)supervisor.verifyControllerNativeProof(terminal.evidence());boolean consoleService=admitted.effect().serviceId().startsWith("io.console.");boolean retained=consoleService?consoleHandles.values().stream().anyMatch(actual->actual.key().equals(admitted.handle())):handles.containsKey(admitted.handle());require(Set.of("io.stream.read","io.stream.write","io.console.read","io.console.write").contains(admitted.effect().serviceId())&&retained,"Actual Darwin unresolved counted scope lacks its retained handle");unknown=true;return supervisor.retainMetadata("darwin-counted-backend-unknown-hold",Json.obj("kind","ACTUAL_DARWIN_COUNTED_BACKEND_UNKNOWN_HOLD","identity",lease.plan.identity(),"lease_id",lease.id,"owned_handle",keyWire(admitted.handle()),"effect_id",admitted.effect().effectId(),"service_id",admitted.effect().serviceId(),"counted_admission_ref",admitted.evidence().wire(),"terminal_ref",terminal==null?null:terminal.evidence().wire(),"controller_observation_ref",observation.wire(),"held_counters",Map.copyOf(counters),"held_effect_usage",effectRows(),"unused_reservation_released",false,"handle_reuse_permitted",false));}
    private SeekAdmission inspectSeekActual(HandleKey key,EffectKey effect,Origin origin,long deadline)throws IOException{
        Objects.requireNonNull(origin);ensureOpen(deadline);require("io.stream.seek".equals(effect.serviceId()),"Actual Darwin seek effect differs");grant.requireEffect(effect.effectId(),effect.serviceId(),lease.plan.operationId(),effect.resourceId());Usage bound=lease.reservation.effects().get(effect),used=effects.getOrDefault(effect,new Usage(0,0));require(bound!=null&&used.uses()<bound.uses(),"Actual Darwin seek budget exhausted");Handle actual=handle(key,false,false);require(Objects.equals(actual.resourceId(),effect.resourceId()),"Actual Darwin seek resource differs");verifyHandle(actual);FileIdentity identity=nativeApi.identity(actual.fd());require(identity.regular()&&identity.size()>=0,"Actual Darwin seek target is not a regular file");long cursor=nativeApi.seek(actual.fd(),0,1),base=switch(origin){case BEGIN->0;case CURRENT->cursor;case END->identity.size();};Ref proof=supervisor.retainMetadata("darwin-owned-stream-seek-admission",Json.obj("kind","ACTUAL_DARWIN_OWNED_STREAM_SEEK_ADMISSION","identity",lease.plan.identity(),"lease_id",lease.id,"effect_id",effect.effectId(),"resource_id",effect.resourceId(),"owned_handle",keyWire(key),"file_slot",actual.allowance().slotId(),"file_identity",identity.wire(),"cursor",Long.toString(cursor),"origin",origin.name(),"origin_base",Long.toString(base),"dispatch_started",false));return new SeekAdmission(key,actual.allowance().slotId(),effect,cursor,base,proof);
    }
    private Result seekActual(Ticket ticket,EffectKey effect,HandleKey key,long offset,Origin origin,long deadline){
        Admission admitted=admit(ticket,effect,"io.stream.seek",0,deadline);Handle actual=handle(key,false,false);verifyHandleResource(admitted,actual);SeekAdmission before;try{before=inspectSeekActual(key,effect,origin,deadline);}catch(IOException failure){throw unavailable("Actual Darwin seek pre-dispatch observation unavailable");}Pending started=begin(ticket,admitted,effect,Json.obj("owned_handle",keyWire(key),"offset",Long.toString(offset),"origin",origin.name(),"seek_admission_ref",before.evidence().wire()));
        return execute(started,()->{FileIdentity identity=nativeApi.identity(actual.fd());require(actual.identity().sameFile(identity)&&identity.regular(),"Actual Darwin seek file changed");long prior=nativeApi.seek(actual.fd(),0,1);require(prior==before.cursor()&&(origin!=Origin.END||identity.size()==before.originBase()),"Actual Darwin serialized seek origin changed");long position;try{position=nativeApi.seek(actual.fd(),offset,origin.ordinal());}catch(NativeFailure failure){FileIdentity after=nativeApi.identity(actual.fd());long cursor=nativeApi.seek(actual.fd(),0,1);require(identity.sameFile(after)&&cursor==prior,"Actual Darwin failed seek changed the cursor");return new Actual(R8EffectRuntime.Kind.KNOWN_ERROR,failure.error(),Json.obj("owned_handle",keyWire(key),"native_errno",Integer.toString(failure.error()),"position_known",false,"origin_base_known",true,"origin_base",Long.toString(before.originBase()),"cursor_after",Long.toString(prior),"cursor_unchanged",true,"seek_admission_ref",before.evidence().wire()),null);}FileIdentity after=nativeApi.identity(actual.fd());long observed=nativeApi.seek(actual.fd(),0,1);require(identity.sameFile(after)&&position>=0&&position==observed&&position==Math.addExact(before.originBase(),offset)&&(origin!=Origin.END||after.size()==identity.size()),"Actual Darwin seek result differs from observed cursor");return Actual.completed(Json.obj("owned_handle",keyWire(key),"position_known",true,"position",Long.toString(position),"origin_base_known",true,"origin_base",Long.toString(before.originBase()),"cursor_before",Long.toString(prior),"cursor_after",Long.toString(observed),"cursor_committed",true,"seek_admission_ref",before.evidence().wire()));});
    }
    private FlushAdmission inspectFlushActual(HandleKey key,EffectKey effect,long deadline)throws IOException{
        ensureOpen(deadline);require("io.stream.flush".equals(effect.serviceId()),"Actual Darwin flush effect differs");grant.requireEffect(effect.effectId(),effect.serviceId(),lease.plan.operationId(),effect.resourceId());Usage bound=lease.reservation.effects().get(effect),used=effects.getOrDefault(effect,new Usage(0,0));require(bound!=null&&used.uses()<bound.uses(),"Actual Darwin flush reservation exhausted");Handle actual=handle(key,false,true);verifyHandle(actual);require(Objects.equals(actual.resourceId(),effect.resourceId()),"Actual Darwin flush resource differs");FileIdentity identity=nativeApi.identity(actual.fd());long cursor=nativeApi.seek(actual.fd(),0,1);Ref proof=supervisor.retainMetadata("darwin-owned-stream-flush-admission",Json.obj("kind","ACTUAL_DARWIN_OWNED_STREAM_FLUSH_ADMISSION","identity",lease.plan.identity(),"lease_id",lease.id,"effect_id",effect.effectId(),"resource_id",effect.resourceId(),"owned_handle",keyWire(key),"file_slot",actual.allowance().slotId(),"file_identity",identity.wire(),"cursor",Long.toString(cursor),"unbuffered_descriptor",true,"unbuffered_pending_bytes","0","dispatch_started",false));return new FlushAdmission(key,actual.allowance().slotId(),effect,identity,cursor,proof);
    }
    private Result flushActual(Ticket ticket,EffectKey effect,HandleKey key,long deadline){Admission admitted=admit(ticket,effect,"io.stream.flush",0,deadline);Handle actual=handle(key,false,true);verifyHandleResource(admitted,actual);FlushAdmission before;try{before=inspectFlushActual(key,effect,deadline);}catch(IOException failure){throw unavailable("Actual Darwin flush prestart observation unavailable");}Pending started=begin(ticket,admitted,effect,Json.obj("owned_handle",keyWire(key),"flush_admission_ref",before.evidence().wire()));return execute(started,()->{verifyHandle(actual);FileIdentity after=nativeApi.identity(actual.fd());long cursor=nativeApi.seek(actual.fd(),0,1);require(before.identity().equals(after)&&cursor==before.cursor(),"Actual Darwin empty flush identity or cursor changed");return Actual.completed(Json.obj("owned_handle",keyWire(key),"flush_admission_ref",before.evidence().wire(),"file_identity",after.wire(),"cursor_before",Long.toString(before.cursor()),"cursor_after",Long.toString(cursor),"unbuffered_pending_bytes","0","written_bytes","0","write_endpoint_starts","0","flush_completed",true,"durability_requested",false));});}
    private CloseAdmission inspectCloseActual(HandleKey key,EffectKey effect,long deadline)throws IOException{
        ensureOpen(deadline);require("io.handle.close".equals(effect.serviceId()),"Actual Darwin close effect differs");grant.requireEffect(effect.effectId(),effect.serviceId(),lease.plan.operationId(),effect.resourceId());Usage bound=lease.reservation.effects().get(effect),used=effects.getOrDefault(effect,new Usage(0,0));require(bound!=null&&used.uses()<bound.uses(),"Actual Darwin close reservation exhausted");Handle actual=handle(key,false,false);require(Objects.equals(actual.resourceId(),effect.resourceId()),"Actual Darwin close resource differs");verifyHandle(actual);Ref proof=supervisor.retainMetadata("darwin-owned-file-close-admission",Json.obj("kind","ACTUAL_DARWIN_OWNED_FILE_CLOSE_ADMISSION","identity",lease.plan.identity(),"lease_id",lease.id,"effect_id",effect.effectId(),"resource_id",effect.resourceId(),"owned_handle",keyWire(key),"file_slot",actual.allowance().slotId(),"file_identity",nativeApi.identity(actual.fd()).wire(),"unbuffered_pending_bytes","0","dispatch_started",false));return new CloseAdmission(key,actual.allowance().slotId(),effect,proof);
    }
    private Result closeActualDispatch(Ticket ticket,EffectKey effect,HandleKey key,long deadline){Admission admitted=admit(ticket,effect,"io.handle.close",0,deadline);Handle actual=handle(key,false,false);verifyHandleResource(admitted,actual);Map<String,Object> ticketData=ticketMaterial(admitted);Ref prestart=Ref.read(ticketData.get("actual_close_admission_ref"));supervisor.verifyControllerNativeProof(prestart);Map<String,Object> prior=supervisor.readNativeAdmissionContent(prestart);require("ACTUAL_DARWIN_OWNED_FILE_CLOSE_ADMISSION".equals(prior.get("kind"))&&keyWire(key).equals(prior.get("owned_handle"))&&effect.effectId().equals(prior.get("effect_id"))&&actual.allowance().slotId().equals(prior.get("file_slot")),"Actual Darwin exact close admission differs");Pending started=begin(ticket,admitted,effect,Json.obj("owned_handle",keyWire(key),"close_admission_ref",prestart.wire()));return execute(started,()->closeActual(actual,prior));}
    private Actual closeActual(Handle actual,Map<String,Object> prior){Map<String,Object> facts=new LinkedHashMap<>(Json.obj("owned_handle",keyWire(actual.key()),"file_slot",actual.allowance().slotId(),"close_endpoint_started",false,"close_state_known",false,"handle_closed",false,"handle_registry_retired",false,"unbuffered_pending_bytes","0","write_endpoint_starts","0","written_bytes","0","delivered_count_known",true,"flush_completed",false));try{verifyHandle(actual);FileIdentity identity=nativeApi.identity(actual.fd());require(identity.wire().equals(prior.get("file_identity")),"Actual Darwin close identity differs from admission");facts.put("file_identity",identity.wire());facts.put("flush_completed",true);facts.put("close_endpoint_started",true);nativeApi.closeAndConfirm(actual.fd());facts.put("owned_fd_close_native_errno","0");facts.put("owned_fd_descriptor_absence_observed",true);facts.put("close_state_known",true);facts.put("handle_closed",true);require(handles.remove(actual.key(),actual)&&confirmedClosedHandles.putIfAbsent(actual.key(),actual)==null,"Actual Darwin closed handle generation repeated");facts.put("handle_registry_retired",true);return Actual.completed(facts);}catch(NativeFailure failure){facts.put("native_errno",Integer.toString(failure.error()));facts.put("native_endpoint",failure.endpoint);facts.put("owned_fd_close_native_errno",Integer.toString(failure.error()));facts.put("owned_fd_descriptor_absence_observed",false);facts.put("started_action_outcome_unresolved",true);facts.put("held_handle_registry_entry",handles.containsKey(actual.key()));return new Actual(R8EffectRuntime.Kind.UNKNOWN,failure.error(),facts,null);}catch(IOException|RuntimeException failure){facts.put("failure_class",failure.getClass().getName());facts.put("started_action_outcome_unresolved",true);return new Actual(R8EffectRuntime.Kind.UNKNOWN,0,facts,null);}}
    private Ref holdOpen(Key ticket,EffectKey effect,Result terminal,Ref observation){supervisor.verifyControllerNativeProof(observation);if(terminal!=null)supervisor.verifyControllerNativeProof(terminal.evidence());require("io.file.open".equals(effect.serviceId()),"Actual Darwin open UNKNOWN effect differs");unknown=true;HandleKey key=new HandleKey(ticket.ticket(),ticket.generation());return supervisor.retainMetadata("darwin-open-backend-unknown-hold",Json.obj("kind","ACTUAL_DARWIN_OPEN_BACKEND_UNKNOWN_HOLD","identity",lease.plan.identity(),"lease_id",lease.id,"owned_handle",keyWire(key),"effect_id",effect.effectId(),"kernel_terminal_ref",terminal==null?null:terminal.evidence().wire(),"controller_observation_ref",observation.wire(),"unresolved_descriptor_roles",unresolvedOpenDescriptors.getOrDefault(key,Map.of()).keySet().stream().sorted().toList(),"backend_handle_registry_held",handles.containsKey(key),"held_counters",Map.copyOf(counters),"held_file_entries",Map.copyOf(files),"held_effect_usage",effectRows(),"unused_reservation_released",false,"handle_reuse_permitted",false));}
    private Ref holdClose(HandleKey key,EffectKey effect,Result terminal,Ref observation){supervisor.verifyControllerNativeProof(observation);if(terminal!=null)supervisor.verifyControllerNativeProof(terminal.evidence());require("io.handle.close".equals(effect.serviceId()),"Actual Darwin close UNKNOWN effect differs");unknown=true;Handle open=handles.get(key),closed=confirmedClosedHandles.get(key);require(open==null||closed==null,"Actual Darwin close has conflicting custody");return supervisor.retainMetadata("darwin-close-backend-unknown-hold",Json.obj("kind","ACTUAL_DARWIN_CLOSE_BACKEND_UNKNOWN_HOLD","identity",lease.plan.identity(),"lease_id",lease.id,"owned_handle",keyWire(key),"effect_id",effect.effectId(),"kernel_terminal_ref",terminal==null?null:terminal.evidence().wire(),"controller_observation_ref",observation.wire(),"unresolved_handle_registry_held",open!=null,"known_closed_generation_held",closed!=null,"held_counters",Map.copyOf(counters),"held_effect_usage",effectRows(),"unused_reservation_released",false,"close_retry_permitted",false));}

    synchronized Map<String,Long> cumulativeCounters(){return Map.copyOf(counters);}
    synchronized Map<String,Long> cumulativeFileEntries(){return Map.copyOf(files);}
    synchronized Map<EffectKey,Usage> cumulativeEffects(){return Map.copyOf(effects);}
    synchronized List<Ref> observations(){return List.copyOf(observations);}
    synchronized boolean unknown(){return unknown;}
    synchronized boolean ownedStreamAvailable(){return !unknown&&!retired&&(!handles.isEmpty()||!consoleHandles.isEmpty());}
    synchronized Ref retireAfterKnownQuiescence(Ref terminal){
        supervisor.verifyControllerNativeProof(terminal);Map<String,Object> boundary=supervisor.readNativeAdmissionContent(terminal);require("ACTUAL_DARWIN_NATIVE_TERMINAL_BOUNDARY".equals(boundary.get("kind"))&&!unknown&&!retired,"Actual Darwin service custody cannot retire before known terminal quiescence");retired=true;List<Object> closedHandles=new ArrayList<>(),closedConsoleHandles=new ArrayList<>(),closedIdentities=new ArrayList<>();
        try{for(var entry:new ArrayList<>(handles.entrySet())){Handle actual=entry.getValue();verifyHandle(actual);nativeApi.closeAndConfirm(actual.fd());require(handles.remove(entry.getKey(),actual),"Actual Darwin owned handle registry changed during retirement");closedHandles.add(Json.obj("handle",keyWire(entry.getKey()),"file_slot",actual.allowance().slotId(),"file_identity",actual.identity().wire()));}for(var entry:new ArrayList<>(consoleHandles.entrySet())){ConsoleHandle actual=entry.getValue();FileIdentity retained=nativeApi.identity(actual.fd());require(actual.identity().sameFile(retained),"Actual Darwin retained console identity changed before retirement");nativeApi.closeKnown(actual.fd());require(consoleHandles.remove(entry.getKey(),actual),"Actual Darwin console handle registry changed during retirement");closedConsoleHandles.add(Json.obj("handle",keyWire(actual.key()),"resource_id",actual.resourceId(),"target_standard_fd",Integer.toString(actual.targetFd()),"file_identity",actual.identity().wire()));}for(var entry:new ArrayList<>(held.entrySet())){Identity actual=entry.getValue();actual.observation.verifiedFacts();actual.observation.retire();require(held.remove(entry.getKey(),actual),"Actual Darwin identity registry changed during retirement");closedIdentities.add(Json.obj("lease",keyWire(entry.getKey()),"identity_sha256",actual.key.identitySha256()));}}
        catch(IOException|RuntimeException failure){unknown=true;throw unavailable("Actual Darwin service descriptor retirement unresolved");}
        Ref proof=supervisor.retainMetadata("darwin-native-service-custody-retirement",Json.obj("kind","ACTUAL_DARWIN_NATIVE_SERVICE_CUSTODY_RETIREMENT","identity",lease.plan.identity(),"lease_id",lease.id,"terminal_boundary_ref",terminal.wire(),"all_owned_handles_closed",closedHandles,"all_inherited_console_handles_closed",closedConsoleHandles,"all_identity_descriptors_closed",closedIdentities,"service_observation_refs",observations.stream().map(Ref::wire).toList(),"all_effect_reservations_retained",true));supervisor.verifyControllerNativeProof(proof);return proof;
    }

    private static final class Native {
        static final int O_RDONLY=0,O_NONBLOCK=4,O_DIRECTORY=0x00100000,O_NOFOLLOW=0x00000100,O_CLOEXEC=0x01000000;
        static final int O_WRONLY=1,O_RDWR=2,O_APPEND=0x00000008,O_CREAT=0x00000200,O_EXCL=0x00000800,AT_SYMLINK_NOFOLLOW=0x0020;
        static final int DIRECTORY_FLAGS=O_RDONLY|O_NONBLOCK|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC;
        static final int FILE_FLAGS=O_RDONLY|O_NONBLOCK|O_NOFOLLOW|O_CLOEXEC;
        private static final MemoryLayout I=CLinker.C_INT,L=CLinker.C_LONG,P=CLinker.C_POINTER;
        private final CLinker linker=CLinker.getInstance();
        private final MethodHandle open,openat,fstat,fstatat,read,write,seek,truncate,unlinkat,close,fcntl,error;
        Native(){
            require(System.getProperty("os.name","").toLowerCase(java.util.Locale.ROOT).contains("mac"),"Actual Darwin file service endpoint cannot run on another host");
            String architecture=System.getProperty("os.arch","").toLowerCase(java.util.Locale.ROOT);
            require(Set.of("x86_64","amd64","aarch64","arm64").contains(architecture),"Actual Darwin 64-bit stat ABI architecture is not identified");
            open=bind("open",int.class,I,new Class<?>[]{MemoryAddress.class,int.class,int.class},P,I,CLinker.asVarArg(I));
            openat=bind("openat",int.class,I,new Class<?>[]{int.class,MemoryAddress.class,int.class,int.class},I,P,I,CLinker.asVarArg(I));
            fstat=bind("fstat",int.class,I,new Class<?>[]{int.class,MemoryAddress.class},I,P);
            fstatat=bind("fstatat",int.class,I,new Class<?>[]{int.class,MemoryAddress.class,MemoryAddress.class,int.class},I,P,P,I);
            read=bind("read",long.class,L,new Class<?>[]{int.class,MemoryAddress.class,long.class},I,P,L);
            write=bind("write",long.class,L,new Class<?>[]{int.class,MemoryAddress.class,long.class},I,P,L);
            seek=bind("lseek",long.class,L,new Class<?>[]{int.class,long.class,int.class},I,L,I);
            truncate=bind("ftruncate",int.class,I,new Class<?>[]{int.class,long.class},I,L);
            unlinkat=bind("unlinkat",int.class,I,new Class<?>[]{int.class,MemoryAddress.class,int.class},I,P,I);
            close=bind("close",int.class,I,new Class<?>[]{int.class},I);
            fcntl=bind("fcntl",int.class,I,new Class<?>[]{int.class,int.class,int.class},I,I,CLinker.asVarArg(I));
            error=bind("__error",MemoryAddress.class,P,new Class<?>[]{});
        }
        private MethodHandle bind(String name,Class<?> carrier,MemoryLayout result,Class<?>[] types,MemoryLayout...args){
            MemoryAddress symbol=CLinker.systemLookup().lookup(name).orElseThrow(()->unavailable("Actual Darwin POSIX symbol unavailable: "+name));
            return linker.downcallHandle(symbol,MethodType.methodType(carrier,types),FunctionDescriptor.of(result,args));
        }
        private Object call(MethodHandle method,Object...args){try{return method.invokeWithArguments(args);}catch(Throwable failure){throw unavailable("Actual Darwin POSIX endpoint invocation unresolved");}}
        private int errno(){MemoryAddress address=(MemoryAddress)call(error);try(ResourceScope scope=ResourceScope.newConfinedScope()){return MemoryAccess.getInt(address.asSegment(4,scope));}}
        int openAbsoluteDirectory(Path root)throws IOException{
            int current;try(ResourceScope scope=ResourceScope.newConfinedScope()){current=(int)call(open,CLinker.toCString("/",scope).address(),DIRECTORY_FLAGS,0);if(current<0)throw new NativeFailure(errno(),"open(root)");}
            try{for(Path component:root){int previous=current;int next=openAt(previous,component.toString(),DIRECTORY_FLAGS);current=next;closeKnown(previous);}return current;}
            catch(IOException|RuntimeException failure){try{closeKnown(current);}catch(RuntimeException closeFailure){failure.addSuppressed(closeFailure);}throw failure;}
        }
        int openAt(int parent,String component,int flags)throws IOException{return openAt(parent,component,flags,0);}
        int openAt(int parent,String component,int flags,int mode)throws IOException{
            if(component.isEmpty()||component.equals(".")||component.equals("..")||component.contains("/")||component.indexOf('\0')>=0)throw new IOException("Invalid Darwin openat component");
            try(ResourceScope scope=ResourceScope.newConfinedScope()){int fd=(int)call(openat,parent,CLinker.toCString(component,scope).address(),flags,mode);if(fd<0)throw new NativeFailure(errno(),"openat");return fd;}
        }
        FileIdentity identity(int fd)throws IOException{
            try(ResourceScope scope=ResourceScope.newConfinedScope()){
                // Darwin user64_stat64 layout from the 64-bit target ABI. The
                // field offsets are shared by the x86_64 and arm64 macOS ABIs.
                MemorySegment stat=MemorySegment.allocateNative(144,8,scope).fill((byte)0);int rc=(int)call(fstat,fd,stat.address());if(rc<0)throw new NativeFailure(errno(),"fstat");
                long device=MemoryAccess.getIntAtOffset(stat,0)&0xffffffffL;int mode=Short.toUnsignedInt(MemoryAccess.getShortAtOffset(stat,4));long links=Short.toUnsignedInt(MemoryAccess.getShortAtOffset(stat,6));long inode=MemoryAccess.getLongAtOffset(stat,8);long size=MemoryAccess.getLongAtOffset(stat,96);
                require(inode!=0&&size>=0,"Actual Darwin fstat identity fields differ");return new FileIdentity(device,inode,mode,size,links);
            }
        }
        FileIdentity metadataAt(int parent,String name)throws IOException{
            if(name.isEmpty()||name.equals(".")||name.equals("..")||name.contains("/")||name.indexOf('\0')>=0)throw new IOException("Invalid Darwin fstatat component");
            try(ResourceScope scope=ResourceScope.newConfinedScope()){MemorySegment stat=MemorySegment.allocateNative(144,8,scope).fill((byte)0);int rc=(int)call(fstatat,parent,CLinker.toCString(name,scope).address(),stat.address(),AT_SYMLINK_NOFOLLOW);if(rc<0)throw new NativeFailure(errno(),"fstatat");long device=MemoryAccess.getIntAtOffset(stat,0)&0xffffffffL;int mode=Short.toUnsignedInt(MemoryAccess.getShortAtOffset(stat,4));long links=Short.toUnsignedInt(MemoryAccess.getShortAtOffset(stat,6));long inode=MemoryAccess.getLongAtOffset(stat,8),size=MemoryAccess.getLongAtOffset(stat,96);require(inode!=0&&size>=0,"Actual Darwin fstatat identity fields differ");return new FileIdentity(device,inode,mode,size,links);}
        }
        void verifyFstatAt(int parent,String name,FileIdentity expected)throws IOException{FileIdentity actual=metadataAt(parent,name);require(expected.sameFile(actual),"Actual Darwin fstatat device/inode differs from the held file descriptor");}
        void unlinkAt(int parent,String name)throws IOException{try(ResourceScope scope=ResourceScope.newConfinedScope()){int rc=(int)call(unlinkat,parent,CLinker.toCString(name,scope).address(),0);if(rc<0)throw new NativeFailure(errno(),"unlinkat");}}
        byte[] read(int fd,int count)throws IOException{try(ResourceScope scope=ResourceScope.newConfinedScope()){MemorySegment data=MemorySegment.allocateNative(Math.max(1,count),8,scope);long received=(long)call(read,fd,data.address(),(long)count);if(received<0)throw new NativeFailure(errno(),"read");require(received<=count,"Actual Darwin read exceeds admitted extent");return data.asSlice(0,received).toByteArray();}}
        long write(int fd,byte[] bytes)throws IOException{try(ResourceScope scope=ResourceScope.newConfinedScope()){MemorySegment data=MemorySegment.allocateNative(Math.max(1,bytes.length),8,scope);if(bytes.length>0)data.asSlice(0,bytes.length).copyFrom(MemorySegment.ofArray(bytes));long sent=(long)call(write,fd,data.address(),(long)bytes.length);if(sent<0)throw new NativeFailure(errno(),"write");return sent;}}
        long seek(int fd,long offset,int origin)throws IOException{long position=(long)call(seek,fd,offset,origin);if(position<0)throw new NativeFailure(errno(),"lseek");return position;}
        void truncate(int fd)throws IOException{int rc=(int)call(truncate,fd,0L);if(rc<0)throw new NativeFailure(errno(),"ftruncate");}
        void close(int fd)throws IOException{if(fd<0)return;int rc=(int)call(close,fd);if(rc<0)throw new NativeFailure(errno(),"close");}
        void closeAndConfirm(int fd)throws IOException{close(fd);int rc=(int)call(fcntl,fd,1,0);if(rc>=0)throw new NativeFailure(0,"fcntl(F_GETFD) descriptor still present after close");int code=errno();if(code!=9)throw new NativeFailure(code,"fcntl(F_GETFD) close absence observation");}
        void closeKnown(int fd){if(fd<0)return;try{closeAndConfirm(fd);}catch(IOException failure){throw unavailable("Actual Darwin descriptor close is unresolved");}}
    }
    private static final class NativeFailure extends IOException {final int error;final String endpoint;NativeFailure(int error,String endpoint){super(endpoint+" failed with Darwin errno "+error);this.error=error;this.endpoint=endpoint;}int error(){return error;}}

    private final class Observation {
        private final Path root;private final String rootIdentity,pathHash;private final byte[] relative;private final R8EffectBroker.FileAllowance allowance;
        private final List<Held> chain;private final boolean present;private final long deadline;private boolean closed;
        Observation(Path root,String rootIdentity,byte[] relative,R8EffectBroker.FileAllowance allowance,OpenedChain opened,long deadline){this.root=root;this.rootIdentity=rootIdentity;this.relative=relative.clone();this.pathHash=Archive.sha256(relative);this.allowance=allowance;chain=opened.chain();present=opened.present();this.deadline=deadline;}
        synchronized Map<String,Object> verifiedFacts()throws IOException{
            require(!closed&&!unknown&&System.nanoTime()-deadline<0,"Actual Darwin identity observation is closed or expired");require(rootIdentity.equals(R8Policy.stableDirectoryIdentity(root)),"Actual Darwin stable ROOT identity changed");
            for(Held item:chain)require(item.identity().sameFile(nativeApi.identity(item.fd())),"Actual Darwin held root/parent/target descriptor identity changed");
            verifyNames(chain,present,relative);FileIdentity rootId=chain.get(0).identity(),parent=chain.get(chain.size()-(present?2:1)).identity();FileIdentity file=present?chain.get(chain.size()-1).identity():null;
            String digest=file==null?null:identityDigest(rootIdentity,relative,file);
            return Json.obj("authorized_root_id",rootIdentity,"actual_path_sha256",pathHash,"actual_root_file_identity",rootId.wire(),"actual_parent_file_identity",parent.wire(),
                    "actual_file_identity",file==null?null:file.wire(),"expected_identity_sha256",digest,"actual_identity_target_present",present,
                    "actual_endpoint_observations",chain.stream().map(Held::opened).toList(),"actual_relative_name_reobservations",nameFacts(chain,present),
                    "actual_identity_observation_failure",!present,"actual_final_name_unchanged",!present,"actual_file_slot",allowance.slotId(),"actual_identity_descriptor_held",present);
        }
        synchronized void retire()throws IOException{require(!closed,"Actual Darwin identity chain retirement repeated");closed=true;try{closeChain(chain);}catch(RuntimeException failure){unknown=true;throw new IOException("Actual Darwin identity chain close unresolved",failure);}}
        synchronized void holdUnknown(){unknown=true;}
    }
}
