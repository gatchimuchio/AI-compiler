package aic;

import aic.R8GuardChannel.Ref;
import aic.R8HostProviders.PinnedFile;
import java.io.IOException;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodType;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.*;
import jdk.incubator.foreign.*;

/** The STD-ROOT-PATH Win32 identity-only native endpoint. No content handle is exported. */
final class R8WindowsRootedIdentity {
    private static final MemoryAddress NULL=MemoryAddress.NULL;
    private static final int ATTR=0x80,TRAVERSE=0x20,SYNCHRONIZE=0x100000,SHARE_READ=1,FILE_OPEN=1;
    private static final int DIRECTORY=1,NON_DIRECTORY=0x40,SYNCHRONOUS=0x20,OPEN_REPARSE=0x200000,OBJ_DONT_REPARSE=0x1000;
    private static final int ATTRIBUTE_DIRECTORY=0x10,ATTRIBUTE_DEVICE=0x40,ATTRIBUTE_REPARSE=0x400;
    private static final String STATUS_OBJECT_NAME_NOT_FOUND="0xC0000034";
    private static final MemoryLayout I=CLinker.C_INT,P=CLinker.C_POINTER;
    record FileId(String volume,String id,boolean directory,boolean regular) implements R8RootedFileIdentity{
        @Override public boolean sameFile(R8RootedFileIdentity other){return other instanceof FileId actual&&volume.equals(actual.volume)&&id.equals(actual.id)&&directory==actual.directory;}
        @Override public Map<String,Object> wire(){return Json.obj("volume_serial",volume,"file_id_128",id,"directory",directory);}
    }
    record Status(String endpoint,String nativeStatus,String ioStatus,String information){
        Map<String,Object> wire(){return Json.obj("endpoint",endpoint,"native_status",nativeStatus,"io_status",ioStatus,"information",information);}
    }
    static final class NativeFailure extends IOException {
        final Status status;
        final boolean unknown;
        NativeFailure(String message,Status status,boolean unknown){super(message);this.status=status;this.unknown=unknown;}
    }
    private record Held(MemoryAddress handle,String component,FileId identity,Status opened){}
    private record Opened(MemoryAddress handle,Status status){}
    private final Map<String,PinnedFile> pins;
    private final MethodHandle rootOpen,relativeOpen,information,close,lastError;
    private final List<Held> unresolved=new ArrayList<>();
    private volatile boolean unknown;

    R8WindowsRootedIdentity(Map<String,PinnedFile> approved,R8Product.Target target,long maximumPinBytes,R8SymbolJson.Checkpoint check)throws IOException{
        pins=Map.copyOf(approved);String architecture=System.getProperty("os.arch","").toLowerCase(Locale.ROOT);
        need(R8Product.Host.current()==R8Product.Host.WINDOWS&&((target==R8Product.Target.T_WX&&Set.of("amd64","x86_64").contains(architecture))||(target==R8Product.Target.T_WA&&Set.of("arm64","aarch64").contains(architecture))),"Actual matching Windows identity ABI absent");
        PinnedFile kernel=pins.get("kernel32.dll"),ntdll=pins.get("ntdll.dll");need(kernel!=null&&ntdll!=null,"Actual approved Kernel32/Ntdll pins required for rooted identity");
        need(I.byteSize()==4&&P.byteSize()==8&&CLinker.C_LONG.byteSize()==4,"Actual Windows native layout differs");
        R8FileIdentity.bindWindows(kernel.path(),kernel.sha256());for(var pin:pins.entrySet())verifyPin(pin.getKey(),pin.getValue(),maximumPinBytes,check);
        System.load(ntdll.path().toString());
        Map<String,MemoryAddress> addresses=new LinkedHashMap<>();
        MethodHandle getModule=bind(addresses,"GetModuleHandleExW",I,I,P,P),moduleName=bind(addresses,"GetModuleFileNameW",I,P,P,I);
        rootOpen=bind(addresses,"CreateFileW",P,P,I,I,P,I,I,P);
        relativeOpen=bind(addresses,"NtCreateFile",I,P,I,P,P,P,I,I,I,I,P,I);
        information=bind(addresses,"GetFileInformationByHandleEx",I,P,I,P,I);close=bind(addresses,"CloseHandle",I,P);lastError=bind(addresses,"GetLastError",I);
        for(var item:addresses.entrySet()){
            check.check();try(ResourceScope scope=ResourceScope.newConfinedScope()){
                MemorySegment module=mem(8,8,scope),buffer=mem(65536,2,scope);
                need(callInt(getModule,6,item.getValue(),module.address())!=0,"Actual Windows identity endpoint owner unavailable");
                MemoryAddress handle=MemoryAccess.getAddress(module);need(valid(handle),"Actual Windows endpoint module handle unavailable");
                int count=callInt(moduleName,handle,buffer.address(),32768);need(count>0&&count<32768,"Actual Windows endpoint module filename unavailable");
                StringBuilder name=new StringBuilder(count);for(int j=0;j<count;j++)name.append((char)MemoryAccess.getShortAtOffset(buffer,2L*j));
                Path path=Path.of(name.toString()).toRealPath();String key=path.getFileName().toString().toLowerCase(Locale.ROOT);PinnedFile pin=pins.get(key);
                need(pin!=null&&pin.path().equals(path)&&(!item.getKey().equals("NtCreateFile")||key.equals("ntdll.dll")),"Actual rooted identity endpoint is outside approved modules");verifyPin(key,pin,maximumPinBytes,check);
            }
        }
    }
    private static void verifyPin(String name,PinnedFile pin,long max,R8SymbolJson.Checkpoint check)throws IOException{
        check.check();String system=System.getenv("SystemRoot");need(system!=null&&!system.isBlank()&&max>0&&pin.sizeBytes()>0&&pin.sizeBytes()<=max&&pin.sha256().matches("[0-9a-f]{64}"),"Actual Windows system module pin unavailable");
        Path expected=Path.of(system,"System32",name).toRealPath();need(pin.path().equals(expected),"Actual Windows system module path differs");
        byte[] bytes=R8FileIdentity.read(pin.path(),pin.sizeBytes());need(bytes.length==pin.sizeBytes()&&Archive.sha256(bytes).equals(pin.sha256()),"Actual Windows system module pin differs");check.check();
    }
    private static MethodHandle bind(Map<String,MemoryAddress> addresses,String name,MemoryLayout result,MemoryLayout... args)throws IOException{
        MemoryAddress address=SymbolLookup.loaderLookup().lookup(name).orElseThrow(()->new IOException("Approved Windows endpoint unavailable: "+name));addresses.put(name,address);
        Class<?>[] types=Arrays.stream(args).map(layout->layout.equals(P)?MemoryAddress.class:int.class).toArray(Class<?>[]::new);
        return CLinker.getInstance().downcallHandle(address,MethodType.methodType(result.equals(P)?MemoryAddress.class:int.class,types),FunctionDescriptor.of(result,args));
    }
    private static int callInt(MethodHandle call,Object... args)throws IOException{try{return (int)call.invokeWithArguments(args);}catch(Throwable failure){throw new IOException("Actual Windows identity endpoint invocation unresolved",failure);}}
    private static MemoryAddress callPointer(MethodHandle call,Object... args)throws IOException{try{return (MemoryAddress)call.invokeWithArguments(args);}catch(Throwable failure){throw new IOException("Actual Windows identity endpoint invocation unresolved",failure);}}
    private static MemorySegment mem(long bytes,long alignment,ResourceScope scope){return MemorySegment.allocateNative(bytes,alignment,scope).fill((byte)0);}
    private static boolean valid(MemoryAddress handle){return handle!=null&&!handle.equals(NULL)&&handle.toRawLongValue()!=-1L;}
    private static MemorySegment wide(String word,ResourceScope scope){MemorySegment result=mem(2L*(word.length()+1),2,scope);for(int i=0;i<word.length();i++)MemoryAccess.setShortAtOffset(result,2L*i,(short)word.charAt(i));return result;}
    private static void need(boolean ok,String message)throws IOException{if(!ok)throw new IOException(message);}
    private static String hex(int value){return String.format(Locale.ROOT,"0x%08X",value);}
    private NativeFailure winFailure(String endpoint)throws IOException{return new NativeFailure(endpoint+" rejected",new Status(endpoint,Long.toUnsignedString(Integer.toUnsignedLong(callInt(lastError))),null,null),false);}

    /** PathBytes uses the adopted WINDOWS_UTF16LE representation. Preserve exact code units. */
    static List<String> components(byte[] path,long bytesLimit,long componentLimit)throws IOException{
        need(path.length>0&&path.length<=bytesLimit&&(path.length&1)==0&&componentLimit>0,"Actual Windows PathBytes extent unavailable");
        final String text;try{text=StandardCharsets.UTF_16LE.newDecoder().onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(path)).toString();}catch(CharacterCodingException failure){throw new IOException("Invalid Windows PathBytes UTF16LE",failure);}
        List<String> parts=Arrays.asList(text.split("[/\\\\]",-1));need(parts.size()<=componentLimit,"Actual Windows path component limit exceeded");
        for(String part:parts){
            need(!part.isEmpty()&&!part.equals(".")&&!part.equals("..")&&part.length()<=255&&!part.endsWith(".")&&!part.endsWith(" "),"Invalid or ambiguous Windows path component");
            need(part.chars().noneMatch(ch->ch<32||ch==':'||ch=='<'||ch=='>'||ch=='|'||ch=='"'||ch=='*'||ch=='?'),"Windows device/ADS or invalid path component");
            String base=part.split("\\.",2)[0].stripTrailing().toUpperCase(Locale.ROOT);need(!Set.of("CON","PRN","AUX","NUL","CONIN$","CONOUT$").contains(base)&&!base.matches("(?:COM|LPT)[1-9¹²³]"),"Windows device name cannot be a rooted file component");
        }return List.copyOf(parts);
    }

    private FileId identity(MemoryAddress handle,boolean directory)throws IOException{
        try(ResourceScope scope=ResourceScope.newConfinedScope()){
            MemorySegment attrs=mem(8,4,scope),id=mem(24,8,scope);
            if(callInt(information,handle,9,attrs.address(),8)==0)throw winFailure("FileAttributeTagInfo");
            int flags=MemoryAccess.getIntAtOffset(attrs,0);need((flags&ATTRIBUTE_REPARSE)==0&&(flags&ATTRIBUTE_DEVICE)==0&&MemoryAccess.getIntAtOffset(attrs,4)==0&&((flags&ATTRIBUTE_DIRECTORY)!=0)==directory,"Actual rooted identity object type/reparse differs");
            if(callInt(information,handle,18,id.address(),24)==0)throw winFailure("FileIdInfo");byte[] raw=Arrays.copyOfRange(id.toByteArray(),8,24);need(!Arrays.equals(raw,new byte[16]),"Actual file identifier absent");
            return new FileId(Long.toUnsignedString(MemoryAccess.getLongAtOffset(id,0)),HexFormat.of().formatHex(raw),directory,!directory&&(flags&ATTRIBUTE_DEVICE)==0);
        }
    }
    private Opened openRoot(Path root)throws IOException{
        try(ResourceScope scope=ResourceScope.newConfinedScope()){
            final MemoryAddress h;try{h=callPointer(rootOpen,wide(root.toString(),scope).address(),ATTR|TRAVERSE|SYNCHRONIZE,SHARE_READ,NULL,3,0x02200000,NULL);}
            catch(IOException failure){unknown=true;throw failure;}
            if(!valid(h))throw winFailure("CreateFileW(root)");return new Opened(h,new Status("CreateFileW(root)","0",null,null));
        }
    }
    private Opened openRelative(MemoryAddress parent,String component,boolean directory)throws IOException{
        try(ResourceScope scope=ResourceScope.newConfinedScope()){
            // Exact adopted LLP64 UNICODE_STRING, OBJECT_ATTRIBUTES, IO_STATUS_BLOCK.
            MemorySegment name=wide(component,scope),unicode=mem(16,8,scope),attributes=mem(48,8,scope),io=mem(16,8,scope),out=mem(8,8,scope);
            MemoryAccess.setShortAtOffset(unicode,0,(short)(component.length()*2));MemoryAccess.setShortAtOffset(unicode,2,(short)((component.length()+1)*2));MemoryAccess.setAddressAtOffset(unicode,8,name.address());
            MemoryAccess.setIntAtOffset(attributes,0,48);MemoryAccess.setAddressAtOffset(attributes,8,parent);MemoryAccess.setAddressAtOffset(attributes,16,unicode.address());MemoryAccess.setIntAtOffset(attributes,24,OBJ_DONT_REPARSE);
            MemoryAccess.setIntAtOffset(io,0,0x7fffffff);MemoryAccess.setLongAtOffset(io,8,-1);
            final int status;try{status=callInt(relativeOpen,out.address(),ATTR|SYNCHRONIZE|(directory?TRAVERSE:0),attributes.address(),io.address(),NULL,0x80,SHARE_READ,FILE_OPEN,OPEN_REPARSE|SYNCHRONOUS|(directory?DIRECTORY:NON_DIRECTORY),NULL,0);}
            catch(IOException failure){unknown=true;MemoryAddress possible=MemoryAccess.getAddress(out);if(valid(possible))unresolved.add(new Held(possible,component,null,new Status("NtCreateFile",null,null,null)));throw failure;}
            MemoryAddress h=MemoryAccess.getAddress(out);int finalStatus=MemoryAccess.getIntAtOffset(io,0);long info=MemoryAccess.getLongAtOffset(io,8);Status actual=new Status("NtCreateFile",hex(status),finalStatus==0x7fffffff?null:hex(finalStatus),info==-1?null:Long.toUnsignedString(info));
            if(status==0&&finalStatus==0&&info==1&&valid(h))return new Opened(h,actual);
            if(status<0&&!valid(h))throw new NativeFailure("Actual rooted relative open rejected",actual,false);
            if(valid(h))unresolved.add(new Held(h,component,null,actual));unknown=true;throw new NativeFailure("Actual rooted relative open outcome unresolved",actual,true);
        }
    }

    private static boolean missingName(NativeFailure failure){
        return !failure.unknown&&failure.status!=null&&STATUS_OBJECT_NAME_NOT_FOUND.equalsIgnoreCase(failure.status.nativeStatus());
    }
    /** A missing name is a known observation only while the same held parent still reports it absent. */
    private Status confirmAbsent(MemoryAddress parent,String component)throws IOException{
        try{
            Opened appeared=openRelative(parent,component,false);
            try{
                if(callInt(close,appeared.handle())==0)throw winFailure("CloseHandle(absent-name recheck)");
            }catch(IOException failure){unknown=true;unresolved.add(new Held(appeared.handle(),component,null,appeared.status()));throw failure;}
            throw new IOException("Actual absent Windows identity name changed during observation");
        }catch(NativeFailure failure){
            if(missingName(failure))return failure.status;
            throw failure;
        }
    }

    /** A lease keeps the exact root, ancestor and target handles until known retirement. */
    final class Observation {
        private final List<Held> chain;
        private final Path root;
        private final String rootIdentity,pathSha256;
        private final List<Map<String,Object>> nameObservations;
        private final boolean targetPresent;
        private final Status absentTargetStatus;
        private final String finalComponent,fileSlot;
        private final R8SymbolJson.Checkpoint check;
        private boolean closed;
        private Observation(Path root,String rootIdentity,String pathSha256,List<Held> chain,List<Map<String,Object>> nameObservations,
                            boolean targetPresent,Status absentTargetStatus,String finalComponent,String fileSlot,R8SymbolJson.Checkpoint check){
            this.root=root;this.rootIdentity=rootIdentity;this.pathSha256=pathSha256;this.chain=chain;this.nameObservations=List.copyOf(nameObservations);
            this.targetPresent=targetPresent;this.absentTargetStatus=absentTargetStatus;this.finalComponent=Objects.requireNonNull(finalComponent);
            this.fileSlot=Objects.requireNonNull(fileSlot);this.check=Objects.requireNonNull(check);
            if(targetPresent!=(absentTargetStatus==null))throw new IllegalArgumentException("Actual Windows identity presence and absence status disagree");
        }
        synchronized Map<String,Object> verifiedFacts()throws IOException{
            need(!closed&&!unknown,"Actual Windows identity lease unavailable");verifyChain(chain);need(rootIdentity.equals(R8Policy.stableDirectoryIdentity(root)),"Actual approved root identity changed");
            List<Map<String,Object>> names=verifyNameChain(chain,check);var first=chain.get(0).identity();var parent=chain.get(chain.size()-(targetPresent?2:1)).identity();
            FileId target=targetPresent?chain.get(chain.size()-1).identity():null;
            if(!targetPresent){Status absent=confirmAbsent(chain.get(chain.size()-1).handle(),finalComponent);need(absent.equals(absentTargetStatus),"Actual absent Windows identity status changed after admission");}
            String digest=target==null?null:Archive.sha256(Json.bytes(Json.obj("root_identity",rootIdentity,"path_sha256",pathSha256,"volume_serial",target.volume(),"file_id_128",target.id())));
            return Json.obj("authorized_root_id",rootIdentity,"actual_path_sha256",pathSha256,"actual_root_file_identity",first.wire(),"actual_parent_file_identity",parent.wire(),
                    "actual_file_identity",target==null?null:target.wire(),"expected_identity_sha256",digest,"actual_identity_target_present",targetPresent,
                    "actual_missing_target_status",absentTargetStatus==null?null:absentTargetStatus.wire(),"actual_endpoint_observations",chain.stream().map(h->h.opened().wire()).toList(),
                    "actual_relative_name_reobservations",names,"actual_identity_observation_failure",!targetPresent,"actual_final_name_unchanged",!targetPresent,
                    "actual_file_slot",fileSlot,"actual_identity_descriptor_held",targetPresent);
        }
        synchronized List<Map<String,Object>> retire()throws IOException{
            need(!closed,"Actual Windows identity lease retirement already attempted");closed=true;return closeChain(chain);
        }
    }
    /** Called with the independently captured ROOT issuance and pre-reserved file slot. */
    synchronized Observation observe(R8Policy.Grant grant,String operation,R8EffectBroker.EffectKey effect,R8NativeEntryInput.Source source,
            R8EffectBroker.FileAllowance allowance,byte[] path,long pathLimit,long componentLimit,R8SymbolJson.Checkpoint check)throws IOException{
        List<String> parts=components(path,pathLimit,componentLimit);
        need("ROOT".equals(source.kind())&&"file.identity.observe".equals(effect.serviceId())&&source.resourceId().equals(effect.resourceId()),"Actual rooted identity service scope differs");
        grant.requireEffect(effect.effectId(),effect.serviceId(),operation,effect.resourceId());
        Path root=source.root();String rootIdentity=source.rootIdentity();grant.requireRoot(source.rootAccess(),root,true);
        var slots=source.files().stream().filter(file->file.slotId().equals(allowance.slotId())).toList();
        need(slots.size()==1&&slots.get(0).access()==allowance.access()&&slots.get(0).existing()==allowance.existing()&&slots.get(0).path(root).equals(allowance.path()),"Actual identity file allowance differs from issued ROOT scope");
        List<String> approvedComponents=new ArrayList<>();for(Path component:slots.get(0).relative())approvedComponents.add(component.toString());
        need(parts.equals(approvedComponents),"Actual identity path differs from exact admitted file slot");
        grant.requireRoot(allowance.access(),allowance.path(),false);
        need(!unknown&&root.isAbsolute()&&root.equals(root.normalize())&&rootIdentity.equals(R8Policy.stableDirectoryIdentity(root)),"Actual rooted identity scope differs");
        List<Held> chain=new ArrayList<>();boolean targetPresent=true;Status absentTargetStatus=null;String finalComponent=parts.get(parts.size()-1);try{
            check.check();Opened first=openRoot(root);retain(chain,first,"",true);
            need(rootIdentity.equals(R8Policy.stableDirectoryIdentity(root)),"Actual root changed during opening");
            String nativeRoot=Archive.sha256(Json.bytes(List.of("Win32-file-id-v1",chain.get(0).identity().volume()+":"+chain.get(0).identity().id(),java.nio.file.Files.getOwner(root,java.nio.file.LinkOption.NOFOLLOW_LINKS).getName())));
            need(rootIdentity.equals(nativeRoot),"Held physical ROOT differs from approved root identity");
            for(int i=0;i<parts.size()-1;i++){check.check();Opened next=openRelative(chain.get(chain.size()-1).handle(),parts.get(i),true);retain(chain,next,parts.get(i),true);}
            check.check();MemoryAddress parent=chain.get(chain.size()-1).handle();
            try{Opened target=openRelative(parent,finalComponent,false);retain(chain,target,finalComponent,false);}
            catch(NativeFailure missing){
                if(!missingName(missing))throw missing;
                Status confirmed=confirmAbsent(parent,finalComponent);verifyChain(chain);
                need(confirmed.equals(missing.status),"Actual Windows identity missing status changed during observation");
                targetPresent=false;absentTargetStatus=confirmed;
            }
            List<Map<String,Object>> names=verifyNameChain(chain,check);verifyChain(chain);need(rootIdentity.equals(R8Policy.stableDirectoryIdentity(root)),"Actual root changed after exact relative resolution");
            return new Observation(root,rootIdentity,Archive.sha256(path),chain,names,targetPresent,absentTargetStatus,finalComponent,allowance.slotId(),check);
        }catch(IOException|RuntimeException failure){try{closeChain(chain);}catch(IOException closeFailure){failure.addSuppressed(closeFailure);}throw failure;}
    }

    /** Read-only pre-dispatch inspection matching the Linux identity admission contract. */
    synchronized R8LinuxServiceEffects.OpenAdmission inspect(R8GuardSupervisor supervisor,R8ProtectedNativeManagedPlan.Binding binding,
            R8EffectBroker.Lease lease,R8EffectBroker.EffectKey effect,R8NativeEntryInput.Source source,
            R8EffectBroker.FileAllowance allowance,byte[] path,long pathLimit,long componentLimit,R8SymbolJson.Checkpoint check)throws IOException{
        Objects.requireNonNull(supervisor);Objects.requireNonNull(binding);Objects.requireNonNull(lease);Objects.requireNonNull(effect);
        Objects.requireNonNull(source);Objects.requireNonNull(allowance);Objects.requireNonNull(check);
        List<String> parts=components(path,pathLimit,componentLimit);
        need(!unknown&&lease.plan.equals(binding.plan())&&"ROOT".equals(source.kind())
                &&"file.identity.observe".equals(effect.serviceId())&&source.resourceId().equals(effect.resourceId()),
                "Actual Windows identity inspection scope differs");
        binding.grant().requireEffect(effect.effectId(),effect.serviceId(),binding.plan().operationId(),effect.resourceId());
        Path root=source.root();String rootIdentity=source.rootIdentity();binding.grant().requireRoot(source.rootAccess(),root,true);
        List<R8NativeEntryInput.FileNeed> needs=source.files().stream().filter(file->file.slotId().equals(allowance.slotId())).toList();
        need(needs.size()==1,"Actual Windows identity inspection file slot is ambiguous");var need=needs.get(0);
        need(need.access()==allowance.access()&&need.existing()==allowance.existing()&&need.path(root).equals(allowance.path()),
                "Actual Windows identity inspection allowance differs from ROOT issuance");
        List<String> approved=new ArrayList<>();for(Path component:need.relative())approved.add(component.toString());
        need(parts.equals(approved)&&root.isAbsolute()&&root.equals(root.normalize())
                &&rootIdentity.equals(R8Policy.stableDirectoryIdentity(root)),"Actual Windows identity path or root identity differs");
        binding.grant().requireRoot(allowance.access(),allowance.path(),false);

        List<Held> chain=new ArrayList<>();List<Map<String,Object>> names=List.of();FileId target=null;
        try{
            check.check();Opened first=openRoot(root);retain(chain,first,"",true);
            need(rootIdentity.equals(R8Policy.stableDirectoryIdentity(root)),"Actual Windows identity root changed during admission");
            String nativeRoot=Archive.sha256(Json.bytes(List.of("Win32-file-id-v1",chain.get(0).identity().volume()+":"+chain.get(0).identity().id(),
                    java.nio.file.Files.getOwner(root,java.nio.file.LinkOption.NOFOLLOW_LINKS).getName())));
            need(rootIdentity.equals(nativeRoot),"Held Windows ROOT differs from the approved identity");
            for(int i=0;i<parts.size()-1;i++){
                check.check();Opened parent=openRelative(chain.get(chain.size()-1).handle(),parts.get(i),true);retain(chain,parent,parts.get(i),true);
            }
            check.check();String finalName=parts.get(parts.size()-1);MemoryAddress parent=chain.get(chain.size()-1).handle();
            try{Opened opened=openRelative(parent,finalName,false);retain(chain,opened,finalName,false);target=chain.get(chain.size()-1).identity();}
            catch(NativeFailure absent){
                if(absent.unknown||!"0xC0000034".equalsIgnoreCase(absent.status.nativeStatus()))throw absent;
                verifyChain(chain);
                try{Opened appeared=openRelative(parent,finalName,false);try{identity(appeared.handle(),false);}
                    finally{if(callInt(close,appeared.handle())==0){unknown=true;unresolved.add(new Held(appeared.handle(),finalName,null,appeared.status()));throw winFailure("CloseHandle(absent-name recheck)");}};
                    throw new IOException("Actual absent Windows identity name changed during admission");
                }catch(NativeFailure stillAbsent){if(stillAbsent.unknown||!"0xC0000034".equalsIgnoreCase(stillAbsent.status.nativeStatus()))throw stillAbsent;}
            }
            names=verifyNameChain(chain,check);verifyChain(chain);
            need(rootIdentity.equals(R8Policy.stableDirectoryIdentity(root)),"Actual Windows identity root changed after relative-name inspection");
            FileId rootId=chain.get(0).identity(),parentId=chain.get(chain.size()-(target==null?1:2)).identity();
            List<Map<String,Object>> endpoints=chain.stream().map(Held::opened).map(Status::wire).toList();
            List<Map<String,Object>> retired=closeChain(chain);
            Ref evidence=supervisor.retainMetadata("windows-owned-file-identity-admission",Json.obj(
                    "kind","ACTUAL_WINDOWS_OWNED_FILE_IDENTITY_ADMISSION","identity",binding.plan().identity(),"lease_id",lease.id,
                    "effect_id",effect.effectId(),"resource_id",effect.resourceId(),"actual_file_slot",allowance.slotId(),
                    "actual_relative_path_sha256",Archive.sha256(path),"actual_file_root_identity",rootIdentity,
                    "actual_root_access",source.rootAccess().name(),"actual_root_file_identity",rootId.wire(),
                    "actual_parent_file_identity",parentId.wire(),"actual_target_file_identity",target==null?null:target.wire(),
                    "actual_endpoint_observations",endpoints,"actual_relative_name_reobservations",names,
                    "actual_preflight_handle_retirements",retired,"actual_preflight_handles_retired",true,"actual_dispatch_started",false));
            return new R8LinuxServiceEffects.OpenAdmission(allowance.slotId(),Archive.sha256(path),rootIdentity,source.rootAccess(),rootId,parentId,target,evidence);
        }finally{if(!chain.isEmpty())closeChain(chain);}
    }
    private void retain(List<Held> chain,Opened opened,String component,boolean directory)throws IOException{
        chain.add(new Held(opened.handle(),component,null,opened.status()));FileId actual=identity(opened.handle(),directory);chain.set(chain.size()-1,new Held(opened.handle(),component,actual,opened.status()));
    }
    private void verifyChain(List<Held> chain)throws IOException{
        String volume=chain.get(0).identity().volume();for(Held item:chain)need(item.identity().volume().equals(volume)&&item.identity().equals(identity(item.handle(),item.identity().directory())),"Actual retained Windows rooted identity or volume changed");
    }
    private List<Map<String,Object>> verifyNameChain(List<Held> chain,R8SymbolJson.Checkpoint check)throws IOException{
        List<Map<String,Object>> observations=new ArrayList<>();
        for(int i=1;i<chain.size();i++){
            check.check();Held expected=chain.get(i);List<Held> temporary=new ArrayList<>();Map<String,Object> actual;
            try{
                Opened reopened=openRelative(chain.get(i-1).handle(),expected.component(),expected.identity().directory());retain(temporary,reopened,expected.component(),expected.identity().directory());
                need(expected.identity().equals(temporary.get(0).identity()),"Actual relative name differs from retained identity");
                actual=Json.obj("component_ordinal",Integer.toString(i),"open",reopened.status().wire(),"identity",temporary.get(0).identity().wire());
            }catch(IOException|RuntimeException failure){try{closeChain(temporary);}catch(IOException closeFailure){failure.addSuppressed(closeFailure);}throw failure;}
            actual.put("actual_temporary_handle_retirement",closeChain(temporary));observations.add(actual);
        }return List.copyOf(observations);
    }
    private synchronized List<Map<String,Object>> closeChain(List<Held> chain)throws IOException{
        List<Map<String,Object>> receipts=new ArrayList<>();while(!chain.isEmpty()){
            Held selected=chain.remove(chain.size()-1);try{if(callInt(close,selected.handle())==0)throw winFailure("CloseHandle");receipts.add(Json.obj("endpoint","CloseHandle","actual_native_status","0","identity",selected.identity()==null?null:selected.identity().wire()));}
            catch(IOException failure){unknown=true;unresolved.add(selected);unresolved.addAll(chain);chain.clear();throw failure;}
        }return List.copyOf(receipts);
    }
}
